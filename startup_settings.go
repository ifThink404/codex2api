package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
)

// Cover transient connection exhaustion during a blue/green overlap. The HTTP
// listener is created only after this barrier, even with an old deploy script.
const startupRetryWindow = 2 * time.Minute

type startupSettingsDB interface {
	GetSystemSettings(context.Context) (*database.SystemSettings, error)
	InitializeSystemSettings(context.Context, *database.SystemSettings) error
	GetModelCooldownSettings(context.Context) (database.ModelCooldownSettings, error)
}

var errMissingSystemSettings = errors.New("缺少已保存的系统设置")

func transientStartupError(err error) bool {
	var server interface{ SQLState() string }
	if errors.As(err, &server) {
		code := server.SQLState()
		switch code {
		case "53300", "57P01", "57P02", "57P03", "40001", "40P01", "55P03":
			return true
		}
		return strings.HasPrefix(code, "08")
	}
	var network net.Error
	var sqliteErr interface{ Code() int }
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network) ||
		(errors.As(err, &sqliteErr) && (sqliteErr.Code()&255 == 5 || sqliteErr.Code()&255 == 6))
}

// Never log the DSN, proxy address, or a failed Scan value.
func startupFailureKind(err error) string {
	var syntax *json.SyntaxError
	var invalid *json.UnmarshalTypeError
	var sqliteErr interface{ Code() int }
	var server interface{ SQLState() string }
	switch {
	case errors.As(err, &server):
		return "SQLSTATE " + server.SQLState()
	case errors.As(err, &sqliteErr):
		return fmt.Sprintf("SQLite %d", sqliteErr.Code())
	case errors.As(err, &syntax), errors.As(err, &invalid):
		return "invalid configuration JSON"
	case errors.Is(err, errMissingSystemSettings):
		return errMissingSystemSettings.Error()
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return fmt.Sprintf("%T", err)
	}
}

func retryStartup(ctx context.Context, stage string, run func(context.Context) error) error {
	delay := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := run(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !transientStartupError(err) {
			return err
		}
		log.Printf("启动等待 %s 第 %d 次失败 (%s)，%s 后重试", stage, attempt, startupFailureKind(err), delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(5*time.Second, delay*2)
	}
}

func loadStartupSettings(ctx context.Context, db startupSettingsDB, requireExisting bool) (*database.SystemSettings, error) {
	var loaded *database.SystemSettings
	err := retryStartup(ctx, "系统设置", func(parent context.Context) error {
		attempt, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		settings, err := db.GetSystemSettings(attempt)
		if err != nil {
			return err
		}
		if settings == nil {
			if requireExisting {
				return errMissingSystemSettings
			}
			// Another first run may win this race. Always use the row we read back.
			if err := db.InitializeSystemSettings(attempt, initialSystemSettings()); err != nil {
				return err
			}
			settings, err = db.GetSystemSettings(attempt)
			if err != nil {
				return err
			}
			if settings == nil {
				return errMissingSystemSettings
			}
		}
		cooldown, err := db.GetModelCooldownSettings(attempt)
		if err != nil {
			return err
		}
		settings.RelayModelCooldownMode = cooldown.RelayMode
		settings.RelayModelCooldownSeconds = cooldown.RelaySeconds
		settings.RelayModelCooldownBackoffEnabled = cooldown.RelayBackoffEnabled
		settings.OAuthModelCooldownMode = cooldown.OAuthMode
		settings.OAuthModelCooldownSeconds = cooldown.OAuthSeconds
		settings.OAuthModelCooldownBackoffEnabled = cooldown.OAuthBackoffEnabled
		loaded = settings
		return nil
	})
	if err != nil {
		return nil, err
	}
	return loaded, nil
}

// There is no last known good value at cold start. Only the live pollers
// may keep a previously applied policy when a later query fails.
func loadStartupPolicies(ctx context.Context, db *database.DB) (*antiDistillationDBSettings, *antiCyberDBSettings, error) {
	var distill *antiDistillationDBSettings
	var cyber *antiCyberDBSettings
	err := retryStartup(ctx, "反蒸馏设置", func(parent context.Context) error {
		var err error
		distill, err = applyAntiDistillationSettings(parent, db, nil)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	err = retryStartup(ctx, "CYB 设置", func(parent context.Context) error {
		var err error
		cyber, err = applyAntiCyberSettings(parent, db, nil)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return distill, cyber, nil
}

func initialSystemSettings() *database.SystemSettings {
	recommendedPromptFilter := promptfilter.RecommendedConfig()
	return &database.SystemSettings{
		SiteName:                          database.DefaultSiteName,
		MaxConcurrency:                    2,
		CodexTelemetryEnabled:             false, // 实验性:模拟遥测默认不外发,由部署者显式开启
		GlobalRPM:                         0,
		TestModel:                         auth.DefaultTestModel,
		TestContent:                       auth.DefaultTestContent,
		TestConcurrency:                   50,
		MaxRateLimitRetries:               1,
		BackgroundRefreshIntervalMinutes:  2,
		UsageProbeMaxAgeMinutes:           10,
		UsageProbeConcurrency:             16,
		RecoveryProbeIntervalMinutes:      30,
		LazyMode:                          false,
		ProxyURL:                          "",
		PgMaxConns:                        50,
		RedisPoolSize:                     30,
		AutoCleanUnauthorized:             false,
		AutoCleanRateLimited:              false,
		PromptFilterMode:                  recommendedPromptFilter.Mode,
		PromptFilterThreshold:             recommendedPromptFilter.Threshold,
		PromptFilterStrictThreshold:       recommendedPromptFilter.StrictThreshold,
		PromptFilterStrictTerminalEnabled: recommendedPromptFilter.StrictTerminalEnabled,
		PromptFilterAdvancedConfig:        promptfilter.MarshalAdvancedConfig(recommendedPromptFilter.Advanced),
		PromptFilterLogMatches:            true,
		PromptFilterMaxTextLength:         81920,
		PromptFilterCustomPatterns:        "[]",
		PromptFilterDisabledPatterns:      "[]",
		ClientCompatMode:                  proxy.ClientCompatModePreserve,
		CodexMinCLIVersion:                "0.153.3",
		UsageLogMode:                      database.UsageLogModeFull,
		UsageMeteringEnabled:              true,
		UsageLogBatchSize:                 200,
		UsageLogFlushIntervalSeconds:      5,
		StreamFlushPolicy:                 proxy.StreamFlushPolicyImmediate,
		StreamFlushIntervalMS:             20,
		FirstTokenMode:                    proxy.FirstTokenModeStrict,
		FirstTokenTimeoutSeconds:          0,
		BillingTierPolicy:                 proxy.NormalizeBillingTierPolicy(os.Getenv("CODEX_BILLING_TIER_POLICY")),
		ImageStorageConfig:                "{}",
		PublicKeyUsagePageEnabled:         true,
		PublicImageStudioPageEnabled:      true,
		CodexWSHideUpstreamErrors:         true,
		CodexWSSilentRetryEnabled:         true,
		CodexWSSilentMaxRetries:           2,
		CodexContinueMaxRounds:            8,
		AutoPause5hGuardBandPercent:       5,
		AutoPause5hGuardConcurrency:       1,
		SmartPacingMinConcurrency:         1,
		SmartPacingWindows:                "5h,7d",
		QuotaDrainPriority:                database.DefaultQuotaDrainPriority,
		QuotaDrainIdleEscapeSeconds:       database.DefaultQuotaDrainIdleEscapeSeconds,
		AutoResetCreditsBeforeExpiryMin:   60,
		UTLSShutdownTimeoutMinutes:        30,
	}
}
