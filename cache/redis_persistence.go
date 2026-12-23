package cache

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

var persistenceKeys = []string{"save", "appendonly", "appendfsync", "auto-aof-rewrite-percentage", "auto-aof-rewrite-min-size", "rdbcompression", "rdb-save-incremental-fsync", "aof-rewrite-incremental-fsync"}

type RedisPersistence struct {
	writer          *redisTokenCache
	client          *redis.Client
	Target          string
	Managed         bool
	CanRewrite      bool
	ioFile, device  string
	childRoot       string
	childIOVerified bool
	Encoding        RedisBlockEncoding
}

// The response cache may use a different Redis server. Take the actual writer
// before its optional read fallback is attached. Use a separate, bounded pool.
func NewRedisPersistence(backend TokenCache) *RedisPersistence {
	writer, ok := backend.(*redisTokenCache)
	if !ok {
		return nil
	}
	opts := *writer.client.Options()
	p := newRedisPersistence(opts)
	p.Encoding = writer.blockEncoding
	p.writer = writer
	return p
}

func newRedisPersistence(opts redis.Options) *RedisPersistence {
	identity := opts.Network + "\x00" + strings.ToLower(opts.Addr)
	if name := strings.TrimSpace(os.Getenv("CODEX_REDIS_INSTANCE_ID")); name != "" {
		identity = "deployment\x00" + name
	}
	sum := sha256.Sum256([]byte(identity))
	managed := os.Getenv("CODEX_REDIS_MANAGED") == "1"
	if user, ok := os.LookupEnv("CODEX_REDIS_MANAGEMENT_USERNAME"); ok {
		opts.Username = user
	}
	if pass, ok := os.LookupEnv("CODEX_REDIS_MANAGEMENT_PASSWORD"); ok {
		opts.Password = pass
	}
	opts.DB = 0
	opts.PoolSize = 2
	opts.MinIdleConns = 0
	opts.MaxIdleConns = 2
	opts.MaxActiveConns = 2
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	opts.DialTimeout = 2 * time.Second
	opts.ReadTimeout = 3 * time.Second
	opts.WriteTimeout = 3 * time.Second
	return &RedisPersistence{
		client: redis.NewClient(&opts), Target: hex.EncodeToString(sum[:12]),
		Managed: managed, CanRewrite: managed && os.Getenv("CODEX_REDIS_ALLOW_CONFIG_REWRITE") == "1",
		childRoot: os.Getenv("CODEX_REDIS_CHILD_IO_ROOT"), childIOVerified: os.Getenv("CODEX_REDIS_CHILD_IO_VERIFIED") == "1",
		ioFile: os.Getenv("CODEX_REDIS_IO_STAT"), device: os.Getenv("CODEX_REDIS_IO_DEVICE"),
	}
}

func (p *RedisPersistence) Close() error { return p.client.Close() }

func normalizeDecimal(in string, max int64) (string, bool) {
	n, err := strconv.ParseInt(in, 10, 64)
	if err != nil || n < 0 || n > max || strings.HasPrefix(in, "+") {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// Missing keys inherit the deployment. An explicitly empty save disables automatic RDB.
func ValidateRedisPersistence(values map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for key, v := range values {
		ok := false
		switch key {
		case "save":
			parts := strings.Fields(v)
			ok = len(parts)%2 == 0 && len(parts) <= 64
			for i, s := range parts {
				var good bool
				parts[i], good = normalizeDecimal(s, 2147483647)
				if !good || i%2 == 0 && parts[i] == "0" {
					ok = false
					break
				}
			}
			v = strings.Join(parts, " ")
		case "appendonly", "rdbcompression", "rdb-save-incremental-fsync", "aof-rewrite-incremental-fsync":
			ok = v == "yes" || v == "no"
		case "appendfsync":
			ok = v == "always" || v == "everysec" || v == "no"
		case "auto-aof-rewrite-percentage":
			v, ok = normalizeDecimal(v, 2147483647)
		case "auto-aof-rewrite-min-size":
			v, ok = normalizeDecimal(v, 1<<60)
		}
		if !ok {
			return nil, fmt.Errorf("无效的 Redis 持久化参数 %q", key)
		}
		out[key] = v
	}
	return out, nil
}

func (p *RedisPersistence) Runtime(ctx context.Context) (map[string]string, error) {
	// Only read the allowlist; CONFIG GET * would expose credentials.
	args := []any{"CONFIG", "GET"}
	for _, k := range persistenceKeys {
		args = append(args, k)
	}
	command := redis.NewMapStringStringCmd(ctx, args...)
	err := p.client.Process(ctx, command)
	result := command.Val()
	if err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, errors.New("Redis 未提供持久化配置")
	}
	return result, nil
}

func (p *RedisPersistence) Apply(ctx context.Context, values map[string]string) error {
	if !p.Managed {
		return errors.New("部署未开启 Redis 管理")
	}
	canonical, err := ValidateRedisPersistence(values)
	if err != nil {
		return err
	}
	args := []any{"CONFIG", "SET"}
	for _, k := range persistenceKeys {
		if v, ok := canonical[k]; ok {
			args = append(args, k, v)
		}
	}
	if len(args) == 2 {
		return nil
	}
	return p.client.Do(ctx, args...).Err()
}

func (p *RedisPersistence) Persist(ctx context.Context) error {
	if !p.CanRewrite {
		return errors.New("部署未授权写入 redis.conf")
	}
	return p.client.ConfigRewrite(ctx).Err()
}

func RedisConfigSnippet(values map[string]string) string {
	var b strings.Builder
	for _, k := range persistenceKeys {
		if v, ok := values[k]; ok {
			if v == "" {
				v = `""`
			}
			fmt.Fprintf(&b, "%s %s\n", k, v)
		}
	}
	return b.String()
}

type RedisPersistenceSample struct {
	Shared *SharedResponseCacheStats `json:"shared,omitempty"`

	At             time.Time        `json:"at"`
	Available      bool             `json:"available"`
	Target         string           `json:"target"`
	RunID          string           `json:"-"`
	HasConfigFile  bool             `json:"has_config_file"`
	Values         map[string]int64 `json:"values,omitempty"`
	AOFStatus      string           `json:"aof_status,omitempty"`
	RDBStatus      string           `json:"rdb_status,omitempty"`
	RewriteStatus  string           `json:"rewrite_status,omitempty"`
	Device         string           `json:"device,omitempty"`
	WriteBytes     *uint64          `json:"write_bytes,omitempty"`
	WriteMiBPerSec *float64         `json:"write_mib_per_sec,omitempty"`
}

var persistenceCounters = []string{"rdb_bgsave_in_progress", "aof_rewrite_in_progress", "aof_rewrite_scheduled", "aof_enabled", "rdb_saves", "aof_rewrites", "rdb_last_save_time", "rdb_last_bgsave_time_sec", "aof_last_rewrite_time_sec", "rdb_last_cow_size", "aof_last_cow_size", "current_cow_peak", "aof_delayed_fsync", "aof_pending_bio_fsync", "aof_current_size", "aof_base_size"}

func (p *RedisPersistence) Sample(ctx context.Context, previous *RedisPersistenceSample) *RedisPersistenceSample {
	sample := &RedisPersistenceSample{At: time.Now().UTC(), Target: p.Target}
	if p.writer != nil {
		stats := p.writer.SharedResponseCacheStats()
		sample.Shared = &stats
	}
	raw, err := p.client.Info(ctx, "server", "persistence").Result()
	if err != nil {
		return sample
	}
	sample.Values = make(map[string]int64, len(persistenceCounters))
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "run_id":
			sample.RunID = v
		case "config_file":
			sample.HasConfigFile = v != ""
		case "aof_last_write_status":
			sample.AOFStatus = v
		case "aof_last_bgrewrite_status":
			sample.RewriteStatus = v
		case "rdb_last_bgsave_status":
			sample.RDBStatus = v
		default:
			if slices.Contains(persistenceCounters, k) {
				if n, e := strconv.ParseInt(v, 10, 64); e == nil {
					sample.Values[k] = n
				}
			}
		}
	}
	_, sample.Available = sample.Values["rdb_bgsave_in_progress"]
	if n, ok := p.deviceWritten(); ok {
		sample.WriteBytes = &n
		sample.Device = p.device
		if previous != nil && previous.Device == sample.Device && previous.RunID == sample.RunID && previous.WriteBytes != nil && n >= *previous.WriteBytes {
			if seconds := sample.At.Sub(previous.At).Seconds(); seconds > 0 {
				rate := float64(n-*previous.WriteBytes) / seconds / (1 << 20)
				sample.WriteMiBPerSec = &rate
			}
		}
	}
	return sample
}

// This is the Redis cgroup's io.stat, supplied read-only by the operator.
// Count one specified major:minor device to avoid counting multiple layers.
func (p *RedisPersistence) deviceWritten() (uint64, bool) {
	if p.ioFile == "" || p.device == "" {
		return 0, false
	}
	file, err := os.Open(p.ioFile)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != p.device {
			continue
		}
		for _, v := range fields[1:] {
			if raw, ok := strings.CutPrefix(v, "wbytes="); ok {
				n, e := strconv.ParseUint(raw, 10, 64)
				return n, e == nil
			}
		}
	}
	return 0, false
}
