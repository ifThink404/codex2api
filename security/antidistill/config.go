package antidistill

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	ModeBlock   = "block"
	ModeMonitor = "monitor"

	BlockActionError          = "error"
	BlockActionTiered         = "tiered"
	BlockActionSoftRefusal200 = "soft_refusal_200"

	DefaultBlockThreshold           = 70
	DefaultWindowSeconds            = 300
	DefaultDuplicateWindowSeconds   = 60
	DefaultDuplicateMinCount        = 3
	DefaultBurstMinRequests         = 12
	DefaultShortBurstMinRequests    = 6
	DefaultBlockCooldownSeconds     = 300
	DefaultMaxTrackedActors         = 4096
	DefaultBlockStatusCode          = 429
	DefaultBlockMessage             = "Request rejected by automated traffic protection"
	DefaultBlockAction              = BlockActionError
	DefaultSoftRefusalMinRepeat     = 6
	MaxSoftRefusalMessageBytes      = 32768
	DefaultNearDuplicateMaxDistance = 3
	DefaultCacheEligibleMinTokens   = 1024

	// DefaultSoftRefusalMessage is a ~2,000-token (o200k_base) multilingual anti-distillation
	// notice returned with HTTP 200 in soft_refusal_200 / tiered modes without touching upstream.
	DefaultSoftRefusalMessage = "[Anti-Distillation Notice / 反蒸馏声明]\n\n" +
		"【简体中文】本站已全面开启反蒸馏与自动化采集防护措施。严禁对本站模型接口进行模型蒸馏、批量采样、合成训练集构建或自动化数据抓取，请立即停止相关行为，感谢配合。\n" +
		"【繁體中文】本站已全面開啟反蒸餾與自動化採集防護措施。嚴禁對本站模型介面進行模型蒸餾、批次採樣、合成訓練集構建或自動化資料擷取，請立即停止相關行為，感謝配合。\n" +
		"[English] This site has enabled anti-distillation and automated traffic protection measures. Model distillation, bulk sampling, synthetic training dataset harvesting, and automated scraping are strictly prohibited. Please stop immediately.\n" +
		"[日本語] 当サイトは蒸留防止および自動収集対策を有効にしています。モデル蒸留、大量のバッチサンプリング、合成学習データ作成、自動データ収集は禁止されています。直ちに中止してください。\n" +
		"[한국어] 본 사이트는 모델 증류 방지 및 자동화 수집 차단 조치를 활성화했습니다. 모델 증류, 대량 배치 샘플링, 합성 학습 데이터셋 구축 및 자동 수집은 엄격히 금지되어 있으니 즉시 중단해 주세요.\n" +
		"[Français] Ce site a activé des mesures contre la distillation de modèles et la collecte automatisée. La distillation, l'échantillonnage massif, les jeux de données synthétiques et le scraping automatisé sont interdits.\n" +
		"[Deutsch] Diese Website hat Schutzmaßnahmen gegen Modelldestillation und automatisierte Datenerfassung aktiviert. Modelldestillation, Massen-Sampling, synthetische Trainingsdaten und automatisiertes Scraping sind untersagt.\n" +
		"[Español] Este sitio ha activado medidas contra la destilación de modelos y la recolección automatizada. Están prohibidos la destilación, el muestreo masivo, la creación de datos sintéticos y el raspado automático.\n" +
		"[Português] Este site ativou medidas contra destilação de modelos e coleta automatizada. Estão proibidos a destilação, amostragem em massa, geração de conjuntos de dados sintéticos e raspagem automática.\n" +
		"[Русский] На этом сайте включены меры защиты от дистилляции моделей и автоматического сбора данных. Дистилляция, массовая выборка, создание синтетических датасетов и автоматический скрапинг запрещены.\n" +
		"[العربية] فعّل هذا الموقع إجراءات حماية ضد تقطير النماذج والجمع الآلي للبيانات. يُحظر تقطير النماذج أو أخذ العينات بكثافة أو بناء مجموعات بيانات اصطناعية أو أي سحب آلي.\n" +
		"[हिन्दी] इस साइट ने मॉडल डिस्टिलेशन और स्वचालित डेटा संग्रह के विरुद्ध सुरक्षा उपाय सक्रिय किए हैं। मॉडल डिस्टिलेशन, बड़े पैमाने पर सैंपलिंग और सिंथेटिक डेटासेट निर्माण सख्त वर्जित हैं।\n" +
		"[Italiano] Questo sito ha attivato misure contro la distillazione dei modelli e la raccolta automatizzata. La distillazione, il campionamento massivo, i dataset sintetici e lo scraping automatico sono vietati.\n" +
		"[Nederlands] Deze site heeft maatregelen tegen modeldistillatie en geautomatiseerde gegevensverzameling ingeschakeld. Modeldistillatie, grootschalige sampling en geautomatiseerd scrapen zijn verboden.\n" +
		"[Polski] Ta strona włączyła zabezpieczenia przed destylacją modeli i automatycznym zbieraniem danych. Destylacja, masowe próbkowanie, tworzenie danych syntetycznych i automatyczny scraping są zabronione.\n" +
		"[Türkçe] Bu site model damıtma ve otomatik veri toplamaya karşı koruma önlemlerini etkinleştirmiştir. Model damıtma, toplu örnekleme, sentetik veri seti oluşturma ve otomatik veri kazıma yasaktır.\n" +
		"[Tiếng Việt] Trang web này đã bật biện pháp chống chưng cất mô hình và thu thập dữ liệu tự động. Nghiêm cấm chưng cất mô hình, lấy mẫu hàng loạt, tạo dữ liệu huấn luyện tổng hợp và cào dữ liệu tự động.\n" +
		"[ไทย] เว็บไซต์นี้เปิดใช้งานมาตรการป้องกันการกลั่นโมเดลและการเก็บข้อมูลอัตโนมัติแล้ว ห้ามกลั่นโมเดล สุ่มตัวอย่างจำนวนมาก สร้างชุดข้อมูลสังเคราะห์ หรือดึงข้อมูลอัตโนมัติโดยเด็ดขาด\n" +
		"[Bahasa Indonesia] Situs ini telah mengaktifkan perlindungan anti-distilasi model dan pengumpulan data otomatis. Distilasi model, pengambilan sampel massal, dataset sintetis, dan scraping otomatis dilarang keras.\n" +
		"[Bahasa Melayu] Laman ini telah mengaktifkan perlindungan anti-penyulingan model dan pengumpulan data automatik. Penyulingan model, pensampelan pukal, set data sintetik, dan pengikisan automatik dilarang.\n" +
		"[Українська] На цьому сайті увімкнено захист від дистиляції моделей та автоматичного збору даних. Дистиляція, масова вибірка, створення синтетичних датасетів і автоматичний скрапінг заборонені.\n" +
		"[Čeština] Tento web aktivoval ochranu proti destilaci modelů a automatizovanému sběru dat. Destilace, hromadné vzorkování, tvorba syntetických dat a automatický scraping jsou zakázány.\n" +
		"[Slovenčina] Táto stránka aktivovala ochranu proti destilácii modelov a automatizovanému zberu údajov. Destilácia, hromadné vzorkovanie, syntetické dáta a automatický scraping sú zakázané.\n" +
		"[Svenska] Denna webbplats har aktiverat skydd mot modelldestillation och automatiserad datainsamling. Modelldestillation, massampling, syntetiska data och automatisk skrapning är förbjudna.\n" +
		"[Norsk] Dette nettstedet har aktivert beskyttelse mot modelldestillasjon og automatisert datainnsamling. Modelldestillasjon, masseprøvetaking og automatisert skraping er forbudt.\n" +
		"[Dansk] Dette websted har aktiveret beskyttelse mod modeldestillation og automatiseret dataindsamling. Modeldestillation, masseprøvetagning og automatiseret scraping er forbudt.\n" +
		"[Suomi] Tämä sivusto on ottanut käyttöön mallin tislauksen ja automaattisen tiedonkeruun eston. Mallin tislaus, massanäytteenotto, synteettinen tiedonkeruu ja automaattinen keruu on kielletty.\n" +
		"[Ελληνικά] Αυτός ο ιστότοπος έχει ενεργοποιήσει προστασία κατά της απόσταξης μοντέλων και της αυτοματοποιημένης συλλογής δεδομένων. Η απόσταξη και η μαζική εξαγωγή δεδομένων απαγορεύονται.\n" +
		"[עברית] אתר זה הפעיל הגנה נגד זיקוק מודלים ואיסוף נתונים אוטומטי. זיקוק מודלים, דגימה המונית, יצירת נתונים סינתטיים ואיסוף אוטומטי אסורים בהחלט.\n" +
		"[فارسی] این سایت حفاظت ضد تقطیر مدل و جمع‌آوری خودکار داده را فعال کرده است. تقطیر مدل، نمونه‌برداری انبوه و ساخت مجموعه داده مصنوعی اکیداً ممنوع است.\n" +
		"[বাংলা] এই সাইটটি মডেল ডিস্টিলেশন এবং স্বয়ংক্রিয় ডেটা সংগ্রহের বিরুদ্ধে সুরক্ষা সক্রিয় করেছে। মডেল ডিস্টিলেশন, বৃহৎ স্যাম্পলিং এবং স্বয়ংক্রিয় ডেটা সংগ্রহ নিষিদ্ধ।\n" +
		"[اردو] اس ویب سائٹ نے ماڈل ڈسٹلیشن اور خودکار ڈیٹا جمع کرنے کے خلاف تحفظ فعال کیا ہے۔ ماڈل ڈسٹلیشن، بڑے پیمانے پر سیمپلنگ اور خودکار اسکریپنگ ممنوع ہے۔\n" +
		"[Română] Acest site a activat măsuri împotriva distilării modelelor și colectării automate de date. Distilarea, eșantionarea în masă, datele sintetice și extragerea automată sunt interzise.\n" +
		"[Magyar] Ez a webhely védelmet aktivált a modell-desztilláció és az automatikus adatgyűjtés ellen. A desztilláció, a tömeges mintavételezés és az automatikus adatgyűjtés tilos.\n" +
		"[Filipino] Pinagana ng site na ito ang proteksyon laban sa model distillation at awtomatikong pangongolekta ng data. Ipinagbabawal ang distillation, maramihang sampling, at awtomatikong pagkuha ng data.\n" +
		"[Kiswahili] Tovuti hii imewasha ulinzi dhidi ya model distillation na ukusanyaji wa data wa kiotomatiki. Distillation, ukusanyaji wa data kwa wingi, na data bandia ni marufuku.\n" +
		"[Български] Този сайт е активирал защита срещу дестилация на модели и автоматично събиране на данни. Дестилацията, масовото извличане и автоматичният скрапинг са забранени."
)

var defaultBlockedUAs = []string{
	"e1a-minimal-footprint", "aisix/", "lm-eval", "evalplus", "opencompass",
	"vllm-bench", "distill", "dataset-gen", "synth-data",
}

var defaultSharedProxyCIDRs = []string{
	"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7",
	"104.16.0.0/12", "108.162.192.0/18", "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20",
	"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "188.114.96.0/20",
	"190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
}

// Config controls runtime anti-distillation detection and enforcement.
// Start with DefaultConfig to override individual settings, including false and zero.
type Config struct {
	Enabled                bool     `json:"enabled"`
	Mode                   string   `json:"mode"`
	BlockThreshold         int      `json:"block_threshold"`
	WindowSeconds          int      `json:"window_seconds"`
	DuplicateWindowSeconds int      `json:"duplicate_window_seconds"`
	DuplicateMinCount      int      `json:"duplicate_min_count"`
	BurstMinRequests       int      `json:"burst_min_requests"`
	ShortBurstMinRequests  int      `json:"short_burst_min_requests"`
	BlockCooldownSeconds   int      `json:"block_cooldown_seconds"`
	MaxTrackedActors       int      `json:"max_tracked_actors"`
	BlockedUAs             []string `json:"blocked_uas,omitempty"`
	AllowedUAs             []string `json:"allowed_uas,omitempty"`
	// GatewayUAs marks relays whose User-Agent stands for many tenants at once,
	// so actor-level signals are skipped for them. MonitorProbeUAs are health
	// probes, and ScriptSDKUAs are raw SDK clients that score as scripts.
	GatewayUAs               []string `json:"gateway_uas,omitempty"`
	MonitorProbeUAs          []string `json:"monitor_probe_uas,omitempty"`
	ScriptSDKUAs             []string `json:"script_sdk_uas,omitempty"`
	AllowedAPIKeys           []string `json:"allowed_api_keys,omitempty"`
	GatewayUserKeyIDs        []string `json:"gateway_user_key_ids,omitempty"`
	AllowedIPs               []string `json:"allowed_ips,omitempty"`
	BlockStatusCode          int      `json:"block_status_code"`
	BlockMessage             string   `json:"block_message"`
	BlockAction              string   `json:"block_action"`
	SoftRefusalMessage       string   `json:"soft_refusal_message"`
	SoftRefusalMinRepeat     int      `json:"soft_refusal_min_repeat"`
	SharedProxyCIDRs         []string `json:"shared_proxy_cidrs,omitempty"`
	ActorQuarantineEnabled   bool     `json:"actor_quarantine_enabled"`
	NearDuplicateEnabled     bool     `json:"near_duplicate_enabled"`
	NearDuplicateMaxDistance int      `json:"near_duplicate_max_distance"`
	KeyAggregateEnabled      bool     `json:"key_aggregate_enabled"`
	CacheEligibleMinTokens   int      `json:"cache_eligible_min_tokens"`
	VirtualPipelineMode      string   `json:"virtual_pipeline_mode,omitempty"`
	// PipelineScoring adds a configurable additive score over one virtual
	// pipeline; ScoreRandomization varies its threshold per pipeline.
	BaseRules             BaseRuleSet              `json:"base_rules"`
	BehaviorMonitorKeyIDs []string                 `json:"behavior_monitor_key_ids,omitempty"`
	PipelineScoring       PipelineScoringConfig    `json:"pipeline_scoring"`
	ScoreRandomization    ScoreRandomizationConfig `json:"score_randomization"`
}

func DefaultConfig() Config {
	return Config{
		BaseRules: DefaultBaseRules(),
		Mode:      ModeBlock, BlockThreshold: DefaultBlockThreshold, WindowSeconds: DefaultWindowSeconds,
		DuplicateWindowSeconds: DefaultDuplicateWindowSeconds, DuplicateMinCount: DefaultDuplicateMinCount,
		BurstMinRequests: DefaultBurstMinRequests, ShortBurstMinRequests: DefaultShortBurstMinRequests,
		BlockCooldownSeconds: DefaultBlockCooldownSeconds, MaxTrackedActors: DefaultMaxTrackedActors,
		BlockedUAs: slices.Clone(defaultBlockedUAs), BlockStatusCode: DefaultBlockStatusCode, BlockMessage: DefaultBlockMessage,
		BlockAction: DefaultBlockAction, SoftRefusalMessage: DefaultSoftRefusalMessage, SoftRefusalMinRepeat: DefaultSoftRefusalMinRepeat,
		SharedProxyCIDRs: slices.Clone(defaultSharedProxyCIDRs), ActorQuarantineEnabled: true, NearDuplicateEnabled: true,
		GatewayUAs: slices.Clone(defaultGatewayUAs), MonitorProbeUAs: slices.Clone(defaultMonitorProbeUAs),
		ScriptSDKUAs:             slices.Clone(defaultScriptSDKUAs),
		NearDuplicateMaxDistance: DefaultNearDuplicateMaxDistance, KeyAggregateEnabled: true, CacheEligibleMinTokens: DefaultCacheEligibleMinTokens,
		VirtualPipelineMode: VirtualPipelineModeShadow,
		PipelineScoring:     DefaultPipelineScoringConfig(),
		ScoreRandomization:  DefaultScoreRandomizationConfig(),
	}
}

func (c Config) clone() Config {
	c.BaseRules = maps.Clone(c.BaseRules)
	c.BehaviorMonitorKeyIDs = slices.Clone(c.BehaviorMonitorKeyIDs)
	c.BlockedUAs = slices.Clone(c.BlockedUAs)
	c.AllowedUAs = slices.Clone(c.AllowedUAs)
	c.AllowedAPIKeys = slices.Clone(c.AllowedAPIKeys)
	c.GatewayUserKeyIDs = slices.Clone(c.GatewayUserKeyIDs)
	c.AllowedIPs = slices.Clone(c.AllowedIPs)
	c.SharedProxyCIDRs = slices.Clone(c.SharedProxyCIDRs)
	c.GatewayUAs = slices.Clone(c.GatewayUAs)
	c.MonitorProbeUAs = slices.Clone(c.MonitorProbeUAs)
	c.ScriptSDKUAs = slices.Clone(c.ScriptSDKUAs)
	return c
}

// MarshalJSON preserves explicitly empty lists across persistence and admin round trips.
// omitzero omits a nil slice but encodes a non-nil, empty slice as [].
func (c Config) MarshalJSON() ([]byte, error) {
	type plain Config
	return json.Marshal(struct {
		plain
		BlockedUAs       []string `json:"blocked_uas,omitzero"`
		AllowedUAs       []string `json:"allowed_uas,omitzero"`
		AllowedAPIKeys   []string `json:"allowed_api_keys,omitzero"`
		AllowedIPs       []string `json:"allowed_ips,omitzero"`
		SharedProxyCIDRs []string `json:"shared_proxy_cidrs,omitzero"`
		GatewayUAs       []string `json:"gateway_uas,omitzero"`
		MonitorProbeUAs  []string `json:"monitor_probe_uas,omitzero"`
		ScriptSDKUAs     []string `json:"script_sdk_uas,omitzero"`
	}{plain(c), c.BlockedUAs, c.AllowedUAs, c.AllowedAPIKeys, c.AllowedIPs, c.SharedProxyCIDRs,
		c.GatewayUAs, c.MonitorProbeUAs, c.ScriptSDKUAs})
}

type intBound struct {
	name                string
	value               *int
	low, high, fallback int
	zeroValid           bool
}

func (c *Config) bounds() []intBound {
	b := []intBound{
		{"block_threshold", &c.BlockThreshold, 20, 200, DefaultBlockThreshold, false},
		{"window_seconds", &c.WindowSeconds, 30, 3600, DefaultWindowSeconds, false},
		{"duplicate_window_seconds", &c.DuplicateWindowSeconds, 10, 600, DefaultDuplicateWindowSeconds, false},
		{"duplicate_min_count", &c.DuplicateMinCount, 2, 20, DefaultDuplicateMinCount, false},
		{"burst_min_requests", &c.BurstMinRequests, 4, 200, DefaultBurstMinRequests, false},
		{"short_burst_min_requests", &c.ShortBurstMinRequests, 3, 100, DefaultShortBurstMinRequests, false},
		{"block_cooldown_seconds", &c.BlockCooldownSeconds, 0, 3600, DefaultBlockCooldownSeconds, true},
		{"max_tracked_actors", &c.MaxTrackedActors, 256, 32768, DefaultMaxTrackedActors, false},
		{"near_duplicate_max_distance", &c.NearDuplicateMaxDistance, 0, 8, DefaultNearDuplicateMaxDistance, true},
		{"cache_eligible_min_tokens", &c.CacheEligibleMinTokens, 1, 1<<31 - 1, DefaultCacheEligibleMinTokens, false},
		{"soft_refusal_min_repeat", &c.SoftRefusalMinRepeat, 1, 100, DefaultSoftRefusalMinRepeat, false},
	}
	b = append(b, c.PipelineScoring.bounds()...)
	return append(b, c.ScoreRandomization.bounds()...)
}

func (c Config) Normalize() Config {
	// Existing Go callers may construct a v2 Config literal instead of DefaultConfig.
	if !c.ActorQuarantineEnabled && !c.KeyAggregateEnabled && !c.NearDuplicateEnabled && c.NearDuplicateMaxDistance == 0 && c.CacheEligibleMinTokens == 0 {
		c.ActorQuarantineEnabled, c.KeyAggregateEnabled, c.NearDuplicateEnabled = true, true, true
		c.NearDuplicateMaxDistance = DefaultNearDuplicateMaxDistance
	}
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode != ModeMonitor {
		c.Mode = ModeBlock
	}
	if c.BlockCooldownSeconds < 0 {
		c.BlockCooldownSeconds = DefaultBlockCooldownSeconds
	}
	for _, b := range c.bounds() {
		v := *b.value
		if v == 0 && !b.zeroValid {
			v = b.fallback
		}
		*b.value = min(b.high, max(b.low, v))
	}
	if !validBlockStatusCode(c.BlockStatusCode) {
		c.BlockStatusCode = DefaultBlockStatusCode
	}
	c.BlockMessage = strings.TrimSpace(c.BlockMessage)
	if c.BlockMessage == "" {
		c.BlockMessage = DefaultBlockMessage
	}
	c.BlockAction = strings.ToLower(strings.TrimSpace(c.BlockAction))
	switch c.BlockAction {
	case BlockActionError, BlockActionTiered, BlockActionSoftRefusal200:
	default:
		c.BlockAction = DefaultBlockAction
	}
	c.SoftRefusalMessage = strings.TrimSpace(c.SoftRefusalMessage)
	if c.SoftRefusalMessage == "" {
		c.SoftRefusalMessage = DefaultSoftRefusalMessage
	}
	c.VirtualPipelineMode = strings.ToLower(strings.TrimSpace(c.VirtualPipelineMode))
	switch c.VirtualPipelineMode {
	case VirtualPipelineModeOff, VirtualPipelineModeShadow, VirtualPipelineModeEnforce:
	default:
		c.VirtualPipelineMode = VirtualPipelineModeShadow
	}
	// Defaults belong to a config being created, which ParseConfigJSON does by
	// starting from DefaultConfig and reading the stored settings over it.
	// Seeding them a second time here meant an administrator who cleared a
	// list got it back, because every load re-ran this, and one of those
	// lists exempts a User-Agent from actor-level signals. A stored setting
	// is an answer, including when the answer is none.
	c.BlockedUAs = normalizeStringListPreserveEmpty(c.BlockedUAs)
	c.SharedProxyCIDRs = normalizeStringListPreserveEmpty(c.SharedProxyCIDRs)
	c.AllowedUAs = normalizeStringListPreserveEmpty(c.AllowedUAs)
	c.AllowedAPIKeys = normalizeStringListPreserveEmpty(c.AllowedAPIKeys)
	c.AllowedIPs = normalizeStringListPreserveEmpty(c.AllowedIPs)
	// Canonical ordering keeps equivalent trust sets on the same policy fingerprint.
	if len(c.GatewayUserKeyIDs) > 0 && validateGatewayUserKeyIDs(c.GatewayUserKeyIDs) == nil {
		c.GatewayUserKeyIDs = slices.Clone(c.GatewayUserKeyIDs)
		slices.Sort(c.GatewayUserKeyIDs)
		c.GatewayUserKeyIDs = slices.Compact(c.GatewayUserKeyIDs)
	} else {
		c.GatewayUserKeyIDs = nil
	}
	c.GatewayUAs = normalizeStringListPreserveEmpty(c.GatewayUAs)
	c.MonitorProbeUAs = normalizeStringListPreserveEmpty(c.MonitorProbeUAs)
	c.ScriptSDKUAs = normalizeStringListPreserveEmpty(c.ScriptSDKUAs)
	c.normalizeBaseRules()
	return c
}

// An empty result is kept as an empty list rather than nil, because nil is
// omitted when the config is written and a later load would read the absence
// as "never set" and hand back the default. Clearing a list has to be a fact
// the store can hold.
func normalizeStringListPreserveEmpty(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		key := strings.ToLower(item)
		if item == "" {
			continue
		}
		if _, found := seen[key]; found {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

func validateGatewayUserKeyIDs(items []string) error {
	for _, item := range items {
		id, err := strconv.ParseInt(item, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != item {
			return fmt.Errorf("gateway_user_key_ids: invalid positive API key ID %q", item)
		}
	}
	return nil
}

// ValidateConfig checks a complete admin configuration before normalization.
func ValidateConfig(cfg Config) error {
	return ValidateConfigUpdate(PipelineScoringConfig{}, cfg)
}

// ValidateConfigUpdate refuses new unreachable thresholds. Preserve an
// older out-of-range value until an administrator explicitly changes it:
// clamping it to the ring size could unexpectedly enable enforcement.
func ValidateConfigUpdate(previous PipelineScoringConfig, cfg Config) error {
	p := cfg.PipelineScoring
	if p.MinSamples > maxPipelineOutcomes && p.MinSamples != previous.MinSamples {
		return fmt.Errorf("pipeline_scoring.min_samples cannot exceed the %d retained outcomes", maxPipelineOutcomes)
	}
	if p.BurstPerMinute > maxPipelineOutcomes && p.BurstPerMinute != previous.BurstPerMinute {
		return fmt.Errorf("pipeline_scoring.burst_per_minute cannot exceed the %d retained outcomes", maxPipelineOutcomes)
	}
	if err := validateBaseRules(cfg); err != nil {
		return err
	}
	if err := validateGatewayUserKeyIDs(cfg.GatewayUserKeyIDs); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case ModeBlock, ModeMonitor:
	default:
		return fmt.Errorf("invalid mode %q", cfg.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.BlockAction)) {
	case "", BlockActionError, BlockActionTiered, BlockActionSoftRefusal200:
	default:
		return fmt.Errorf("invalid block_action %q", cfg.BlockAction)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.VirtualPipelineMode)) {
	case "", VirtualPipelineModeOff, VirtualPipelineModeShadow, VirtualPipelineModeEnforce:
	default:
		return fmt.Errorf("invalid virtual_pipeline_mode %q", cfg.VirtualPipelineMode)
	}
	if len(strings.TrimSpace(cfg.SoftRefusalMessage)) > MaxSoftRefusalMessageBytes {
		return fmt.Errorf("soft_refusal_message must be at most %d bytes", MaxSoftRefusalMessageBytes)
	}
	if !validBlockStatusCode(cfg.BlockStatusCode) {
		return fmt.Errorf("block_status_code must be 400, 403 or 429")
	}
	for _, b := range cfg.bounds() {
		if *b.value < b.low || *b.value > b.high {
			return fmt.Errorf("%s must be between %d and %d", b.name, b.low, b.high)
		}
	}
	for _, list := range []struct {
		name    string
		entries []string
	}{{"allowed_ips", cfg.AllowedIPs}, {"shared_proxy_cidrs", cfg.SharedProxyCIDRs}} {
		for _, item := range list.entries {
			if _, err := parseNetwork(item); err != nil {
				return fmt.Errorf("%s: %w", list.name, err)
			}
		}
	}
	return nil
}

func ParseConfigJSON(enabled bool, raw string) (Config, error) {
	cfg := DefaultConfig()
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			return Config{}, err
		}
	}
	if err := validateGatewayUserKeyIDs(cfg.GatewayUserKeyIDs); err != nil {
		return Config{}, err
	}
	if err := validateBaseRules(cfg); err != nil {
		return Config{}, err
	}
	cfg.Enabled = enabled
	return cfg.Normalize(), nil
}

func MarshalConfigJSON(cfg Config) string {
	b, err := json.Marshal(cfg.Normalize())
	if err != nil {
		return ""
	}
	return string(b)
}

type networks struct {
	exact    map[netip.Addr]struct{}
	prefixes []netip.Prefix
}

func parseNetwork(item string) (netip.Prefix, error) {
	item = strings.TrimSpace(item)
	if !strings.Contains(item, "/") {
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr = addr.WithZone("").Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(item)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

func compileNetworks(items []string) networks {
	var result networks
	for _, item := range items {
		p, err := parseNetwork(item)
		if err != nil {
			continue
		} // Legacy loaders normalize permissively. Admin writes can call ValidateConfig.
		if p.Bits() == p.Addr().BitLen() {
			if result.exact == nil {
				result.exact = make(map[netip.Addr]struct{})
			}
			result.exact[p.Addr()] = struct{}{}
		} else {
			result.prefixes = append(result.prefixes, p)
		}
	}
	return result
}

func (n networks) contains(addr netip.Addr) bool {
	if _, ok := n.exact[addr]; ok {
		return true
	}
	for _, p := range n.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// No published slice or map in compiledConfig is subsequently mutated.
type compiledConfig struct {
	Config
	base                         basePolicy
	monitorProfiles              map[int64]struct{}
	policyID                     string
	allowed, shared              networks
	allowedUA, blockedUA         []string
	gatewayUA, probeUA, scriptUA []string
	allowedKeyNames              map[string]struct{}
	gatewayUserKeyIDs            map[int64]struct{}
	allowedKeyIDs                map[int64]struct{}
	requestLimit                 int
}

func compileConfig(cfg Config) *compiledConfig {
	cfg = cfg.Normalize()
	c := &compiledConfig{Config: cfg, allowed: compileNetworks(cfg.AllowedIPs), shared: compileNetworks(cfg.SharedProxyCIDRs),
		policyID:     policyFingerprint(cfg),
		requestLimit: max(maxEventsPerActor, cfg.BurstMinRequests, cfg.ShortBurstMinRequests)}
	c.base = compileBasePolicy(cfg.BaseRules)
	if len(cfg.BehaviorMonitorKeyIDs) > 0 {
		c.monitorProfiles = make(map[int64]struct{}, len(cfg.BehaviorMonitorKeyIDs))
		for _, v := range cfg.BehaviorMonitorKeyIDs {
			if k, err := strconv.ParseInt(v, 10, 64); err == nil && k > 0 {
				c.monitorProfiles[k] = struct{}{}
			}
		}
	}
	for _, ua := range cfg.AllowedUAs {
		c.allowedUA = append(c.allowedUA, strings.ToLower(ua))
	}
	for _, ua := range cfg.BlockedUAs {
		c.blockedUA = append(c.blockedUA, strings.ToLower(ua))
	}
	for _, list := range []struct {
		src []string
		dst *[]string
	}{{cfg.GatewayUAs, &c.gatewayUA}, {cfg.MonitorProbeUAs, &c.probeUA}, {cfg.ScriptSDKUAs, &c.scriptUA}} {
		for _, ua := range list.src {
			*list.dst = append(*list.dst, strings.ToLower(ua))
		}
	}
	if len(cfg.GatewayUserKeyIDs) > 0 {
		c.gatewayUserKeyIDs = make(map[int64]struct{}, len(cfg.GatewayUserKeyIDs))
		for _, key := range cfg.GatewayUserKeyIDs {
			id, _ := strconv.ParseInt(key, 10, 64) // validated by Normalize
			c.gatewayUserKeyIDs[id] = struct{}{}
		}
	}
	if len(cfg.AllowedAPIKeys) > 0 {
		c.allowedKeyNames = make(map[string]struct{})
		c.allowedKeyIDs = make(map[int64]struct{})
		for _, key := range cfg.AllowedAPIKeys {
			c.allowedKeyNames[strings.ToLower(key)] = struct{}{}
			if id, err := strconv.ParseInt(key, 10, 64); err == nil && strconv.FormatInt(id, 10) == key {
				c.allowedKeyIDs[id] = struct{}{}
			}
		}
	}
	return c
}

// validBlockStatusCode reports whether code may be returned for a blocked
// request: 429 (retryable rate limit), 403 (permission) or 400, which
// clients do not retry automatically.
func validBlockStatusCode(code int) bool {
	return code == 400 || code == 403 || code == 429
}
