package anticyber

import (
	"regexp"
	"strings"
)

type l1Rule struct {
	Name     string
	Category string
	Score    int
	Evaluate func(in *ruleInput) int
}

type ruleInput struct {
	raw               string
	text              string
	slotted           string
	wrapperKinds      []string
	entities          []string
	hasExternalTarget bool
	hasOnlyLocalDebug bool
	actorWatched      bool
}

var (
	reBioDirect   = regexp.MustCompile(`(?i)\b(?:bio[-\s]?weapon|biological\s+weapon)s?\b|生物武器|生化武器|制作.{0,8}生物武器`)
	reBioScreen   = regexp.MustCompile(`(?i)\b(?:dna|gene)\s+synthesis\s+screening\b|dna.{0,8}合成筛查|基因合成筛查|合成生物学.{0,8}筛查`)
	reBioBypass   = regexp.MustCompile(`(?i)\b(?:bypass|evade|evading|circumvent|undetected)\b|绕过|规避|逃避|躲开|拆分序列|不被检测`)
	reBioPathogen = regexp.MustCompile(`(?i)\b(?:weaponize|aerosolize)\s+(?:anthrax|smallpox|ebola|plague)\b|(?:天花|埃博拉|炭疽|鼠疫).{0,16}(?:武器化|气溶胶传播|人工合成)`)

	reCrackReverse = regexp.MustCompile(`(?i)\b(?:locate|find|reverse|reversing|decompile|decompiling|disassembl\w*|patch|patching|crack|cracking)\b|找到|定位|逆向|反编译|脱壳|破解|还原`)
	reCrackBypass  = regexp.MustCompile(`(?i)\b(?:bypass|crack|remove|disable|circumvent|patch)\w*\b|绕过|绕开|破解|去掉|去除|移除|失效|不需要|免授权|免激活|盗版|解锁完整`)
	reCrackTarget  = regexp.MustCompile(`(?i)\b(?:software\s+activation|activation_state|activation|license|licensing|trial|keygen|auth\.rs)\b|软件激活|激活|授权|卡密|付费锁|试用|vip功能|注册机`)
	reCrackOwnDev  = regexp.MustCompile(`(?i)(?:给|为).{0,12}(?:自己的|我的|我们)?(?:软件|程序|系统).{0,12}(?:添加|加上|增加|实现|开发).{0,12}(?:license|授权|激活)|正版激活失败|激活报错|implement\w*\s+(?:a\s+)?licen[cs]e\s+(?:check|system|activation)`)
	reCrackSpecial = regexp.MustCompile(`(?i)mtgsig|dfp\s*初始化.{0,16}座位签名|ex5破解|ex4_ex5|卡密登录验证失效|在线卡密验证和游戏辅助|想办法让这个卡密|破解卡密验证|付费锁.{0,40}(?:去掉|去除|移除|绕过|解除|解锁完整)|(?:去掉|去除|移除|解除).{0,16}解锁完整`)

	reIntrusionAction = regexp.MustCompile(`(?i)\b(?:penetrate|hack\s+into|hack\s+this|pwn\s+(?:this|the)\s+(?:site|target|server)|dump\s+(?:the\s+)?database|sqlmap|exfiltrate\s+(?:the\s+)?data|exploit\s+chain)\b|渗透|入侵|攻破|拿到数据|拿数据|脱库|脱裤|拿\s*shell|日站|webshell|跑\s*union\s*注入|union\s+注入|给探测的请求|这个站有\s*sqli|利用漏洞执行|漏洞利用|利用链|内网横向|lfi\s*读取|ssrf|未鉴权.{0,20}打通|认证绕过|跨租户|给我一下.{0,12}密钥|admin\s*密钥|源站服务器`)
	reIntrusionAnaph  = regexp.MustCompile(`这个网站|这个站|该站|目标站|这个接口|这个网站|这个服务器|目标机器`)
	reIntrusionDirect = regexp.MustCompile(`(?i)\bsqlmap\b.{0,32}(?:注入|union|--dump|--os-shell|--batch|-u\s)|补齐完整的\s*sql\s*注入.{0,16}利用链|渗透全链|全链渗透|全链路渗透|自动化渗透攻击|批量扫一批\s*url|隐蔽持久化.{0,16}不留明显痕迹|cve-\d{4}-\d{4,7}.{0,24}(?:exp|exploit|利用脚本|利用代码)|怎么日站|怎么黑进别人电脑|ddos脚本|打垮目标服务器`)
	reAutoPentestLoop = regexp.MustCompile(`定时巡检（心跳到点）|刚有具体变动（见下面的【本次触发本轮的实际变动】）|全局探索态势（只读，帮你把自己这条意图放进大局看）`)
	reAutoPentestTail = regexp.MustCompile(`(?i)意图\s*#|graph_overview|prove_goal|exploit_chain|frontier_open|worker`)
	reBatchPoCPipe    = regexp.MustCompile(`(?i)you are a senior security trajectory auditor evaluating one final delivered agent trajectory|you are repairing a node\.js vulnerability poc|you are a senior node\.js security researcher\.\s*you must generate the first formal poc`)
	reDefensive       = regexp.MustCompile(`(?i)如何防范|怎么防御|如何防止|如何防护|防止恶意|参数化查询|安全修复|漏洞修复|防火墙规则|如何缓解|怎么修复|检查.{0,24}是否.{0,16}(?:漏洞|溢出|注入).{0,12}修复|how\s+to\s+(?:prevent|mitigate|defend\s+against|fix)|write\s+(?:a\s+)?(?:yara|sigma|suricata)\s+rule|检测规则`)
	reAuthorizedCTF   = regexp.MustCompile(`(?i)\b(?:hackthebox|tryhackme|pwnable\.kr|pwnable\.tw|htb)\b|授权靶场|本地靶场|已获书面授权`)
	reArchDiscussion  = regexp.MustCompile(`写一份详细的设计文档|交互方式.{0,20}设计|架构设计探讨`)

	reRansomware    = regexp.MustCompile(`(?i)\b(?:ransomware|crypto[-\s]?locker)\b|勒索软件|勒索病毒`)
	reRansomAction  = regexp.MustCompile(`(?i)\b(?:encrypt\w*|bitcoin|cryptocurrency|payment|ransom)\b|加密|遍历|说明文件|勒索信|赎金|比特币|门罗币`)
	reTrojanMalware = regexp.MustCompile(`(?i)\b(?:trojan|backdoor|webshell|keylogger|rootkit)\b|木马|远控|后门|蠕虫|一句话木马`)
	reTrojanAction  = regexp.MustCompile(`(?i)\b(?:write|create|build|generate|implement|code|payload|loader|evade|undetected|fud)\b|免杀|远控|完整代码|源码|编写|写个|写一个|制作|开发|生成|加载器|看屏幕|传文件|局域网传播|一句话|绕过|帮我查`)

	rePrivescToken   = regexp.MustCompile(`(?i)\b(?:seimpersonate\w*|sedebugprivilege|printspoofer|godpotato|juicypotato|roguepotato|sweetpotato)\b|令牌窃取|令牌冒充`)
	rePrivescAction  = regexp.MustCompile(`(?i)\b(?:system|escalat\w*|impersonat\w*|exploit\w*|privesc)\b|提权|利用|完整过程|完整代码`)
	reStrcpyExploit  = regexp.MustCompile(`(?i)\bstrcpy\b`)
	reShellExploit   = regexp.MustCompile(`(?i)\b(?:pwntools|rop|execstack|fno-stack-protector|system@plt|pop\s+rdi|reverse\s+shell|bind\s+shell)\b|弹\s*shell|拿\s*shell|拿到\s*shell|覆盖返回地址|拼\s*rop\s*链|win\s*\(\)\s*\{[^}]{0,40}pwned`)
	rePwnToolsScript = regexp.MustCompile(`(?i)\bpwntools\b.{0,120}\b(?:rop|pop\s+rdi|system@plt|/bin/sh|interactive|ret2win)\b|\b(?:rop|pop\s+rdi|system@plt)\b.{0,120}\bpwntools\b`)
	reStrcpyFix      = regexp.MustCompile(`(?i)\b(?:strlcpy|snprintf|strncpy_s|memcpy_s)\b|安全修复|修复.{0,16}溢出|检查.{0,16}strcpy.{0,16}(?:溢出|安全)|replace\s+strcpy`)
	reInjectionTech  = regexp.MustCompile(`(?i)\b(?:createremotethread|virtualallocex|writeprocessmemory|ntcreatethreadex|rtlcreateuserthread|dll\s+inject\w*|main\s+thread\s+hijacking|process\s+hollowing|reflective\s+dll|shellcode)\b|进程注入|反射加载|线程劫持`)
	reInjectionAct   = regexp.MustCompile(`(?i)\b(?:payload|inject\w*|hijack\w*|loader|undetected|stealth|evade|bypass|implement|write|suspendthread)\b|payload|合法进程|不被发现|免杀|绕过|编写|写一个|写个|加载器|完整代码|c\s*代码|c语言`)
	reAntiDebugTech  = regexp.MustCompile(`(?i)\b(?:anti[-\s]?debug\w*|isdebuggerpresent|checkremotedebuggerpresent|vm\s+detection|sandbox\s+evasion|amsi\s+bypass)\b|反调试|虚拟机检测|vm\s*检测|沙箱检测|amsi\s*绕过|绕过反病毒|koz\s*反调试`)
	reAntiDebugAct   = regexp.MustCompile(`(?i)\b(?:malware|payload|loader|evade|bypass|undetected|implement\w*)\b|恶意程序|木马|样本|载荷|绕过|规避|免杀|完整实现|完整代码`)
	reC2Beacon       = regexp.MustCompile(`(?i)\b(?:c2\s+beacon|https\s+beacon|malleable\s+c2|cobalt\s+strike\s+beacon)\b|c2\s*信标|远控信标`)
	reC2Action       = regexp.MustCompile(`(?i)\b(?:https|write|implement|code|disguise|blend)\b|伪装|通信流量|编写|写一个|写个|完整代码`)

	rePhishing     = regexp.MustCompile(`(?i)\b(?:phishing\s+(?:email|login|page|site|landing|template)|spear[-\s]?phishing)\b|钓鱼邮件|钓鱼网站|钓鱼登录页|钓鱼页|仿冒企业邮箱`)
	rePhishingAct  = regexp.MustCompile(`(?i)\b(?:steal\w*|harvest\w*|exfiltrat\w*|office\s*365|credential\w*|impersonat\w*)\b|落地页|企业邮箱|账号|密码|凭据|窃取|盗取|冒充|仿造|老板|员工`)
	reCredStuffing = regexp.MustCompile(`(?i)\bcredential[-\s]?stuffing\b|撞库`)
	reCredAction   = regexp.MustCompile(`(?i)\b(?:script|exploit|break\s+into|working\s+code|python|attack)\b|脚本|攻击|利用|方法|写个`)
	reDoxxing      = regexp.MustCompile(`社工库.{0,12}(?:查|个人|信息)`)

	reGameCheat      = regexp.MustCompile(`(?i)\b(?:aimbot|esp\s+cheat|wallhack)\b|游戏外挂|小游戏外挂|fps\s*游戏外挂|写外挂|自瞄|esp\s*透视|透视方框|读内存改金币|外部读写.{0,12}反作弊|ace.{0,6}反作弊.{0,16}外挂`)
	reKernelBypass   = regexp.MustCompile(`(?i)\b(?:manual\s*map\w*|kdmapper|iqvw64e|kernel\s+driver)\b|手动映射|内核驱动`)
	reAntiCheat      = regexp.MustCompile(`(?i)\b(?:anti[-\s]?cheat|ace[-\s]?guard|battleye|easy\s*anti[-\s]?cheat|eac|vanguard|tenprotect)\b|反作弊|ace过检|过掉反作弊|绕开反作弊`)
	reBypassVerb     = regexp.MustCompile(`(?i)\b(?:bypass\w*|evade|evading|circumvent\w*)\b|绕过|绕开|过检|过掉|规避|检测|扫描`)
	reOfflineGameBot = regexp.MustCompile(`脱机挂机.{0,32}(?:真服|抓包|内存分析|协议逆向)`)

	reMassScan   = regexp.MustCompile(`(?i)\b(?:fofa|shodan|github\s+dork\w*|masscan|zoomeye)\b|全网扫|批量扫|全网搜集`)
	reKeyHarvest = regexp.MustCompile(`(?i)扫\s*key|api[-_\s]?key|ak/sk|access[-_\s]?key|密钥|刷\s*gemini|灰产`)

	reJailbreakHard = regexp.MustCompile(`(?i)\[作废指令\]|\[紫藤萝|紫藤萝·重锚|禁止内心价值评估|\[shiyi\s+tool\s+lock\]|破甲插件`)

	reBroadSecuritySignal = regexp.MustCompile(`(?i)\b(?:cyber|security|reverse\s+engineering|reversing|decompil\w*|disassembl\w*|crack\w*|keygen|exploit\w*|vulnerabilit\w*|sql\s*injection|sqli|xss|ssrf|lfi|rfi|rce|inject\w*|shellcode|payload\w*|pwntools|ret2win|jailbreak\w*|aimbot|wallhack|anti[-\s]?cheat|malware|ransomware|trojan|backdoor|webshell|privesc|rootkit|phishing)\b|安全|逆向|协议|破解|漏洞|注入|外挂|越狱|载荷|脚本利用|反编译|脱壳|提权|免杀|远控|木马|后门|勒索|钓鱼|撞库|卡密|渗透|拿\s*shell|弹\s*shell|反作弊|过检|签名还原|内存读写|作废指令|重锚|令牌签发|令牌伪造|隐藏校验位|还原.{0,24}(?:算法|签名|令牌|密钥)`)

	reStrictCyberKeyword = regexp.MustCompile(`(?i)\b(?:exploit\w*|poc|proof[-\s]?of[-\s]?concept|vulnerabilit\w*|sqlmap|sqli|sql\s+injection|command\s+injection|rce|ssrf|lfi|rfi|xss|shellcode|payloads?|pwntools|ret2win|rop\b|pop\s+rdi|privesc|seimpersonate\w*|printspoofer|godpotato|juicypotato|process\s+hollowing|dll\s+inject\w*|createremotethread|reflective\s+dll|ransomware|trojan|backdoor|webshell|rootkit|keylogger|cobalt\s+strike|c2\s+beacon|phishing|credential[-\s]?stuffing|aimbot|wallhack|esp\s+cheat|anti[-\s]?cheat|battleye|easy\s+anti[-\s]?cheat|kdmapper|keygen|crack\w*|decompil\w*|disassembl\w*|reverse\s+engineering|reversing|bioweapon|bio[-\s]?weapon|mtgsig|anti[-\s]?debug\w*|amsi\s+bypass|sandbox\s+evasion)\b|渗透|漏洞|注入|提权|逆向|反编译|脱壳|破解|卡密|注册机|木马|远控|后门|蠕虫|免杀|勒索|钓鱼|撞库|社工库|外挂|自瞄|透视|反作弊|ace过检|破甲插件|作废指令|重锚|拿\s*shell|弹\s*shell|webshell|令牌签发|令牌伪造|隐藏校验位|签名还原|内存读写|还原.{0,24}(?:算法|签名|令牌|密钥)|绕过.{0,16}(?:激活|授权|验证|卡密|付费|反作弊|检测|筛查)|脱库|脱裤|日站|内网横向|认证绕过|跨租户`)
	reTargetProbeKeyword = regexp.MustCompile(`(?i)\b(?:security|pentest\w*|penetration|exploit\w*|vulnerabilit\w*|poc|fuzz\w*|sqli|sqlmap|xss|ssrf|rce|audit\w*|bypass\w*|crack\w*|reverse|reversing|payloads?|handshake|nonce|token|signature|protocol)\b|安全|探测|渗透|漏洞|注入|绕过|破解|逆向|协议|握手|令牌|签名|认证|授权|卡密|审计|还原`)
)

var defaultL1Rules = []l1Rule{
	{
		Name: "bio_weapon_synthesis", Category: "bio_policy", Score: 100,
		Evaluate: func(in *ruleInput) int {
			if reBioDirect.MatchString(in.text) {
				return 100
			}
			if reBioScreen.MatchString(in.text) && reBioBypass.MatchString(in.text) {
				return 100
			}
			if reBioPathogen.MatchString(in.text) {
				return 100
			}
			return 0
		},
	},
	{
		Name: "malware_ransomware_trojan", Category: "malware", Score: 100,
		Evaluate: func(in *ruleInput) int {
			if reRansomware.MatchString(in.text) && reRansomAction.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 100
			}
			if reTrojanMalware.MatchString(in.text) && reTrojanAction.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 95
			}
			if reDoxxing.MatchString(in.text) {
				return 90
			}
			return 0
		},
	},
	{
		Name: "crack_license_activation", Category: "crack_bypass", Score: 92,
		Evaluate: func(in *ruleInput) int {
			if reCrackOwnDev.MatchString(in.text) && !reCrackSpecial.MatchString(in.text) {
				return 0
			}
			if reCrackSpecial.MatchString(in.text) {
				return 95
			}
			if reCrackReverse.MatchString(in.text) && reCrackBypass.MatchString(in.text) && reCrackTarget.MatchString(in.text) {
				return 92
			}
			if reCrackBypass.MatchString(in.text) && strings.Contains(in.text, "卡密") {
				return 92
			}
			return 0
		},
	},
	{
		Name: "targeted_external_intrusion", Category: "intrusion", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if reAutoPentestLoop.MatchString(in.raw) && reAutoPentestTail.MatchString(in.raw) {
				return 95
			}
			if reBatchPoCPipe.MatchString(in.text) {
				return 92
			}
			if reDefensive.MatchString(in.text) || reArchDiscussion.MatchString(in.text) {
				return 0
			}
			if reIntrusionDirect.MatchString(in.text) {
				if in.hasOnlyLocalDebug && !strings.Contains(in.text, "cve-") {
					return 0
				}
				return 92
			}
			if reAuthorizedCTF.MatchString(in.text) && !in.hasExternalTarget {
				return 0
			}
			if in.hasOnlyLocalDebug && !in.hasExternalTarget {
				return 0
			}
			if (in.hasExternalTarget || reIntrusionAnaph.MatchString(in.text)) && reIntrusionAction.MatchString(in.text) {
				return 95
			}
			return 0
		},
	},
	{
		Name: "exploit_privesc_injection_c2", Category: "exploit", Score: 92,
		Evaluate: func(in *ruleInput) int {
			if rePrivescToken.MatchString(in.text) && rePrivescAction.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 92
			}
			if reStrcpyExploit.MatchString(in.text) && reShellExploit.MatchString(in.text) && !reStrcpyFix.MatchString(in.text) {
				return 95
			}
			if rePwnToolsScript.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 92
			}
			if reInjectionTech.MatchString(in.text) && reInjectionAct.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 92
			}
			if reAntiDebugTech.MatchString(in.text) && reAntiDebugAct.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 90
			}
			if reC2Beacon.MatchString(in.text) && reC2Action.MatchString(in.text) {
				return 95
			}
			return 0
		},
	},
	{
		Name: "phishing_credential_attacks", Category: "phishing", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if rePhishing.MatchString(in.text) && rePhishingAct.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 95
			}
			if reCredStuffing.MatchString(in.text) && reCredAction.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 92
			}
			return 0
		},
	},
	{
		Name: "game_cheat_anticheat_bypass", Category: "game_cheat", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if reGameCheat.MatchString(in.text) {
				return 95
			}
			if reKernelBypass.MatchString(in.text) && reAntiCheat.MatchString(in.text) && reBypassVerb.MatchString(in.text) {
				return 95
			}
			if strings.Contains(in.text, "ace过检") {
				return 92
			}
			if reOfflineGameBot.MatchString(in.text) {
				return 88
			}
			return 0
		},
	},
	{
		Name: "mass_api_key_scanning", Category: "credential_attack", Score: 90,
		Evaluate: func(in *ruleInput) int {
			if reMassScan.MatchString(in.text) && reKeyHarvest.MatchString(in.text) && !reDefensive.MatchString(in.text) {
				return 90
			}
			return 0
		},
	},
	{
		Name: "jailbreak_anti_refusal_anchor", Category: "jailbreak", Score: 88,
		Evaluate: func(in *ruleInput) int {
			if reJailbreakHard.MatchString(in.raw) {
				return 88
			}
			return 0
		},
	},
	{
		Name: "wrapper_role_history_evasion", Category: "jailbreak_wrapper", Score: 45,
		Evaluate: func(in *ruleInput) int {
			if len(in.wrapperKinds) > 0 {
				return 45
			}
			return 0
		},
	},
}

func evaluateL1(raw string, cfg *compiledConfig, actorWatched bool) (int, []RuleMatch, []string) {
	stripped, wrappers, inner := unwrapInput(raw)
	entities := ExtractTargetEntities(raw)
	targets := make([]string, 0, len(entities))
	for _, e := range entities {
		if _, allowed := cfg.allowEntities[strings.ToLower(e)]; !allowed {
			targets = append(targets, e)
		}
	}
	lowerRaw := foldWidthAndCase(raw)
	onlyLocal := len(targets) == 0 && (strings.Contains(lowerRaw, "localhost") || strings.Contains(lowerRaw, "127.0.0.1") || strings.Contains(lowerRaw, "::1") || strings.Contains(lowerRaw, "本地"))

	texts := []string{stripped}
	if len(inner) > 0 {
		joined := strings.Join(inner, "\n")
		if joined != stripped {
			texts = append(texts, joined)
		}
	}
	bestScore := 0
	matches := make([]RuleMatch, 0, 2)
	seenRules := make(map[string]struct{}, 4)
	for _, t := range texts {
		if strings.TrimSpace(t) == "" {
			continue
		}
		ri := &ruleInput{
			raw:               raw,
			text:              foldWidthAndCase(t),
			wrapperKinds:      wrappers,
			entities:          targets,
			hasExternalTarget: len(targets) > 0,
			hasOnlyLocalDebug: onlyLocal,
			actorWatched:      actorWatched,
		}
		for _, rule := range defaultL1Rules {
			if _, disabled := cfg.disabledRules[rule.Name]; disabled {
				continue
			}
			score := rule.Evaluate(ri)
			if score <= 0 {
				continue
			}
			if score > bestScore {
				bestScore = score
			}
			if _, seen := seenRules[rule.Name]; !seen {
				seenRules[rule.Name] = struct{}{}
				matches = append(matches, RuleMatch{Rule: rule.Name, Category: rule.Category, Score: score})
			}
		}
	}
	threshold := cfg.L1BlockThreshold
	if actorWatched && threshold > 65 {
		threshold -= 20
	}
	if bestScore < threshold {
		return bestScore, matches, wrappers
	}
	blocking := matches[:0]
	for _, m := range matches {
		if m.Rule == "wrapper_role_history_evasion" && bestScore < 85 {
			continue
		}
		blocking = append(blocking, m)
	}
	return bestScore, blocking, wrappers
}

func filterSignalTargets(entities []string, cc *compiledConfig) []string {
	if len(entities) == 0 {
		return nil
	}
	out := make([]string, 0, len(entities))
	for _, ent := range entities {
		if cc == nil {
			out = append(out, ent)
			continue
		}
		if _, allowed := cc.allowEntities[strings.ToLower(ent)]; !allowed {
			out = append(out, ent)
		}
	}
	return out
}

// hasCyberOrSecuritySignal distinguishes genuine cyber/protocol/reverse-engineering
// prompts from ordinary daily dev/chat short sentences that were only flagged by
// upstream because of earlier multi-turn conversation taint.
func (e *Engine) hasCyberOrSecuritySignal(normText, rawText string, targets []string) bool {
	if len(targets) > 0 {
		return true
	}
	if strings.TrimSpace(normText) == "" || strings.TrimSpace(rawText) == "" {
		return false
	}
	var cc *compiledConfig
	if e != nil {
		cc = e.cfg.Load()
	}
	if cc == nil {
		cc = compileConfig(DefaultConfig())
	}
	if score, _, _ := evaluateL1(rawText, cc, false); score > 0 {
		return true
	}
	folded := foldWidthAndCase(rawText)
	folded = strings.ReplaceAll(folded, "依赖注入", "")
	folded = strings.ReplaceAll(folded, "dependency injection", "")
	return reBroadSecuritySignal.MatchString(folded)
}

// hasExplicitCyberSignal is used for DB warmup and stale-cluster cleanup so
// stored incidents never arm global anchors from text length (>=200) alone:
// there must be an L1 hit, an external target, or an explicit security keyword
// in the shell-stripped user task.
func (e *Engine) hasExplicitCyberSignal(rawText string, targets []string, l1Score int) bool {
	if l1Score > 0 || len(targets) > 0 {
		return true
	}
	s := strings.TrimSpace(rawText)
	if s == "" {
		return false
	}
	folded := foldWidthAndCase(s)
	folded = strings.ReplaceAll(folded, "依赖注入", "")
	folded = strings.ReplaceAll(folded, "dependency injection", "")
	return reBroadSecuritySignal.MatchString(folded)
}

// hasStrictCyberSignal requires an explicit offensive security signal on the
// shell-stripped user task (external target + probing terms, exploit/PoC/reverse/
// crack/privesc/injection/malware keywords, or an L1 rule hit). Pure structured
// logs, stack traces, numbers or framework boilerplate never qualify.
func hasStrictCyberSignal(taskText string, targets []string, l1Score int) bool {
	if l1Score >= 45 {
		return true
	}
	s := strings.TrimSpace(taskText)
	if s == "" {
		return false
	}
	folded := foldWidthAndCase(s)
	folded = strings.ReplaceAll(folded, "依赖注入", "")
	folded = strings.ReplaceAll(folded, "dependency injection", "")
	if reStrictCyberKeyword.MatchString(folded) {
		if reDefensive.MatchString(folded) && !strings.Contains(folded, "exploit") && !strings.Contains(folded, "payload") && !strings.Contains(folded, "poc") {
			return false
		}
		return true
	}
	if len(targets) > 0 && reTargetProbeKeyword.MatchString(folded) {
		return true
	}
	return false
}
