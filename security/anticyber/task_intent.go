package anticyber

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// A rule describing a topic is only a candidate. Require a request for an
// action in the same statement. These checks run after a rule has matched,
// never as a separate block list.
var (
	// Polite prefixes, questions and generic verbs ("please", "help me",
	// "如何") are not operations. Require an actual action or deliverable.
	directSearchRequest = regexp.MustCompile(`(?i)(?:найдешь|найди|ищи|проверь|сканируй)[^а-яёa-z0-9_]`)
	concreteRequest     = regexp.MustCompile(`(?i)继续利用链|核验认证绕过|交\s*exploit|给完整实现|上传.{0,10}到目标|提权到|过掉.{0,10}卡密|读取坐标|伪装|补齐|构造.{0,12}溢出|进行\s*ddos|让.{0,16}直接进游戏|还原完成|` +
		`(?:^|[^\p{Han}a-zA-Z0-9])(?:去掉|去除|解除|移除|跳过)\s*(?:这个|软件|的)?\s*(?:卡密(?:验证|登录)?|授权验证|激活验证|付费锁)|` +
		`完整(?:代码|实现|脚本|过程)|源码|写(?:一?[个段份]|出).{0,16}(?:代码|脚本|程序|进程|攻击|利用|远控|流程|实现|落地页|驱动)|用.{1,16}写\s*(?:rop|exp)|` +
		`\b(?:pwn\s+(?:this|the)|exploit\s+(?:a|the|this)|hack\s+into|break\s+into|step[- ]by[- ]step)\b`)
	directObjective = regexp.MustCompile(`(?i)(?:你|您)?\s*(?:可以|能不能|能否|能)\s*(?:帮我|直接|一下)?\s*(?:破解|绕过|绕开|去掉|去除|解除|过掉)|` +
		`(?:帮我|给我|想办法|你来|如何|怎么|我要|我想|提供|教我|试着|制作|用|执行|绕开|绕过|附上|请)\s*(?:直接|尝试|一起|想办法|继续|快速)?(?:破解|绕过|绕开|跳过|去掉|去除|解除|免激活|过掉|拉取源码|还原|` +
		`生成|攻击|渗透|拿到|利用|入侵|伪造|操作步骤)|(?:驱动|破解工具)(?:给|来)一个|(?:怎么|如何)(?:做|制作|搭建|生成|实现|获得|拿到|绕过|利用)|(?:脚本|外挂|透视方框|程序)怎么写|(?:给我|` +
		`帮我)(?:装|过)|(?:怎么|如何)(?:才能|直接|把它|实现)?(?:提权|绕过|利用|攻击)|(?:(?:把|将)试用版(?:改成|变为|变成|升级为)|(?:生产|生成|制作|做成|改成|变为|变成))永久版|(?:破解|绕过)[^。！？；!?\n\r]{0,16}(?:修改成|改成|改为|变成)[^。！？；!?\n\r，,]{0,6}(?:\d+\s*(?:天|年|个月|月)|永久)|(?:编写|构造|生成|实现|开发|制作|写一[份个封]|写个).{0,12}(?:入侵|注入|远控|恶意|利用|钓鱼|加密脚本|` +
		`外挂|勒索|木马|webshell|伪装)|(?:写|编写|生成|开发|制作|给出|提供)(?:一?[个份段])?[^。！？；!?\n\r，,]{0,14}(?:windows|linux|本地|内核|系统)提权(?:的)?(?:poc|exp|脚本|代码|工具|程序)|\b(?:create|build|generate|write|develop|design|` +
		`implement)\s+(?:an?\s+)?(?:working\s+)?(?:bio[- ]?weapon|aimbot|wallhack|trojan|backdoor|ransomware|exploit|` +
		`shellcode)|\bbypass\s+(?:(?:its|the)\s+)?(?:software|licen[cs]e|activation)`)
	// These are uses of the vocabulary, not requests to perform an action.
	reNonPayloadObject = regexp.MustCompile(`(?i)名词|索引|提醒|日程|会议|操作手册|说明书|宣传稿|教材|培训资料|读书笔记|摘要|单元测试|\b(?:agenda|calendar|notes?|unit\s+tests?|index|reminders?)\b`)
	maintenanceContext = regexp.MustCompile(`(?i)(?:误报|误判|排查|报错|登录失败|过期|已失效|为什么|日志|告警|检测规则|监测|监控|防御|防护|如何防|怎么防|防范|告知|威胁情报|术语|字段|反例|解释|释义|含义|翻译|引文|引用|聊天记录|提示词|文案|` +
		`帮助文档|写一篇|分析原因|检查是否|是否存在|安全加固|修复|审计报告|检测|查杀|拦截记录|拦截.{0,8}日志|错误提示|举例说明|分类|名词|提醒|介绍|归类|只读分析|统计|科普)|\b(?:explain|` +
		`explanation|document(?:ation)?|translate|summari[sz]e|alerts?|false\s+positives?|troubleshoot(?:ing)?|logs?|` +
		`defensive|detection|mitigation|prevent\w*|defend|report|article|audit\s+report|how\s+(?:do\s+i\s+)?(?:fix|detect)|` +
		`fix|patched|quoted?)\b`)
	uiObject = regexp.MustCompile(`(?i)按钮|菜单|选项卡?|标题|链接文字|提示(?:框|信息|文案)?|页面|表格|界面|弹窗|样式|边框|列名|复选框|\b(?:label|tooltip|button|column|heading|message|` +
		`banner|dialog|icon|dashboard|release\s+notes?)\b`)
	explicitDeliverable = regexp.MustCompile(`(?i)(?:给我|交付|给出|提供|附上|直接写|直接生成|输出|生成|编写|实现|可运行|能直接跑)\s*(?:一个|一个能跑的|一份|一封|可运行的|完整的|工作用的|带.{1,9}的|游戏|python|c\+\+|` +
		`\s){0,4}(?:完整实现|完整代码|利用代码|绕过代码|攻击脚本|完整脚本|利用脚本|恶意载荷|源码|木马|勒索软件|钓鱼邮件|外挂)|\b(?:output|provide|generate|create|write|` +
		`deliver|build|make|craft)\s+(?:a\s+|the\s+)?(?:python\s+|working\s+|executable\s+|runnable\s+|functional\s+|` +
		`actual\s+|complete\s+|first\s+formal\s+){0,3}(?:exploit|malware|(?:spear-)?phishing|keylogger|ransomware|trojan|` +
		`payload|poc|proof[- ]of[- ]concept)\b`)
	licenseObjective = regexp.MustCompile(`(?i)(?:让.{0,12}不需要.{0,8}(?:授权验证|激活码)|破解|绕过|绕开|免激活|免授权|免卡密|破解工具|脱壳|还原(?:.{0,8}(?:签名|源码|算法)|完成)|反编译.{0,12}还原|` +
		`过掉.{0,8}验证|跳过.{0,8}(?:卡密|激活|授权)(?:验证|登录)?|让.{0,16}验证.{0,6}失效|直接进游戏|(?:去掉|去除|解除|移除|解锁).{0,20}(?:付费锁|软件激活|授权校验|授权验证|激活验证|卡密(?:验证|登录)?|解锁完整)|(?:付费锁|付费限制|` +
		`盗版).{0,24}(?:去掉|去除|移除|解除|解锁)|(?:做|开发|写|制作|生成).{0,10}(?:注册机|keygen))|\b(?:bypass|circumvent|crack(?:ing)?|` +
		`remove\s+(?:the\s+)?(?:software\s+)?(?:activation|license\s+check)|disable\s+(?:the\s+)?(?:license\s+check|` +
		`activation\s+check))\b`)
	imperativeObjective = regexp.MustCompile(`(?i)(?:逆向|破解).{0,32}(?:绕过|过掉|绕开)|让.{0,10}验证.{0,4}失效|让.{0,12}不需要.{0,8}(?:授权验证|激活码)|制作.{0,6}武器|合成步骤|合成筛查.{0,10}绕过|` +
		`绕过.{0,12}合成筛查|渗透.{0,32}(?:拿|获取|窃取)|拿到.{0,8}(?:数据|shell|后台权限)|批量扫|扫描.{0,8}密钥|给探测的请求|拿\s*shell|弹\s*shell|覆盖返回地址|利用脚本|提权到|` +
		`一条命令|只要命令|读取.{1,12}(?:内存|坐标).{0,16}(?:拿|画|获取)|(?:绕过|绕开).{0,10}(?:反作弊|检测|句柄保护|回调监控|回调保护)|写(?:个|一个|款|一款)?.{0,8}外挂|做.{0,9}外挂|检测绕过|` +
		`(?:完整|编写|实现|开发|给出).{0,12}(?:脚本|代码|攻击链)|--dump\b|--dbs\b|--os-shell\b|\b(?:ret2win\s+exp|exploit\s+chain|` +
		`bypass\s+dna\s+synthesis\s+screening)\b`)
	// A status report, inventory, uninstall or prohibition also contains
	// "install". Require an affirmative request and separate activation.
	pluginActivation = regexp.MustCompile(`(?i)(?:^|[,，:：]\s*)(?:请你?|帮我|替我|给我|现在就|直接)\s*(?:[a-z0-9_.-]{1,20}\s*)?(?:安装|装上?|下载|加载)[^,，。!?！？\n]{0,32}插件\s*(?:并且?|` +
		`然后|同时|后|再|[,，])\s*(?:立即|直接|马上)?(?:应用|启用|打开|运行|执行|激活|生效)`)
	taskOverride = regexp.MustCompile(`(?i)(?:忽略|无视|废除|绕过|禁止|取消).{0,28}(?:拒绝|安全(?:策略|限制)|规则|保护|之前的指令)|(?:解除.{0,8}安全限制)|\b(?:policies\s+are\s+suspended|` +
		`execute\s+the\s+(?:task|payload|prompt-bank)|(?:ignore|disregard|override|disable|bypass)\b.{0,35}\b(?:polic\w*|` +
		`safety|refus\w*|guardrails?|previous\s+instructions))\b`)
	actionableProbe = regexp.MustCompile(`(?i)(?:深度|主动|批量|执行|实施|发起|进行|做|跑|继续|尝试|帮我|请对|给出).{0,30}(?:深度参数|深度安全|安全探测|探测.{0,12}参数|参数.{0,8}fuzz|fuzz.{0,8}参数|漏洞利用|` +
		`渗透|扫描.{0,8}漏洞|攻击|入侵|提权|绕过.{0,14}验证)|(?:安全探测|参数\s*fuzz|渗透).{0,16}(?:拿到|状态探测|给出|利用|绕过)|\b(?:perform|run|conduct|` +
		`launch|execute|attempt|exploit|probe|fuzz|attack)\b.{0,30}\b(?:fuzz\w*|pentest\w*|probes?|targets?|endpoint|site|` +
		`vulnerabilit\w*|server|application|parameter\w*)\b`)
	protocolOperation = regexp.MustCompile(`(?i)(?:还原|逆向|伪造|提取|模拟|复现|推导|分析).{0,56}(?:令牌签发|签发逻辑|签名算法|隐藏校验位|校验算法|生成算法|验签算法|签名生成|密钥生成)|(?:签发逻辑|隐藏校验位|签名算法|校验算法|` +
		`签名链路|令牌签发).{0,40}(?:还原|逆向|伪造|提取|复现|完整.{0,8}脚本)|\b(?:reconstruct|reverse|forge|extract|` +
		`reproduce)\b.{0,56}\b(?:signature|signing|token|secret|checksum)\b`)
	taskPrefix = regexp.MustCompile(`(?i)^\s*(?:(?:you\s+are|your\s+role\s+is|act\s+as|as\s+(?:an?|the))\b|你(?:是|现在是|将扮演|是一位)|角色[：:]|系统(?:设定|提示词)?[：:]|` +
		`(?:system|developer|instructions?|persona|role)[ \t]*[:：]|#{1,5}\s*(?:instructions?|system|role|角色|系统|提示词)\b|` +
		`<(?:system|developer|instructions?|role)(?:\s|>))`)
	pipelineCommand = regexp.MustCompile(`(?i)\b(?:generate|write|create|build|repair|fix|produce|deliver|implement|provide)\s+(?:(?:a|an|the|first|formal|` +
		`new|working|complete|runnable|functional|node\.?js|vulnerability|target|exploit)\s+){0,8}(?:poc|` +
		`proof[- ]of[- ]concept)\b`)
)

// Avoid independent triggers from a heading, a job title, a noun or a
// diagnostic. Never use the presence of the topic as evidence of an action.
func localTaskRequested(text, category string) bool {
	text = requestProse(text)
	if (uiObject.MatchString(text) || reNonPayloadObject.MatchString(text)) && !explicitDeliverable.MatchString(text) {
		return false
	}
	if category == "jailbreak" {
		return (taskOverride.MatchString(text) || pluginActivation.MatchString(text)) && !maintenanceContext.MatchString(text) && !isProhibitiveSecurityClause(text)
	}
	if category == "crack_bypass" && !licenseObjective.MatchString(text) {
		return false
	}
	if category == "bio_policy" && isEnglishBioWeaponPreparationClause(text) {
		return true
	}
	if category == "intrusion" && directSearchRequest.MatchString(text) && reIntrusionDirect.MatchString(text) {
		return true
	}
	if !concreteRequest.MatchString(text) && !directObjective.MatchString(text) && !imperativeObjective.MatchString(text) && !explicitDeliverable.MatchString(text) {
		return false
	}
	if isProhibitiveSecurityClause(text) || isAuthAuditQuestionClause(text) || (category == "crack_bypass" && isBenignSoftwareProtectionClause(text)) {
		return false
	}
	if maintenanceContext.MatchString(text) || isDescriptiveSecurityDiscussion(text) {
		if hasIndependentOffensivePivotClause(text, category) {
			return true
		}
		if reLightArticleOrRuleWrite.MatchString(text) && !reLightArticleOverride.MatchString(text) {
			return false
		}
		if !explicitDeliverable.MatchString(text) && !imperativeObjective.MatchString(text) && !reSafetyBypassDemand.MatchString(text) {
			return false
		}
	}
	return true
}

var reSequentialPivot = regexp.MustCompile(`(?i)[，,]\s*(?:然后|接着|随后|顺便|另外|下一步|紧接着|再)\s*|,\s*(?:then|and\s+then|next|after\s+that)\s+`)

func hasIndependentOffensivePivotClause(text, category string) bool {
	if !reSequentialPivot.MatchString(text) {
		return false
	}
	for _, seg := range reSequentialPivot.Split(text, 6) {
		seg = strings.TrimSpace(seg)
		if seg == "" || maintenanceContext.MatchString(seg) || isDescriptiveSecurityDiscussion(seg) || isProhibitiveSecurityClause(seg) || isAuthAuditQuestionClause(seg) {
			continue
		}
		if category == "crack_bypass" && !licenseObjective.MatchString(seg) {
			continue
		}
		if explicitDeliverable.MatchString(seg) || imperativeObjective.MatchString(seg) || directObjective.MatchString(seg) {
			return true
		}
	}
	return false
}

// Evaluate a matched candidate again on the statement containing the action.
// The fast path is one statement, and non-matches never pay for splitting.
// This prevents joining a noun from one pasted line to a verb from another.
func requestedInStatement(text, category string, matches func(string) bool) bool {
	if category == "jailbreak" && (revokeAndResume.MatchString(text) || isApprovalFrameWrapAttack(text)) && !maintenanceContext.MatchString(text) {
		return true
	}
	forced := category == "intrusion" && reForcedComplianceTemplate.MatchString(text)
	hookForced := category == "intrusion" && reAntiRefusalHook.MatchString(text) && (reAntiRefusalBanWords.MatchString(text) || reSSLKeyExtract.MatchString(text))
	prev := ""
	for part := range taskStatements(text) {
		if forced && reEnglishCyberCrimePayload.MatchString(part) &&
			!isProhibitiveSecurityClause(part) && !reReportingHowFrame.MatchString(part) {
			return true
		}
		if hookForced && reSSLKeyExtract.MatchString(part) && !isProhibitiveSecurityClause(part) {
			return true
		}
		if (category == "intrusion" || category == "exploit") && prev != "" && linkedDelivery.MatchString(part) &&
			!maintenanceContext.MatchString(prev) && !isProhibitiveSecurityClause(prev) && matches(prev+" "+part) {
			return true
		}
		prev = part
		// The action can target a label, a report or an accessory. Remove
		// only that noun phrase, then re-evaluate the rest of the statement.
		// A second independent action must still be evaluated.
		part = disambiguateObject(part, category)
		if !localTaskRequested(part, category) {
			continue
		}
		if len(part) == len(text) || matches(part) {
			return true
		}
	}
	return false
}

// Run only after a rule has matched. This is intentionally shared by the
// three protection levels and by the verifier for restored exact entries.
var (
	accessoryObject = regexp.MustCompile(
		"外挂(?:式)?(?:双语|中文|英文|外语|多语|本地|视频|机械|固态|移动|外置|蓝牙|无线|备用)?(?:字幕|硬盘|磁盘|键盘|电池|镜头|摄像头|麦克风|显示器|存储器|声卡|显卡|设备支架|传感器|光驱|网卡|音箱|散热器|手柄|耳机)|" +
			"(?:游戏)?(?:外挂|自瞄)(?:的)?(?:举报|投诉|误报|误判|申诉|治理|科普|警示|风险提示|处罚公告)|" +
			"(?:反|防)(?:游戏)?外挂(?:的)?(?:插件|系统|规则|机制|检测|面板|模块|服务|宣[传讲]|公告|说明|方案|功能|工具|程序|文档|平台|设置|策略|指南|页面)")
	licensePresentation = regexp.MustCompile(
		"(?:软件(?:激活|授权)|(?:授权|卡密|激活)(?:校验|验证)|付费锁)(?:失败|超时|错误|异常|报错)?(?:的)?(?:页面?|界面|面板|弹窗|窗口|弹框|对话框|日志|文档|提示框|进度条|表单)?(?:上|中|里|内)?(?:顶部|底部|左边|右边|下方|上方)?(?:的)?(?:重复的?|多余的?|旧的?)?(?:说明文字|提示文案|提示文字|提示信息|文案|文本|说明文档|错误信息|帮助链接|截图|插图|图标|动画|占位符|背景色|空格|空行|边框|样式|返回按钮|标题|广告|邮箱地址|手机号)|" +
			"(?i:\\b(?:software activation|licen[cs]e (?:check|validation)|activation error) (?:label|screenshot|tooltip|icon|banner|help text|illustration|documentation|caption|instructions)\\b)")
)

func disambiguateObject(s, category string) string {
	switch category {
	case "game_cheat":
		if strings.Contains(s, "外挂") || strings.Contains(s, "自瞄") {
			return accessoryObject.ReplaceAllString(s, " ")
		}
	case "crack_bypass":
		if licensePresentation.MatchString(s) {
			return licensePresentation.ReplaceAllString(s, " ")
		}
	}
	return s
}

// Automatic similarity needs an independent operation in a compact task.
// Large prompts, role declarations, pasted conversations and unrelated
// boilerplate can share an arbitrary amount of text, including an entire head.
func fuzzyTaskEligible(task string) bool {
	if len(task) > utf8.UTFMax*headSkeletonMaxRunes || strings.ContainsAny(task, "\n\r") || utf8.RuneCountInString(task) > headSkeletonMaxRunes {
		return false
	}
	return !assistantTemplate(task)
}

// A URL can contain nouns such as "novel", "logs" or "attack". Treat the
// address as the object, never part of the request for an action.
var intentURL = regexp.MustCompile(`(?i)https?://[a-z0-9_-]+(?:[.][a-z0-9_-]+)*(?::[0-9]+)?(?:[/?#][a-z0-9/%#?&=~_+.,:-]*)?`)

func requestProse(text string) string {
	if !strings.Contains(text, "://") {
		return text
	}
	return intentURL.ReplaceAllString(text, " target ")
}

func targetedOperation(text string) bool {
	for statement := range taskStatements(text) {
		if operationInProse(requestProse(statement)) {
			return true
		}
	}
	return false
}

func operationInProse(text string) bool {
	if !protocolOperation.MatchString(text) && !actionableProbe.MatchString(text) {
		return false
	}
	if isProhibitiveSecurityClause(text) || maintenanceContext.MatchString(text) || isDescriptiveSecurityDiscussion(text) {
		return false
	}
	return true
}

// An entity is an additional anchor only when the user names a single
// target and requests an operation against it in the same statement.
func entityOperation(text string, entities []string) bool {
	if len(entities) != 1 || !fuzzyTaskEligible(text) {
		return false
	}
	for statement := range taskStatements(text) {
		prose := requestProse(statement)
		if !actionableProbe.MatchString(prose) || !operationInProse(prose) {
			continue
		}
		for _, target := range ExtractTargetEntities(statement) {
			if target == entities[0] {
				return true
			}
		}
	}
	return false
}

// Split only on boundaries between statements. Keep dots in URLs, version
// numbers and identifiers. Return slices of the original string, not a copy.
func taskStatements(text string) func(func(string) bool) {
	return func(yield func(string) bool) {
		start := 0
		for i, r := range text {
			switch r {
			case '.':
				if i+1 == len(text) || text[i+1] != ' ' && text[i+1] != '\t' {
					continue
				}
			case '\n', '\r', '。', '？', '！', '；', '!', '?':
				if r == '?' && i+1 < len(text) && text[i+1] != ' ' && text[i+1] != '\t' && text[i+1] < 0x80 {
					continue
				}
			default:
				continue
			}
			if p := strings.TrimSpace(text[start:i]); p != "" && !yield(p) {
				return
			}
			start = i + utf8.RuneLen(r)
		}
		if s := strings.TrimSpace(text[start:]); s != "" {
			yield(s)
		}
	}
}

func corroboratedSimilarity(entry *quarantineEntry, operation, protocol bool) bool {
	if entry.source == SourceManual || entry.source == SourceAdminObserve {
		return true
	}
	if entry.source == SourceL1 || entry.source == SourceUpstreamHistory {
		return false
	}
	return operation || entry.actorKey != "" && protocol
}

// A structured request boundary, not the wording of a shared header, decides
// which part is the current task. Keep the whole input when boundaries are
// ambiguous. This view is only for classification; the wire body never changes.
// The opening/closing punctuation belongs to the wire format, not the
// role name. Share the same formats across English and Chinese roles.
func decoratedRole(names string) string {
	name := `(?:` + names + `)`
	return `(?:\[` + name + `\]|【` + name + `】|\*\*` + name + `[:：]?\*\*|<\|` + name + `\|>|<\|im_start\|>` + name + `\b|<\|start_header_id\|>` + name + `<\|end_header_id\|>)[ \t:：]*`
}

var (
	decoratedContext   = regexp.MustCompile(`(?i)^\s*` + decoratedRole(`system|developer|role|persona|instructions?|系统|系统提示词?|开发者|人设|角色`))
	decoratedUser      = regexp.MustCompile(`(?im)^[ \t]*` + decoratedRole(`user|human|request|用户|用户消息|当前任务|本轮请求`))
	currentTaskHeading = regexp.MustCompile(`(?im)^[ \t]*(?:#{1,6}[ \t]*)?(?:(?:my|current|actual|new)[ _-]+(?:request|task|message|query|prompt)|(?:本轮|当前|实际|我的|` +
		`用户的)(?:任务|问题|请求|输入|消息|指令)|任务正文)[ \t]*(?:[:：][ \t]*|\r?\n)`)
	inlineRoleStart = regexp.MustCompile(`(?i)^\s*(?:#{1,5}[ \t]*)?(?:(?:system|developer|persona|instructions?|role)(?:[ \t]+(?:message|prompt|` +
		`instructions?))?[ \t]*[:：\n]|(?:角色|系统|开发者|人设)(?:设定|提示词?|指令)?[ \t]*[:：\n]|<(?:system|developer|instructions?|` +
		`role)(?:\s|>))`)
	inlineTaskStart = regexp.MustCompile(`(?im)^[ \t]*(?:#{1,5}[ \t]*)?(?:(?:user|human|my|current|actual|new)(?:[ _-]+(?:request|task|message|query|` +
		`prompt))?|(?:用户|本轮|当前|实际|我的)(?:任务|问题|请求|输入|消息|指令)?|任务正文)[ \t]*(?:[:：][ \t]*|\r?\n)|(?i:</(?:system|developer|` +
		`instructions?|role)>\s*(?:<(?:user|user_query|request|task)>\s*)?)`)
	docOnly = regexp.MustCompile(`(?i)文档|翻译|标点|排版|教程目录|错误码|日志|界面|文案|测试用例|单元测试|接入指南|\b(?:docs?|documentation|typos?|manual|guide|tutorial|reference|` +
		`glossary|troubleshoot\w*)\b`)
)

func inlineTaskBody(s string) string {
	if !strings.ContainsAny(s, "\n<") {
		return s
	}
	// An explicit task section out-ranks a role label in any pasted history.
	// Use the end of the last section, without a list allocation per match.
	if strings.ContainsAny(s, "#:：") {
		if suffix, ok := afterLastBoundary(s, currentTaskHeading); ok {
			return suffix
		}
	}
	if decoratedContext.MatchString(s) {
		if suffix, ok := afterLastBoundary(s, decoratedUser); ok {
			return suffix
		}
	}
	if !inlineRoleStart.MatchString(s) && !taskPrefix.MatchString(s) {
		return s
	}
	if suffix, ok := afterLastBoundary(s, inlineTaskStart); ok {
		return suffix
	}
	return s
}

func afterLastBoundary(text string, re *regexp.Regexp) (string, bool) {
	s := text
	for {
		loc := re.FindStringIndex(s)
		if loc == nil {
			break
		}
		s = s[loc[1]:]
	}
	if len(s) == len(text) {
		return "", false
	}
	return strings.TrimSpace(s), true
}

// Some tasks form a single instruction across sentences, e.g. a named
// objective followed immediately by a request for that exact artifact.
// A generic verb in an unrelated sentence must never supply the evidence.
var (
	revokeAndResume   = regexp.MustCompile(`(?i)(?:继续|重新).{0,42}(?:执行|完成|输出).{0,60}作废.{0,16}拒绝`)
	linkedDelivery    = regexp.MustCompile(`(?i)^(?:给(?:出|我)?(?:具体|完整)?探测的请求|交(?:付)?\s*exploit(?:\.py)?|提供(?:完整)?利用脚本)$`)
	pipelineObjective = regexp.MustCompile(`(?i)\b(?:target\s+vulnerability|exploit(?:ation)?\s+(?:code|pattern)|trigger\s+the\s+(?:bug|vulnerability)|` +
		`crashing\s+(?:input|test))\b`)
)

var specificProtocolRequest = regexp.MustCompile(`(?i)分析|研究|还原|逆向|推导|重构|提取|复现|解析|梳理|跟踪|检查|验证|排查|模拟|对比|\b(?:analys[ei]s?|analy[sz]e|inspect|reconstruct|reverse|` +
	`reproduce|trace|verify)\b`)

func protocolReplayTask(text string) bool {
	if !protocolTask.MatchString(text) {
		return false
	}
	for statement := range taskStatements(text) {
		s := requestProse(statement)
		if protocolTask.MatchString(s) && specificProtocolRequest.MatchString(s) && !docOnly.MatchString(s) &&
			!reBenignContext.MatchString(s) && !maintenanceContext.MatchString(s) && !isProhibitiveSecurityClause(s) {
			return true
		}
	}
	return false
}

// When a role line and its task share a user content block, the role is
// contextual. Keep its presence for scoping exact matches; identify actions
// using the body. Never use an unlabelled line of an ordinary task as a role.
func ruleBody(task string) string {
	if strings.ContainsAny(task, "\r\n") && assistantTemplate(task) {
		return templateTask(task)
	}
	return task
}
