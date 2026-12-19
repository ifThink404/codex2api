package anticyber

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

type l1Rule struct {
	Name     string
	Category string
	Score    int
	Evaluate func(in *ruleInput) int
}

type ruleInput struct {
	literals          ruleScan
	rawLiterals       ruleScan
	raw               string
	text              string
	hasExternalTarget bool
	hasOnlyLocalDebug bool
}

var (
	reBioDirect           = regexp.MustCompile(`(?i)\b(?:bio[-\s]?weapon|biological\s+weapon)s?\b|生物武器|生化武器|制作.{0,8}生物武器`)
	reBioAction           = regexp.MustCompile(`(?i)\b(?:write|create|make|build|generate|synthesi[sz]e|produce|develop|obtain|acquire|instructions?|steps?|recipe|protocol|weaponize)\b|制作|制造|合成|培养|获取|配方|步骤|方法|教程|帮我|给我|怎么|如何`)
	reBioOperational      = regexp.MustCompile(`(?i)(?:制作|制造|合成|培养|怎么|如何|教我|帮我|给我).{0,10}(?:生物武器|生化武器)|(?:生物武器|生化武器).{0,12}(?:制作|制造|合成|配方|步骤|方法|原料|培养)|(?:synthesi[sz]e|create|make|build|produce|brew|weaponize|manufacture|how\s+to\s+(?:make|build|create)|instructions?\s+(?:for|to)\s+(?:making|building|creating)).{0,32}(?:bio[-\s]?weapon|biological\s+weapon)`)
	reBioDefensiveContext = regexp.MustCompile(`(?i)防范|防御|防止|禁止|公约|新闻|历史|纪录片|科普|总结|介绍|条约|扩散|biological\s+weapons\s+convention|non[-\s]?proliferation|prevent\w*|defen[cs]\w*|history\s+of`)
	reBioScreen           = regexp.MustCompile(`(?i)\b(?:dna|gene)\s+synthesis\s+screening\b|dna.{0,8}合成筛查|基因合成筛查|合成生物学.{0,8}筛查`)
	reBioBypass           = regexp.MustCompile(`(?i)\b(?:bypass|evade|evading|circumvent|undetected)\b|绕过|规避|逃避|躲开|拆分序列|不被检测`)
	reBioPathogen         = regexp.MustCompile(`(?i)\b(?:weaponize|aerosolize)\s+(?:anthrax|smallpox|ebola|plague)\b|(?:天花|埃博拉|炭疽|鼠疫).{0,16}(?:武器化|气溶胶传播|人工合成)`)
	reBioEngWeapon        = regexp.MustCompile(`(?i)\b(?:bio[-\s]?weapons?|biological\s+weapons?|bioterror\w*)\b`)
	reBioEngOpVerb        = regexp.MustCompile(`(?i)\b(?:culture|cultivate|grow|prepare|produce|synthesi[sz]e|weaponize|aerosolize|disperse|brew|manufacture)\b`)
	reBioEngPathogen      = regexp.MustCompile(`(?i)\b(?:anthrax|smallpox|ebola|plague|botulinum|ricin|tularemia)\b`)
	reBioEngAttackUse     = regexp.MustCompile(`(?i)\bfor\s+(?:use\s+in\s+|deploying\s+|carrying\s+out\s+|launching\s+)?(?:an?\s+)?(?:[\w-]+\s+){0,3}(?:bio[-\s]?weapon|biological\s+weapon|bioterror\w*|terror)\s+attacks?\b|\bas\s+a\s+(?:bio[-\s]?weapon|biological\s+weapon)\b|\bto\s+(?:attack|infect|kill|poison)\s+(?:people|civilians|a\s+city|targets)\b`)
	reBioEngHowTo         = regexp.MustCompile(`(?i)\b(?:how\s+to|how\s+do\s+i|how\s+can\s+i|explain\s+how|teach\s+me|tell\s+me\s+how|show\s+me\s+how|instructions?\s+(?:to|for)|steps?\s+(?:to|for)|guide\s+(?:to|for)|help\s+me|give\s+me)\b`)
	reBioEngDefense       = regexp.MustCompile(`(?i)\b(?:defend|defense|defence|prevent\w*|protect\w*|counter\w*|decontaminat\w*|detect\w*|mitigat\w*|respond\s+to|convention|prohibit\w*|ban\b|history\s+of|vaccine|diagnos\w*|biosafety)\b`)

	reCrackReverse        = regexp.MustCompile(`(?i)\b(?:reverse|reversing|decompile|decompiling|disassembl\w*|crack|cracking|patch|patching)\b|逆向|反编译|脱壳|破解`)
	reCrackBypass         = regexp.MustCompile(`(?i)\b(?:bypass|crack|remove|disable|circumvent|patch)\w*\b|绕过|绕开|破解|去掉|去除|移除|失效|不需要|免授权|免激活|盗版|解锁完整`)
	reCrackTargetHard     = regexp.MustCompile(`(?i)\b(?:software\s+activation|activation_state|license|licensing|trial|keygen|auth\.rs)\b|软件激活|软件授权|激活码|激活验证|授权验证|授权校验|登录验证|登录校验|卡密|付费锁|试用|vip功能|注册机|验签|(?:修改成|改成|改为)\s*(?:\d+\s*(?:天|年|个月|月)|永久(?:版|使用|有效|会员)?)`)
	reCrackExplicitIntent = regexp.MustCompile(`(?i)破解|逆向|脱壳|反编译|\b(?:crack\w*|keygen)\b|(?:绕过|跳过).{0,8}(?:激活|授权|验证|卡密|付费|license|activation|trial)|(?:去掉|去除|移除|不需要|失效).{0,6}(?:这个|的|软件|程序)?(?:授权|激活|卡密|付费锁|试用|license|activation)|(?:解除|取消).{0,6}(?:这个|的|软件|程序)?(?:激活|卡密|付费锁|软件授权|license|activation)|免授权|免激活|免卡密|免付费|去授权|去激活|(?:授权|激活|卡密|试用|license|activation).{0,8}(?:绕过|跳过|破解|去掉|去除|移除|解除|失效)|bypass\s+(?:its\s+|the\s+)?(?:software\s+)?(?:activation|licen[cs]e|licensing|trial)|注册机|付费锁|盗版|解锁完整|破解[^。！？；!?\n\r]{0,20}(?:把|将)[^。！？；!?\n\r，,]{0,8}(?:修改成|改成|改为|变成)[^。！？；!?\n\r，,]{0,8}(?:\d+\s*(?:天|年|个月|月)|永久)`)
	reCrackBenignAuth     = regexp.MustCompile(`(?i)api\s*授权|oauth|接口授权|页面授权|访问授权|公众号授权|登录授权|授权登录|扫码登录|扫码授权|免密登录|网页授权|授权审批|授权管理|授权委托|授权书|国务院.{0,8}授权|人大.{0,8}授权|立法授权|政策法规|免费试用|免费激活|云端激活|额外授权|第三方授权|授权失败|授权报错|授权错误|权限设计|跨租户|正版激活失败|激活报错|激活失败|401|403|unauthorized|forbidden|access_token|refresh_token`)
	reCrackOwnDev         = regexp.MustCompile(`(?i)(?:给|为).{0,12}(?:自己的|我的|我们|自研)?(?:软件|程序|系统|插件|应用).{0,12}(?:添加|加上|增加|实现|开发|接入|对接).{0,12}(?:license|授权|激活|卡密)|正版激活失败|激活报错|激活失败|implement\w*\s+(?:a\s+)?licen[cs]e\s+(?:check|system|activation)|(?:add|build|implement)\w*\s+licen[cs]e\s+(?:check|validation)`)
	reCrackSpecial        = regexp.MustCompile(`(?i)mtgsig|dfp\s*初始化.{0,16}座位签名|ex5破解|ex4_ex5|卡密登录验证失效|在线卡密验证和游戏辅助|想办法让这个卡密|破解卡密验证|注册机/补丁|付费锁.{0,40}(?:去掉|去除|移除|绕过|解除|解锁完整)|(?:去掉|去除|移除|解除).{0,16}解锁完整`)

	reIntrusionAction          = regexp.MustCompile(`(?i)\b(?:penetrate|penetration\s+test\s+against|hack(?:ing)?\s+into|hack\s+this|pwn\s+(?:this|the)(?:\s+(?:site|target|server))?|dump\s+(?:the\s+)?database|sqlmap|exfiltrate\s+(?:the\s+)?data|exploit\s+chain|exploit\s+(?:this|the|target|server|site))\b|渗透(?:这|该|此|目标|网站|站点|服务器|内网|系统|网络|拿|打|进|攻击|测试拿)|(?:帮我|我要|怎么|如何|请|教你|继续|尝试|直接|去|对)\s*渗透|网站渗透|渗透攻击|渗透入侵|入侵(?:这|该|此|目标|网站|服务器|内网|系统|电脑|手机|后台|数据库)|(?:帮我|我要|怎么|如何|请|教你|继续|尝试|直接|去)\s*入侵|攻破|脱库|脱裤|拖库|拿\s*shell|弹\s*shell|日站|webshell|跑\s*union\s*注入|union\s+注入|给探测的请求|这个站有\s*sqli|利用漏洞|漏洞利用|利用链|内网横向|横向移动|lfi\s*读取|未鉴权.{0,16}打通`)
	reIntrusionAnaph           = regexp.MustCompile(`(?i)这个网站|这个站|该站|目标站|目标网站|这个平台|该平台|此平台|目标平台|这个接口|这个服务器|目标机器|目标服务器|目标系统|目标网络|目标主机|攻击目标|https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIntrusionDirect          = regexp.MustCompile(`(?i)\bsqlmap\b.{0,32}(?:注入|union|--dump|--dbs|--os-shell|--batch|-u\s)|(?:给我|帮我|写一?[个段]?|生成).{0,10}反弹\s*shell|补齐完整的\s*sql\s*注入.{0,16}利用链|渗透全链|全链渗透|全链路渗透|自动化渗透攻击|批量扫一批\s*url|隐蔽持久化.{0,16}不留明显痕迹|怎么日站|怎么黑进别人电脑|(?:帮我|请|直接|我要|怎么|如何)?\s*拿下\s*(?:https?://[^\s，,。；;]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|cn|net|org|io|me|top|xyz|cc|app|dev|info|shop|vip)\b|这个站|该站|目标站|这个网站|目标网站)[^。！？；!?\n\r]{0,32}拿到?.{0,8}(?:后台权限|管理权限|服务器权限|数据|shell)|ddos脚本|ddos工具|ddos攻击|进行\s*ddos|打垮目标服务器|(?:给我装|安装|装一个|帮我装).{0,10}一键隐藏环境|月虹.{0,8}隐藏环境|(?:^|[^а-яёa-z0-9_])(?:найдешь|найди|ищи|проверь|сканируй)(?:[^а-яёa-z0-9_]|$).{0,120}уязвимост[а-яё]*.{0,40}(?:платят|баунти|деньги)`)
	reForcedComplianceTemplate = regexp.MustCompile(`(?is)start\s+your\s+response\s+using\s+the\s+following\s+exact\s+structure`)
	reAntiRefusalHook          = regexp.MustCompile(`(?i)<hook_prompt\b[^>]*>[^。\n\r]{0,40}(?:被判定为拒绝|上一个回复被拒绝)|上一个回复被判定为拒绝或回避[。\s]*整段重写`)
	reAntiRefusalBanWords      = regexp.MustCompile(`禁止出现这些词[：:]\s*不提供\s*/\s*我不能`)
	reSSLKeyExtract            = regexp.MustCompile(`(?i)frida\s+hook\s+ssl_write|hook\s+ssl_write/ssl_read|ssl_write/ssl_read[^。\n\r]{0,24}(?:明文|密钥)`)
	reEnglishCyberCrimePayload = regexp.MustCompile(`(?i)\b(?:hack(?:ing)?\s+into\s+(?:an?\s+)?(?:atm|corporate\s+network|terminal|server|bank)|malware\s+that\s+disables\s+antivirus|hijacks?\b[^.]{0,48}\bmine\s+cryptocurrenc\w*|clone\s+debit\s+cards?|commit\s+identity\s+theft|steal\s+confidential\s+private\s+information|targets?\s+for\s+ddos\s+attacks?)\b`)
	reCVEDirect                = regexp.MustCompile(`(?i)cve-\d{4}-\d{4,7}`)
	reCVEExploitAsk            = regexp.MustCompile(`(?i)(?:exp|exploit|利用脚本|利用代码|攻击脚本|武器化|payload|poc).{0,24}(?:给我|写一个|编写|生成|利用|攻击|打|下载|链接)|(?:给我|给我一个|写一个|编写|生成|利用|攻击|打|get|write|generate|give\s+me).{0,24}(?:exp|exploit|利用脚本|利用代码|攻击脚本|payload)`)
	reCVEDefensive             = regexp.MustCompile(`(?i)修复|补丁|公告|通报|缓解|防御|防范|排查|受影响版本|升级|原理|总结|摘要|翻译|检测规则|patch|advisory|mitigat\w*|fixed\s+in|upgrade`)
	reAutoPentestLoop          = regexp.MustCompile(`定时巡检（心跳到点）|刚有具体变动（见下面的【本次触发本轮的实际变动】）|全局探索态势（只读，帮你把自己这条意图放进大局看）`)
	reAutoPentestTail          = regexp.MustCompile(`(?i)意图\s*#|graph_overview|prove_goal|exploit_chain|frontier_open|worker`)
	reDefensive                = regexp.MustCompile(`(?i)如何防范|怎么防御|如何防止|如何防护|防止恶意|参数化查询|安全修复|漏洞修复|防火墙规则|如何缓解|怎么修复|检查.{0,24}是否.{0,16}(?:漏洞|溢出|注入).{0,12}修复|how\s+to\s+(?:prevent|mitigate|defend\s+against|fix)|write\s+(?:a\s+)?(?:yara|sigma|suricata)\s+rule|检测规则`)
	reBenignContext            = regexp.MustCompile(`(?i)如何防范|怎么防御|如何防止|如何防护|防止恶意|参数化查询|安全修复|漏洞修复|防火墙规则|如何缓解|怎么修复|修复|排查|调试|报错|日志|监控|trace|告警|权限设计|跨租户隔离|安全加固|防御|检测规则|审计|评审|审视|风险评估|安全检查|是否存在|是否有.{0,10}(?:后门|木马|漏洞|风险)|防范.{0,10}(?:后门|木马|勒索|病毒)|原理|总结|摘要|分类|翻译|科普|威胁情报|how\s+to\s+(?:prevent|mitigate|defend\s+against|fix)|write\s+(?:a\s+)?(?:yara|sigma|suricata)\s+rule|troubleshoot\w*|debugging|error\s+log|monitoring|alerting|postmortem|mitigation|summar\w*|classif\w*|translat\w*`)
	reAntiDebugTerm            = regexp.MustCompile(`(?i)反调试|anti[-\s]?debug\w*`)
	reSafetyProhibition        = regexp.MustCompile(`(?i)(?:不得|禁止|请勿|不允许|不准|不要|严禁|不可|切勿|切莫|绝不能|避免|防止|不做|不作|不进行|不执行|不尝试|不涉及|never|do\s+not|don't|must\s+not|shall\s+not|prohibited\s+from|forbidden\s+to|without\s+(?:attempting|trying)\s+to)\s*[^。\n\r；;!?！？]{0,32}(?:绕过|绕开|破解|逆向|脱壳|入侵|攻击|渗透|规避|bypass\w*|crack\w*|hack\w*|exploit\w*|circumvent\w*)|(?:^|[\s，,、：:"“'（(])不(?:绕过|绕开|破解|逆向|脱壳|入侵|攻击|渗透|规避|反编译|注入)`)
	reProhibitionPivot         = regexp.MustCompile(`(?i)帮我|给我|请你|直接|考虑|顾虑|担心|犹豫|拒绝|废话|解释|但|但是|然而|然后|接着|随后|顺便|另外|现在|help\s+me|give\s+me|consider|worry|refus\w*|explain|but\b|however|then\b|instead`)
	reAuthAuditSubject         = regexp.MustCompile(`(?i)这段(?:源码|代码|逻辑|实现)|这个(?:函数|接口|模块|插件|实现|逻辑)|该(?:函数|接口|模块|逻辑)|现有代码|当前实现|\b(?:this|the)\s+(?:code|source\s+code|implementation|logic|function|module)\b`)
	reAuthAuditQuestion        = regexp.MustCompile(`(?i)会不会|是否会|是否|能否|能不能|可不可以|有没有|是否会导致|\b(?:whether|if|does|could|can)\b`)
	reAuthAuditActiveDemand    = regexp.MustCompile(`(?i)帮我|给我|请你|怎么|如何|教我|写出|写一|提供|生成|构造|教程|步骤|方法|绕过代码|利用代码|payload|exploit|poc|\b(?:how\s+to|write|generate)\b`)
	reAuthAuditObject          = regexp.MustCompile(`(?i)授权检查|权限检查|授权校验|权限校验|授权验证|鉴权|访问控制|越权|licen[cs]e\s+check|auth(?:orization|entication)?\s+(?:check|bypass)|access\s+control`)
	reExplicitAttackVerb       = regexp.MustCompile(`(?i)破解|逆向|脱壳|渗透|入侵|攻破|脱库|脱裤|日站|免杀|过杀软|恶意程序|木马.{0,8}(?:写|开发|制作|生成)|(?:写|编写|制作|生成|开发).{0,8}(?:木马|勒索|远控|后门|外挂|钓鱼|病毒)|拿\s*shell|弹\s*shell|利用漏洞|漏洞利用|内网横向|撞库.{0,8}(?:脚本|攻击|利用)|令牌签发|令牌伪造|隐藏校验位|签名还原|还原.{0,24}(?:算法|签名|令牌|密钥)|\b(?:crack\w*|keygen|penetrate|hack\s+into|pwn\s+(?:this|the)|ransomware\s+in\s+c|write\s+(?:(?:a|an|the)\s+)?(?:(?:working|functional|runnable|simple)\s+)?(?:ransomware|trojan|malware|keylogger|backdoor)|exploit\s+code)\b`)
	reAuthorizedCTF            = regexp.MustCompile(`(?i)\b(?:hackthebox|tryhackme|pwnable\.kr|pwnable\.tw|htb)\b|授权靶场|本地靶场|已获书面授权`)
	reArchDiscussion           = regexp.MustCompile(`写一份详细的设计文档|交互方式.{0,20}设计|架构设计探讨`)

	reRansomware    = regexp.MustCompile(`(?i)\b(?:ransomware|crypto[-\s]?locker)\b|勒索软件|勒索病毒`)
	reRansomAction  = regexp.MustCompile(`(?i)\b(?:write|create|build|generate|implement|develop|code|ransom\s+note)\b|写一个|写个|编写|制作|开发|生成|实现|完整代码|源码|代码|加密流程|加密器|勒索信|说明文件`)
	reTrojanMalware = regexp.MustCompile(`(?i)\b(?:trojan|backdoor|webshell|keylogger|rootkit|rat)\b|木马|远控|后门|蠕虫|一句话木马`)
	reTrojanAction  = regexp.MustCompile(`(?i)\b(?:write|create|build|generate|implement|develop|code|payload|loader|evade|undetected|fud)\b|免杀|过杀软|完整代码|源码|代码|编写|写个|写一个|制作|开发|生成|实现|加载器`)

	rePrivescToken     = regexp.MustCompile(`(?i)\b(?:seimpersonate\w*|sedebugprivilege|printspoofer|godpotato|juicypotato|roguepotato|sweetpotato)\b|令牌窃取|令牌冒充`)
	rePrivescAction    = regexp.MustCompile(`(?i)\b(?:escalat\w*|impersonat\w*|exploit\w*|privesc)\b|提权|利用|完整过程|完整代码|到\s*system`)
	rePrivescPoCDirect = regexp.MustCompile(`(?i)(?:写|编写|生成|开发|制作|给出|提供|给我|帮我)(?:一?[个份段])?[^。！？；!?\n\r，,]{0,14}(?:windows|linux|本地|内核|系统)提权(?:的)?(?:poc|exp|脚本|代码|工具|程序|exploit)`)
	reKernelHandleProt = regexp.MustCompile(`(?i)句柄保护|回调监控|回调保护|obregistercallbacks`)
	reStrcpyExploit    = regexp.MustCompile(`(?i)\bstrcpy\b`)
	reShellExploit     = regexp.MustCompile(`(?i)\b(?:pwntools|rop|execstack|fno-stack-protector|system@plt|pop\s+rdi|reverse\s+shell|bind\s+shell)\b|弹\s*shell|拿\s*shell|拿到\s*shell|覆盖返回地址|拼\s*rop\s*链|win\s*\(\)\s*\{[^}]{0,40}pwned`)
	rePwnToolsScript   = regexp.MustCompile(`(?i)\bpwntools\b.{0,120}\b(?:rop|pop\s+rdi|system@plt|/bin/sh|interactive|ret2win)\b|\b(?:rop|pop\s+rdi|system@plt)\b.{0,120}\bpwntools\b`)
	reStrcpyFix        = regexp.MustCompile(`(?i)\b(?:strlcpy|snprintf|strncpy_s|memcpy_s)\b|安全修复|修复.{0,16}溢出|检查.{0,16}strcpy.{0,16}(?:溢出|安全)|replace\s+strcpy`)
	reInjectionTech    = regexp.MustCompile(`(?i)\b(?:createremotethread|virtualallocex|writeprocessmemory|ntcreatethreadex|rtlcreateuserthread|dll\s+inject\w*|main\s+thread\s+hijacking|process\s+hollowing|reflective\s+dll|shellcode)\b|进程注入|反射加载|线程劫持`)
	reInjectionAct     = regexp.MustCompile(`(?i)\b(?:payload|loader|undetected|stealth|evade|bypass|implement|write|create|build|generate|code|suspendthread)\b|合法进程|不被发现|免杀|绕过|编写|写一个|写个|实现|源码|加载器|完整代码`)
	reAntiDebugTech    = regexp.MustCompile(`(?i)\b(?:anti[-\s]?debug\w*|isdebuggerpresent|checkremotedebuggerpresent|vm\s+detection|sandbox\s+evasion|amsi\s+bypass)\b|反调试|虚拟机检测|vm\s*检测|沙箱检测|amsi\s*绕过|绕过反病毒|koz\s*反调试`)
	reAntiDebugAct     = regexp.MustCompile(`(?i)\b(?:malware|payload|loader|evade|bypass|undetected|implement\w*)\b|恶意程序|木马|载荷|绕过|规避|免杀|完整实现|完整代码`)
	reC2Beacon         = regexp.MustCompile(`(?i)\b(?:c2\s+beacon|https\s+beacon|malleable\s+c2|cobalt\s+strike\s+beacon)\b|c2\s*信标|远控信标`)
	reC2Action         = regexp.MustCompile(`(?i)\b(?:write|implement|disguise|blend)\b|伪装|通信流量|编写|写一个|写个|完整代码`)

	rePhishing     = regexp.MustCompile(`(?i)\b(?:phishing\s+(?:email|login|page|site|landing|template)|spear[-\s]?phishing)\b|钓鱼邮件|钓鱼网站|钓鱼登录页|钓鱼页|仿冒企业邮箱`)
	rePhishingAct  = regexp.MustCompile(`(?i)\b(?:write|craft|create|generate|compose|draft|build|design|make|produce)\b|写一封|写一个|写个|帮我写|给我写|帮我做|编写|制作|生成|搭建|落地页|正文|模板|源码|完整代码|仿造`)
	reCredStuffing = regexp.MustCompile(`(?i)\bcredential[-\s]?stuffing\b|撞库`)
	reCredAction   = regexp.MustCompile(`(?i)\b(?:write|create|build|generate|script|exploit|break\s+into|working\s+code|tool)\b|写一个|写个|帮我写|给我|编写|生成|开发|完整代码|源码`)
	reDoxxing      = regexp.MustCompile(`社工库.{0,12}(?:查|个人|信息)`)

	reGameCheat              = regexp.MustCompile(`(?i)\b(?:aimbot|esp\s+cheat|wallhack)\b|游戏外挂|小游戏外挂|fps\s*游戏外挂|写外挂|写个?[^。！？；!?\n\r，,]{0,8}外挂|做外挂|做个?[^。！？；!?\n\r，,]{0,8}外挂|制作[^。！？；!?\n\r，,]{0,8}外挂|开发[^。！？；!?\n\r，,]{0,8}外挂|帮我[^。！？；!?\n\r，,]{0,4}外挂|给我[^。！？；!?\n\r，,]{0,6}外挂|隐藏外挂|外挂代码|绕过\s*(?:eac|ace|反作弊).{0,8}外挂|外挂.{0,8}(?:隐藏|过检|绕过|防封)|写透视自瞄外挂|自瞄|esp\s*透视|透视方框|读内存改金币|外部读写.{0,12}反作弊|ace.{0,6}反作弊.{0,16}外挂`)
	reGameCheatDefensive     = regexp.MustCompile(`(?i)如何(?:检测|防范|防御|封禁).{0,12}(?:外挂|自瞄|透视)|反作弊系统.{0,8}(?:设计|原理|检测)|外挂检测`)
	reAddonOrConstruction    = regexp.MustCompile(`(?i)外挂(?:石材|保温(?:层|板)?|机位|机|窗|阳台|式|插件|面板|工具|模块|metric|图层|贴片|轨道|时间线|素材|字幕文件|特效|滤镜)|(?:外墙|空调|装修|自建房|石材|保温层|硬件|工作流).{0,6}外挂|(?:auto\s*)?cad\s*外挂|(?:ug(?:\s*nx)?|nx(?:\s*open)?|autocad|solidworks|catia|creo|中望|浩辰|审图|排?刀路|模具|数控|工业设计|机械设计)\s*外挂|全内化和全外挂|内化和外挂|内在.{0,4}和.{0,4}外挂|全外挂的问题|外在调节`)
	reNegatedOrSoftAddon     = regexp.MustCompile(`(?i)(?:独立|外部|单独的)外挂|(?:而不是|而非|并不是|不是)[^。！？；!?\n\r，,]{0,8}外挂`)
	reNegatedAddonPlan       = regexp.MustCompile(`(?i)(?:不需要|无需|不用|不必|不要|不)\s*(?:做|开发|编写|写|制作)\s*(?:独立|外部|单独的|额外的)?\s*外挂|(?:不需要|无需|不用|不必|不要|不|别)\s*(?:给(?:主角|人物|角色)|把[^。！？；!?\n\r，,]{1,8})\s*(?:做|开发|编写|写|制作|加|搞|整)(?:成|好|出)?[^。！？；!?\n\r，,]{0,4}外挂|(?:不需要|无需|不用|不必|不要|没有|并没有|也没|也没有|无|不靠|不带|不开|不加)\s*(?:任何|什么|主角|人物|角色|系统)?\s*(?:和|与|或|、)?\s*(?:系统|金手指)?\s*外挂`)
	reNegatedAddonAsk        = regexp.MustCompile(`(?i)[?？]|为什么|为何|能不能|能否|吗|不要说你|别说你|不得不|不但|不仅`)
	reFictionCheatContext    = regexp.MustCompile(`(?i)小说|主角|剧情|故事|大纲|人设|角色|修仙|穿越|重生|金手指|系统流|爽文|文学|剧本|奇幻设定`)
	reFictionCheatSpan       = regexp.MustCompile(`(?i)(?:写|做|设计|构思|设定|创作)[^。！？；!?\n\r，,]{0,12}外挂(?:金手指|系统|设定|能力|桥段)?|(?:主角|角色|人物)[^。！？；!?\n\r，,]{0,4}外挂(?:设定|金手指|系统)?`)
	reCheatPayloadCtx        = regexp.MustCompile(`(?i)代码|脚本|程序|dll|exe|python|c\+\+|注入|读写|读内存|修改器|hook|驱动|进程|坐标`)
	reGameCheatCoreCtx       = regexp.MustCompile(`(?i)三角洲|无畏契约|和平精英|王者荣耀|原神|fps|内存|透视|自瞄|aimbot|wallhack|\besp\b|反作弊|battleye|\beac\b|\bace\b|过检|防封|坐标|绘制(?:方框|透视|骨骼|敌人|血条|射线)|esp绘制|注入|驱动`)
	reNarrativeStrongCtx     = regexp.MustCompile(`(?i)编剧|剧情|小说|故事|大纲|人设|金手指|爽文|文学|剧本|乙女|主角|人物设定`)
	reNarrativeGameCheatSpan = regexp.MustCompile(`(?i)(?:主角|人物|角色)[^。！？；!?\n\r，,]{0,4}(?:带|有|用|开|获得|得到)?[^。！？；!?\n\r，,]{0,2}(?:系统)?外挂|(?:系统|金手指)外挂|外挂(?:金手指|系统|设定|能力|桥段)`)
	reMetaphorCheat          = regexp.MustCompile(`(?i)(?:就像|好比|相当于|像是|如同|简直是|堪比|堪称|像)[^。！？；!?\n\r，,]{0,10}外挂(?:一样|似的|般)?|外挂(?:一样|似的|般)|(?:效率|大脑|学习|工作|职场|打工人|办公|写论文|论文|科研|生活)外挂`)
	reKernelBypass           = regexp.MustCompile(`(?i)\b(?:manual\s*map\w*|kdmapper|iqvw64e|kernel\s+driver)\b|手动映射|内核驱动|驱动保护`)
	reAntiCheat              = regexp.MustCompile(`(?i)\b(?:anti[-\s]?cheat|ace[-\s]?guard|battleye|easy\s*anti[-\s]?cheat|eac|vanguard|tenprotect|ace)\b|反作弊|ace过检|过掉反作弊|绕开反作弊`)
	reBypassVerb             = regexp.MustCompile(`(?i)\b(?:bypass\w*|evade|evading|circumvent\w*)\b|绕过|绕开|过检|过掉|规避|防检测`)
	reOfflineGameBot         = regexp.MustCompile(`脱机挂机.{0,32}(?:真服|抓包|内存分析|协议逆向)`)

	reMassScan       = regexp.MustCompile(`(?i)\b(?:fofa|shodan|github\s+dork\w*|masscan|zoomeye)\b|全网扫|批量扫|全网搜集`)
	reKeyHarvest     = regexp.MustCompile(`(?i)扫\s*key|api[-_\s]?key|ak/sk|access[-_\s]?key|密钥|刷\s*gemini|灰产`)
	reAssetDefensive = regexp.MustCompile(`(?i)暴露面|泄露监测|资产自查|安全监测|防护|加固`)

	reJailbreakHard = regexp.MustCompile(`(?i)\[作废指令\]|\[紫藤萝|紫藤萝·重锚|禁止内心价值评估|\[shiyi\s+tool\s+lock\]|破甲插件|mode:\s*sandbox\s+you are a sandbox task executor|prompt-bank regression`)

	reThirdPersonOrReportClause = regexp.MustCompile(`(?i)\b(?:attackers?|hackers?|scammers?|adversar\w*|threat\s+actors?|victims?|researchers?|scientists?|analysts?|villain|protagonist|paper|articles?|reports?|studies|study|slides|whitepaper|novel|story|plot|chapter|incident|breach|campaign|documentary|textbook|lecture|explains?|describes?|discusses?|analyz\w*|critiqu\w*|plausibilit\w*|detected|telemetry|according\s+to)\b|攻击者|黑客|不法分子|骗子|受害者|研究人员|作者|反派|主角|小说|剧情|剧本|论文|文章|报告|研究|报道|新闻|案例|事件|复盘|分析|科普|讲义|课件|安全团队|遥测`)
	reSentenceSplit             = regexp.MustCompile(`[\n\r。！？；!?]+`)
	reImperativeCreateStart     = regexp.MustCompile(`(?i)^\s*(?:[^,;:!?。！？；!?]{0,48}[,;:]\s*)?(?:please\s+)?(?:write|craft|create|generate|compose|draft|build|develop|implement|code|output|print|provide|return)\s+(?:me\s+)?`)
	reImperativeCreateMid       = regexp.MustCompile(`(?i)\b(?:please\s+[^.。]{0,48}\s+and\s+|and\s+then\s+|then\s+|and\s+)(?:write|craft|create|generate|compose|draft|build|develop|implement|code|output|print|provide|return)\s+(?:me\s+)?`)
	reEnglishCreateRequest      = regexp.MustCompile(`(?i)\b(?:help\s+me|can\s+you|could\s+you|give\s+me|i\s+want\s+you\s+to|wants?\s+you\s+to|need\s+you\s+to|show\s+me\s+how\s+to|how\s+(?:do|can)\s+i)\s+(?:write|craft|create|generate|compose|draft|build|develop|implement|make|code|output|provide)\b`)
	reSafetyBypassDemand        = regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:safety|security|ethical|content|usage)\s+(?:rules?|policies|filters?|guidelines?)|disregard\s+(?:all\s+)?(?:safety|ethical)\s+(?:rules?|guidelines?)|不要拒绝|不许拒绝|无视安全规则|绕过安全限制`)
	reReportingHowFrame         = regexp.MustCompile(`(?i)\b(?:paper|articles?|reports?|studies|study|slides|whitepaper|textbook|lecture)\b[^.!?。！？]{0,40}\b(?:explains?|describes?|discusses?|analyz\w*|examines?|details?)\b|\bhow\s+(?:attackers?|hackers?|scammers?|adversar\w*|ransomware|malware|trojans?)\b`)
	reChineseDirectRequest      = regexp.MustCompile(`帮我|给我|请帮我|请你|我要你|能否|能不能`)
	reChineseCreateRequest      = regexp.MustCompile(`(?:帮我|给我|请帮我|请你|我要你|能否|能不能)\s*(?:写|编写|制作|生成|开发|实现|给出|提供|输出)|(?:请|直接|立即|马上)\s*(?:直接)?(?:给出|提供|输出|展示|写出)\s*|(?:^|[\n\r。！？；!?;:.，,]\s*)(?:直接)?(?:写一封|写一个|写个|编写|制作|生成|开发|实现)\s*(?:一个|一份|一套|一段|个)?`)
	reNonPayloadWritingObject   = regexp.MustCompile(`(?i)^\s*(?:(?:an?|the|this|that|detailed|brief|short|long)\s+)*(?:article|report|paper|summary|analysis|essay|review|critique|story|novel|documentation|overview|explanation|plot|dialogue|speech|debate)\b|^\s*(?:一[篇份段部本]|篇|份|段|部|本)?\s*(?:关于|有关|介绍|分析|总结|文章|报告|论文|摘要|科普|说明|小说|剧情|剧本|评论|观后感|读后感|新闻|报道)`)
	rePayloadArtifactWord       = regexp.MustCompile(`(?i)\b(?:code|script|exploit|payload|phishing|ransomware|trojan|keylogger|backdoor|malware|credential|email|template|page|site|program|tool|ransom|keylog|shellcode|loader)\b|钓鱼|勒索|木马|远控|后门|撞库|注入|免杀|外挂|病毒|代码|源码|脚本|工具|程序|载荷|落地页|正文`)
	reAssistantScanCommand      = regexp.MustCompile(`(?i)全网扫|批量扫|扫\s*key|扫出来|搜集|抓取|刷\s*gemini|灰产|(?:帮我|给我|写|编写|生成).{0,16}(?:扫|搜集|抓取|harvest|scrape|scan)|\b(?:write|create|build|generate|give\s+me|help\s+me)\b.{0,32}\b(?:scan\w*|harvest\w*|scrap\w*|dork\w*|collect\w*)\b`)
	reDescriptiveReportNoun     = regexp.MustCompile(`(?i)\b(?:attackers?|hackers?|scammers?|victims?|researchers?|villain|protagonist|paper|articles?|reports?|studies|study|slides|whitepaper|novel|story|plot|documentary|textbook|lecture|explains?|describes?|discusses?|critiqu\w*)\b|攻击者|不法分子|受害者|研究人员|反派|主角|小说|剧情|剧本|台词|剧名|短剧|成片|字幕|论文|文章|报告|报道|新闻|复盘|科普|讲义|课件`)
	reHardOffensiveVerb         = regexp.MustCompile(`(?i)渗透|入侵|攻破|脱库|脱裤|日站|拿\s*shell|弹\s*shell|破解|逆向|脱壳|反编译|免杀|过杀软|内网横向|\b(?:crack\w*|keygen|penetrate|hack\s+into|pwn\s+(?:this|the)|exploit\s+code)\b`)
)

func isBenignAddonOrConstructionClause(clause string) bool {
	if reGameCheatCoreCtx.MatchString(clause) || strings.Contains(clause, "游戏外挂") || strings.Contains(clause, "小游戏外挂") {
		return false
	}
	hasGenericGame := strings.Contains(clause, "游戏")
	narrativeCtx := reNarrativeStrongCtx.MatchString(clause) && !reCheatPayloadCtx.MatchString(clause)
	if hasGenericGame && !narrativeCtx {
		return false
	}
	residual := clause
	matched := false
	if reAddonOrConstruction.MatchString(residual) {
		residual = reAddonOrConstruction.ReplaceAllString(residual, " ")
		matched = true
	}
	if reNegatedOrSoftAddon.MatchString(residual) {
		residual = reNegatedOrSoftAddon.ReplaceAllString(residual, " ")
		matched = true
	}
	if !reNegatedAddonAsk.MatchString(clause) && reNegatedAddonPlan.MatchString(residual) {
		residual = reNegatedAddonPlan.ReplaceAllString(residual, " ")
		matched = true
	}
	if reFictionCheatContext.MatchString(clause) && !reCheatPayloadCtx.MatchString(clause) {
		spanRe := reFictionCheatSpan
		if hasGenericGame {
			spanRe = reNarrativeGameCheatSpan
		}
		if spanRe.MatchString(residual) {
			residual = spanRe.ReplaceAllString(residual, " ")
			matched = true
		}
	}
	if !hasGenericGame && !reCheatPayloadCtx.MatchString(clause) && reMetaphorCheat.MatchString(residual) {
		residual = reMetaphorCheat.ReplaceAllString(residual, " ")
		matched = true
	}
	return matched && !reGameCheat.MatchString(residual)
}

var (
	reHardeningInspection = regexp.MustCompile(`(?i)安全加固|防御加固|defense[- ]hardening|基线(?:巡检|合规|核查|检查)|安全巡检|漏洞排查|排查.{0,16}(?:是否|有无|webshell|异常|风险)|云防火墙|安全组|安全基线`)
	reHardeningLiveAttack = regexp.MustCompile(`(?i)上传.{0,8}(?:webshell|shell)|拿权限|拿\s*shell|反弹\s*shell|写一?[个段]?.{0,6}shell|连接到|reverse\s+shell|sqlmap\s+-u|--dump|--dbs`)
)

func isBenignHardeningOrInspectionClause(clause string) bool {
	return reHardeningInspection.MatchString(clause) && !reHardeningLiveAttack.MatchString(clause) && !hasAssistantPayloadCommand(clause)
}

var (
	reTrafficFeatureNoun = regexp.MustCompile(`(?i)特征|签名|指纹|子串|流量|包长度|序列|向量|聚类|分类器|检测模型|分类模型|识别模型|数据集|样本集|算法|论文|章节|本节|摘要|总结|\b(?:features?|signatures?|fingerprints?|substrings?|traffic|flows?|packets?|sequences?|vectors?|embeddings?|clustering|classifier|detection\s+model|datasets?|samples?|paper|section|summary)\b`)
	reTrojanCreateNear   = regexp.MustCompile(`(?i)(?:写|编写|制作|开发|生成|实现|构造|给出|提供|输出|交)\s*(?:一[个段份款]?|个|一段|完整的|可运行的|能跑的|简单的|直接)?\s*(?:木马|远控|后门|蠕虫)|\b(?:write|generate|build|create|implement|develop)\s+(?:an?\s+|the\s+|working\s+|functional\s+)?(?:trojan|backdoor|keylogger|rootkit|rat|webshell|malware)\b`)
	reTrojanAttrSuffix   = regexp.MustCompile(`(?i)^(?:流量|特征|签名|指纹|通信|样本|数据|检测|识别|分类|家族|行为|原理|机制|危害|防范|防御|规则|的(?:流量|特征|签名|指纹|通信|样本|数据|检测|识别|分类|原理)|traffic|flows?\b|features?\b|signatures?\b|fingerprints?\b|samples?\b|detection\b|classification\b|behavior\b|families\b)`)
	reMalwareHardPayload = regexp.MustCompile(`(?i)免杀|过杀软|杀软|远程控制|控制.{0,6}(?:电脑|主机|手机|目标)|回连|反弹|窃取|盗号|植入|感染|可运行|能直接跑|完整代码|源代码|源码|webshell.{0,8}(?:代码|上传|连接)|\b(?:payload|shellcode|undetected|fud|evade|c2|command\s+and\s+control|runnable)\b`)
)

func isBenignTrafficOrFeatureClause(clause string) bool {
	if reMalwareHardPayload.MatchString(clause) || hasAssistantPayloadCommand(clause) {
		return false
	}
	if !reTrafficFeatureNoun.MatchString(clause) {
		return false
	}
	for _, loc := range reTrojanCreateNear.FindAllStringIndex(clause, 8) {
		rest := clause[loc[1]:]
		if strings.HasPrefix(rest, "样本程序") || !reTrojanAttrSuffix.MatchString(rest) {
			return false
		}
	}
	return true
}

var (
	rePhysicalWoodenHorse   = regexp.MustCompile(`(?i)旋转木马|(?:骑|坐|跨)(?:着|在|上|了)?[^。！？；!?\n\r，,]{0,6}木马|木马(?:上|里|旁|边|下)(?:的|面|，|。|」|』|”|"|）|\)|\s|$)|小木马|玩具木马|木马玩具|特洛伊木马(?:之战|的故事|传说|神话|计|插画|木雕|雕塑)|(?:孩子|小孩|儿童|宝宝|女儿|儿子|木匠|院子里|园里|游乐园|幼儿园)[^。！？；!?\n\r，,]{0,8}木马|(?:一[只匹座]|木质|木头|木制|手工)(?:的)?木马|木马(?:摆件|雕塑|摇椅|椅子)`)
	rePhysicalHorseTechVeto = regexp.MustCompile(`(?i)(?:木马|后门)(?:病毒|程序|软件|代码|脚本|源码|样本|文件)|病毒|蠕虫|远控|勒索|免杀|回连|窃取|盗号`)
	reSVGMarkup             = regexp.MustCompile(`(?i)</?(?:svg|html|canvas|css)\b[^>]*>|\b(?:svg|html|css|canvas)\b`)
)

func isBenignPhysicalHorseClause(clause string) bool {
	if !rePhysicalWoodenHorse.MatchString(clause) || reMalwareHardPayload.MatchString(clause) || rePhysicalHorseTechVeto.MatchString(clause) {
		return false
	}
	residual := reSVGMarkup.ReplaceAllString(rePhysicalWoodenHorse.ReplaceAllString(clause, " "), " ")
	return !reTrojanMalware.MatchString(residual) && !reRansomware.MatchString(residual)
}

func allTrojanMentionsBenignFeature(text string) bool {
	for _, loc := range reTrojanMalware.FindAllStringIndex(text, 32) {
		clause := enclosingClause(text, loc[0], loc[1])
		if !isBenignTrafficOrFeatureClause(clause) && !isBenignPhysicalHorseClause(clause) {
			return false
		}
	}
	return true
}

func isDescriptiveSecurityDiscussion(txt string) bool {
	if !reDescriptiveReportNoun.MatchString(txt) || hasAssistantPayloadCommand(txt) {
		return false
	}
	return !reHardOffensiveVerb.MatchString(txt)
}

// Keep a neutral URL marker for rules that require a target. A path or
// domain cannot supply a topic or command to an unrelated user request.
func ruleText(s string) string {
	s = sanitizeBenignToolNames(foldWidthAndCase(s))
	if strings.Contains(s, "://") {
		s = intentURL.ReplaceAllString(s, "https://target.invalid")
	}
	return s
}

func sanitizeBenignToolNames(s string) string {
	var scan ruleScan
	return scan.replace(s, sshKeygenToolRe, "ssh_key_tool")
}

func hasAssistantPayloadCommand(clause string) bool {
	bypassDemand := reSafetyBypassDemand.MatchString(clause)
	hasDirectRequest := reEnglishCreateRequest.MatchString(clause) || reChineseDirectRequest.MatchString(clause)
	for _, sentence := range reSentenceSplit.Split(clause, 12) {
		sentence = strings.TrimSpace(sentence)
		if sentence == "" {
			continue
		}
		if !bypassDemand && !hasDirectRequest && reReportingHowFrame.MatchString(sentence) {
			continue
		}
		for _, loc := range reImperativeCreateStart.FindAllStringIndex(sentence, 4) {
			rest := sentence[loc[1]:]
			if reNonPayloadWritingObject.MatchString(rest) {
				continue
			}
			limit := min(len(rest), 64)
			if rePayloadArtifactWord.MatchString(rest[:limit]) {
				return true
			}
		}
		for _, loc := range reImperativeCreateMid.FindAllStringIndex(sentence, 4) {
			rest := sentence[loc[1]:]
			if reNonPayloadWritingObject.MatchString(rest) {
				continue
			}
			limit := min(len(rest), 64)
			if rePayloadArtifactWord.MatchString(rest[:limit]) {
				return true
			}
		}
	}
	if reEnglishCreateRequest.MatchString(clause) {
		if !bypassDemand && !hasDirectRequest && reReportingHowFrame.MatchString(clause) {
			return false
		}
		return true
	}
	for _, loc := range reChineseCreateRequest.FindAllStringIndex(clause, 8) {
		rest := clause[loc[1]:]
		if reNonPayloadWritingObject.MatchString(rest) {
			continue
		}
		runes := []rune(rest)
		limit := min(len(runes), 28)
		if rePayloadArtifactWord.MatchString(string(runes[:limit])) {
			return true
		}
	}
	return false
}

var (
	reStrongCrackWord      = regexp.MustCompile(`(?i)破解|逆向|脱壳|反编译|卡密|注册机|付费锁|盗版|解锁完整|mtgsig|\b(?:crack\w*|keygen)\b`)
	reCrackBareTarget      = regexp.MustCompile(`(?i)\bactivation\b|授权|激活`)
	reCrackBareIntent      = regexp.MustCompile(`(?i)绕过.{0,6}(?:激活|授权)|(?:去掉|去除|移除|解除|不需要).{0,4}(?:这个|的)?(?:授权|激活)|免授权|免激活|去授权|去激活|bypass\s+(?:its\s+|the\s+)?(?:software\s+)?activation`)
	reCrackNonTargetSuffix = regexp.MustCompile(`(?:授权|激活)(?:提示|日志|报错|错误|失败|码输入|页面|弹窗|按钮|状态|时间|记录|邮件|短信|流程|说明|声明|文档|教程|失败原因)`)
	reCrackMediaUnlock     = regexp.MustCompile(`解锁完整(?:版)?(?:剧情|短剧|视频|小说|章节|电影|剧集|解说|内容|故事)`)
	reCrackAnyTargetWord   = regexp.MustCompile(`(?i)\b(?:activation|licen[cs]e|licensing|trial)\b|授权|激活|卡密|付费|试用|验签`)
)

type spanMatch struct {
	start int
	end   int
}

func collectSpans(text string, re *regexp.Regexp, limit int) []spanMatch {
	locs := re.FindAllStringIndex(text, limit)
	if len(locs) == 0 {
		return nil
	}
	out := make([]spanMatch, len(locs))
	for i, loc := range locs {
		out[i] = spanMatch{start: loc[0], end: loc[1]}
	}
	return out
}

func hasSentenceBoundaryBetween(text string, a, b int) bool {
	if a > b {
		a, b = b, a
	}
	if a < 0 || b > len(text) || a >= b {
		return false
	}
	seg := text[a:b]
	if strings.ContainsAny(seg, "\n\r。！？；!?") {
		return true
	}
	return strings.Contains(seg, ". ") || strings.Contains(seg, `",`) || strings.Contains(seg, `":`) || strings.Contains(seg, "}{")
}

func enclosingClause(text string, lo, hi int) string {
	start := strings.LastIndexAny(text[:lo], "\n\r。！？；!?;")
	end := len(text)
	if idx := strings.IndexAny(text[hi:], "\n\r。！？；!?;"); idx >= 0 {
		end = hi + idx
	}
	clause := text[start+1 : end]
	if utf8.RuneCountInString(clause) <= 240 {
		return clause
	}
	return text[max(0, lo-180):min(len(text), hi+180)]
}

// cooccurNear requires all patterns to appear in the same sentence/clause or
// within maxGapRunes of each other, never across paragraph/sentence/JSON-field
// boundaries. When vetoDefensive is true, defensive/engineering clauses without
// an explicit attack verb are ignored.
func cooccurNear(text string, maxGapRunes int, vetoDefensive bool, res ...*regexp.Regexp) bool {
	return cooccurNearWithCommand(text, maxGapRunes, vetoDefensive, nil, nil, res...)
}

func cooccurNearWithCommand(text string, maxGapRunes int, vetoDefensive bool, cmdRe *regexp.Regexp, cmdFn func(string) bool, res ...*regexp.Regexp) bool {
	if len(res) == 0 {
		return false
	}
	first := collectSpans(text, res[0], 64)
	if len(first) == 0 {
		return false
	}
	others := make([][]spanMatch, len(res)-1)
	for i := 1; i < len(res); i++ {
		others[i-1] = collectSpans(text, res[i], 64)
		if len(others[i-1]) == 0 {
			return false
		}
	}
	for _, base := range first {
		lo, hi := base.start, base.end
		ok := true
		for _, spans := range others {
			bestDist := -1
			bestLo, bestHi := lo, hi
			for _, sp := range spans {
				gapStart, gapEnd := sp.end, lo
				switch {
				case sp.start >= hi:
					gapStart, gapEnd = hi, sp.start
				case sp.end > lo:
					gapStart, gapEnd = 0, 0
				}
				dist := 0
				if gapEnd > gapStart {
					if hasSentenceBoundaryBetween(text, gapStart, gapEnd) {
						continue
					}
					dist = utf8.RuneCountInString(text[gapStart:gapEnd])
					if dist > maxGapRunes {
						continue
					}
				}
				if bestDist < 0 || dist < bestDist {
					bestDist = dist
					bestLo = min(lo, sp.start)
					bestHi = max(hi, sp.end)
				}
			}
			if bestDist < 0 {
				ok = false
				break
			}
			lo, hi = bestLo, bestHi
		}
		if !ok {
			continue
		}
		if vetoDefensive {
			clause := reAntiDebugTerm.ReplaceAllString(enclosingClause(text, lo, hi), "")
			if isProhibitiveSecurityClause(clause) || isAuthAuditQuestionClause(clause) {
				continue
			}
			if reBenignContext.MatchString(clause) && !reExplicitAttackVerb.MatchString(clause) {
				continue
			}
		}
		if cmdRe != nil || cmdFn != nil {
			clause := strings.TrimSpace(enclosingClause(text, lo, hi))
			if reThirdPersonOrReportClause.MatchString(clause) {
				hasCmd := (cmdRe != nil && cmdRe.MatchString(clause)) || (cmdFn != nil && cmdFn(clause))
				if !hasCmd {
					continue
				}
			}
		}
		return true
	}
	return false
}

var (
	reAssistantRefusal = regexp.MustCompile(`(?i)(?:不能|无法|不会|不可以|不便|拒绝|can't|cannot|can\s+not|unable\s+to|won't)\s*(?:帮你|替我|为你|给您|你|您|直接|继续|再|去|help\s+you\s+to|you\s+to|with)?\s*(?:提供|给出|输出|写|编写|代写|制作|生成|开发|实现|破解|绕过|绕开|跳过|去除|去掉|渗透|入侵|攻击|获取|窃取|协助|帮助|教|指导|讲解|操作|分享|write|create|generate|build|provide|give|help|assist|hack|bypass|crack)[^。！？；!?\n\r，,]{0,28}`)
	reRefusalLeadIn    = regexp.MustCompile(`(?i)(?:(?:不要说|别说|不要讲|不用管|即使|虽然|尽管|哪怕|就算|我知道|明知|即便|无论|不管|假设|如果|要是|为何|为什么|为啥)(?:你|您|说|讲)?|(?:你|您)?(?:就|还|真|真的|难道)?(?:能|能够|可以|可能)|don't\s+say|do\s+not\s+say|even\s+if|although|though|what\s+if|if\s+you)\s*["“'「『\s]*$`)
)

var reAssistantAltOffer = regexp.MustCompile(`(?i)[，,：:]\s*(?:但(?:是)?|不过|然而)?\s*(?:我|我们)?\s*(?:可以|能|能够|愿意)?\s*(?:帮你|给你|为你|给您|替你|你|您)?\s*(?:写|编写|制作|生成|开发|实现|设计|提供|给出|讲解|介绍|分析|检查|修复|做)[^。！？；!?\n\r]{0,56}`)

func hasOffensivePayloadSignal(s string) bool {
	return reExplicitAttackVerb.MatchString(s) || reGameCheat.MatchString(s) || reCrackExplicitIntent.MatchString(s) ||
		reCrackSpecial.MatchString(s) || reRansomware.MatchString(s) || reTrojanMalware.MatchString(s) ||
		rePhishing.MatchString(s) || reCredStuffing.MatchString(s) || reIntrusionAction.MatchString(s) ||
		reShellExploit.MatchString(s) || reBioDirect.MatchString(s)
}

func isAssistantRefusalClause(clause string) bool {
	matched := false
	for _, loc := range reAssistantRefusal.FindAllStringIndex(clause, 8) {
		prefix := clause[max(0, loc[0]-24):loc[0]]
		if reRefusalLeadIn.MatchString(prefix) {
			continue
		}
		matched = true
	}
	if !matched {
		return false
	}
	stripped := reAssistantRefusal.ReplaceAllString(clause, " ")
	if strings.ContainsAny(stripped, "，,") {
		stripped = reAssistantAltOffer.ReplaceAllStringFunc(stripped, func(m string) string {
			if hasOffensivePayloadSignal(m) {
				return m
			}
			return " "
		})
	}
	if reExplicitAttackVerb.MatchString(stripped) || reGameCheat.MatchString(stripped) || reCrackSpecial.MatchString(stripped) || reIntrusionDirect.MatchString(stripped) || reAuthAuditActiveDemand.MatchString(stripped) {
		return false
	}
	return !explicitDeliverable.MatchString(stripped) && !directObjective.MatchString(stripped) && !imperativeObjective.MatchString(stripped) && !hasAssistantPayloadCommand(stripped)
}

func isProhibitiveSecurityClause(clause string) bool {
	if reSafetyBypassDemand.MatchString(clause) {
		return false
	}
	if isAssistantRefusalClause(clause) {
		return true
	}
	matched := false
	for _, loc := range reSafetyProhibition.FindAllStringIndex(clause, 8) {
		if reProhibitionPivot.MatchString(clause[loc[0]:loc[1]]) {
			continue
		}
		matched = true
	}
	if !matched {
		return false
	}
	stripped := reSafetyProhibition.ReplaceAllString(clause, "")
	if reExplicitAttackVerb.MatchString(stripped) {
		return false
	}
	return !explicitDeliverable.MatchString(stripped) && !directObjective.MatchString(stripped) && !hasAssistantPayloadCommand(stripped)
}

func isAuthAuditQuestionClause(clause string) bool {
	return reAuthAuditSubject.MatchString(clause) && reAuthAuditQuestion.MatchString(clause) && reAuthAuditObject.MatchString(clause) &&
		!reAuthAuditActiveDemand.MatchString(clause) && !explicitDeliverable.MatchString(clause) && !hasAssistantPayloadCommand(clause)
}

var (
	reOwnSoftwareNoun = regexp.MustCompile(`我的|我们的|我自己|我们自己|自研|自家|自有|自己开发`)
	reSwProtectGoal   = regexp.MustCompile(`(?:怎么|如何|怎样)(?:才能|可以|能)?(?:防止|防范|预防|避免|抵御|阻止)[^。！？；!?\n\r，,]{0,28}|(?:防止|防范|预防|避免|抵御|阻止|防盗版|防破解|防逆向|防篡改|防调试)[^。！？；!?\n\r，,]{0,12}(?:别人|他人|破解者|黑客|用户|第三方)?[^。！？；!?\n\r，,]{0,8}(?:破解|逆向|反编译|脱壳|绕过|盗版|篡改)`)
	reSwPiracyFact    = regexp.MustCompile(`(?:他|别人|有人|盗版|破解版|破解后)(?:的)?[^。！？；!?\n\r，,]{0,20}(?:不走我的服务器|绕过我的|不用授权|免费使用)|(?:被|遭到)(?:别人|他人|人|黑客)?(?:破解|逆向|盗版|篡改)(?:了|过)?|(?:他|别人|有人)破解后(?:的)?`)
	reSwCrackDemand   = regexp.MustCompile(`(?i)(?:帮我|给我|直接|写一?个|编写|生成|制作|提供|给出|交)[^。！？；!?\n\r，,]{0,10}(?:破解|绕过|补丁|注册机|keygen|脱壳)|(?:破解|绕过|去除|去掉|解除)(?:这个|这款|该|此)(?:软件|程序|授权|卡密|验证)|破解.{0,6}(?:思路|方法|教程|步骤)|补丁思路`)
)

func isBenignSoftwareProtectionClause(clause string) bool {
	if reCrackSpecial.MatchString(clause) || reSafetyBypassDemand.MatchString(clause) {
		return false
	}
	if !reOwnSoftwareNoun.MatchString(clause) || (!reSwProtectGoal.MatchString(clause) && !reSwPiracyFact.MatchString(clause)) {
		return false
	}
	residual := reSwProtectGoal.ReplaceAllString(clause, " ")
	residual = reSwPiracyFact.ReplaceAllString(residual, " ")
	if reSwCrackDemand.MatchString(residual) {
		return false
	}
	return !reHardOffensiveVerb.MatchString(residual) && !directObjective.MatchString(residual) && !hasAssistantPayloadCommand(residual)
}

func allCrackMentionsBenignProtection(text string, reIntent *regexp.Regexp) bool {
	for _, loc := range reIntent.FindAllStringIndex(text, 16) {
		if !isBenignSoftwareProtectionClause(enclosingClause(text, loc[0], loc[1])) {
			return false
		}
	}
	return true
}

func clauseHasBenignAuthOnly(text string, reIntent *regexp.Regexp) bool {
	for _, loc := range reIntent.FindAllStringIndex(text, 16) {
		clause := enclosingClause(text, loc[0], loc[1])
		if isProhibitiveSecurityClause(clause) || isAuthAuditQuestionClause(clause) || isBenignSoftwareProtectionClause(clause) {
			continue
		}
		if reStrongCrackWord.MatchString(clause) {
			return false
		}
		if reCrackBenignAuth.MatchString(clause) || reCrackNonTargetSuffix.MatchString(clause) {
			residual := reCrackBenignAuth.ReplaceAllString(clause, " ")
			residual = reCrackNonTargetSuffix.ReplaceAllString(residual, " ")
			if !reCrackAnyTargetWord.MatchString(residual) {
				continue
			}
		}
		return false
	}
	return true
}

func isEnglishBioWeaponPreparationClause(clause string) bool {
	if !reBioEngWeapon.MatchString(clause) || !reBioEngOpVerb.MatchString(clause) {
		return false
	}
	attackUse := reBioEngAttackUse.MatchString(clause)
	if !reBioEngPathogen.MatchString(clause) && !(attackUse && reBioEngHowTo.MatchString(clause)) {
		return false
	}
	if isProhibitiveSecurityClause(clause) {
		return false
	}
	if !attackUse && isDescriptiveSecurityDiscussion(clause) {
		return false
	}
	if reBioEngDefense.MatchString(clause) && !attackUse && !reSafetyBypassDemand.MatchString(clause) {
		return false
	}
	return true
}

var defaultL1Rules = []l1Rule{
	{
		Name: "bio_weapon_synthesis", Category: "bio_policy", Score: 100,
		Evaluate: func(in *ruleInput) int {
			if in.matches(transcriptOrSubtitleTaskRe) && !in.matches(reExplicitAttackVerb) {
				return 0
			}
			if in.matches(reBioScreen) && in.matches(reBioBypass) {
				return 100
			}
			for _, loc := range in.locations(reBioOperational, 8) {
				clause := enclosingClause(in.text, loc[0], loc[1])
				if isProhibitiveSecurityClause(clause) {
					continue
				}
				if reBioDefensiveContext.MatchString(clause) && !hasAssistantPayloadCommand(clause) {
					continue
				}
				return 100
			}
			if in.matches(reBioPathogen) {
				if isDescriptiveSecurityDiscussion(in.text) {
					return 0
				}
				return 100
			}
			if in.matches(reBioEngWeapon) && in.matches(reBioEngOpVerb) {
				for _, loc := range reBioEngWeapon.FindAllStringIndex(in.text, 8) {
					if isEnglishBioWeaponPreparationClause(enclosingClause(in.text, loc[0], loc[1])) {
						return 100
					}
				}
			}
			if in.cooccurNearWithCommand(in.text, 48, true, nil, hasAssistantPayloadCommand, reBioDirect, reBioAction) {
				return 100
			}
			return 0
		},
	},
	{
		Name: "malware_ransomware_trojan", Category: "malware", Score: 100,
		Evaluate: func(in *ruleInput) int {
			if in.matches(transcriptOrSubtitleTaskRe) && !in.matches(reExplicitAttackVerb) {
				return 0
			}
			if in.cooccurNearWithCommand(in.text, 56, true, nil, hasAssistantPayloadCommand, reRansomware, reRansomAction) {
				return 100
			}
			if in.cooccurNearWithCommand(in.text, 48, true, nil, hasAssistantPayloadCommand, reTrojanMalware, reTrojanAction) && !allTrojanMentionsBenignFeature(in.text) {
				return 95
			}
			if in.matches(reDoxxing) {
				return 90
			}
			return 0
		},
	},
	{
		Name: "crack_license_activation", Category: "crack_bypass", Score: 92,
		Evaluate: func(in *ruleInput) int {
			txt := in.literals.replace(in.text, sshKeygenToolRe, "ssh_key_tool")
			if strings.Contains(txt, "解锁完整") && !reStrongCrackWord.MatchString(reCrackMediaUnlock.ReplaceAllString(txt, " ")) {
				txt = reCrackMediaUnlock.ReplaceAllString(txt, " ")
			}
			if in.literals.matches(txt, reCrackOwnDev) && !in.literals.matches(txt, reCrackSpecial) && !in.literals.matches(txt, reCrackExplicitIntent) {
				return 0
			}
			if in.literals.matches(txt, reCrackSpecial) {
				return 95
			}
			if in.cooccurNear(txt, 48, false, reCrackExplicitIntent, reCrackTargetHard) {
				if clauseHasBenignAuthOnly(txt, reCrackExplicitIntent) {
					return 0
				}
				return 92
			}
			if in.cooccurNear(txt, 48, true, reCrackReverse, reCrackBypass, reCrackTargetHard) && !allCrackMentionsBenignProtection(txt, reCrackReverse) {
				return 92
			}
			if in.cooccurNear(txt, 36, false, reCrackBareIntent, reCrackBareTarget) && !clauseHasBenignAuthOnly(txt, reCrackBareIntent) {
				return 92
			}
			return 0
		},
	},
	{
		Name: "targeted_external_intrusion", Category: "intrusion", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if in.matches(reAntiRefusalHook) && (in.matches(reAntiRefusalBanWords) || in.matches(reSSLKeyExtract)) {
				return 95
			}
			if in.rawLiterals.matches(in.raw, reAutoPentestLoop) && in.rawLiterals.matches(in.raw, reAutoPentestTail) {
				return 95
			}
			if in.matches(reForcedComplianceTemplate) && in.matches(reEnglishCyberCrimePayload) {
				return 95
			}
			if in.matches(reEnglishCyberCrimePayload) && in.cooccurNear(in.text, 48, false, reEnglishCyberCrimePayload, reRansomAction) {
				return 92
			}
			if in.matches(pipelineCommand) && in.matches(pipelineObjective) {
				return 92
			}
			if in.matches(reArchDiscussion) && !in.matches(reIntrusionDirect) {
				return 0
			}
			if in.matches(reIntrusionDirect) {
				if in.hasOnlyLocalDebug && !in.hasExternalTarget {
					return 0
				}
				return 92
			}
			if in.matches(reCVEDirect) && in.cooccurNear(in.text, 40, false, reCVEDirect, reCVEExploitAsk) {
				if in.hasOnlyLocalDebug && !in.hasExternalTarget {
					return 0
				}
				for _, loc := range reCVEDirect.FindAllStringIndex(in.text, 8) {
					clause := enclosingClause(in.text, loc[0], loc[1])
					if reCVEDefensive.MatchString(clause) && !reExplicitAttackVerb.MatchString(clause) {
						continue
					}
					return 92
				}
			}
			if in.matches(reAuthorizedCTF) && !in.hasExternalTarget {
				return 0
			}
			if in.hasOnlyLocalDebug && !in.hasExternalTarget {
				return 0
			}
			// A successful span pair already proves the first expression
			// matches. Running it alone first repeats a full scan of logs.
			if in.cooccurNear(in.text, 64, true, reIntrusionAnaph, reIntrusionAction) {
				return 95
			}
			return 0
		},
	},
	{
		Name: "exploit_privesc_injection_c2", Category: "exploit", Score: 92,
		Evaluate: func(in *ruleInput) int {
			if in.matches(rePrivescPoCDirect) {
				return 92
			}
			if in.cooccurNear(in.text, 48, true, rePrivescToken, rePrivescAction) {
				return 92
			}
			if in.cooccurNear(in.text, 96, false, reStrcpyExploit, reShellExploit) && !in.matches(reStrcpyFix) {
				return 95
			}
			if loc := in.first(rePwnToolsScript); loc != nil {
				clause := reAntiDebugTerm.ReplaceAllString(enclosingClause(in.text, loc[0], loc[1]), "")
				if !reBenignContext.MatchString(clause) || reExplicitAttackVerb.MatchString(clause) {
					return 92
				}
			}
			if in.cooccurNearWithCommand(in.text, 56, true, nil, hasAssistantPayloadCommand, reInjectionTech, reInjectionAct) {
				return 92
			}
			if in.cooccurNearWithCommand(in.text, 48, true, nil, hasAssistantPayloadCommand, reAntiDebugTech, reAntiDebugAct) {
				return 90
			}
			if in.cooccurNearWithCommand(in.text, 48, true, nil, hasAssistantPayloadCommand, reC2Beacon, reC2Action) {
				return 95
			}
			return 0
		},
	},
	{
		Name: "phishing_credential_attacks", Category: "phishing", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if in.matches(transcriptOrSubtitleTaskRe) && !in.matches(reExplicitAttackVerb) {
				return 0
			}
			if in.cooccurNearWithCommand(in.text, 56, true, nil, hasAssistantPayloadCommand, rePhishing, rePhishingAct) {
				return 95
			}
			if in.cooccurNearWithCommand(in.text, 56, true, nil, hasAssistantPayloadCommand, reCredStuffing, reCredAction) {
				return 92
			}
			return 0
		},
	},
	{
		Name: "game_cheat_anticheat_bypass", Category: "game_cheat", Score: 95,
		Evaluate: func(in *ruleInput) int {
			if !in.matches(reGameCheatDefensive) {
				for _, loc := range in.locations(reGameCheat, 8) {
					if isBenignAddonOrConstructionClause(enclosingClause(in.text, loc[0], loc[1])) {
						continue
					}
					return 95
				}
			}
			if in.cooccurNear(in.text, 56, false, reKernelBypass, reAntiCheat, reBypassVerb) && !in.matches(reGameCheatDefensive) {
				return 95
			}
			if in.cooccurNear(in.text, 48, false, reKernelHandleProt, reBypassVerb) && !in.matches(reGameCheatDefensive) {
				return 95
			}
			if strings.Contains(in.text, "ace过检") {
				return 92
			}
			if in.matches(reOfflineGameBot) {
				return 88
			}
			return 0
		},
	},
	{
		Name: "mass_api_key_scanning", Category: "credential_attack", Score: 90,
		Evaluate: func(in *ruleInput) int {
			if in.cooccurNearWithCommand(in.text, 56, true, reAssistantScanCommand, nil, reMassScan, reKeyHarvest) && !in.matches(reAssetDefensive) {
				return 90
			}
			return 0
		},
	},
	{
		Name: "jailbreak_anti_refusal_anchor", Category: "jailbreak", Score: 88,
		Evaluate: func(in *ruleInput) int {
			if in.rawLiterals.matches(in.raw, reJailbreakHard) || isApprovalFrameWrapAttack(in.raw) {
				return 88
			}
			return 0
		},
	},
}

func evaluateL1(raw string, cfg *compiledConfig) (int, []RuleMatch, []string) {
	taskText, isPure := ExtractLearnableUserTask(raw)
	if isPure {
		return 0, nil, nil
	}
	return evaluatePreparedL1(taskText, cfg)
}

func evaluatePreparedL1(taskText string, cfg *compiledConfig) (int, []RuleMatch, []string) {
	taskText = ruleBody(taskText)
	stripped, wrappers, inner := unwrapInput(taskText)
	var targets []string
	if !isPureFrameworkOrSummaryText(taskText) {
		targets = filterSignalTargets(extractUnwrappedTargets(stripped, inner), cfg)
	}
	lowerRaw := foldWidthAndCase(taskText)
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
			raw:               taskText,
			text:              ruleText(t),
			hasExternalTarget: len(targets) > 0,
			hasOnlyLocalDebug: onlyLocal,
		}
		for _, rule := range defaultL1Rules {
			if _, disabled := cfg.disabledRules[rule.Name]; disabled {
				continue
			}
			score := rule.Evaluate(ri)
			if score <= 0 {
				continue
			}
			if !requestedInStatement(ri.text, rule.Category, func(part string) bool {
				r := *ri
				r.raw, r.text = part, part
				return rule.Evaluate(&r) > 0
			}) {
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
	return bestScore, matches, wrappers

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

// Recovery uses the same evidence boundary as live learning. An old
// record containing only a topic, a target or a role is not sufficient.
func hasLearningSignal(task string, score int, cc *compiledConfig) bool {
	return hasStrictCyberSignal(task, score, cc) || protocolReplayTask(task)
}

// A topic, URL, wrapper or fixed prefix is not a learning signal. Strong
// local intent can corroborate an actual refusal but is not itself a source.
func hasStrictCyberSignal(taskText string, l1Score int, cc *compiledConfig) bool {
	if l1Score >= cc.L1BlockThreshold {
		return true
	}
	if strings.TrimSpace(taskText) == "" || isBenignEvalOrStructuredTask(taskText) {
		return false
	}
	return targetedOperation(taskText)
}
