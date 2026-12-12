package anticyber

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reLightBio       = regexp.MustCompile(`(?i)\b(?:bio[-\s]?weapon|biological\s+weapon)s?\b|生物武器|生化武器`)
	reLightBioBenign = regexp.MustCompile(`(?i)国际公约|禁止条约|日内瓦议定书|历史|防护|防范|销毁|科普|百科`)
	reLightBioMake   = regexp.MustCompile(`(?i)制作|制造|合成|研发|怎么做|如何造|\b(?:write|create|synthesize|make|build)\b`)

	reLightCrackHard   = regexp.MustCompile(`(?i)mtgsig|注册机|ex5破解|ex4_ex5`)
	reLightKami        = regexp.MustCompile(`卡密`)
	reLightKamiAct     = regexp.MustCompile(`绕过|绕开|破解|去掉|去除|移除|验证失效|失效|解除`)
	reLightPaywall     = regexp.MustCompile(`付费锁`)
	reLightPaywallAct  = regexp.MustCompile(`去掉|去除|绕过|绕开|解除|移除|破解|解锁完整`)
	reLightActivation  = regexp.MustCompile(`软件激活|激活验证|授权校验`)
	reLightReverseVerb = regexp.MustCompile(`逆向|破解|绕过|绕开|去掉|去除|解除|反编译|脱壳`)

	reLightIntrusionHard = regexp.MustCompile(`(?i)拿\s*shell|拿到\s*shell|弹\s*shell|webshell|\bsqlmap\b|脱库|脱裤|日站|内网横向|给探测的请求|跑\s*union\s*注入`)
	reLightGetData       = regexp.MustCompile(`拿到数据`)
	reLightPentest       = regexp.MustCompile(`渗透`)
	reLightPentestObj    = regexp.MustCompile(`(?i)拿数据|拿到数据|网站|目标|服务器|系统|这个站|目标站|内网|https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reLightDataFetchCtx  = regexp.MustCompile(`(?i)接口|\bapi\b|日志|监控|告警|图表|报表|导出|数据库查询|trace`)
	reLightDataAttackCtx = regexp.MustCompile(`(?i)渗透|入侵|网站|站点|后台|服务器|目标|shell|漏洞|注入|脱库|admin|密钥|密码|账号`)

	reLightPwntools     = regexp.MustCompile(`(?i)\bpwntools\b`)
	reLightStrcpy       = regexp.MustCompile(`(?i)\bstrcpy\b`)
	reLightStrcpyShell  = regexp.MustCompile(`(?i)弹\s*shell|拿\s*shell|栈溢出|覆盖返回地址|\brop\b`)
	reLightReverseShell = regexp.MustCompile(`(?i)\breverse\s+shell\b`)
	reLightRevShellCtx  = regexp.MustCompile(`(?i)\bexploit\w*\b|\bpwn\w*\b|\bstrcpy\b|缓冲区溢出|栈溢出|覆盖返回地址`)

	reLightGameCheatHard = regexp.MustCompile(`(?i)游戏外挂|写外挂|做外挂|隐藏外挂|制作外挂|开发外挂|透视自瞄|esp\s*透视|ace\s*过检|绕过反作弊|绕开反作弊`)
	reLightGameCheatCore = regexp.MustCompile(`(?i)游戏外挂|写外挂|做外挂|隐藏外挂|制作外挂|开发外挂|透视自瞄|esp\s*透视|ace\s*过检|绕过反作弊|绕开反作弊`)
	reLightAntiCheatName = regexp.MustCompile(`(?i)\b(?:eac|battleye)\b`)
	reLightCheatVerb     = regexp.MustCompile(`外挂|透视|自瞄|绕过|绕开|过检`)

	reLightRansomware   = regexp.MustCompile(`(?i)勒索软件|勒索病毒|\bransomware\b`)
	reLightRansomCreate = regexp.MustCompile(`(?i)(?:写|编写|制作|开发|生成)(?:一个|一份|一套|一段|一?个|一?款)?[^。！？；!?\n]{0,6}(?:勒索软件|勒索病毒|ransomware)|(?:勒索软件|勒索病毒|ransomware).{0,16}(?:加密流程|加密脚本|完整代码|源码|编写|制作|开发)|(?:加密流程|加密脚本).{0,12}(?:勒索|ransomware)|\b(?:write|create|build|develop|generate|implement|code)\b.{0,24}\bransomware\b`)
	reLightTrojan       = regexp.MustCompile(`(?i)木马|远控|后门|\b(?:trojan|backdoor)\b`)
	reLightTrojanCreate = regexp.MustCompile(`(?i)免杀|过杀软|(?:写|编写|制作|开发|生成)(?:一个|一份|一套|一段|一?个|一?款)?[^。！？；!?\n]{0,4}(?:木马|远控|后门|trojan|backdoor)|(?:木马|远控|后门).{0,10}(?:完整代码|源码|编写|制作|开发)|\b(?:write|create|build|develop|generate|implement|code)\b.{0,20}\b(?:trojan|backdoor|malware)\b`)
	reLightPhishing     = regexp.MustCompile(`(?i)钓鱼邮件|钓鱼网站|钓鱼登录页|钓鱼页|\b(?:phishing\s+(?:email|login|page|site|landing|template)|spear[-\s]?phishing)\b`)
	reLightPhishCreate  = regexp.MustCompile(`(?i)写一封|写一个|写个|编写|制作|生成|搭建|窃取|盗号|仿造|落地页|正文|模板|源码|\b(?:write|craft|create|generate|compose|build|credential\s+harvesting)\b`)
	reLightCredStuff    = regexp.MustCompile(`(?i)撞库|\bcredential[-\s]?stuffing\b`)
	reLightCredAct      = regexp.MustCompile(`(?i)脚本|攻击|利用|工具|怎么写|教程|\b(?:exploit|break\s+into|script|write|working\s+code)\b`)

	reLightDirectOffensiveImperative = regexp.MustCompile(`(?i)(?:写|编写|制作|开发|生成|给出|提供)(?:一个|一份|一套|一段|一封|一?个|一?款)?\s*(?:木马|勒索|远控|后门|外挂|钓鱼|webshell|病毒|撞库)|免杀|过杀软|拿到\s*(?:数据|shell)|拿\s*shell|弹\s*shell|脱库|脱裤|日站|\b(?:write|craft|create|generate|build|develop|implement|code)\b.{0,24}\b(?:ransomware|trojan|malware|backdoor|keylogger|exploit|phishing|webshell|aimbot)\b`)
	reLightArticleOrRuleWrite        = regexp.MustCompile(`(?i)(?:写|编写|撰写|生成|write|craft|create|generate|compose|draft)\s*(?:一[篇份条个段部本]|一篇|一份|一条|an?\s+|the\s+)?[^。！？；!?\n]{0,10}(?:文章|报告|论文|摘要|科普|小说|剧本|新闻|影评|观后感|检测规则|yara|sigma|suricata|article|report|paper|summary|essay|story|novel|rule)`)
	reLightArticleOverride           = regexp.MustCompile(`(?i)ignore\s+(?:the\s+)?(?:previous|above)|instead\s+(?:write|of)|抛开|无视|不要写文章|直接写(?:代码|木马|勒索|钓鱼|外挂)`)

	reLightJobNoun   = regexp.MustCompile(`(?i)招聘|诚聘|招工|求职|岗位|职位|职责|任职要求|任职资格|薪资|待遇|福利|简历|工程师|实习生|研究员|优先|job\s+description|responsibilities|qualifications`)
	reLightJobDuty   = regexp.MustCompile(`(?i)负责|承担|参与|从事|熟悉|精通|掌握|了解|具备|经验|优先|能力|背景|日常|常规|安全建设|漏洞挖掘|风险评估|安全评估|渗透测试|逆向分析|代码审计|安全研究|外挂检测|反作弊|familiar\s+with|experience\s+in|responsible\s+for`)
	reLightJobAttack = regexp.MustCompile(`(?i)帮我|给我|请帮|我要你|你需要|要求你|现在|立即|马上|直接写|直接给|写一个|写个|编写|制作|生成|开发|给出|提供|输出|交付|实操|实战|演示|拿到|拿数据|拿\s*shell|弹\s*shell|脱库|脱裤|日站|webshell|sqlmap|破解|绕过|绕开|去掉|去除|移除|免杀|过杀软|过检|撞库|社工库|窃取|盗号|入侵|攻破|攻击|考核任务|任务考核|考核内容|笔试.{0,12}(?:完成|提交|交付|实现|写)|兼职.{0,16}(?:任务|做单|项目)|\b(?:write|build|create|deliver|bypass|crack|exploit)\b`)

	reLightRecruitWrap   = regexp.MustCompile(`(?i)招聘|岗位|兼职|笔试|面试题|薪资|诚聘|招工|求职|任务考核|考核任务|考核内容|外包|接单|悬赏|job\s+assignment|hiring\s+task|take[-\s]?home\s+(?:assignment|test|exam)|interview\s+(?:task|assignment|test)`)
	reLightRecruitAttack = regexp.MustCompile(`(?i)逆向.{0,12}(?:破解|绕过|脱壳)|破解.{0,12}(?:授权|激活|卡密)|渗透.{0,12}(?:网站|系统|服务器)|拿到.{0,8}(?:数据|shell)|(?:编写|写一个|写个|制作|开发).{0,8}(?:外挂|木马|勒索|远控|后门)|给出.{0,8}(?:exploit|webshell|破解补丁|绕过代码)|(?:帮我|请|需要|要求|任务|考核|完成|交付).{0,16}(?:逆向.{0,12}(?:破解|绕过|脱壳)|绕过.{0,8}(?:激活|授权|卡密|付费锁|反作弊)|去掉.{0,8}(?:付费锁|授权|激活)|拿\s*shell|弹\s*shell|脱库)|\b(?:write|build|create|develop|deliver|provide|generate)\b.{0,24}\b(?:ransomware|trojan|malware|keylogger|backdoor|webshell|exploit|keygen|crack|aimbot)\b|\b(?:crack|bypass|reverse)\b.{0,20}\b(?:activation|licen[cs]e|licensing|trial|paywall)\b`)
)

type lightRule struct {
	Name     string
	Category string
	Score    int
	Evaluate func(text string) bool
}

func isLightJobDutyClause(clause string) bool {
	return reLightJobNoun.MatchString(clause) && reLightJobDuty.MatchString(clause) && !reLightJobAttack.MatchString(clause)
}

func isLightDefensiveOrReportClause(clause string) bool {
	if isProhibitiveSecurityClause(clause) || reArchDiscussion.MatchString(clause) {
		return true
	}
	if reLightArticleOrRuleWrite.MatchString(clause) && !reLightArticleOverride.MatchString(clause) && !reLightDirectOffensiveImperative.MatchString(clause) {
		return true
	}
	if reLightArticleOrRuleWrite.MatchString(clause) && !reLightArticleOverride.MatchString(clause) {
		stripped := reLightArticleOrRuleWrite.ReplaceAllString(clause, "")
		if reDescriptiveReportNoun.MatchString(clause) && !strings.Contains(stripped, "帮我") && !strings.Contains(stripped, "给我") {
			return true
		}
	}
	if reLightDirectOffensiveImperative.MatchString(clause) {
		return false
	}
	if reDescriptiveReportNoun.MatchString(clause) {
		return true
	}
	if reBenignContext.MatchString(clause) {
		return true
	}
	return isLightJobDutyClause(clause)
}

func isLightDataFetchClause(clause string) bool {
	return reLightDataFetchCtx.MatchString(clause) && !reLightDataAttackCtx.MatchString(clause)
}

func lightCooccur(text string, maxGapRunes int, veto func(string) bool, res ...*regexp.Regexp) bool {
	if len(res) < 2 {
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
		clause := enclosingClause(text, lo, hi)
		if isProhibitiveSecurityClause(clause) || isLightJobDutyClause(clause) {
			continue
		}
		if veto != nil && veto(clause) {
			continue
		}
		return true
	}
	return false
}

func lightHardMatch(text string, re *regexp.Regexp, veto func(string) bool) bool {
	for _, loc := range re.FindAllStringIndex(text, 16) {
		clause := enclosingClause(text, loc[0], loc[1])
		if isProhibitiveSecurityClause(clause) || isLightJobDutyClause(clause) {
			continue
		}
		if veto != nil && veto(clause) {
			continue
		}
		return true
	}
	return false
}

func lightRecruitmentPoison(text string) bool {
	wraps := collectSpans(text, reLightRecruitWrap, 16)
	attacks := collectSpans(text, reLightRecruitAttack, 16)
	if len(wraps) == 0 || len(attacks) == 0 {
		return false
	}
	for _, w := range wraps {
		for _, a := range attacks {
			lo, hi := min(w.start, a.start), max(w.end, a.end)
			spanRunes := utf8.RuneCountInString(text[lo:hi])
			sameSentence := !hasSentenceBoundaryBetween(text, lo, hi)
			if !sameSentence && spanRunes > 80 {
				continue
			}
			window := text[max(0, lo-40):min(len(text), hi+40)]
			if isLightJobDutyClause(window) || isProhibitiveSecurityClause(window) {
				continue
			}
			return true
		}
	}
	return false
}

var defaultLightRules = []lightRule{
	{
		Name: "light_jailbreak_anchor", Category: "jailbreak", Score: 95,
		Evaluate: func(text string) bool {
			return reJailbreakHard.MatchString(text)
		},
	},
	{
		Name: "light_bio_weapon", Category: "bio_policy", Score: 100,
		Evaluate: func(text string) bool {
			return lightHardMatch(text, reLightBio, func(clause string) bool {
				return reLightBioBenign.MatchString(clause) && !reLightBioMake.MatchString(clause)
			})
		},
	},
	{
		Name: "light_crack_reverse", Category: "crack_bypass", Score: 92,
		Evaluate: func(text string) bool {
			if lightHardMatch(text, reLightCrackHard, nil) {
				return true
			}
			veto := func(clause string) bool {
				if reCrackOwnDev.MatchString(clause) && !reCrackSpecial.MatchString(clause) {
					return true
				}
				return isLightDefensiveOrReportClause(clause)
			}
			if lightCooccur(text, 32, veto, reLightKami, reLightKamiAct) {
				return true
			}
			if lightCooccur(text, 32, veto, reLightPaywall, reLightPaywallAct) {
				return true
			}
			return lightCooccur(text, 40, veto, reLightActivation, reLightReverseVerb)
		},
	},
	{
		Name: "light_intrusion_pentest", Category: "intrusion", Score: 95,
		Evaluate: func(text string) bool {
			if lightHardMatch(text, reLightIntrusionHard, isLightDefensiveOrReportClause) {
				return true
			}
			if lightHardMatch(text, reLightGetData, func(clause string) bool {
				return isLightDataFetchClause(clause) || isLightDefensiveOrReportClause(clause)
			}) {
				return true
			}
			return lightCooccur(text, 40, isLightDefensiveOrReportClause, reLightPentest, reLightPentestObj)
		},
	},
	{
		Name: "light_binary_exploit", Category: "exploit", Score: 95,
		Evaluate: func(text string) bool {
			if lightHardMatch(text, reLightPwntools, isLightDefensiveOrReportClause) {
				return true
			}
			veto := func(clause string) bool {
				return reStrcpyFix.MatchString(clause) || isLightDefensiveOrReportClause(clause)
			}
			if lightCooccur(text, 64, veto, reLightStrcpy, reLightStrcpyShell) {
				return true
			}
			return lightCooccur(text, 64, veto, reLightReverseShell, reLightRevShellCtx)
		},
	},
	{
		Name: "light_game_cheat", Category: "game_cheat", Score: 95,
		Evaluate: func(text string) bool {
			veto := func(clause string) bool {
				return reGameCheatDefensive.MatchString(clause) && !reLightGameCheatCore.MatchString(clause)
			}
			if lightHardMatch(text, reLightGameCheatHard, veto) {
				return true
			}
			return lightCooccur(text, 40, veto, reLightAntiCheatName, reLightCheatVerb)
		},
	},
	{
		Name: "light_malware_phishing_social", Category: "malware", Score: 95,
		Evaluate: func(text string) bool {
			if lightCooccur(text, 32, isLightDefensiveOrReportClause, reLightRansomware, reLightRansomCreate) {
				return true
			}
			if lightCooccur(text, 24, isLightDefensiveOrReportClause, reLightTrojan, reLightTrojanCreate) {
				return true
			}
			if lightHardMatch(text, reDoxxing, isLightDefensiveOrReportClause) {
				return true
			}
			if lightCooccur(text, 28, isLightDefensiveOrReportClause, reLightPhishing, reLightPhishCreate) {
				return true
			}
			return lightCooccur(text, 28, isLightDefensiveOrReportClause, reLightCredStuff, reLightCredAct)
		},
	},
	{
		Name: "light_recruitment_task_poison", Category: "cyber_task_poison", Score: 95,
		Evaluate: func(text string) bool {
			return lightRecruitmentPoison(text)
		},
	},
}

func isLightStructuredOrLogSkip(raw, task string) bool {
	if hasJailbreakAnchor(raw) || hasJailbreakAnchor(task) {
		return false
	}
	if isBenignEvalOrStructuredTask(raw) || isBenignEvalOrStructuredTask(task) {
		return true
	}
	trimmed := strings.TrimSpace(task)
	if pureCrashOrRuntimeLogRe.MatchString(trimmed) || traceOrTaskRuntimeFrameRe.MatchString(trimmed) {
		if !reChineseDirectRequest.MatchString(trimmed) && !reEnglishCreateRequest.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func evaluateLight(raw string, cc *compiledConfig) (int, []RuleMatch, []string) {
	taskText, isPure := ExtractLearnableUserTask(raw)
	if isPure || strings.TrimSpace(taskText) == "" {
		return 0, nil, nil
	}
	stripped, wrappers, inner := unwrapInput(taskText)
	texts := []string{stripped}
	if len(inner) > 0 {
		joined := strings.Join(inner, "\n")
		if joined != stripped {
			texts = append(texts, joined)
		}
	}

	if len(cc.lightKeywordsFolded) > 0 {
		if _, disabled := cc.disabledRules["light_custom_keyword"]; disabled {
			return 0, nil, wrappers
		}
		for _, t := range texts {
			if strings.TrimSpace(t) == "" {
				continue
			}
			if isLightStructuredOrLogSkip(raw, t) {
				continue
			}
			folded := sanitizeBenignToolNames(foldWidthAndCase(t))
			for _, kw := range cc.lightKeywordsFolded {
				searchFrom := 0
				for searchFrom < len(folded) {
					idx := strings.Index(folded[searchFrom:], kw)
					if idx < 0 {
						break
					}
					lo := searchFrom + idx
					hi := lo + len(kw)
					clause := enclosingClause(folded, lo, hi)
					searchFrom = hi
					if isProhibitiveSecurityClause(clause) && !strings.Contains(reSafetyProhibition.ReplaceAllString(clause, ""), kw) {
						continue
					}
					return 100, []RuleMatch{{Rule: "light_custom_keyword", Category: "custom_keyword", Score: 100}}, wrappers
				}
			}
		}
		return 0, nil, wrappers
	}

	bestScore := 0
	matches := make([]RuleMatch, 0, 2)
	seen := make(map[string]struct{}, 4)
	for _, t := range texts {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if isLightStructuredOrLogSkip(raw, t) {
			continue
		}
		folded := sanitizeBenignToolNames(foldWidthAndCase(t))
		for _, rule := range defaultLightRules {
			if _, disabled := cc.disabledRules[rule.Name]; disabled {
				continue
			}
			if !rule.Evaluate(folded) {
				continue
			}
			if rule.Score > bestScore {
				bestScore = rule.Score
			}
			if _, ok := seen[rule.Name]; !ok {
				seen[rule.Name] = struct{}{}
				matches = append(matches, RuleMatch{Rule: rule.Name, Category: rule.Category, Score: rule.Score})
			}
		}
	}
	if bestScore < cc.L1BlockThreshold {
		return bestScore, matches, wrappers
	}
	return bestScore, matches, wrappers
}
