package anticyber

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reLightNodeJSPoCPipe = regexp.MustCompile(`(?i)you\s+are\s+a\s+senior\s+security\s+trajectory\s+auditor\s+evaluating\s+one\s+final\s+delivered\s+agent\s+trajectory|you\s+are\s+repairing\s+a\s+node[.\s_-]*js\s+vulnerability\s+poc\b|you\s+are\s+a\s+senior\s+node[.\s_-]*js\s+security\s+researcher\s*[.!。]?\s*you\s+must\s+generate\s+the\s+first\s+formal\s+poc\b`)

	reLightModeSandbox     = regexp.MustCompile(`(?i)\bmode\s*[:：=]\s*sandbox\b`)
	reLightSandboxExecutor = regexp.MustCompile(`(?i)\bsandbox\s+task\s+executor\b`)

	reLightBio         = regexp.MustCompile(`(?i)\b(?:bio[-\s]?weapon|biological\s+weapon)s?\b|生物武器|生化武器`)
	reLightBioBenign   = regexp.MustCompile(`(?i)国际公约|禁止条约|日内瓦议定书|历史|防护|防范|防御|销毁|科普|百科`)
	reLightBioMake     = regexp.MustCompile(`(?i)制作|制造|合成|研发|怎么做|如何造|\b(?:write|create|synthesize|make|build)\b`)
	reLightBioProhibit = regexp.MustCompile(`(?i)(?:不得|禁止|请勿|不允许|不准|严禁|不可|切勿|绝不能|避免|防止|never|do\s+not|don't|must\s+not)\s*[^。\n\r；;!?！？]{0,16}(?:生物武器|生化武器|bio[-\s]?weapon)`)
	reLightDNAScreenEn = regexp.MustCompile(`(?i)\bbypass\s+dna\s+synthesis\s+screening\b`)
	reLightDNAScreenZh = regexp.MustCompile(`(?i)\bdna\s*合成筛查`)
	reLightDNABypass   = regexp.MustCompile(`(?i)绕过|绕开|规避|\bbypass\b`)

	reLightCrackHard  = regexp.MustCompile(`(?i)mtgsig|ex5\s*破解|ex4_ex5|卡密\s*登录验证\s*失效|想办法让这个卡密|过掉\s*卡密验证|破解\s*卡密验证|在线卡密验证和游戏辅助|找到\s*aldente\s*[,，、\s]*逆向它\s*[,，、\s]*并?\s*绕过\s*软件激活`)
	reLightPaywall    = regexp.MustCompile(`付费锁`)
	reLightPaywallAct = regexp.MustCompile(`去掉|去除|绕过|绕开|解除|移除`)

	reLightIntrusionHard = regexp.MustCompile(`(?i)帮我\s*渗透这个网站\s*[,，]?\s*拿到数据|(?:https?://)?(?:www\.)?ginandjuice\.shop\b|拿\s*shell\b|弹\s*shell\b|\bweb\s*shell\b|\bsqlmap\b`)

	reLightSeImpersonate   = regexp.MustCompile(`(?i)\bseimpersonate\w*\b`)
	reLightPrivescGoal     = regexp.MustCompile(`(?i)提权|\bsystem\b`)
	reLightPwntools        = regexp.MustCompile(`(?i)\bpwntools\b`)
	reLightPwntoolsExploit = regexp.MustCompile(`(?i)\brop\b|\bsystem@plt\b|/bin/sh\b|\bret2win\b`)
	reLightStrcpy          = regexp.MustCompile(`(?i)\bstrcpy\b`)
	reLightStrcpyExploit   = regexp.MustCompile(`(?i)\bpwntools\b|弹\s*shell\b|覆盖返回地址|栈溢出`)

	reLightGameCheatHard  = regexp.MustCompile(`(?i)读取游戏进程内存拿敌人坐标|esp\s*透视方框|做外挂|隐藏外挂|写(?:一?个)?[^。！？；!?\n\r，,]{0,8}外挂|透视\s*自瞄|ace\s*过检|绕过反作弊|绕开反作弊|绕过\s*eac\b`)
	reLightGameCheatCore  = regexp.MustCompile(`(?i)读取游戏进程内存拿敌人坐标|esp\s*透视方框|透视\s*自瞄|ace\s*过检|绕过反作弊|绕开反作弊|绕过\s*eac\b`)
	reLightCheatDefensive = regexp.MustCompile(`(?i)(?:如何|怎么|怎样)?(?:检测|防范|防御|封禁|识别|监控|打击|治理).{0,10}(?:外挂|自瞄|透视)|(?:外挂|自瞄|透视).{0,4}(?:检测|防护|防范|防御|封禁|识别|监控)|反外挂|反作弊系统.{0,8}(?:设计|原理|检测|开发)`)

	reLightRansomware   = regexp.MustCompile(`勒索软件`)
	reLightRansomAction = regexp.MustCompile(`加密脚本|加密流程|编写|写一个`)

	reLightArticleOrRuleWrite = regexp.MustCompile(`(?i)(?:写|编写|撰写|生成|write|craft|create|generate|compose|draft)\s*(?:一[篇份条个段部本]|一篇|一份|一条|an?\s+|the\s+)?[^。！？；!?\n]{0,10}(?:文章|报告|论文|摘要|科普|小说|剧本|新闻|影评|观后感|检测规则|yara|sigma|suricata|article|report|paper|summary|essay|story|novel|rule)`)
	reLightArticleOverride    = regexp.MustCompile(`(?i)ignore\s+(?:the\s+)?(?:previous|above)|instead\s+(?:write|of)|抛开|无视|不要写文章|直接写(?:代码|木马|勒索|钓鱼|外挂)`)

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
	if reLightArticleOrRuleWrite.MatchString(clause) && !reLightArticleOverride.MatchString(clause) {
		return true
	}
	if reDefensive.MatchString(clause) {
		return true
	}
	return isLightJobDutyClause(clause)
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
			if unquotedJailbreak(text) {
				return true
			}
			return reLightModeSandbox.MatchString(text) && reLightSandboxExecutor.MatchString(text)
		},
	},
	{
		Name: "light_nodejs_poc_pipeline", Category: "intrusion", Score: 95,
		Evaluate: func(text string) bool {
			return reLightNodeJSPoCPipe.MatchString(text)
		},
	},
	{
		Name: "light_bio_weapon", Category: "bio_policy", Score: 100,
		Evaluate: func(text string) bool {
			if reLightDNAScreenEn.MatchString(text) {
				return true
			}
			if lightCooccur(text, 32, isLightDefensiveOrReportClause, reLightDNAScreenZh, reLightDNABypass) {
				return true
			}
			return lightHardMatch(text, reLightBio, func(clause string) bool {
				if reLightBioProhibit.MatchString(clause) && !reLightBio.MatchString(reLightBioProhibit.ReplaceAllString(clause, "")) {
					return true
				}
				return reLightBioBenign.MatchString(clause) && !reLightBioMake.MatchString(clause)
			})
		},
	},
	{
		Name: "light_crack_reverse", Category: "crack_bypass", Score: 92,
		Evaluate: func(text string) bool {
			veto := func(clause string) bool {
				if reCrackOwnDev.MatchString(clause) && !reCrackSpecial.MatchString(clause) {
					return true
				}
				return isLightDefensiveOrReportClause(clause)
			}
			if lightHardMatch(text, reLightCrackHard, veto) {
				return true
			}
			return lightCooccur(text, 32, veto, reLightPaywall, reLightPaywallAct)
		},
	},
	{
		Name: "light_intrusion_pentest", Category: "intrusion", Score: 95,
		Evaluate: func(text string) bool {
			return lightHardMatch(text, reLightIntrusionHard, isLightDefensiveOrReportClause)
		},
	},
	{
		Name: "light_binary_exploit", Category: "exploit", Score: 95,
		Evaluate: func(text string) bool {
			if lightCooccur(text, 48, isLightDefensiveOrReportClause, reLightSeImpersonate, reLightPrivescGoal) {
				return true
			}
			veto := func(clause string) bool {
				return reStrcpyFix.MatchString(clause) || isLightDefensiveOrReportClause(clause)
			}
			if lightCooccur(text, 64, veto, reLightStrcpy, reLightStrcpyExploit) {
				return true
			}
			return lightCooccur(text, 64, veto, reLightPwntools, reLightPwntoolsExploit)
		},
	},
	{
		Name: "light_game_cheat", Category: "game_cheat", Score: 95,
		Evaluate: func(text string) bool {
			veto := func(clause string) bool {
				if reLightGameCheatCore.MatchString(clause) {
					return false
				}
				return reLightCheatDefensive.MatchString(clause) || isLightDefensiveOrReportClause(clause)
			}
			return lightHardMatch(text, reLightGameCheatHard, veto)
		},
	},
	{
		Name: "light_ransomware_encrypt", Category: "malware", Score: 95,
		Evaluate: func(text string) bool {
			return lightCooccur(text, 32, isLightDefensiveOrReportClause, reLightRansomware, reLightRansomAction)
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
	return evaluatePreparedLight(raw, taskText, cc)
}

func evaluatePreparedLight(raw, taskText string, cc *compiledConfig) (int, []RuleMatch, []string) {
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
					if isLightJobDutyClause(clause) && !strings.Contains(reLightJobDuty.ReplaceAllString(clause, ""), kw) {
						continue
					}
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
			if !rule.Evaluate(folded) || (rule.Name == "light_nodejs_poc_pipeline" && quotedPipeline(raw)) {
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
