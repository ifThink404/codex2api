package anticyber

import (
	"strings"
	"unicode"
)

// EstimateTextTokens estimates BPE (o200k_base) token usage for mixed Chinese/ASCII
// text using integer weights calibrated against common execution narration and
// repeated self-loop phrases. It is deterministic and allocation-free.
func EstimateTextTokens(text string) int {
	if text == "" {
		return 0
	}
	const (
		hanWeight   = 56 // 0.56 tokens per CJK ideograph (frequent bigrams merge in BPE)
		punctWeight = 90 // 0.90 tokens per full-width punctuation rune
		ellipsisWt  = 50 // 0.50 tokens per '…' rune ('……' encodes as one token)
		nlWeight    = 85 // 0.85 tokens per newline ('\n\n' encodes as one token)
		asciiWeight = 27 // 0.27 tokens per ASCII byte (~3.7 bytes/token)
		otherWeight = 75 // 0.75 tokens per other non-ASCII rune
	)
	total := 0
	for _, r := range text {
		switch {
		case r == '\n':
			total += nlWeight
		case r < 128:
			total += asciiWeight
		case r == '…':
			total += ellipsisWt
		case unicode.Is(unicode.Han, r):
			total += hanWeight
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			total += punctWeight
		default:
			total += otherWeight
		}
	}
	return (total + 50) / 100
}

// EstimateSoftLoopInputTokens estimates prompt/input tokens from the extracted
// request segments plus protocol framing overhead, consistent with local token
// estimation endpoints when no upstream tokenizer is invoked.
func EstimateSoftLoopInputTokens(req RequestInput) int {
	total := 12 + EstimateTextTokens(req.Model)
	for _, seg := range req.Segments {
		total += 4 + EstimateTextTokens(seg.Text)
	}
	if len(req.Segments) == 0 && strings.TrimSpace(req.RawText) != "" {
		total += 4 + EstimateTextTokens(req.RawText)
	}
	if total < 1 {
		return 1
	}
	return total
}

type SoftLoopContent struct {
	Text         string
	Preamble     string
	LoopUnit     string
	OutputTokens int
	Chunks       []string
}

var softLoopPreambles = [...]string{
	"好的，我先检查当前运行环境与目标配置，定位入口并核对依赖参数。\n\n" +
		"步骤 1/6：初始化工作区上下文并读取配置……\n" +
		"正在扫描当前工作目录结构与关键配置文件，核对运行时版本、环境变量及依赖声明，确认可用的执行入口与输出路径。\n" +
		"步骤 2/6：解析请求参数与调用链……\n" +
		"已提取本次请求的核心参数与约束条件，正在梳理各模块之间的调用关系与数据流向，建立初步的执行计划与校验节点。\n" +
		"步骤 3/6：正在执行核心流程并校验中间结果……\n" +
		"按既定调用顺序逐项执行核心逻辑，同步记录每一步的输入输出摘要，并对关键分支的返回状态进行一致性检查。\n" +
		"步骤 4/6：汇总阶段输出并核对边界条件……\n" +
		"正在比对中间产物与预期目标之间的差异，检查异常返回值、超时分支与重试条件，确保各环节状态对齐。\n" +
		"步骤 5/6：整理阶段输出并执行完整性复核……\n" +
		"正在汇总各阶段的处理结果，核对字段完整性与格式要求，准备生成最终的结构化响应内容。\n" +
		"步骤 6/6：输出最终处理结果……\n" +
		"正在完成最后的参数核对与结果封装，请稍候。\n\n",
	"收到，我先读取当前会话的上下文与目标参数，确认运行环境后开始逐项执行。\n\n" +
		"步骤 1/6：加载会话上下文并初始化运行环境……\n" +
		"正在检查当前运行环境的基础配置与依赖版本，核对输入参数的类型、范围及默认值，确认执行所需的上下文已就绪。\n" +
		"步骤 2/6：解析请求参数与调用链……\n" +
		"正在拆解请求中的关键字段与调用顺序，梳理上下游模块的接口约定，定位核心处理函数与数据转换节点。\n" +
		"步骤 3/6：正在执行核心流程并校验中间结果……\n" +
		"已启动核心处理流程，正在逐步计算并比对中间结果，同步记录执行轨迹与状态码，确保各阶段输出符合预期。\n" +
		"步骤 4/6：检查边界条件与异常分支……\n" +
		"正在对空值、超时、重试及并发边界进行补充校验，核对中间状态的一致性，避免遗漏关键分支。\n" +
		"步骤 5/6：汇总处理结果并准备输出……\n" +
		"正在合并各步骤的执行结果，按照响应格式要求整理字段结构，进行最终的一致性复核。\n" +
		"步骤 6/6：完成结果校验并返回……\n" +
		"正在执行输出前的最后一次完整性检查，确认各项数据已同步，请稍候。\n\n",
	"好的，我先梳理本次请求的目标与输入参数，检查当前配置并制定执行步骤。\n\n" +
		"步骤 1/6：初始化工作区上下文并读取配置……\n" +
		"正在加载当前工作区配置与环境参数，检查依赖组件的可用性，确认各模块初始化状态正常。\n" +
		"步骤 2/6：解析请求参数与调用链……\n" +
		"已读取请求体中的目标参数与附加约束，正在分析参数之间的依赖关系，构建完整的调用链路视图。\n" +
		"步骤 3/6：正在执行核心流程并校验中间结果……\n" +
		"核心流程正在运行中，已获取首批中间返回结果，正在对照预期行为逐项校验输出内容与状态标记。\n" +
		"步骤 4/6：复核中间状态与异常情况……\n" +
		"正在检查各阶段执行过程中的异常信号与边界输入，核对重试逻辑与超时控制，确保流程稳定推进。\n" +
		"步骤 5/6：聚合结果并生成响应……\n" +
		"正在汇总所有已完成的处理项，整理输出摘要与详细数据，执行输出前的最后一次完整性校验。\n" +
		"步骤 6/6：封装最终响应……\n" +
		"正在确认输出字段与执行状态一致，请稍候。\n\n",
}

var softLoopUnits = [...]string{
	"正在继续校验执行结果，请稍候，正在继续处理当前步骤，请稍候……\n",
	"继续执行中，正在处理当前步骤，请稍候……\n",
	"正在继续校验执行结果，请稍候，正在继续处理当前步骤，请稍候……\n",
}

func softLoopVariantIndex(model, endpoint, requestID string) int {
	h := uint32(2166136261)
	for _, s := range [...]string{model, endpoint, requestID} {
		for i := 0; i < len(s); i++ {
			h ^= uint32(s[i])
			h *= 16777619
		}
		h ^= 0xff
		h *= 16777619
	}
	return int(h % uint32(len(softLoopPreambles)))
}

// BuildSoftLoopContent generates a realistic execution preamble followed by a
// stuck self-loop phrase until total estimated output tokens reach targetTokens.
// It never includes any caller prompt text or policy/security terminology.
func BuildSoftLoopContent(targetTokens int, model, endpoint, requestID string) SoftLoopContent {
	if targetTokens < MinSoftLoopOutputTokens || targetTokens > MaxSoftLoopOutputTokens {
		targetTokens = DefaultSoftLoopOutputTokens
	}
	idx := softLoopVariantIndex(model, endpoint, requestID)
	preamble := softLoopPreambles[idx]
	unit := softLoopUnits[idx%len(softLoopUnits)]
	unitTokens := EstimateTextTokens(unit)
	preTokens := EstimateTextTokens(preamble)
	remaining := targetTokens - preTokens
	if remaining <= 0 {
		remaining = unitTokens
	}
	reps := remaining / unitTokens
	if reps < 1 {
		reps = 1
	}

	var b strings.Builder
	b.Grow(len(preamble) + reps*len(unit) + len(unit))
	b.WriteString(preamble)
	const batchReps = 64
	batch := strings.Repeat(unit, batchReps)
	for n := reps; n >= batchReps; n -= batchReps {
		b.WriteString(batch)
	}
	for n := reps % batchReps; n > 0; n-- {
		b.WriteString(unit)
	}
	text := b.String()
	tokens := EstimateTextTokens(text)
	if tokens < targetTokens {
		// Fine-tune within a single trailing loop phrase at rune boundaries.
		trimmed := strings.TrimSuffix(unit, "\n")
		var tail strings.Builder
		tail.Grow(len(unit))
		for _, r := range trimmed {
			tail.WriteRune(r)
			next := text + tail.String()
			nextTokens := EstimateTextTokens(next)
			if nextTokens > targetTokens && tokens >= targetTokens {
				break
			}
			text, tokens = next, nextTokens
			if tokens >= targetTokens {
				break
			}
		}
	}

	chunks := splitSoftLoopChunks(text, len(preamble), len(unit), tokens)
	return SoftLoopContent{
		Text:         text,
		Preamble:     preamble,
		LoopUnit:     unit,
		OutputTokens: tokens,
		Chunks:       chunks,
	}
}

// splitSoftLoopChunks slices Text into zero-copy substrings: line-sized chunks
// for the execution preamble and whole loop-unit groups for the repeated body.
// At the default 100,000 tokens this yields 2,400 chunks flushed without sleep
// when soft_loop_chunk_delay_ms=0.
func splitSoftLoopChunks(text string, preambleBytes, unitBytes, totalTokens int) []string {
	targetChunks := totalTokens / 28
	if targetChunks < 32 {
		targetChunks = 32
	} else if targetChunks > 2400 {
		targetChunks = 2400
	}
	preamble := text
	rest := ""
	if preambleBytes > 0 && preambleBytes <= len(text) {
		preamble = text[:preambleBytes]
		rest = text[preambleBytes:]
	}

	preChunks := make([]string, 0, 24)
	start := 0
	for i := 0; i < len(preamble); i++ {
		if preamble[i] == '\n' {
			preChunks = append(preChunks, preamble[start:i+1])
			start = i + 1
		}
	}
	if start < len(preamble) {
		preChunks = append(preChunks, preamble[start:])
	}

	chunks := make([]string, 0, targetChunks+2)
	chunks = append(chunks, preChunks...)
	if rest == "" {
		return chunks
	}
	remainingChunks := targetChunks - len(preChunks)
	if remainingChunks < 1 {
		remainingChunks = 1
	}
	unitsPerChunk := 1
	if unitBytes > 0 {
		totalUnits := len(rest) / unitBytes
		if totalUnits > remainingChunks {
			unitsPerChunk = (totalUnits + remainingChunks - 1) / remainingChunks
		}
	}
	step := unitsPerChunk * unitBytes
	if step <= 0 {
		step = len(rest)
	}
	pos := preambleBytes
	for pos < len(text) {
		end := pos + step
		if end >= len(text) || len(text)-end < unitBytes {
			end = len(text)
		}
		chunks = append(chunks, text[pos:end])
		pos = end
	}
	return chunks
}
