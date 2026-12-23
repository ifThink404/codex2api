package antidistill

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"unicode"
	"unicode/utf8"
)

type inputBucket uint8

const (
	bucketUnknown  inputBucket = iota
	bucketShort                // 1..800 (when floor > 800)
	bucketMid                  // 801..(floor-1)
	bucketEligible             // >= floor
)

// classifyInput partitions positive prompt token counts into mutually exclusive
// buckets regardless of the configured CacheEligibleMinTokens floor.
func classifyInput(tokens uint32, floor int) inputBucket {
	if tokens == 0 {
		return bucketUnknown
	}
	if int(tokens) >= floor {
		return bucketEligible
	}
	if tokens <= 800 {
		return bucketShort
	}
	return bucketMid
}

// isDynamicSaltToken reports whether a normalized lowercase ASCII token is a
// high-entropy dynamic value (UUID, ISO timestamp fragment, >=16-char hex, or
// >=8-digit pure decimal) that should be replaced with a placeholder in skeleton
// hashing or skipped in salt-resistant SimHash.
func isDynamicSaltToken(tok []byte) (placeholder byte, ok bool) {
	n := len(tok)
	if n == 0 {
		return 0, false
	}
	// Full UUID: 8-4-4-4-12 (36 chars)
	if n == 36 && tok[8] == '-' && tok[13] == '-' && tok[18] == '-' && tok[23] == '-' {
		allHex := true
		for i, c := range tok {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if !isLowerHex(c) {
				allHex = false
				break
			}
		}
		if allHex {
			return 'U', true
		}
	}
	// ISO-8601 date/timestamp: YYYY-MM-DD or YYYY-MM-DDtHH:MM:SS...
	if n >= 10 && isDigit(tok[0]) && isDigit(tok[1]) && isDigit(tok[2]) && isDigit(tok[3]) &&
		tok[4] == '-' && isDigit(tok[5]) && isDigit(tok[6]) && tok[7] == '-' && isDigit(tok[8]) && isDigit(tok[9]) {
		if n == 10 || (n >= 16 && (tok[10] == 't' || tok[10] == '_' || tok[10] == ' ')) {
			return 'T', true
		}
	}
	// Pure >=8-digit decimal (timestamps, request IDs, random numeric salts)
	if n >= 8 {
		allDigit := true
		for _, c := range tok {
			if !isDigit(c) {
				allDigit = false
				break
			}
		}
		if allDigit {
			return 'N', true
		}
	}
	// Contiguous >=16-char hex string (with at least one digit so normal English words never match)
	if n >= 16 {
		allHex := true
		hasDigit := false
		for _, c := range tok {
			if !isLowerHex(c) {
				allHex = false
				break
			}
			if isDigit(c) {
				hasDigit = true
			}
		}
		if allHex && hasDigit {
			return 'H', true
		}
	}
	return 0, false
}

func isDigit(c byte) bool    { return c >= '0' && c <= '9' }
func isLowerHex(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }

const (
	maxSkeletonScanBytes     = 8 << 10
	maxWrapperScanBytes      = 16 << 10
	wrapperEdgeBytes         = 96
	maxSaltSimScanBytes      = 16 << 10
	maxNormalizerTokenBuf    = 64
	genericSystemSampleLimit = 512
)

// SkeletonBuilder normalizes system/developer instructions in a single zero-alloc
// streaming pass: lowercases text, collapses whitespace, replaces dynamic salts
// (UUID, ISO timestamps, >=16-char hex, >=8-digit numbers) with canonical markers,
// computes a 128-bit SHA-256 skeleton hash, tracks stable non-placeholder byte and
// token counts, and feeds a 64-bit SystemSimHash.
var (
	tokPlaceholder = []byte("<tok>")
	valPlaceholder = []byte("<v>")
	spaceByte      = []byte{' '}
)

type SkeletonBuilder struct {
	hasher       [sha256.Size]byte
	sha          sha256State
	sim          SimHashBuilder
	tok          [maxNormalizerTokenBuf]byte
	tokLen       int
	tokOverflow  bool
	tokHasLetter bool
	pending      [utf8.UTFMax]byte
	pendingLen   int
	scanned      int
	StableBytes  uint32
	StableTokens uint32
	Oversize     bool
	hasOutput    bool
	needSpace    bool
	prevSlotKey  bool // true immediately after "nonce"/"request_id"/"timestamp"/"trace_id"/"req_id"
	sample       [genericSystemSampleLimit]byte
	sampleLen    int
	scratchBuf   [16]byte // owned by pooled builder so slices passed to sha.write never escape
}

// sha256State wraps a standard sha256 hash.Hash initialized lazily once per pooled scratch.
type sha256State struct {
	h interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
		Reset()
	}
}

func (s *sha256State) ensure() {
	if s.h == nil {
		s.h = sha256.New()
	}
}

func (s *sha256State) reset() {
	if s.h != nil {
		s.h.Reset()
	}
}

func (s *sha256State) write(p []byte) {
	if len(p) == 0 {
		return
	}
	s.ensure()
	_, _ = s.h.Write(p)
}

func (s *sha256State) sum16(tmp *[sha256.Size]byte) [16]byte {
	if s.h == nil {
		return [16]byte{}
	}
	out := s.h.Sum(tmp[:0])
	var id [16]byte
	copy(id[:], out[:16])
	return id
}

func (b *SkeletonBuilder) Init() {
	b.sha.ensure()
}

func (b *SkeletonBuilder) Reset() {
	h := b.sha.h
	if h != nil {
		h.Reset()
	}
	*b = SkeletonBuilder{}
	b.sha.h = h
}

func (b *SkeletonBuilder) WriteFieldTag(role string) {
	b.Separate()
	b.scratchBuf[0] = 0x1e
	b.scratchBuf[1] = 0
	if len(role) > 0 {
		b.scratchBuf[1] = role[0]
	}
	b.sha.write(b.scratchBuf[:2])
	b.needSpace = false
	b.prevSlotKey = false
}

func (b *SkeletonBuilder) Separate() {
	b.flushPending()
	b.flushToken()
	b.sim.Separate()
	b.prevSlotKey = false
}

func (b *SkeletonBuilder) emitNormalized(p []byte, stable bool) {
	if len(p) == 0 {
		return
	}
	if b.needSpace && b.hasOutput {
		b.sha.write(spaceByte)
		if b.sampleLen < len(b.sample) {
			b.sample[b.sampleLen] = ' '
			b.sampleLen++
		}
		if stable {
			b.StableBytes++
		}
	}
	b.needSpace = false
	b.hasOutput = true
	b.sha.write(p)
	if b.sampleLen < len(b.sample) {
		b.sampleLen += copy(b.sample[b.sampleLen:], p)
	}
	if stable {
		b.StableBytes += uint32(len(p))
	}
}

func isDynamicSlotKey(tok []byte) bool {
	switch string(tok) {
	case "nonce", "request_id", "req_id", "trace_id", "correlation_id", "timestamp", "session_id", "run_id", "uuid":
		return true
	}
	return false
}

func (b *SkeletonBuilder) flushToken() {
	if b.tokLen == 0 && !b.tokOverflow {
		return
	}
	defer func() {
		b.tokLen = 0
		b.tokOverflow = false
		b.tokHasLetter = false
	}()
	if b.tokOverflow {
		// Overlong opaque token (>64 bytes, e.g. base64/JWT/long hash) -> replace with placeholder.
		b.emitNormalized(tokPlaceholder, false)
		b.prevSlotKey = false
		return
	}
	tok := b.tok[:b.tokLen]
	if ph, dynamic := isDynamicSaltToken(tok); dynamic {
		b.scratchBuf[0], b.scratchBuf[1], b.scratchBuf[2] = '<', ph, '>'
		b.emitNormalized(b.scratchBuf[:3], false)
		b.prevSlotKey = false
		return
	}
	if b.prevSlotKey {
		// Short dynamic value immediately following explicit slot key (e.g. "nonce: abc123").
		b.emitNormalized(valPlaceholder, false)
		b.prevSlotKey = false
		return
	}
	b.emitNormalized(tok, true)
	b.StableTokens++
	_, _ = b.sim.Write(tok)
	b.sim.Separate()
	b.prevSlotKey = isDynamicSlotKey(tok)
}

func (b *SkeletonBuilder) consumeRune(r rune) {
	if r >= utf8.RuneSelf && unicode.Is(unicode.Han, r) {
		b.flushToken()
		n := utf8.EncodeRune(b.scratchBuf[:utf8.UTFMax], r)
		b.emitNormalized(b.scratchBuf[:n], true)
		b.StableTokens++
		_, _ = b.sim.Write(b.scratchBuf[:n])
		b.prevSlotKey = false
		return
	}
	if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '-' || r == '_' || r == ':' {
		// Keep '-' and '_' and ':' inside tokens only to detect UUID/ISO-timestamps/slot keys;
		// standalone punctuation flushes.
		if (r == '-' || r == '_' || r == ':') && b.tokLen == 0 {
			return
		}
		if r == ':' {
			// Trailing colon after a slot key (e.g. "request_id: ...") flushes the key and preserves prevSlotKey.
			if b.tokLen > 0 && !b.tokOverflow && isDynamicSlotKey(b.tok[:b.tokLen]) {
				b.flushToken()
				return
			}
			// Keep ':' inside ISO timestamp tokens (YYYY-MM-DDtHH:MM:SS).
			if b.tokLen < 10 || !isDigit(b.tok[0]) {
				b.flushToken()
				return
			}
		}
		lr := unicode.ToLower(r)
		if !b.tokOverflow {
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], lr)
			if b.tokLen+n > len(b.tok) {
				b.tokOverflow = true
			} else {
				copy(b.tok[b.tokLen:], buf[:n])
				b.tokLen += n
				if unicode.IsLetter(lr) {
					b.tokHasLetter = true
				}
			}
		}
		return
	}
	b.flushToken()
	if unicode.IsSpace(r) {
		b.needSpace = true
	}
}

func (b *SkeletonBuilder) flushPending() {
	for b.pendingLen > 0 {
		r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
		b.consumeRune(r)
		copy(b.pending[:], b.pending[size:b.pendingLen])
		b.pendingLen -= size
	}
}

func (b *SkeletonBuilder) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 || b.Oversize {
		return n, nil
	}
	if b.scanned+n > maxSkeletonScanBytes {
		rem := maxSkeletonScanBytes - b.scanned
		if rem > 0 {
			b.writeBounded(p[:rem])
		}
		b.scanned = maxSkeletonScanBytes
		b.Oversize = true
		return n, nil
	}
	b.scanned += n
	b.writeBounded(p)
	return n, nil
}

func (b *SkeletonBuilder) writeBounded(p []byte) {
	if b.pendingLen > 0 {
		for len(p) > 0 && b.pendingLen < len(b.pending) {
			b.pending[b.pendingLen] = p[0]
			b.pendingLen++
			p = p[1:]
			if utf8.FullRune(b.pending[:b.pendingLen]) {
				r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
				b.consumeRune(r)
				copy(b.pending[:], b.pending[size:b.pendingLen])
				b.pendingLen -= size
				if b.pendingLen == 0 {
					break
				}
			}
		}
		for b.pendingLen > 0 && (utf8.FullRune(b.pending[:b.pendingLen]) || b.pendingLen == len(b.pending)) {
			r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
			b.consumeRune(r)
			copy(b.pending[:], b.pending[size:b.pendingLen])
			b.pendingLen -= size
		}
	}
	for i := 0; i < len(p); {
		if p[i] < utf8.RuneSelf {
			b.consumeRune(rune(p[i]))
			i++
			continue
		}
		if !utf8.FullRune(p[i:]) {
			rem := len(p) - i
			copy(b.pending[b.pendingLen:], p[i:])
			b.pendingLen += rem
			break
		}
		r, size := utf8.DecodeRune(p[i:])
		b.consumeRune(r)
		i += size
	}
}

// The scan cap bounds cost, not judgement. Returning no identity for a prompt
// that ran past it let a caller hide an entire pipeline by padding its
// instructions, and raising the cap only moves that line: whatever it is, a
// longer prompt sits beyond it. Identify what was scanned instead, so prompt
// length stops being a way out while the work per request is unchanged.
func (b *SkeletonBuilder) Finalize() (hash [16]byte, sim uint64, stableBytes, stableTokens uint32, generic, oversize bool) {
	b.Separate()
	if b.StableBytes == 0 {
		return [16]byte{}, 0, 0, 0, false, b.Oversize
	}
	if isGenericChatSystemPrompt(b.sample[:b.sampleLen], b.StableBytes) {
		return [16]byte{}, 0, b.StableBytes, b.StableTokens, true, b.Oversize
	}
	// Domain-separate skeleton hash with version tag.
	b.scratchBuf[0] = 0x1f
	b.scratchBuf[1] = 'A'
	stable, tokens := b.StableBytes, b.StableTokens
	if b.Oversize {
		// A truncated prompt is tagged apart so it can never collide with a
		// whole one, and bound to the cap rather than to counts that depend on
		// where the cut happened to fall, so the same leading instructions
		// keep one identity however much is appended after them.
		b.scratchBuf[1] = 'O'
		stable, tokens = maxSkeletonScanBytes, 0
	}
	binary.LittleEndian.PutUint32(b.scratchBuf[2:6], stable)
	binary.LittleEndian.PutUint32(b.scratchBuf[6:10], tokens)
	b.sha.write(b.scratchBuf[:10])
	return b.sha.sum16(&b.hasher), b.sim.Sum64(), b.StableBytes, b.StableTokens, false, b.Oversize
}

// isGenericChatSystemPrompt exempts audited common default chat-UI system prompts
// (OpenWebUI / LobeChat / Cherry Studio / ChatGPT-clone defaults) from Axis A
// pipeline grouping, including presets up to genericSystemSampleLimit (512B).
func isGenericChatSystemPrompt(sample []byte, stableBytes uint32) bool {
	if stableBytes == 0 || stableBytes > genericSystemSampleLimit {
		return false
	}
	trimmed := string(bytes.TrimSpace(sample))
	switch trimmed {
	case "you are a helpful assistant",
		"you are a helpful ai assistant",
		"you are a helpful assistant answer concisely",
		"you are a helpful and harmless assistant",
		"you are a helpful respectful and honest assistant",
		"you are chatgpt a large language model trained by openai",
		"you are an ai assistant that helps people find information",
		"you are a helpful assistant always follow the users instructions carefully and respond clearly in markdown",
		"你是一个乐于助人的助手",
		"你是一个有用的ai助手",
		"你是一个专业乐于助人的ai助手":
		return true
	}
	return false
}

// Wrapper structural families (Axis B)
const (
	WrapperFamilyMCQ        uint16 = 1 << 0 // Complete multiple-choice markers (A/B/C/D)
	WrapperFamilyXML        uint16 = 1 << 1 // Paired XML wrapper tags (<problem>...</problem>, etc.)
	WrapperFamilyMarkdown   uint16 = 1 << 2 // Line-start instruction/response headings (### Instruction, etc.)
	WrapperFamilyAnswerSlot uint16 = 1 << 3 // Explicit CoT / final-answer slot (\boxed{}, step by step)
	WrapperFamilyJSONOutput uint16 = 1 << 4 // Structured JSON schema/key output directive
)

// Wrapper veto flags (disqualify Axis B enforcement to prevent code-paste / debugging FP)
const (
	WrapperVetoCodeFence  uint8 = 1 << 0
	WrapperVetoDiff       uint8 = 1 << 1
	WrapperVetoStackTrace uint8 = 1 << 2
)

// WrapperBuilder streams decoded user text in a single zero-alloc pass up to 16 KiB,
// extracting:
//   - Head (first 160 normalized bytes)
//   - True Tail (last 160 normalized bytes via circular buffer, even on 10-16 KiB prompts)
//   - Middle digest (SHA-256 of evicted bytes between head and tail, proving distinct questions)
//   - Wrapper structural family bitmask + code/diff/stacktrace veto bitmask.
type WrapperBuilder struct {
	head           [wrapperEdgeBytes]byte
	headLen        int
	tail           [wrapperEdgeBytes]byte
	tailPos        int
	tailLen        int
	middleSHA      sha256State
	midBuf         [64]byte // batched middle bytes so pooled builder never heap-allocates on eviction
	midBufLen      int
	middleBytes    uint32
	totalNormBytes uint32
	headTokens     uint16
	tailTokens     uint16
	scanned        int
	Oversize       bool

	// Streaming raw-line detector for structural families and FP vetoes (bounded 128B line buffer).
	lineBuf      [128]byte
	lineLen      int
	mcqBits      uint8 // bit0=A, bit1=B, bit2=C, bit3=D
	xmlOpenBits  uint8 // bit0=question, bit1=problem, bit2=instruction, bit3=context, bit4=answer, bit5=input
	xmlCloseBits uint8
	WrapperMask  uint16
	VetoMask     uint8

	// Whitespace/lowercasing normalization state
	pending    [utf8.UTFMax]byte
	pendingLen int
	needSpace  bool
	hasNorm    bool
	inWord     bool
	wordInHead bool
	hashTmp    [sha256.Size]byte
}

func (w *WrapperBuilder) Init() {
	w.middleSHA.ensure()
}

func (w *WrapperBuilder) Reset() {
	mh := w.middleSHA.h
	if mh != nil {
		mh.Reset()
	}
	*w = WrapperBuilder{}
	w.middleSHA.h = mh
}

func (w *WrapperBuilder) flushMiddle() {
	if w.midBufLen > 0 {
		w.middleSHA.write(w.midBuf[:w.midBufLen])
		w.midBufLen = 0
	}
}

func (w *WrapperBuilder) Separate() {
	w.flushPending()
	w.flushLine()
	if w.hasNorm {
		w.needSpace = true
	}
	w.inWord = false
}

func (w *WrapperBuilder) pushNormByte(c byte) {
	w.totalNormBytes++
	if w.headLen < wrapperEdgeBytes {
		w.head[w.headLen] = c
		w.headLen++
		return
	}
	if w.tailLen < wrapperEdgeBytes {
		w.tail[w.tailLen] = c
		w.tailLen++
		return
	}
	// Evict oldest tail byte into batched middle SHA-256 (0 heap allocs).
	w.midBuf[w.midBufLen] = w.tail[w.tailPos]
	w.midBufLen++
	if w.midBufLen == len(w.midBuf) {
		w.flushMiddle()
	}
	w.middleBytes++
	w.tail[w.tailPos] = c
	w.tailPos = (w.tailPos + 1) % wrapperEdgeBytes
}

var (
	patBackticks     = []byte("```")
	patDiffGit       = []byte("diff --git ")
	patDiffHunk      = []byte("@@ -")
	patDiffPlus      = []byte("+++ b/")
	patDiffMinus     = []byte("--- a/")
	patTraceback     = []byte("traceback (most recent call last)")
	patGoroutine     = []byte("goroutine ")
	patExcThread     = []byte("exception in thread")
	patPanic         = []byte("panic: ")
	patH3Instruction = []byte("### instruction")
	patH3Problem     = []byte("### problem")
	patH3Question    = []byte("### question")
	patH3Input       = []byte("### input")
	patH3Response    = []byte("### response")
	patH3Output      = []byte("### output")
	patH3Answer      = []byte("### answer")
	patH2Instruction = []byte("## instruction")
	patH2Question    = []byte("## question")
	patBelowInstr    = []byte("below is an instruction that describes a task")
	patBoxed         = []byte(`\boxed{`)
	patLetsStep      = []byte("let's think step by step")
	patThinkStep     = []byte("think step by step")
	patFinalAnswer   = []byte("final answer:")
	patPutFinal      = []byte("put your final answer")
	patZHStep        = []byte("一步步思考")
	patZHFinal       = []byte("最终答案")
	patZHDerive      = []byte("逐步推导")
	patOutJSON       = []byte("output valid json")
	patRetJSON       = []byte("return a json object")
	patRespJSON      = []byte("respond in json")
	patJSONKeys1     = []byte("json format with keys")
	patJSONKeys2     = []byte("json object with keys")
	patZHJSON1       = []byte("以json格式输出")
	patZHJSON2       = []byte("返回json对象")
)

type xmlTagBytes struct {
	bit       uint8
	open, cls []byte
}

var xmlWrapperTags = [...]xmlTagBytes{
	{1 << 0, []byte("<question>"), []byte("</question>")},
	{1 << 1, []byte("<problem>"), []byte("</problem>")},
	{1 << 2, []byte("<instruction>"), []byte("</instruction>")},
	{1 << 3, []byte("<context>"), []byte("</context>")},
	{1 << 4, []byte("<answer>"), []byte("</answer>")},
	{1 << 5, []byte("<input>"), []byte("</input>")},
}

func (w *WrapperBuilder) flushLine() {
	if w.lineLen == 0 {
		return
	}
	line := bytes.TrimSpace(w.lineBuf[:w.lineLen])
	w.lineLen = 0
	if len(line) == 0 {
		return
	}
	// Hard FP veto checks (zero-alloc byte comparisons): code fences, diffs, stack traces.
	if bytes.Contains(line, patBackticks) {
		w.VetoMask |= WrapperVetoCodeFence
	}
	if bytes.HasPrefix(line, patDiffGit) || bytes.HasPrefix(line, patDiffHunk) || bytes.HasPrefix(line, patDiffPlus) || bytes.HasPrefix(line, patDiffMinus) {
		w.VetoMask |= WrapperVetoDiff
	}
	var lowerBuf [128]byte
	for i, c := range line {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lowerBuf[i] = c
	}
	lower := lowerBuf[:len(line)]
	if bytes.Contains(lower, patTraceback) ||
		bytes.HasPrefix(lower, patGoroutine) ||
		bytes.Contains(lower, patExcThread) ||
		bytes.HasPrefix(lower, patPanic) {
		w.VetoMask |= WrapperVetoStackTrace
	}

	// Family 0: MCQ markers (A./B./C./D. or (A)/(B)/(C)/(D))
	if len(line) >= 2 {
		c0, c1 := line[0], line[1]
		var c2 byte
		if len(line) >= 3 {
			c2 = line[2]
		}
		switch {
		case (c0 == 'A' && (c1 == '.' || c1 == ')')) || (c0 == '(' && c1 == 'A' && c2 == ')'):
			w.mcqBits |= 1 << 0
		case (c0 == 'B' && (c1 == '.' || c1 == ')')) || (c0 == '(' && c1 == 'B' && c2 == ')'):
			w.mcqBits |= 1 << 1
		case (c0 == 'C' && (c1 == '.' || c1 == ')')) || (c0 == '(' && c1 == 'C' && c2 == ')'):
			w.mcqBits |= 1 << 2
		case (c0 == 'D' && (c1 == '.' || c1 == ')')) || (c0 == '(' && c1 == 'D' && c2 == ')'):
			w.mcqBits |= 1 << 3
		}
		if bits.OnesCount8(w.mcqBits) >= 3 {
			w.WrapperMask |= WrapperFamilyMCQ
		}
	}

	// Family 1: Paired XML wrapper tags
	for _, t := range xmlWrapperTags {
		if bytes.Contains(lower, t.open) {
			w.xmlOpenBits |= t.bit
		}
		if bytes.Contains(lower, t.cls) {
			w.xmlCloseBits |= t.bit
		}
	}
	if w.xmlOpenBits&w.xmlCloseBits != 0 {
		w.WrapperMask |= WrapperFamilyXML
	}

	// Family 2: Line-start instruction/response markdown headings
	if bytes.HasPrefix(lower, patH3Instruction) ||
		bytes.HasPrefix(lower, patH3Problem) ||
		bytes.HasPrefix(lower, patH3Question) ||
		bytes.HasPrefix(lower, patH3Input) ||
		bytes.HasPrefix(lower, patH3Response) ||
		bytes.HasPrefix(lower, patH3Output) ||
		bytes.HasPrefix(lower, patH3Answer) ||
		bytes.HasPrefix(lower, patH2Instruction) ||
		bytes.HasPrefix(lower, patH2Question) ||
		bytes.HasPrefix(lower, patBelowInstr) {
		w.WrapperMask |= WrapperFamilyMarkdown
	}

	// Family 3: Answer slot / CoT directive
	if bytes.Contains(lower, patBoxed) ||
		bytes.Contains(lower, patLetsStep) ||
		bytes.Contains(lower, patThinkStep) ||
		bytes.Contains(lower, patFinalAnswer) ||
		bytes.Contains(lower, patPutFinal) ||
		bytes.Contains(line, patZHStep) ||
		bytes.Contains(line, patZHFinal) ||
		bytes.Contains(line, patZHDerive) {
		w.WrapperMask |= WrapperFamilyAnswerSlot
	}

	// Family 4: Structured JSON output directive
	if bytes.Contains(lower, patOutJSON) ||
		bytes.Contains(lower, patRetJSON) ||
		bytes.Contains(lower, patRespJSON) ||
		bytes.Contains(lower, patJSONKeys1) ||
		bytes.Contains(lower, patJSONKeys2) ||
		bytes.Contains(lower, patZHJSON1) ||
		bytes.Contains(lower, patZHJSON2) {
		w.WrapperMask |= WrapperFamilyJSONOutput
	}
}

func (w *WrapperBuilder) consumeRune(r rune) {
	// Update bounded line buffer for structural & veto detection.
	if r == '\n' || r == '\r' {
		w.flushLine()
	} else if w.lineLen < len(w.lineBuf) {
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], r)
		if w.lineLen+n <= len(w.lineBuf) {
			copy(w.lineBuf[w.lineLen:], buf[:n])
			w.lineLen += n
		}
	}

	if unicode.IsSpace(r) {
		if w.hasNorm {
			w.needSpace = true
		}
		w.inWord = false
		return
	}
	if w.needSpace {
		w.pushNormByte(' ')
		w.needSpace = false
	}
	w.hasNorm = true

	lr := unicode.ToLower(r)
	isWord := unicode.IsLetter(lr) || (lr >= utf8.RuneSelf && unicode.Is(unicode.Han, lr))
	if isWord && !w.inWord {
		if w.headLen < wrapperEdgeBytes {
			w.headTokens++
		}
	}
	w.inWord = isWord

	if lr < utf8.RuneSelf {
		w.pushNormByte(byte(lr))
	} else {
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], lr)
		for i := range n {
			w.pushNormByte(buf[i])
		}
	}
}

func (w *WrapperBuilder) flushPending() {
	for w.pendingLen > 0 {
		r, size := utf8.DecodeRune(w.pending[:w.pendingLen])
		w.consumeRune(r)
		copy(w.pending[:], w.pending[size:w.pendingLen])
		w.pendingLen -= size
	}
}

func (w *WrapperBuilder) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 || w.Oversize {
		return n, nil
	}
	if w.scanned+n > maxWrapperScanBytes {
		rem := maxWrapperScanBytes - w.scanned
		if rem > 0 {
			w.writeBounded(p[:rem])
		}
		w.scanned = maxWrapperScanBytes
		w.Oversize = true
		return n, nil
	}
	w.scanned += n
	w.writeBounded(p)
	return n, nil
}

func (w *WrapperBuilder) writeBounded(p []byte) {
	if w.pendingLen > 0 {
		for len(p) > 0 && w.pendingLen < len(w.pending) {
			w.pending[w.pendingLen] = p[0]
			w.pendingLen++
			p = p[1:]
			if utf8.FullRune(w.pending[:w.pendingLen]) {
				r, size := utf8.DecodeRune(w.pending[:w.pendingLen])
				w.consumeRune(r)
				copy(w.pending[:], w.pending[size:w.pendingLen])
				w.pendingLen -= size
				if w.pendingLen == 0 {
					break
				}
			}
		}
		for w.pendingLen > 0 && (utf8.FullRune(w.pending[:w.pendingLen]) || w.pendingLen == len(w.pending)) {
			r, size := utf8.DecodeRune(w.pending[:w.pendingLen])
			w.consumeRune(r)
			copy(w.pending[:], w.pending[size:w.pendingLen])
			w.pendingLen -= size
		}
	}
	for i := 0; i < len(p); {
		if p[i] < utf8.RuneSelf {
			w.consumeRune(rune(p[i]))
			i++
			continue
		}
		if !utf8.FullRune(p[i:]) {
			rem := len(p) - i
			copy(w.pending[w.pendingLen:], p[i:])
			w.pendingLen += rem
			break
		}
		r, size := utf8.DecodeRune(p[i:])
		w.consumeRune(r)
		i += size
	}
}

func countWordTokens(b []byte) int {
	count := 0
	inWord := false
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		i += size
		if r >= utf8.RuneSelf && unicode.Is(unicode.Han, r) {
			count++
			inWord = false
			continue
		}
		if unicode.IsLetter(r) {
			if !inWord {
				count++
				inWord = true
			}
		} else {
			inWord = false
		}
	}
	return count
}

type WrapperResult struct {
	Hash [16]byte
	// PrefixHash identifies a wrapper that ran past the scan cap, by the
	// leading content that was read. It is tagged apart from Hash so the two
	// can never collide, and it omits the tail, which truncation places.
	PrefixHash   [16]byte
	MiddleDigest promptDigest
	WrapperMask  uint16
	VetoMask     uint8
	FamilyCount  uint8
	Oversize     bool
	Eligible     bool // True when head(160B)+tail(160B)+middle(>=64B), >=8 tokens each edge, >=1 family
}

func (w *WrapperBuilder) Finalize() WrapperResult {
	w.Separate()
	res := WrapperResult{
		WrapperMask: w.WrapperMask,
		VetoMask:    w.VetoMask,
		FamilyCount: uint8(bits.OnesCount16(w.WrapperMask)),
		Oversize:    w.Oversize,
	}
	if w.Oversize {
		// The cap bounds cost, not judgement. Dropping the identity here let a
		// caller remove this axis by padding the prompt, and raising the cap
		// only moves that line. The head and the middle up to the cut are the
		// same for the same leading content, so they can identify it; the tail
		// cannot, because truncation is what decides where it falls.
		if w.headLen >= wrapperEdgeBytes {
			w.flushMiddle()
			mid16 := w.middleSHA.sum16(&w.hashTmp)
			var payload [4 + wrapperEdgeBytes + 16]byte
			payload[0], payload[1] = 0x01, 'P'
			binary.LittleEndian.PutUint16(payload[2:4], w.WrapperMask)
			copy(payload[4:4+wrapperEdgeBytes], w.head[:wrapperEdgeBytes])
			copy(payload[4+wrapperEdgeBytes:], mid16[:])
			sum := sha256.Sum256(payload[:])
			copy(res.PrefixHash[:], sum[:16])
			copy(res.MiddleDigest[:], mid16[:12])
		}
		return res
	}
	if w.totalNormBytes < 256 || w.headLen < wrapperEdgeBytes || w.tailLen < wrapperEdgeBytes || w.middleBytes < 64 {
		return res
	}
	// Linearize circular tail buffer onto stack (zero alloc).
	var tailOrdered [wrapperEdgeBytes]byte
	first := copy(tailOrdered[:], w.tail[w.tailPos:])
	copy(tailOrdered[first:], w.tail[:w.tailPos])

	headToks := countWordTokens(w.head[:w.headLen])
	tailToks := countWordTokens(tailOrdered[:])
	if headToks < 8 || tailToks < 8 || res.FamilyCount == 0 {
		return res
	}

	// Hash H(version, axis='B', wrapperMask, head, tail) on stack.
	var payload [4 + wrapperEdgeBytes + wrapperEdgeBytes]byte
	payload[0] = 0x01
	payload[1] = 'B'
	binary.LittleEndian.PutUint16(payload[2:4], w.WrapperMask)
	copy(payload[4:4+wrapperEdgeBytes], w.head[:wrapperEdgeBytes])
	copy(payload[4+wrapperEdgeBytes:], tailOrdered[:])
	sum := sha256.Sum256(payload[:])
	copy(res.Hash[:], sum[:16])

	w.flushMiddle()
	mid16 := w.middleSHA.sum16(&w.hashTmp)
	copy(res.MiddleDigest[:], mid16[:12])
	res.Eligible = true
	return res
}

// SaltResistantSimHashBuilder computes a 64-bit three-token-shingle SimHash
// identical in structure to SimHashBuilder, except that it filters out random
// dynamic salt tokens (UUIDs, ISO timestamps, >=16-char hex, >=8-digit numbers)
// before shingling so salt-padded Best-of-N prompts still collide in LSH.
// Kept separate from SimHashBuilder so existing PromptSimHash remains bit-for-bit stable.
type SaltResistantSimHashBuilder struct {
	weights     [64]int
	first       uint64
	second      uint64
	ValidTokens int
	ValidBytes  uint32
	tok         [maxNormalizerTokenBuf]byte
	tokLen      int
	tokOverflow bool
	pending     [utf8.UTFMax]byte
	pendingLen  int
	scanned     int
	Oversize    bool
}

func (b *SaltResistantSimHashBuilder) Reset() {
	*b = SaltResistantSimHashBuilder{}
}

func (b *SaltResistantSimHashBuilder) pushToken(word uint64, byteLen uint32) {
	b.ValidTokens++
	b.ValidBytes += byteLen
	if b.ValidTokens >= 3 {
		h := mix64(b.first ^ bits.RotateLeft64(b.second, 21) ^ bits.RotateLeft64(word, 43))
		for h != 0 {
			bit := bits.TrailingZeros64(h)
			b.weights[bit]++
			h &= h - 1
		}
	}
	b.first, b.second = b.second, word
}

func (b *SaltResistantSimHashBuilder) flushWord() {
	if b.tokLen == 0 && !b.tokOverflow {
		return
	}
	defer func() {
		b.tokLen = 0
		b.tokOverflow = false
	}()
	if b.tokOverflow {
		// Skip opaque overlong salt/hash tokens.
		return
	}
	tok := b.tok[:b.tokLen]
	if _, dynamic := isDynamicSaltToken(tok); dynamic {
		return
	}
	// Strip any trailing/leading hyphens and hash subwords cleanly so hyphenated words still shingle.
	start, end := 0, len(tok)
	for start < end && tok[start] == '-' {
		start++
	}
	for end > start && tok[end-1] == '-' {
		end--
	}
	if start >= end {
		return
	}
	h := fnvOffset
	for i := start; i < end; i++ {
		if tok[i] == '-' || tok[i] == ':' {
			if h != fnvOffset {
				b.pushToken(h, uint32(i-start))
				h = fnvOffset
			}
			start = i + 1
			continue
		}
		h = (h ^ uint64(tok[i])) * fnvPrime
	}
	if h != fnvOffset && start < end {
		b.pushToken(h, uint32(end-start))
	}
}

func (b *SaltResistantSimHashBuilder) consumeRune(r rune) {
	if r >= utf8.RuneSelf && unicode.Is(unicode.Han, r) {
		b.flushWord()
		b.pushToken((fnvOffset^uint64(r))*fnvPrime, uint32(utf8.RuneLen(r)))
		return
	}
	if unicode.IsLetter(r) || unicode.IsNumber(r) || (r == '-' && b.tokLen > 0) || (r == ':' && b.tokLen >= 10 && isDigit(b.tok[0])) {
		lr := unicode.ToLower(r)
		if !b.tokOverflow {
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], lr)
			if b.tokLen+n > len(b.tok) {
				b.tokOverflow = true
			} else {
				copy(b.tok[b.tokLen:], buf[:n])
				b.tokLen += n
			}
		}
		return
	}
	b.flushWord()
}

func (b *SaltResistantSimHashBuilder) flushPending() {
	for b.pendingLen > 0 {
		r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
		b.consumeRune(r)
		copy(b.pending[:], b.pending[size:b.pendingLen])
		b.pendingLen -= size
	}
}

func (b *SaltResistantSimHashBuilder) Separate() {
	b.flushPending()
	b.flushWord()
}

func (b *SaltResistantSimHashBuilder) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 || b.Oversize {
		return n, nil
	}
	if b.scanned+n > maxSaltSimScanBytes {
		rem := maxSaltSimScanBytes - b.scanned
		if rem > 0 {
			b.writeBounded(p[:rem])
		}
		b.scanned = maxSaltSimScanBytes
		b.Oversize = true
		return n, nil
	}
	b.scanned += n
	b.writeBounded(p)
	return n, nil
}

func (b *SaltResistantSimHashBuilder) WriteString(s string) {
	if len(s) == 0 || b.Oversize {
		return
	}
	var chunk [256]byte
	for len(s) > 0 && !b.Oversize {
		n := copy(chunk[:], s)
		_, _ = b.Write(chunk[:n])
		s = s[n:]
	}
}

func (b *SaltResistantSimHashBuilder) writeBounded(p []byte) {
	if b.pendingLen > 0 {
		for len(p) > 0 && b.pendingLen < len(b.pending) {
			b.pending[b.pendingLen] = p[0]
			b.pendingLen++
			p = p[1:]
			if utf8.FullRune(b.pending[:b.pendingLen]) {
				r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
				b.consumeRune(r)
				copy(b.pending[:], b.pending[size:b.pendingLen])
				b.pendingLen -= size
				if b.pendingLen == 0 {
					break
				}
			}
		}
		for b.pendingLen > 0 && (utf8.FullRune(b.pending[:b.pendingLen]) || b.pendingLen == len(b.pending)) {
			r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
			b.consumeRune(r)
			copy(b.pending[:], b.pending[size:b.pendingLen])
			b.pendingLen -= size
		}
	}
	for i := 0; i < len(p); {
		if p[i] < utf8.RuneSelf {
			b.consumeRune(rune(p[i]))
			i++
			continue
		}
		if !utf8.FullRune(p[i:]) {
			rem := len(p) - i
			copy(b.pending[b.pendingLen:], p[i:])
			b.pendingLen += rem
			break
		}
		r, size := utf8.DecodeRune(p[i:])
		b.consumeRune(r)
		i += size
	}
}

func (b *SaltResistantSimHashBuilder) Sum64() uint64 {
	final := *b
	final.Separate()
	if final.ValidTokens < 3 {
		return 0
	}
	var result uint64
	for i, weight := range final.weights {
		if weight*2 >= final.ValidTokens-2 {
			result |= 1 << i
		}
	}
	return result
}

func SaltResistantPromptSimHash(text string) (uint64, uint32, int) {
	var b SaltResistantSimHashBuilder
	b.WriteString(text)
	b.Separate()
	return b.Sum64(), b.ValidBytes, b.ValidTokens
}
