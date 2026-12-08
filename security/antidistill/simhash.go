package antidistill

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/bits"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	fnvOffset = uint64(14695981039346656037)
	fnvPrime  = uint64(1099511628211)
)

func hashString(s string) uint64 {
	h := fnvOffset
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * fnvPrime
	}
	return h
}

// SimHashBuilder incrementally computes the same 64-bit SimHash as PromptSimHash
// with bounded stack memory and zero heap allocations across streamed chunks.
type SimHashBuilder struct {
	weights       [64]int
	first, second uint64
	tokens        int
	wordHash      uint64
	inWord        bool
	pending       [utf8.UTFMax]byte
	pendingLen    int
}

func (b *SimHashBuilder) Reset() {
	*b = SimHashBuilder{}
}

func (b *SimHashBuilder) pushToken(word uint64) {
	b.tokens++
	if b.tokens >= 3 {
		h := mix64(b.first ^ bits.RotateLeft64(b.second, 21) ^ bits.RotateLeft64(word, 43))
		for h != 0 {
			bit := bits.TrailingZeros64(h)
			b.weights[bit]++
			h &= h - 1
		}
	}
	b.first, b.second = b.second, word
}

func (b *SimHashBuilder) flushWord() {
	if b.inWord {
		b.pushToken(b.wordHash)
		b.wordHash = 0
		b.inWord = false
	}
}

func (b *SimHashBuilder) consumeRune(r rune) {
	if r >= utf8.RuneSelf && unicode.Is(unicode.Han, r) {
		b.flushWord()
		b.pushToken((fnvOffset ^ uint64(r)) * fnvPrime)
		return
	}
	if unicode.IsLetter(r) || unicode.IsNumber(r) {
		if !b.inWord {
			b.wordHash = fnvOffset
			b.inWord = true
		}
		b.wordHash = (b.wordHash ^ uint64(unicode.ToLower(r))) * fnvPrime
		return
	}
	b.flushWord()
}

// Separate finishes any pending UTF-8 bytes and word token so adjacent fields do
// not fuse across chunk boundaries.
func (b *SimHashBuilder) Separate() {
	b.flushPending()
	b.flushWord()
}

func (b *SimHashBuilder) flushPending() {
	for b.pendingLen > 0 {
		r, size := utf8.DecodeRune(b.pending[:b.pendingLen])
		b.consumeRune(r)
		copy(b.pending[:], b.pending[size:b.pendingLen])
		b.pendingLen -= size
	}
}

func (b *SimHashBuilder) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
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
	return n, nil
}

func (b *SimHashBuilder) WriteString(s string) {
	if len(s) == 0 {
		return
	}
	if b.pendingLen > 0 {
		for len(s) > 0 && b.pendingLen < len(b.pending) {
			b.pending[b.pendingLen] = s[0]
			b.pendingLen++
			s = s[1:]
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
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			b.consumeRune(rune(s[i]))
			i++
			continue
		}
		if !utf8.FullRuneInString(s[i:]) {
			rem := len(s) - i
			copy(b.pending[b.pendingLen:], s[i:])
			b.pendingLen += rem
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		b.consumeRune(r)
		i += size
	}
}

func (b *SimHashBuilder) Sum64() uint64 {
	// Finalize on a copy so Sum64 is non-destructive if called repeatedly.
	final := *b
	final.Separate()
	if final.tokens < 3 {
		return 0
	}
	var result uint64
	for i, weight := range final.weights {
		if weight*2 >= final.tokens-2 {
			result |= 1 << i
		}
	}
	return result
}

// PromptSimHash fingerprints normalized three-word shingles. Punctuation and case
// changes do not affect the fingerprint. Ideographs each form a token without spaces.
func PromptSimHash(text string) uint64 {
	var b SimHashBuilder
	b.WriteString(text)
	return b.Sum64()
}

func mix64(v uint64) uint64 {
	v ^= v >> 30
	v *= 0xbf58476d1ce4e5b9
	v ^= v >> 27
	v *= 0x94d049bb133111eb
	return v ^ (v >> 31)
}

type promptDigest [12]byte

func (d promptDigest) String() string {
	if d == (promptDigest{}) {
		return ""
	}
	return hex.EncodeToString(d[:])
}

type fingerprint struct {
	digest  promptDigest
	sim     uint64
	context uint64
	length  uint32
}

func (p fingerprint) near(other fingerprint, distance int) bool {
	if p.sim == 0 || other.sim == 0 || p.context != other.context {
		return false
	}
	small, large := min(p.length, other.length), max(p.length, other.length)
	return uint64(large)*5 <= uint64(small)*6 && bits.OnesCount64(p.sim^other.sim) <= distance
}

func fingerprintPrompt(in RequestInput, length int, duplicateEligible bool, cfg *compiledConfig) fingerprint {
	model := strings.ToLower(strings.TrimSpace(in.Model))
	system := strings.TrimSpace(in.SystemPromptHash)
	p := fingerprint{length: uint32(min(max(0, length), math.MaxUint32)), context: hashString(model) ^ bits.RotateLeft64(hashString(system), 17)}
	supplied := strings.TrimSpace(in.PromptHash)
	var digest promptDigest
	switch {
	case supplied != "":
		// Proxy extractors already provide a full-payload digest, truncated to 96 bits.
		if len(supplied) != 24 && len(supplied) != 64 {
			digest = digestString(supplied)
		} else if _, err := hex.Decode(digest[:], []byte(supplied[:24])); err != nil {
			digest = digestString(supplied)
		}
	case length <= len(in.PromptText):
		digest = normalizedDigest(model, in.PromptText)
	}
	if digest != (promptDigest{}) && (system != "" || supplied != "") {
		// Namespace supplied hashes even when a caller fingerprints only the user payload.
		var contextual [20]byte
		binary.LittleEndian.PutUint64(contextual[:8], p.context)
		copy(contextual[8:], digest[:])
		sum := sha256.Sum256(contextual[:])
		digest = promptDigest(sum[:12])
	}
	p.digest = digest
	if duplicateEligible && cfg.NearDuplicateEnabled {
		p.sim = in.PromptSimHash
		// An identical 4 KiB prefix cannot establish similarity between different long turns.
		if p.sim == 0 && length <= len(in.PromptText) {
			p.sim = PromptSimHash(in.PromptText)
		}
	}
	if p.digest == (promptDigest{}) && p.sim != 0 && in.PromptSimHash != 0 {
		// A whole-prompt SimHash can identify a candidate even if only a text
		// excerpt is available. Length and context still gate each near match.
		var identity [20]byte
		binary.LittleEndian.PutUint64(identity[:8], p.context)
		binary.LittleEndian.PutUint64(identity[8:16], p.sim)
		binary.LittleEndian.PutUint32(identity[16:], p.length)
		sum := sha256.Sum256(identity[:])
		p.digest = promptDigest(sum[:12])
	}
	return p
}

func digestString(s string) promptDigest {
	sum := sha256.Sum256([]byte(s))
	return promptDigest(sum[:12])
}

// The fallback sees at most a 4 KiB excerpt. Normalize into a bounded stack
// buffer to avoid allocating a slice of strings for every single word.
func normalizedDigest(model, text string) promptDigest {
	var buf [256]byte
	h := sha256.New()
	h.Write([]byte(model))
	h.Write([]byte{0})
	n := 0
	space, started := false, false
	for _, r := range text {
		if unicode.IsSpace(r) {
			space = started
			continue
		}
		if n+1+utf8.UTFMax > len(buf) {
			h.Write(buf[:n])
			n = 0
		}
		started = true
		r = unicode.ToLower(r)
		if space {
			buf[n] = ' '
			n++
			space = false
		}
		if r < utf8.RuneSelf {
			buf[n] = byte(r)
			n++
		} else {
			n += utf8.EncodeRune(buf[n:], r)
		}
	}
	if !started {
		return promptDigest{}
	}
	h.Write(buf[:n])
	var sum [sha256.Size]byte
	return promptDigest(h.Sum(sum[:0])[:12])
}
