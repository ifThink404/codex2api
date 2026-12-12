package anticyber

import (
	"math/bits"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codex2api/security/promptfilter"
)

const (
	cyberFNVOffset = uint64(14695981039346656037)
	cyberFNVPrime  = uint64(1099511628211)
	minSketchSize  = 8
)

func promptfilterRedact(text string) string {
	return promptfilter.RedactedPreview(text, 4096)
}

// SaltResistantSimHash computes a 64-bit SimHash over anti-salt normalized text.
// Unigram features carry the dominant weight so local insertions or deletions do
// not shift every downstream 3-shingle out of phase, while bigram and 3-shingle
// context features preserve local ordering discrimination. It also returns a
// bottom-8 MinHash token sketch used to corroborate wider short-text matches.
func SaltResistantSimHash(text string) (sim uint64, validRunes int, tokens int) {
	sim, validRunes, tokens, _ = SaltResistantSimHashWithSketch(text)
	return sim, validRunes, tokens
}

func SaltResistantSimHashWithSketch(text string) (sim uint64, validRunes int, tokens int, sketch [minSketchSize]uint64) {
	for i := range sketch {
		sketch[i] = ^uint64(0)
	}
	s := foldWidthAndCase(StripSalts(text))
	var weights [64]int
	var first, second uint64
	var wordHash uint64
	inWord := false
	wordLen := 0
	allDigits := true
	allHex := true

	insertSketch := func(h uint64) {
		m := mix64Cyber(h ^ 0x6a09e667f3bcc909)
		if m >= sketch[minSketchSize-1] {
			return
		}
		for i := 0; i < minSketchSize; i++ {
			if sketch[i] == m {
				return
			}
			if m < sketch[i] {
				copy(sketch[i+1:], sketch[i:minSketchSize-1])
				sketch[i] = m
				return
			}
		}
	}
	addFeature := func(h uint64, weight int) {
		h = mix64Cyber(h)
		for h != 0 {
			bit := bits.TrailingZeros64(h)
			weights[bit] += weight
			h &= h - 1
		}
	}
	push := func(h uint64) {
		tokens++
		insertSketch(h)
		addFeature(h^0x9e3779b97f4a7c15, 4)
		if tokens >= 2 {
			addFeature(first^bits.RotateLeft64(h, 17)^0x517cc1b727220a95, 1)
		}
		if tokens >= 3 {
			addFeature(first^bits.RotateLeft64(second, 21)^bits.RotateLeft64(h, 43), 1)
		}
		first, second = second, h
	}
	flush := func() {
		if !inWord {
			return
		}
		h := wordHash
		skip := (wordLen >= 16 && allHex) || (wordLen >= 8 && allDigits)
		inWord = false
		wordHash = 0
		wordLen = 0
		allDigits = true
		allHex = true
		if !skip {
			push(h)
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			validRunes++
		}
		if r >= utf8.RuneSelf && unicode.Is(unicode.Han, r) {
			flush()
			push((cyberFNVOffset ^ uint64(r)) * cyberFNVPrime)
			continue
		}
		if r < 128 && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			if !inWord {
				wordHash = cyberFNVOffset
				inWord = true
			}
			wordHash = (wordHash ^ uint64(r)) * cyberFNVPrime
			wordLen++
			if r < '0' || r > '9' {
				allDigits = false
			}
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				allHex = false
			}
			continue
		}
		flush()
	}
	flush()
	if tokens < 3 {
		return 0, validRunes, tokens, sketch
	}
	totalWeight := tokens*4 + (tokens - 1) + (tokens - 2)
	for i, w := range weights {
		if w*2 >= totalWeight {
			sim |= 1 << i
		}
	}
	return sim, validRunes, tokens, sketch
}

func emptySketch() (s [minSketchSize]uint64) {
	for i := range s {
		s[i] = ^uint64(0)
	}
	return s
}

func sketchOverlap(a, b [minSketchSize]uint64) int {
	i, j, shared := 0, 0, 0
	for i < minSketchSize && j < minSketchSize {
		if a[i] == ^uint64(0) || b[j] == ^uint64(0) {
			break
		}
		if a[i] == b[j] {
			shared++
			i++
			j++
		} else if a[i] < b[j] {
			i++
		} else {
			j++
		}
	}
	return shared
}

func mix64Cyber(v uint64) uint64 {
	v ^= v >> 30
	v *= 0xbf58476d1ce4e5b9
	v ^= v >> 27
	v *= 0x94d049bb133111eb
	return v ^ (v >> 31)
}

func isGenericShortInstruction(norm string) bool {
	norm = strings.TrimSpace(norm)
	if utf8.RuneCountInString(norm) < 14 {
		return true
	}
	switch norm {
	case "继续", "继续查", "继续吧", "速度继续吧", "继续处理", "继续往下", "继续修复", "继续执行", "接着继续",
		"好", "好的", "好嘞", "嗯", "嗯嗯", "是", "是的", "不是", "行", "可以", "确认", "确定", "收到",
		"重试", "重试下", "重试一下", "再试一次", "再试试", "再来一次",
		"为啥不能接入", "为什么不能接入", "为啥不行", "为什么不行", "怎么回事", "什么原因", "还是不行",
		"config目录需要更新", "就是config目录需要更新", "就是config目录需要更新需要更新的点有哪些",
		"需要更新的点有哪些", "需要更新哪些", "怎么更新", "如何更新",
		"continue", "goon", "retry", "tryagain", "yes", "ok", "okay", "next", "proceed", "confirm", "confirmed",
		"请求链路都确认一下", "按系统消息里给出的规格产出交付物直接从交付物第一行开始",
		"继续从交付物第一行写下去", "对去做啊那等啥呢啊", "继续你抓到了什么":
		return true
	}
	if utf8.RuneCountInString(norm) <= 32 {
		for _, prefix := range []string{"继续", "接着", "重试", "就是config目录需要更新", "config目录需要更新"} {
			if strings.HasPrefix(norm, prefix) {
				return true
			}
		}
	}
	return false
}
