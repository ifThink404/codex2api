package anticyber

import (
	"strings"

	"github.com/codex2api/security/promptfilter"
)

const DefaultNotice200Message = promptfilter.AntiReverseNotice200Message

func BuildNotice200Content() SoftLoopContent {
	text := DefaultNotice200Message
	tokens := EstimateTextTokens(text)
	rawChunks := strings.SplitAfter(text, "\n")
	chunks := make([]string, 0, len(rawChunks))
	for _, c := range rawChunks {
		if c != "" {
			chunks = append(chunks, c)
		}
	}
	return SoftLoopContent{
		Text:         text,
		Preamble:     text,
		OutputTokens: tokens,
		Chunks:       chunks,
	}
}
