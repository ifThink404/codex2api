package jsonview

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func lateAttachment(prefix, n int) []byte {
	const item = `{"role":"user","content":"log run complete"},`
	return []byte(`{"input":[` + strings.Repeat(item, prefix/len(item)) + `{"type":"input_file","file_data":"data:application/octet-stream;base64,` + strings.Repeat("A", n) + `"}],"tail":true}`)
}

func TestLateAttachmentStillChecksSyntaxAndBudget(t *testing.T) {
	for _, prefix := range []int{16 << 10, 40 << 10, 96 << 10, 140 << 10} {
		full := lateAttachment(prefix, 1<<20)
		var examined int
		if !Validate(full, func(data []byte) bool { examined = len(data); return json.Valid(data) }) {
			t.Fatal("valid request rejected")
		}
		if prefix < largeValidationScratch && examined > largeValidationScratch {
			t.Fatalf("%d byte prefix caused %d byte validation", prefix, examined)
		}
		if prefix > largeValidationScratch && examined != len(full) {
			t.Fatal("oversize structure did not fall back")
		}
		for _, idx := range []int{prefix / 2, prefix + 77, len(full) / 2, len(full) - 20, len(full) - 1} {
			for _, c := range []byte{0, '\\', '"', 0x1f, 0xff} {
				bad := bytes.Clone(full)
				bad[idx] = c
				if Valid(bad) != json.Valid(bad) || Validate(bad, gjson.ValidBytes) != gjson.ValidBytes(bad) {
					t.Fatalf("grammar changed at %d, %x", idx, c)
				}
			}
		}
	}
}

func BenchmarkLateAttachmentValidation(b *testing.B) {
	raw := lateAttachment(48<<10, 20<<20)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		if !Valid(raw) {
			b.Fatal("valid input rejected")
		}
	}
}
