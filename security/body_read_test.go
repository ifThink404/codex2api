package security

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func TestReadRequestBodyPreservesReaderContract(t *testing.T) {
	data := bytes.Repeat([]byte("payload"), 24000)
	fault := errors.New("transport stopped")
	for _, tc := range []struct {
		name   string
		hint   int64
		length int
		err    error
	}{
		{"exact", int64(len(data)), len(data), nil},
		{"chunked", -1, len(data), nil},
		{"longer", 70 << 10, len(data), nil},
		{"shorter", 8 << 20, 5000, nil},
		{"header_only", 48 << 20, 0, nil},
		{"truncated", 48 << 20, 5000, io.ErrUnexpectedEOF},
		{"error_at_declared_end", int64(len(data)), len(data), fault},
		{"early_error", 128 << 10, 95, fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := data[:tc.length]
			var r io.Reader = bytes.NewReader(want)
			if tc.err != nil {
				r = io.MultiReader(r, iotest.ErrReader(tc.err))
			}
			got, err := ReadRequestBody(r, tc.hint)
			if !bytes.Equal(got, want) || err != tc.err {
				t.Fatalf("returned %d bytes, err %v, want %d and %v", len(got), err, len(want), tc.err)
			}
			if tc.hint > 1<<20 && cap(got) >= 1<<20 {
				t.Fatalf("short read retained %d bytes", cap(got))
			}
			if reservedBodyReads.Load() != 0 {
				t.Fatal("completed read retained reservation")
			}
		})
	}
}

func TestReadRequestBodySaturatedAndLimited(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 131072)
	reservedBodyReads.Store(declaredBodyReadBudget)
	t.Cleanup(func() { reservedBodyReads.Store(0) })
	const limit = 65536
	got, err := ReadRequestBody(io.LimitReader(bytes.NewReader(data), limit+1), limit)
	if err != nil || len(got) != limit+1 || reservedBodyReads.Load() != declaredBodyReadBudget {
		t.Fatalf("fallback returned %d bytes, err %v, reserved %d", len(got), err, reservedBodyReads.Load())
	}
}
