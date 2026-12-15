package security

import (
	"bytes"
	"errors"
	"io"
	"sync"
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

type limitedFaultReader struct {
	data []byte
	err  error
}

func (r *limitedFaultReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, r.err
	}
	return n, nil
}

func TestBodyReadSaturatedPagesAndLateErrors(t *testing.T) {
	fault := errors.New("last transport read")
	for _, held := range []int64{0, declaredBodyReadBudget} {
		reservedBodyReads.Store(held)
		for _, size := range []int{1, 4095, 4096, 4097, 4096 + bodyReadPageSize, 2*bodyReadPageSize - 1, 8*bodyReadPageSize + 1} {
			source := bytes.Repeat([]byte("z"), size)
			for _, hint := range []int64{8192, int64(size), 1 << 20} {
				got, err := ReadRequestBody(&limitedFaultReader{source, fault}, hint)
				if err != fault || !bytes.Equal(got, source) || reservedBodyReads.Load() != held {
					reservedBodyReads.Store(0)
					t.Fatalf("size=%d hint=%d held=%d n=%d err=%v", size, hint, held, len(got), err)
				}
			}
		}
		reservedBodyReads.Store(0)
	}
}

func TestBodyReadConcurrentOwnership(t *testing.T) {
	reservedBodyReads.Store(declaredBodyReadBudget)
	t.Cleanup(func() { reservedBodyReads.Store(0) })
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := bytes.Repeat([]byte{byte(i + 1)}, (4+i)*bodyReadPageSize+119)
			for range 6 {
				got, err := ReadRequestBody(bytes.NewReader(own), int64(len(own)))
				if err != nil || !bytes.Equal(got, own) {
					t.Error("corrupt read")
					return
				}
				clear(got)
			}
		}()
	}
	wg.Wait()
	if reservedBodyReads.Load() != declaredBodyReadBudget {
		t.Fatal("leaked reservation")
	}
	for len(bodyReadPages) > 0 {
		p := <-bodyReadPages
		if !bytes.Equal(p[:], make([]byte, len(p))) {
			t.Fatal("uncleared idle page")
		}
	}
}
