package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCompressedAdminAssetNegotiation(t *testing.T) {
	const name = "assets/entry-abc.js"
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write([]byte("console.log(7)"))
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{name + ".gz": {Data: compressed.Bytes()}, name + ".br": {Data: []byte("brotli-example")}, "assets/test.css.gz": {Data: compressed.Bytes()}}
	for _, tt := range []struct{ enc, expect string }{
		{"", ""}, {"identity", ""}, {"gzip", "gzip"}, {"gzip, br", "br"}, {"gzip;q=1, br;q=0.2", "gzip"},
		{"br;q=0, gzip;q=0, *;q=1", ""}, {"br;q=0, *;q=1", "gzip"}, {"BR;q=invalid, GZIP", "gzip"},
		{"deflate, x-gzipx", ""}, {"gzip;q=0, br;q=NaN", ""}, {"gzip; q=0.000", ""},
	} {
		r := httptest.NewRequest("GET", "/admin/"+name, nil)
		w := httptest.NewRecorder()
		r.Header.Set("Accept-Encoding", tt.enc)
		w.Header().Set("Vary", "Origin")
		ok := serveCompressedAsset(w, r, files, name)
		if ok != (tt.expect != "") || w.Header().Get("Content-Encoding") != tt.expect {
			t.Fatalf("encoding %q got %v %v", tt.enc, ok, w.Header())
		}
		if strings.Join(w.Header().Values("Vary"), ",") != "Origin,Accept-Encoding" {
			t.Fatalf("missing Vary: %v", w.Header())
		}
		if !ok {
			continue
		}
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
			t.Fatalf("unexpected response %v", w.Result())
		}
		if tt.expect == "gzip" {
			rd, err := gzip.NewReader(w.Body)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rd)
			rd.Close()
			if err != nil || string(got) != "console.log(7)" {
				t.Fatalf("bad gzip: %q %v", got, err)
			}
		}
	}
	for _, path := range []string{"index.html", "api/secret.js", "assets/missing.js", "assets/../secret.js", "assets/test.svg", name + ".gz"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		if serveCompressedAsset(httptest.NewRecorder(), r, files, path) {
			t.Fatalf("unexpected encoded path %s", path)
		}
	}
	if !isCompressedAssetFile(name+".br") || !isCompressedAssetFile(name+".gz") || isCompressedAssetFile(name) {
		t.Fatal("app asset path handling")
	}
	r := httptest.NewRequest("HEAD", "/admin/assets/test.css", nil)
	r.Header.Set("Accept-Encoding", "br, gzip")
	w := httptest.NewRecorder()
	if !serveCompressedAsset(w, r, files, "assets/test.css") || w.Body.Len() != 0 || w.Header().Get("Content-Encoding") != "gzip" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") || w.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD %v", w.Result())
	}
	r.Header.Set("Range", "bytes=0-3")
	if serveCompressedAsset(httptest.NewRecorder(), r, files, name) {
		t.Fatal("Range used an encoded representation")
	}
}
