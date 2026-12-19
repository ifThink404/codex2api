package main

import (
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func isCompressedAssetFile(name string) bool {
	if !strings.HasPrefix(name, "assets/") {
		return false
	}
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".br")
	return base != name && (strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".css"))
}

// Inspect only the explicitly offered encodings and respect q=0 exclusions.
// Using identity for Range requests keeps offsets consistent with the original.
func assetEncodings(header string) [2]string {
	gzip, br, wildcard := -1.0, -1.0, -1.0
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		q := 1.0
		for param := range strings.SplitSeq(params, ";") {
			key, value, ok := strings.Cut(param, "=")
			if !strings.EqualFold(strings.TrimSpace(key), "q") {
				continue
			}
			n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if !ok || err != nil || !(n >= 0 && n <= 1) {
				q = 0
			} else {
				q = n
			}
			break
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip":
			gzip = q
		case "br":
			br = q
		case "*":
			wildcard = q
		}
	}
	if gzip < 0 {
		gzip = wildcard
	}
	if br < 0 {
		br = wildcard
	}
	var offered [2]string
	if br > 0 {
		offered[0] = "br"
	}
	if gzip > 0 {
		offered[1] = "gzip"
	}
	if gzip > br {
		offered[0], offered[1] = offered[1], offered[0]
	}
	return offered
}

// Serve a build-time representation only after the caller has verified that
// the uncompressed asset exists. Old dist directories remain supported.
func serveCompressedAsset(w http.ResponseWriter, r *http.Request, files fs.FS, name string) bool {
	if !strings.HasPrefix(name, "assets/") || !fs.ValidPath(name) {
		return false
	}
	contentType := "text/javascript; charset=utf-8"
	if strings.HasSuffix(name, ".css") {
		contentType = "text/css; charset=utf-8"
	} else if !strings.HasSuffix(name, ".js") {
		return false
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Header.Get("Range") != "" {
		return false
	}
	for _, encoding := range assetEncodings(strings.Join(r.Header.Values("Accept-Encoding"), ",")) {
		if encoding == "" {
			continue
		}
		suffix := ".br"
		if encoding == "gzip" {
			suffix = ".gz"
		}
		f, err := files.Open(name + suffix)
		if err != nil {
			continue
		}
		rs, ok := f.(io.ReadSeeker)
		fi, err := f.Stat()
		if !ok || err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
			f.Close()
			continue
		}
		defer f.Close()
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Encoding", encoding)
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		http.ServeContent(w, r, name, time.Time{}, rs)
		return true
	}
	return false
}
