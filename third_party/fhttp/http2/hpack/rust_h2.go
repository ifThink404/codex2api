package hpack

import "io"

// SetRustH2Encoding selects the h2 0.4.19 encoder policy before first use.
// It does not change the decoder or the default encoder policy.
func (e *Encoder) SetRustH2Encoding(enabled bool) { e.rustH2 = enabled }

// BeginHeaderBlock resets HeaderMap duplicate-value tracking, not the connection
// table. Call under the same connection write lock as WriteField.
func (e *Encoder) BeginHeaderBlock() {
	e.rustLastName, e.rustLastIndex = "", 0
}

func (e *Encoder) setRustMaxDynamicTableSize(v uint32) {
	if v > e.maxSizeLimit {
		v = e.maxSizeLimit
	}
	if !e.tableSizeUpdate {
		if v == e.dynTab.maxSize {
			return
		}
		e.rustSizeMin, e.rustSizeMax = v, v
	} else if e.rustSizeMin == e.rustSizeMax {
		old := e.rustSizeMax
		if v > old && old <= e.dynTab.maxSize {
			e.rustSizeMax = v
		} else {
			e.rustSizeMin, e.rustSizeMax = v, v
		}
	} else if v < e.rustSizeMin {
		e.rustSizeMin, e.rustSizeMax = v, v
	} else {
		e.rustSizeMax = v
	}
	e.tableSizeUpdate = true
}

func rustSkipValueIndex(name string) bool {
	switch name {
	case ":path", "age", "authorization", "content-length", "etag",
		"if-modified-since", "if-none-match", "location", "cookie", "set-cookie":
		return true
	}
	return false
}

func (e *Encoder) writeRustField(f HeaderField) error {
	e.buf = e.buf[:0]
	if e.tableSizeUpdate {
		if e.rustSizeMin < e.rustSizeMax {
			e.dynTab.setMaxSize(e.rustSizeMin)
			e.buf = appendTableSize(e.buf, e.rustSizeMin)
		}
		e.dynTab.setMaxSize(e.rustSizeMax)
		e.buf = appendTableSize(e.buf, e.rustSizeMax)
		e.tableSizeUpdate = false
	}
	if f.Name == e.rustLastName && len(f.Name) > 0 && f.Name[0] != ':' {
		// HeaderMap yields later values without a name. Rust does not look up
		// or insert these values, even if their full value is already indexed.
		e.buf = appendRustLiteral(e.buf, f, e.rustLastIndex, false)
	} else {
		lookup := f
		lookup.Sensitive = false
		idx, exact := staticTable.search(lookup)
		if !exact {
			// The static table has several values for these names. Rust uses
			// the first name index when none of those values matches.
			switch f.Name {
			case ":method":
				idx = 2
			case ":path":
				idx = 4
			case ":scheme":
				idx = 6
			case ":status":
				idx = 8
			}
		}
		// Rust treats empty static values as name-only entries.
		if f.Value == "" {
			exact = false
		}
		if exact {
			e.buf = appendIndexed(e.buf, idx)
		} else if rustSkipValueIndex(f.Name) || uint64(f.Size())*4 > uint64(e.dynTab.maxSize)*3 {
			e.buf = appendRustLiteral(e.buf, f, idx, false)
		} else {
			dynamicIdx, dynamicExact := e.dynTab.table.search(lookup)
			if dynamicExact {
				idx = dynamicIdx + uint64(staticTable.len())
				e.buf = appendIndexed(e.buf, idx)
			} else {
				if dynamicIdx != 0 && (idx == 0 || f.Sensitive) {
					idx = dynamicIdx + uint64(staticTable.len())
				}
				insert := !f.Sensitive
				e.buf = appendRustLiteral(e.buf, f, idx, insert)
				if insert {
					e.dynTab.add(f)
					idx = uint64(staticTable.len()) + 1
				}
			}
		}
		e.rustLastName, e.rustLastIndex = f.Name, idx
	}
	n, err := e.w.Write(e.buf)
	if err == nil && n != len(e.buf) {
		return io.ErrShortWrite
	}
	return err
}

func appendRustLiteral(dst []byte, f HeaderField, idx uint64, indexing bool) []byte {
	first := len(dst)
	bits := byte(4)
	if indexing {
		bits = 6
	}
	dst = appendVarInt(dst, bits, idx)
	dst[first] |= encodeTypeByte(indexing, f.Sensitive)
	if idx == 0 {
		dst = appendRustString(dst, f.Name)
	}
	return appendRustString(dst, f.Value)
}

func appendRustString(dst []byte, value string) []byte {
	if value == "" {
		return append(dst, 0)
	}
	first := len(dst)
	dst = appendVarInt(dst, 7, HuffmanEncodeLength(value))
	dst[first] |= 0x80
	return AppendHuffmanString(dst, value)
}
