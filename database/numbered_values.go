package database

import (
	"strconv"
	"strings"
)

// All row counts borrow prefixes of one bounded, immutable SQL template.
// Only placeholders are retained here, never values or request data.
type numberedValuesQuery struct {
	prefix  string
	columns int
	query   string
	ends    []int
}

func newNumberedValuesQuery(prefix string, columns, maxRows int) *numberedValuesQuery {
	var out strings.Builder
	out.Grow(len(prefix) + maxRows*columns*8)
	out.WriteString(prefix)
	ends := make([]int, maxRows+1)
	ends[0] = out.Len()
	var digits [20]byte
	for row := 0; row < maxRows; row++ {
		if row > 0 {
			out.WriteByte(',')
		}
		out.WriteByte('(')
		for column := 0; column < columns; column++ {
			if column > 0 {
				out.WriteString(", ")
			}
			out.WriteByte('$')
			out.Write(strconv.AppendInt(digits[:0], int64(row*columns+column+1), 10))
		}
		out.WriteByte(')')
		ends[row+1] = out.Len()
	}
	return &numberedValuesQuery{prefix: prefix, columns: columns, query: out.String(), ends: ends}
}

func (query *numberedValuesQuery) forRows(rows int) string {
	if rows >= len(query.ends) {
		// Callers normally chunk to the fixed maximum. Preserve the helper's
		// compatibility for a larger internal batch without growing a cache.
		return newNumberedValuesQuery(query.prefix, query.columns, rows).query
	}
	return query.query[:query.ends[rows]]
}
