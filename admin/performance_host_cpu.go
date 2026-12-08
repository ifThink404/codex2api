package admin

import (
	"bufio"
	"bytes"
	"io"
	"math"
	"os"
	"runtime"
)

// /proc/stat is host-wide (subject to proc virtualization), not the process's
// affinity or cgroup quota. Count the visible cpuN lines for the denominator.
// guest and guest_nice are already included in user/nice: never add them again.
type performanceHostTicks struct {
	Ticks     [8]uint64 // user, nice, system, idle, iowait, irq, softirq, steal
	CPUs      int
	Available bool
}

type performanceHostReader struct {
	reader  *bufio.Reader
	limited io.LimitedReader
}

func (r *performanceHostReader) read() performanceHostTicks {
	if runtime.GOOS != "linux" {
		return performanceHostTicks{}
	}
	f, err := os.Open("/proc/stat")
	if err != nil {
		return performanceHostTicks{}
	}
	defer f.Close()
	return r.parse(f)
}

func (r *performanceHostReader) parse(source io.Reader) performanceHostTicks {
	r.limited = io.LimitedReader{R: source, N: 1 << 20}
	if r.reader == nil {
		r.reader = bufio.NewReaderSize(&r.limited, 4096)
	} else {
		r.reader.Reset(&r.limited)
	}
	defer func() { r.reader.Reset(nil); r.limited.R = nil }()
	line, err := r.reader.ReadSlice('\n')
	if err != nil {
		return performanceHostTicks{}
	}
	out, ok := parsePerformanceHostLine(line)
	if !ok {
		return performanceHostTicks{}
	}
	for i := 0; i <= 4096; i++ {
		line, err = r.reader.ReadSlice('\n')
		if len(line) < 4 || !bytes.Equal(line[:3], []byte("cpu")) || line[3] < '0' || line[3] > '9' {
			// Stop before the potentially huge interrupt counters line. A complete
			// CPU prefix is sufficient; no IRQ numbers or process enumeration.
			if len(line) > 0 || err == io.EOF && r.limited.N > 0 {
				out.Available = out.CPUs > 0
				return out
			}
			return performanceHostTicks{}
		}
		if err != nil {
			return performanceHostTicks{}
		}
		out.CPUs++
	}
	return performanceHostTicks{}
}

func parsePerformanceHostLine(line []byte) (out performanceHostTicks, ok bool) {
	if !bytes.HasPrefix(line, []byte("cpu ")) {
		return out, false
	}
	line = line[4:]
	for i := range out.Ticks {
		for len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			line = line[1:]
		}
		if len(line) == 0 || line[0] == '\n' {
			return out, i >= 4
		}
		var n uint64
		digits := 0
		for len(line) > 0 && line[0] >= '0' && line[0] <= '9' {
			d := uint64(line[0] - '0')
			if n > (math.MaxUint64-d)/10 {
				return out, false
			}
			n = n*10 + d
			line = line[1:]
			digits++
		}
		if digits == 0 || len(line) > 0 && line[0] != ' ' && line[0] != '\t' && line[0] != '\n' {
			return out, false
		}
		out.Ticks[i] = n
	}
	return out, true
}

func performanceHostDelta(now, before performanceHostTicks) (delta [8]float64, total float64, ok bool) {
	if !now.Available || !before.Available || now.CPUs != before.CPUs {
		return delta, 0, false
	}
	for i, n := range now.Ticks {
		// Linux documents that iowait may decrease. Invalidate this interval
		// instead of underflowing or fabricating a 100% spike.
		if n < before.Ticks[i] {
			return delta, 0, false
		}
		delta[i] = float64(n - before.Ticks[i])
		total += delta[i]
	}
	return delta, total, total > 0
}
