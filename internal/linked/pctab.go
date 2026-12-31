package linked

import (
	"encoding/binary"
	"errors"
)

var errBudget = errors.New("the pc tables are too large for a file of this size")

// budget bounds the work on pc tables. Functions may share tables, so without
// a bound a small hostile file could ask for unlimited work.
type budget struct{ left int }

func (b *budget) take(n int) bool {
	b.left -= n
	return b.left >= 0
}

// run is a range of offsets in a function with one value.
type run struct {
	start, end uint64
	val        int32
}

// pcRuns decodes the pc-value table at off in pctab (see runtime.step).
// limit is the largest offset that is possible.
func pcRuns(pctab []byte, off uint32, quantum, limit uint64, b *budget) ([]run, error) {
	bad := errors.New("bad pc-value table")
	if off == 0 || uint64(off) >= uint64(len(pctab)) {
		return nil, bad
	}
	p := pctab[off:]
	var runs []run
	val, pc := int32(-1), uint64(0)
	for first := true; ; first = false {
		uv, n := binary.Uvarint(p)
		if n <= 0 || uv > 0xffffffff {
			return nil, bad
		}
		if uv == 0 && !first {
			return runs, nil
		}
		p = p[n:]
		val += int32(-(uint32(uv) & 1) ^ (uint32(uv) >> 1))
		d, n := binary.Uvarint(p)
		if n <= 0 || d > limit || d*quantum > limit-pc {
			return nil, bad
		}
		p = p[n:]
		if !b.take(1) {
			return nil, errBudget
		}
		if d > 0 {
			runs = append(runs, run{pc, pc + d*quantum, val})
			pc += d * quantum
		}
	}
}

// valueAt returns the value at offset off, and false if the table does not cover it.
func valueAt(runs []run, off uint64) (int32, bool) {
	lo, hi := 0, len(runs)
	for lo < hi {
		if mid := (lo + hi) / 2; runs[mid].end <= off {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == len(runs) {
		return 0, false
	}
	return runs[lo].val, true
}
