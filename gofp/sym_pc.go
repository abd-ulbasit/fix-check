package gofp

import (
	"encoding/binary"
	"slices"

	"fixcheck/internal/objfile"
)

// pcRange says that the table has val from the end of the range before up to end (in instruction units).
type pcRange struct {
	end uint64
	val int32
}

// pcValues reads a pc-value table (cmd/internal/obj/pcln.go). ok is false if it is cut off.
func pcValues(t []byte) (res []pcRange, ok bool) {
	val, pc := int32(-1), uint64(0)
	for first := true; len(t) > 0; first = false {
		u, n := binary.Uvarint(t)
		if n <= 0 {
			return res, false
		}
		if t = t[n:]; u == 0 && !first {
			return res, true
		}
		val += int32(uint32(u>>1) ^ -uint32(u&1))
		d, n := binary.Uvarint(t)
		if n <= 0 {
			return res, false
		}
		t, pc = t[n:], pc+d
		res = append(res, pcRange{pc, val})
	}
	return res, len(res) == 0
}

// learnFiles finds the file names behind the numbers of the pc-file tables. A function record lists the names of its
// files in the order of their numbers. If its table uses as many numbers as it lists names, the two match up, and
// that holds for every function of the same object.
func (b *builder) learnFiles() {
	for _, s := range b.a.src.Syms {
		for len(b.files) <= s.Object {
			b.files = append(b.files, map[int32]string{})
		}
		if s.Func == nil {
			continue
		}
		ranges, ok := pcValues(s.Func.PCFile)
		used := fileNumbers(ranges)
		if ok && len(used) == len(s.Func.Files) {
			learn(b.files[s.Object], used, s.Func)
		}
	}
}

func fileNumbers(ranges []pcRange) []int32 {
	var used []int32
	for _, r := range ranges {
		used = append(used, r.val)
	}
	slices.Sort(used)
	return slices.Compact(used)
}

func learn(table map[int32]string, used []int32, f *objfile.FuncInfo) {
	for i, n := range used {
		table[n] = f.Files[i]
	}
}
