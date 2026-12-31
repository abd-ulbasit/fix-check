package linked

import (
	"slices"
	"sort"
	"strings"
)

const (
	sttObject, sttFunc = 1, 2
	walkLimit          = 1000 // how far a lookup goes back through nested symbols
)

type symbol struct {
	name        string
	value, size uint64
}

type symtab struct {
	present bool
	funcs   []symbol // sorted by address
	data    []symbol // sorted by address, with no containers of other symbols
	maxEnd  []uint64 // maxEnd[i] is the highest end among data[:i+1]
	byName  map[string][]symbol
}

func readSymbols(img *image) symtab {
	t := symtab{present: len(img.syms) > 24, byName: map[string][]symbol{}}
	// Names are cut out of one shared string, found by the positions of the
	// zero bytes, so a hostile table cannot make us copy or scan it again and again.
	names := string(img.strs)
	var ends []int
	for i := 0; i < len(names); i++ {
		if names[i] == 0 {
			ends = append(ends, i)
		}
	}
	for b := img.syms; len(b) >= 24; b = b[24:] {
		off := int(le.Uint32(b))
		i := sort.SearchInts(ends, off)
		if off >= len(names) || i == len(ends) || le.Uint16(b[6:]) == 0 {
			continue
		}
		s := symbol{names[off:ends[i]], le.Uint64(b[8:]), le.Uint64(b[16:])}
		typ := b[4] & 0xf
		if typ == sttFunc {
			t.funcs = append(t.funcs, s)
		}
		if typ == sttObject && s.size > 0 && s.value+s.size > s.value && !carrier(s.name) {
			t.data = append(t.data, s)
		}
		if s.name == "go:main.inittasks" || s.name == "go:func.*" || s.name == "go.func.*" || s.name == "runtime.text" {
			t.byName[s.name] = append(t.byName[s.name], s)
		}
	}
	byAddr := func(a, b symbol) int { return cmpU(a.value, b.value) }
	slices.SortStableFunc(t.funcs, byAddr)
	slices.SortStableFunc(t.data, byAddr)
	end := uint64(0)
	for _, s := range t.data {
		end = max(end, s.value+s.size)
		t.maxEnd = append(t.maxEnd, end)
	}
	return t
}

// carrier says that a symbol only marks a region that holds other things.
func carrier(name string) bool {
	return strings.HasSuffix(name, ".*") || strings.HasSuffix(name, ":*") // go:string.*, type:*
}

// one returns the value of the only symbol with this name.
func (t *symtab) one(name string) (symbol, bool) {
	if s := t.byName[name]; len(s) == 1 {
		return s[0], true
	}
	return symbol{}, false
}

// at returns the smallest data symbol that holds addr, if exactly one is smallest.
func (t *symtab) at(addr uint64) (symbol, bool) {
	var best symbol
	found, twice := false, false
	i := sort.Search(len(t.data), func(i int) bool { return t.data[i].value > addr }) - 1
	for n := 0; i >= 0 && t.maxEnd[i] > addr; i, n = i-1, n+1 {
		if n == walkLimit {
			return symbol{}, false
		}
		s := t.data[i]
		if addr-s.value >= s.size {
			continue
		}
		switch {
		case !found || s.size < best.size:
			best, found, twice = s, true, false
		case s.size == best.size && s != best:
			twice = true
		}
	}
	return best, found && !twice
}

// funcName finds the name and ABI of the function symbol for the code at
// [entry, end) that pclntab calls name. The linker adds ".abi0" to the ABI0 one
// of two functions that share a name.
func (t *symtab) funcName(name string, entry, end uint64) (full, abi string) {
	i := sort.Search(len(t.funcs), func(i int) bool { return t.funcs[i].value >= entry })
	for ; i < len(t.funcs) && t.funcs[i].value == entry; i++ {
		s := t.funcs[i]
		if s.size != end-entry {
			continue
		}
		n, a := s.name, ""
		if x, ok := strings.CutSuffix(n, ".abi0"); ok {
			n, a = x, "ABI0"
		} else if x, ok := strings.CutSuffix(n, ".abiinternal"); ok {
			n, a = x, "ABIInternal"
		}
		if full != "" && (full != n || abi != a) {
			return "", "" // two different symbols for the same code
		}
		full, abi = n, a
	}
	return full, abi
}
