package linked

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The layouts follow runtime.moduledata and runtime.pcHeader of each release.

const (
	magic118, magic120 = 0xfffffff0, 0xfffffff1
	headerSize         = 72
)

// minorVersion returns N of "go1.N...", for the releases whose layouts are known.
func minorVersion(v string) (int, error) {
	rest, ok := strings.CutPrefix(v, "go1.")
	n := 0
	for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
		n++
	}
	minor, err := strconv.Atoi(rest[:n])
	if !ok || err != nil || minor < 18 || minor > 27 {
		return 0, fmt.Errorf("unsupported Go version %q (1.18 to 1.27 are known)", v)
	}
	return minor, nil
}

func gofuncWord(minor int) uint64 {
	switch {
	case minor <= 19:
		return 38
	case minor <= 26:
		return 40
	}
	return 43 // 1.27 added typedesclen, itaboffset and itabsize
}

// typesWords gives the fields types and etypes.
func typesWords(minor int) (start, end int) {
	switch {
	case minor <= 19:
		return 35, 36
	case minor <= 26:
		return 37, 38 // 1.20 added covctrs and ecovctrs
	}
	return 37, 39 // 1.27 put typedesclen between them
}

// module is what moduledata and pcHeader say about the program.
type module struct {
	text, etext      uint64
	types            uint64 // 0: the record does not say
	gofunc           uint64
	rodata           uint64 // the word before gofunc in every release
	funcnames, cutab []byte
	filetab, pctab   []byte
	pcln             []byte // _func records; starts with ftab
	nfunc            int
}

// isHeader says whether a pclntab header can start at addr.
func isHeader(img *image, minor int, addr uint64) bool {
	h, ok := img.at(addr, headerSize)
	if !ok {
		return false
	}
	quantum := byte(1)
	if img.arch == "arm64" {
		quantum = 4
	}
	want := uint32(magic120)
	if minor < 20 {
		want = magic118
	}
	return le.Uint32(h) == want && h[4] == 0 && h[5] == 0 && h[6] == quantum && h[7] == 8
}

// moduleAt checks that the words at md describe the pclntab at head.
func moduleAt(img *image, minor int, md, head uint64) (*module, bool) {
	words, ok := img.at(md, (gofuncWord(minor)+1)*8)
	if !ok {
		return nil, false
	}
	h, _ := img.at(head, headerSize)
	w := func(i int) uint64 { return le.Uint64(words[i*8:]) }
	m := &module{text: w(22), etext: w(23), gofunc: w(int(gofuncWord(minor))), rodata: w(int(gofuncWord(minor)) - 1)}
	if start, end := typesWords(minor); w(start) < w(end) {
		m.types = w(start)
	}
	// Each slice of moduledata must start where the header says.
	sliceAt := func(i int, field int, size uint64) ([]byte, bool) {
		off := le.Uint64(h[32+field*8:])
		n := w(i + 1)
		if off > 1<<40 || w(i) != head+off || n > w(i+2) || n > uint64(len(img.data))/size {
			return nil, false
		}
		return img.at(w(i), n*size)
	}
	var ok1, ok2, ok3, ok4, ok5, ok6 bool
	m.funcnames, ok1 = sliceAt(1, 0, 1)
	m.cutab, ok2 = sliceAt(4, 1, 4)
	m.filetab, ok3 = sliceAt(7, 2, 1)
	m.pctab, ok4 = sliceAt(10, 3, 1)
	m.pcln, ok5 = sliceAt(13, 4, 1)
	ftab, ok6 := sliceAt(16, 4, 8)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return nil, false
	}
	m.nfunc = len(ftab)/8 - 1
	if m.nfunc < 1 || uint64(m.nfunc) != le.Uint64(h[8:]) || len(ftab) > len(m.pcln) {
		return nil, false
	}
	minpc, maxpc := w(20), w(21)
	first, last := uint64(le.Uint32(m.pcln)), uint64(le.Uint32(m.pcln[m.nfunc*8:]))
	if minpc != m.text+first || maxpc != m.text+last || maxpc > m.etext || minpc > maxpc || minpc < m.text {
		return nil, false
	}
	// Before 1.26 the header states the text start too. It must agree.
	if start := le.Uint64(h[24:]); minor <= 25 && start != m.text {
		return nil, false
	}
	code := img.seg(m.text)
	if code == nil || code.flags&pfExec == 0 || m.etext < m.text || m.etext-code.vaddr > code.filesz {
		return nil, false
	}
	return m, true
}

// findModule looks for the one moduledata of the program. It does not use
// section or symbol names, so it works the same on a stripped file.
func findModule(img *image, minor int) (*module, error) {
	heads := map[uint64]bool{}
	eachWord(img, func(addr, v uint64) {
		if uint32(v) >= magic118 && uint32(v) <= magic120 && isHeader(img, minor, addr) {
			heads[addr] = true
		}
	})
	if len(heads) == 0 {
		return nil, fmt.Errorf("no pclntab of Go 1.%d found", minor)
	}
	var found []*module
	eachWord(img, func(addr, v uint64) {
		if heads[v] && len(found) < 2 {
			if m, ok := moduleAt(img, minor, addr, v); ok {
				found = append(found, m)
			}
		}
	})
	if len(found) != 1 {
		return nil, errors.New("cannot tell which moduledata is the program's: found " + strconv.Itoa(len(found)))
	}
	return found[0], nil
}

// eachWord calls fn for every aligned word that a segment loads from the file.
func eachWord(img *image, fn func(addr, v uint64)) {
	for _, s := range img.segs {
		for d := -s.vaddr & 7; d+8 <= s.filesz; d += 8 {
			fn(s.vaddr+d, le.Uint64(img.data[s.off+d:]))
		}
	}
}
