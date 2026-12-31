package gofp

import (
	"debug/elf"
	"encoding/binary"
)

// Type descriptors point at their names and methods by offsets from two bases, which only runtime.moduledata holds.
// internal/linked reads that record but does not give these two fields, so it is found again here. The fields are
// those of runtime/symtab.go: word 0 is the pointer to the pc table, 20 minpc, 22 text, and types is word 35 before
// Go 1.20 and word 37 from then on (1.20 added covctrs and ecovctrs).
const (
	wordMinPC = 20
	wordText  = 22
)

// findBases returns the start of the types and of the text. Both are 0 unless exactly one record fits.
func findBases(path string, p *Program) (types, text uint64) {
	f, err := elf.Open(path)
	if err != nil || len(p.funcs) == 0 {
		return 0, 0
	}
	defer f.Close()
	typesWord := 37
	if p.minor < 20 {
		typesWord = 35
	}
	found := 0
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_WRITE == 0 || s.Size > 1<<28 {
			continue
		}
		data, err := s.Data()
		if err != nil {
			continue
		}
		t, x, n := p.scanModule(data, typesWord)
		if n > 0 {
			types, text, found = t, x, found+n
		}
	}
	if found != 1 {
		return 0, 0
	}
	return types, text
}

// scanModule looks for moduledata at every aligned word of one section.
func (p *Program) scanModule(data []byte, typesWord int) (types, text uint64, n int) {
	word := func(at, i int) uint64 { return binary.LittleEndian.Uint64(data[at+i*8:]) }
	first := p.funcs[0].lf.Entry
	for at := 0; at+(typesWord+2)*8 <= len(data); at += 8 {
		if word(at, wordMinPC) != first || !p.isPCTable(word(at, 0)) {
			continue
		}
		t, etypes, x := word(at, typesWord), word(at, typesWord+1), word(at, wordText)
		if t == 0 || t >= etypes || x > first {
			continue
		}
		types, text, n = t, x, n+1
	}
	return types, text, n
}

// isPCTable checks the magic number of the pc table (internal/abi: Go118PCLnTabMagic and Go120PCLnTabMagic).
func (p *Program) isPCTable(addr uint64) bool {
	b, ok := p.lp.Bytes(addr, 4)
	if !ok {
		return false
	}
	m := binary.LittleEndian.Uint32(b)
	return m == 0xfffffff0 || m == 0xfffffff1
}
