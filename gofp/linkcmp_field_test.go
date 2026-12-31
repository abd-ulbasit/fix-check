package gofp

import (
	"encoding/binary"
	"slices"
	"testing"

	"fixcheck/internal/objfile"
)

// handler runs one relocation over hand-made bytes. A target that is the function itself checks the address
// arithmetic: the field must then lead to the start of the function.
func handler(p *Program, f *LinkedFunc, typ uint16, got, want []byte) (diffs, doubts []string) {
	self := &objfile.Sym{Func: &objfile.FuncInfo{}}
	s := &Sym{def: self, from: &Archive{}, Size: int64(len(want))}
	c := &linkCmp{p: p, f: f, s: s, got: got, want: want, covered: make([]bool, len(want)), seen: map[seenKey]bool{}}
	size := uint8(len(want) - 4) // every case has four bytes before the field, for the opcode
	c.reloc(objfile.Reloc{Off: 4, Size: size, Type: typ, Target: objfile.Target{Known: true, Local: self, Name: "f"}})
	c.bytes()
	for _, x := range c.diffs {
		diffs = append(diffs, x.Code)
	}
	for _, x := range c.doubts {
		doubts = append(doubts, x.Code)
	}
	return diffs, doubts
}

func words(w ...uint32) []byte {
	var b []byte
	for _, x := range w {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func TestRewrittenFields(t *testing.T) {
	tc := lcLocal(t)
	for _, arch := range []string{"amd64", "arm64"} {
		p, _ := tc.link(t, opts{arch: arch}, lcModule(t, map[string]string{"main.go": plainSrc}))
		f := p.Named("main.scale")[0]
		cases := amd64Cases(f.lf.Entry)
		if arch == "arm64" {
			cases = arm64Cases(f.lf.Entry)
		}
		for _, x := range cases {
			typ := x.typ
			if typ >= 1000 { // a number that differs between releases
				typ = relocNumber(p.minor, relKind(typ-1000))
			}
			diffs, doubts := handler(p, f, typ, x.got, x.want)
			if !slices.Equal(diffs, x.diffs) || !slices.Equal(doubts, x.doubts) {
				t.Errorf("%s %s: differences %v, doubts %v, want %v and %v", arch, x.name, diffs, doubts, x.diffs, x.doubts)
			}
		}
	}
}

func relocNumber(minor int, kind relKind) uint16 {
	for n := uint16(1); n < 100; n++ {
		if relocKind(minor, n) == kind {
			return n
		}
	}
	return 0
}

type fieldCase struct {
	name          string
	typ           uint16
	got, want     []byte
	diffs, doubts []string
}

func kind(k relKind) uint16 { return 1000 + uint16(k) }

func amd64Cases(entry uint64) []fieldCase {
	code := func(op uint32, field uint32) []byte { return words(op, field) }
	rel := ^uint32(7) // -8: the end of the field is 8 bytes into the function
	lea, load, call := uint32(0x058d4890), uint32(0x058b4890), uint32(0xe8909090)
	return []fieldCase{
		{name: "absolute", typ: 1, got: words(0, uint32(entry)), want: words(0, 0)},
		{name: "absolute elsewhere", typ: 1, got: words(0, uint32(entry+1)), want: words(0, 0), diffs: []string{"call"}},
		{name: "relative", typ: 14, got: code(lea, rel), want: code(lea, 0)},
		{name: "relative elsewhere", typ: 14, got: code(lea, rel+1), want: code(lea, 0), diffs: []string{"call"}},
		{name: "call", typ: 7, got: code(call, rel), want: code(call, 0)},
		{name: "other opcode", typ: 7, got: code(0xe9909090, rel), want: code(call, 0), diffs: []string{"code"}},
		{name: "from a shared library", typ: 14, got: code(load, rel), want: code(lea, 0), doubts: []string{"dynimport"}},
		{name: "table relaxed", typ: 29, got: code(lea, rel), want: code(load, 0), doubts: []string{"dynimport"}},
		{name: "through the table", typ: 29, got: code(load, rel), want: code(load, 0), doubts: []string{"dynimport"}},
		{name: "thread local", typ: 15, got: code(load, ^uint32(7)), want: code(load, 0)},
		{name: "another offset", typ: 15, got: code(load, 8), want: code(load, 0), doubts: []string{"tls"}},
		// MOVQ sym(IP), CX becomes MOVQ $off, CX; with R8 the REX byte changes too.
		{name: "initial exec", typ: 16, got: code(0xc1c74890, ^uint32(7)), want: code(0x0d8b4890, 0)},
		{name: "initial exec R8", typ: 16, got: code(0xc0c74990, ^uint32(7)), want: code(0x058b4c90, 0)},
		{name: "wrong register", typ: 16, got: code(0xc2c74890, ^uint32(7)), want: code(0x0d8b4890, 0),
			diffs: []string{"code"}},
		{name: "constant", typ: 13, got: words(0, 0), want: words(0, 0)},
		{name: "other constant", typ: 13, got: words(0, 5), want: words(0, 0), diffs: []string{"code"}},
		{name: "unknown number", typ: 99, got: words(0, 1), want: words(0, 0), doubts: []string{"reloc"}},
	}
}

func arm64Cases(entry uint64) []fieldCase {
	at := entry + 4
	page := func(target uint64) uint32 { // ADRP x0, target
		d := uint32((int64(target&^0xfff) - int64(at&^0xfff)) >> 12)
		return 0x90000000 | d&3<<29 | d>>2&0x7ffff<<5
	}
	low := uint32(entry & 0xfff)
	add, ldr64, ldr8, vec := uint32(0x91000000), uint32(0xf9400000), uint32(0x39400000), uint32(0x3dc00000)
	adrp := uint32(0x90000000)
	pre := func(op0, op1 uint32) []byte { return words(0, op0, op1) }
	back := ^uint32(0) & 0x03ffffff // four bytes back
	eight := ^uint32(7)             // -8
	adr := uint32(0x10000000) | eight&3<<29 | eight>>2&0x7ffff<<5
	return []fieldCase{
		{name: "branch", typ: 9, got: words(0, 0x94000000|back), want: words(0, 0x94000000)},
		{name: "branch elsewhere", typ: 9, got: words(0, 0x94000001), want: words(0, 0x94000000), diffs: []string{"call"}},
		{name: "not a branch", typ: 9, got: words(0, 0x90000000|back), want: words(0, 0x94000000),
			diffs: []string{"code"}},
		{name: "branch became a jump", typ: 9, got: words(0, 0x14000000|back), want: words(0, 0x94000000),
			diffs: []string{"code"}},
		{name: "add", typ: 3, got: pre(page(entry), add|low<<10), want: pre(adrp, add)},
		{name: "add elsewhere", typ: 3, got: pre(page(entry), add|(low+4)<<10), want: pre(adrp, add), diffs: []string{"call"}},
		{name: "another register", typ: 3, got: pre(page(entry)|1, add|low<<10), want: pre(adrp, add), diffs: []string{"code"}},
		{name: "load", typ: kind(relPair), got: pre(page(entry), ldr64|low>>3<<10), want: pre(adrp, ldr64)},
		{name: "byte load", typ: kind(relPair), got: pre(page(entry), ldr8|low<<10), want: pre(adrp, ldr8)},
		{name: "vector load", typ: kind(relPair), got: pre(page(entry), vec|low>>4<<10), want: pre(adrp, vec)},
		{name: "scaled by the type", typ: kind(relLdSt64), got: pre(page(entry), ldr64|low>>3<<10), want: pre(adrp, ldr64)},
		{name: "relaxed by an external linker", typ: 3, got: pre(nop, adr), want: pre(adrp, add)},
		{name: "symbol of a shared library", typ: 3, got: pre(page(entry), ldr64), want: pre(adrp, add),
			doubts: []string{"dynimport"}},
		{name: "thread local", typ: kind(relTLSLEA64), got: words(0, 0xd2800200), want: words(0, 0xd2800000)},
		{name: "another offset", typ: kind(relTLSLEA64), got: words(0, 0xd2800400), want: words(0, 0xd2800000),
			doubts: []string{"tls"}},
		{name: "initial exec", typ: kind(relTLSIEA64), got: pre(0xd2a00000, 0xf2800200), want: pre(adrp, ldr64)},
		{name: "initial exec left", typ: kind(relTLSIEA64), got: pre(adrp, ldr64), want: pre(adrp, ldr64),
			doubts: []string{"tls"}},
		{name: "unknown number", typ: 99, got: words(0, 1), want: words(0, 0), doubts: []string{"reloc"}},
	}
}
