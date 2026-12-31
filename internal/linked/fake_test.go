package linked

import (
	"encoding/binary"
)

// A hand-made program of a few KB: two PT_LOAD segments, build info, a pclntab
// with three functions, one inlined call, moduledata and a symbol table. It
// reaches layouts that no installed toolchain writes, and seeds the fuzzer.

const (
	fakeText, fakeData = 0x401000, 0x402000
	textOff, dataOff   = 0x1000, 0x2000
	pclnAt             = 0x100 // offsets in the data segment
	gofuncAt           = 0x400
	rodataAt, typesAt  = 0x20, 0x40 // what is there does not matter
	moduleOff          = 0x500
	tasksAt            = 0x6c0
	relaAt             = 0x700
	dynAt              = 0x900
	bssSize            = 0x100
	dataSize           = 0xc00
)

type fakeSpec struct {
	minor int
	arch  string
	pie   bool
}

type fake struct {
	data   []byte
	relocs []int // offsets in the data segment of pointers
}

func put(b []byte, off int, v ...uint32) {
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[off+4*i:], x)
	}
}

func put64(b []byte, off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }

func (f *fake) ptr(off int, v uint64) {
	put64(f.data, dataOff+off, v)
	f.relocs = append(f.relocs, off)
}

// table encodes a pc-value table from (value, length in instructions) pairs.
func table(pairs ...int) []byte {
	var out []byte
	val := -1
	for i := 0; i < len(pairs); i += 2 {
		d := pairs[i] - val
		val = pairs[i]
		out = binary.AppendUvarint(out, uint64(uint32(int32(d)<<1)^uint32(int32(d)>>31)))
		out = binary.AppendUvarint(out, uint64(pairs[i+1]))
	}
	return append(out, 0)
}

func fakeProgram(s fakeSpec) []byte {
	f := &fake{data: make([]byte, dataOff+dataSize)}
	quantum := 1
	machine := uint16(62)
	if s.arch == "arm64" {
		quantum, machine = 4, 183
	}
	for i := textOff; i < textOff+64; i++ {
		f.data[i] = 0xcc
	}
	d := f.data[dataOff:]
	// Build info: magic, pointer size, flags, then two strings.
	copy(d, "\xff Go buildinf:\x08\x02")
	v := "go1." + string(rune('0'+s.minor/10)) + string(rune('0'+s.minor%10)) + ".1"
	d[32] = byte(len(v))
	copy(d[33:], v)

	nameTab := "\x00runtime.systemstack\x00main.main\x00main.wrap\x00main.inlined\x00"
	nSwitch, nMain, nWrap, nInl := uint32(1), uint32(21), uint32(31), uint32(41)
	files := "\x00main.go\x00"
	var pctab []byte
	add := func(t []byte) uint32 {
		off := uint32(len(pctab))
		pctab = append(pctab, t...)
		return off
	}
	add([]byte{0})
	n := 16 / quantum // every function is 16 bytes long
	all := add(table(0, n))
	lines := add(table(10, n))
	inl := add(table(-1, n/2, 0, n/2))

	hdr := pclnAt
	names := hdr + headerSize
	cu := names + 0x80
	ft := cu + 0x10
	pc := ft + 0x10
	fn := pc + 0x40
	copy(d[names:], nameTab)
	copy(d[ft:], files)
	put(d, cu, 1) // file 0 of the only unit is "main.go"
	copy(d[pc:], pctab)

	magic := uint32(magic120)
	size := 44
	if s.minor < 20 {
		magic, size = magic118, 40
	}
	put(d, hdr, magic)
	d[hdr+6], d[hdr+7] = byte(quantum), 8
	put64(d, hdr+8, 3)
	if s.minor <= 25 {
		f.ptr(hdr+24, fakeText)
	}
	for i, at := range []int{names, cu, ft, pc, fn} {
		put64(d, hdr+32+8*i, uint64(at-hdr))
	}

	// ftab, then the three records. The funcIDs are those of Go 1.27.
	recs := []struct {
		name  uint32
		id    byte
		extra []uint32 // pcdata, then funcdata
	}{{nSwitch, 21, nil}, {nMain, 0, []uint32{0, 0, inl, ^uint32(0), ^uint32(0), ^uint32(0), 0}}, {nWrap, 23, nil}}
	at := 32
	for i, r := range recs {
		put(d, fn+8*i, uint32(16*i), uint32(at))
		h := fn + at
		put(d, h, uint32(16*i), r.name, 0, 0, all, all, lines)
		if r.extra != nil {
			put(d, h+28, 3)
			d[h+size-1] = 4
			put(d, h+size, r.extra...)
		}
		put(d, h+32, 0)
		if size == 44 {
			put(d, h+36, 7)
		}
		d[h+size-4] = r.id
		at += size + 4*len(r.extra)
	}
	put(d, fn+24, 48)

	// The inline tree: main.inlined, called at offset 4 of main.main.
	if s.minor < 20 {
		put(d, gofuncAt, 0xffff, 0, 3, nInl, 4)
	} else {
		put(d, gofuncAt, 0, nInl, 4, 3)
	}

	m := moduleOff
	f.ptr(m, fakeData+uint64(hdr))
	slices := []struct{ at, n int }{{names, len(nameTab)}, {cu, 1}, {ft, len(files)}, {pc, len(pctab)}, {fn, at}, {fn, 4}}
	for i, sl := range slices {
		f.ptr(m+8+24*i, fakeData+uint64(sl.at))
		put64(d, m+16+24*i, uint64(sl.n))
		put64(d, m+24+24*i, uint64(sl.n))
	}
	f.ptr(m+20*8, fakeText)
	f.ptr(m+21*8, fakeText+48)
	f.ptr(m+22*8, fakeText)
	f.ptr(m+23*8, fakeText+64)
	// Written out here, not asked of the code under test.
	gofunc := map[int]int{18: 38, 19: 38, 20: 40, 25: 40, 26: 40, 27: 43}[s.minor]
	f.ptr(m+gofunc*8, fakeData+gofuncAt)
	f.ptr(m+(gofunc-1)*8, fakeData+rodataAt)
	types := map[int][2]int{18: {35, 36}, 19: {35, 36}, 20: {37, 38}, 25: {37, 38}, 26: {37, 38}, 27: {37, 39}}[s.minor]
	f.ptr(m+types[0]*8, fakeData+typesAt)
	f.ptr(m+types[1]*8, fakeData+typesAt+64)
	if s.minor == 27 {
		put64(d, m+38*8, 48) // typedesclen, a length between the two addresses
	}
	f.ptr(tasksAt, fakeData+tasksAt+8)
	f.header(machine, s)
	return f.data
}

func (f *fake) header(machine uint16, s fakeSpec) {
	b := f.data
	copy(b, "\x7fELF\x02\x01\x01")
	typ := uint16(2)
	phnum := 2
	if s.pie {
		typ, phnum = 3, 3
		relaType := uint64(8)
		if machine == 183 {
			relaType = 1027
		}
		for i, off := range f.relocs {
			e := dataOff + relaAt + 24*i
			put64(b, e, fakeData+uint64(off))
			put64(b, e+8, relaType)
			put64(b, e+16, binary.LittleEndian.Uint64(b[dataOff+off:]))
			put64(b, dataOff+off, 0)
		}
		for i, kv := range [][2]uint64{{dtRela, fakeData + relaAt}, {dtRelaSize, uint64(24 * len(f.relocs))}, {dtRelaEnt, 24}, {0, 0}} {
			put64(b, dataOff+dynAt+16*i, kv[0])
			put64(b, dataOff+dynAt+16*i+8, kv[1])
		}
	}
	le := binary.LittleEndian
	le.PutUint16(b[16:], typ)
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1) // version
	put64(b, 32, 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], uint16(phnum))
	segment := func(i int, typ, flags uint32, off, vaddr, filesz, memsz uint64) {
		h := 64 + 56*i
		put(b, h, typ, flags)
		for k, v := range []uint64{off, vaddr, vaddr, filesz, memsz} {
			put64(b, h+8+8*k, v)
		}
	}
	segment(0, ptLoad, 5, textOff, fakeText, 64, 64)
	segment(1, ptLoad, 6, dataOff, fakeData, dataSize, dataSize+bssSize)
	if s.pie {
		segment(2, ptDynamic, 6, dataOff+dynAt, fakeData+dynAt, 64, 64)
	}
	f.symbols()
}

// symbols appends .symtab, .strtab, an empty .shstrtab and their headers.
func (f *fake) symbols() {
	strs := []byte{0}
	syms := make([]byte, 24)
	sym := func(name string, typ byte, value, size uint64) {
		e := make([]byte, 24)
		put(e, 0, uint32(len(strs)))
		e[4], e[6] = typ, 1
		put64(e, 8, value)
		put64(e, 16, size)
		syms, strs = append(syms, e...), append(append(strs, name...), 0)
	}
	sym("runtime.text", 0, fakeText, 0)
	sym("runtime.systemstack.abi0", sttFunc, fakeText, 16)
	sym("main.main", sttFunc, fakeText+16, 16)
	sym("main.table", sttObject, fakeData+tasksAt+16, 32)
	sym("main.around", sttObject, fakeData+tasksAt+16, 40) // holds main.table
	sym("main.twin1", sttObject, fakeData+tasksAt+56, 8)
	sym("main.twin2", sttObject, fakeData+tasksAt+56, 8)
	sym("main..inittask", sttObject, fakeData+tasksAt+8, 8)
	sym("go:main.inittasks", sttObject, fakeData+tasksAt, 8)
	sym("main.zero", sttObject, fakeData+dataSize, 16)
	sym("type:*", sttObject, fakeData, dataSize)
	symAt := len(f.data)
	f.data = append(f.data, syms...)
	strAt := len(f.data)
	f.data = append(f.data, strs...)
	for len(f.data)%8 != 0 {
		f.data = append(f.data, 0)
	}
	shoff := len(f.data)
	f.data = append(f.data, make([]byte, 3*64)...)
	for i, h := range []struct{ typ, off, size, link int }{{}, {shtSymtab, symAt, len(syms), 2}, {3, strAt, len(strs), 0}} {
		at := shoff + 64*i
		put(f.data, at+4, uint32(h.typ))
		put64(f.data, at+24, uint64(h.off))
		put64(f.data, at+32, uint64(h.size))
		put(f.data, at+40, uint32(h.link))
	}
	put64(f.data, 40, uint64(shoff))
	binary.LittleEndian.PutUint16(f.data[58:], 64)
	binary.LittleEndian.PutUint16(f.data[60:], 3)
}
