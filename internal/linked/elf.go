package linked

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
)

// The ELF file is read by hand because debug/elf can allocate far more than the
// size of a hostile file (compressed string tables, one string per symbol).

const (
	ptLoad, ptDynamic  = 1, 2
	shtSymtab          = 2
	shfCompressed      = 0x800
	pfExec             = 1
	pfWrite            = 2
	dtRela, dtRelaSize = 7, 8
	dtRelaEnt          = 9
)

var le = binary.LittleEndian

type segment struct {
	vaddr, memsz uint64
	off, filesz  uint64
	flags        uint32
}

type image struct {
	data  []byte // the file, with relative relocations applied
	arch  string
	segs  []segment // loadable, sorted by address, not overlapping
	dyn   segment
	syms  []byte // symbol table section, empty if stripped
	strs  []byte // its names
	relas uint32 // the relocation type that means "add the load address"
}

// slice returns n bytes of the file at off, if the file has them.
func slice(data []byte, off, n uint64) ([]byte, bool) {
	if off > uint64(len(data)) || n > uint64(len(data))-off {
		return nil, false
	}
	return data[off : off+n : off+n], true
}

func parseELF(data []byte) (*image, error) {
	if len(data) < 64 || string(data[:4]) != "\x7fELF" || data[4] != 2 || data[5] != 1 {
		return nil, errors.New("not a 64-bit little-endian ELF file, which is what a Go program for Linux is (GOOS=linux)")
	}
	img := &image{data: data}
	switch m := le.Uint16(data[18:]); m {
	case 62:
		img.arch, img.relas = "amd64", 8
	case 183:
		img.arch, img.relas = "arm64", 1027
	default:
		return nil, fmt.Errorf("unsupported ELF machine %d", m)
	}
	if t := le.Uint16(data[16:]); t != 2 && t != 3 {
		return nil, fmt.Errorf("ELF type %d is not a program", t)
	}
	if err := img.readSegments(); err != nil {
		return nil, err
	}
	if err := img.readSections(); err != nil {
		return nil, err
	}
	return img, img.relocate()
}

func (img *image) table(offAt, sizeAt, numAt, size int) ([]byte, error) {
	off, ent, num := le.Uint64(img.data[offAt:]), le.Uint16(img.data[sizeAt:]), le.Uint16(img.data[numAt:])
	if off == 0 {
		return nil, nil
	}
	t, ok := slice(img.data, off, uint64(num)*uint64(size))
	if !ok || num == 0 || int(ent) != size {
		return nil, fmt.Errorf("bad ELF header table at %#x (%d entries of %d bytes)", off, num, ent)
	}
	return t, nil
}

func (img *image) readSegments() error {
	t, err := img.table(32, 54, 56, 56)
	if err != nil {
		return err
	}
	loaded := uint64(0) // bounds the scans for moduledata
	for ; len(t) > 0; t = t[56:] {
		s := segment{flags: le.Uint32(t[4:]), off: le.Uint64(t[8:]), vaddr: le.Uint64(t[16:]), filesz: le.Uint64(t[32:]), memsz: le.Uint64(t[40:])}
		typ := le.Uint32(t)
		if typ == ptDynamic {
			img.dyn = s
		}
		if typ != ptLoad || s.memsz == 0 {
			continue
		}
		if _, ok := slice(img.data, s.off, s.filesz); !ok || s.filesz > s.memsz || s.vaddr+s.memsz < s.vaddr {
			return fmt.Errorf("bad ELF segment at %#x", s.vaddr)
		}
		if loaded += s.filesz; loaded > uint64(len(img.data)) {
			return errors.New("ELF segments load more than the file holds")
		}
		img.segs = append(img.segs, s)
	}
	slices.SortFunc(img.segs, func(a, b segment) int { return cmpU(a.vaddr, b.vaddr) })
	for i := 1; i < len(img.segs); i++ {
		if img.segs[i-1].vaddr+img.segs[i-1].memsz > img.segs[i].vaddr {
			return errors.New("ELF segments overlap")
		}
	}
	if len(img.segs) == 0 {
		return errors.New("ELF file has no loadable segment")
	}
	return nil
}

func (img *image) readSections() error {
	t, err := img.table(40, 58, 60, 64)
	if err != nil || t == nil {
		return err
	}
	num := len(t) / 64
	if i := int(le.Uint16(img.data[62:])); i < num && le.Uint64(t[i*64+8:])&shfCompressed != 0 {
		return errors.New("compressed section name table")
	}
	section := func(h []byte) ([]byte, error) {
		b, ok := slice(img.data, le.Uint64(h[24:]), le.Uint64(h[32:]))
		if !ok || le.Uint64(h[8:])&shfCompressed != 0 {
			return nil, errors.New("bad symbol table section")
		}
		return b, nil
	}
	for i := 0; i < num; i++ {
		h := t[i*64:]
		if le.Uint32(h[4:]) != shtSymtab {
			continue
		}
		link := int(le.Uint32(h[40:]))
		if link >= num || img.syms != nil {
			return errors.New("bad symbol table section")
		}
		if img.syms, err = section(h); err != nil {
			return err
		}
		if img.strs, err = section(t[link*64:]); err != nil {
			return err
		}
	}
	return nil
}

func cmpU(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// seg returns the segment that holds addr in memory.
func (img *image) seg(addr uint64) *segment {
	i := sort.Search(len(img.segs), func(i int) bool { return img.segs[i].vaddr > addr }) - 1
	if i < 0 || addr-img.segs[i].vaddr >= img.segs[i].memsz {
		return nil
	}
	return &img.segs[i]
}

// at returns n bytes at addr if all of them are in the file.
func (img *image) at(addr, n uint64) ([]byte, bool) {
	s := img.seg(addr)
	if s == nil {
		return nil, false
	}
	d := addr - s.vaddr
	if d > s.filesz || n > s.filesz-d {
		return nil, false
	}
	return slice(img.data, s.off+d, n)
}

// relocate applies the relative relocations of a position-independent program,
// so that pointers in it hold the addresses the linker meant.
func (img *image) relocate() error {
	if img.dyn.filesz == 0 {
		return nil
	}
	d, ok := slice(img.data, img.dyn.off, img.dyn.filesz)
	if !ok {
		return errors.New("bad ELF dynamic segment")
	}
	var rela, size, ent uint64
	for ; len(d) >= 16; d = d[16:] {
		switch v := le.Uint64(d[8:]); le.Uint64(d) {
		case 0:
			d = d[:16]
		case dtRela:
			rela = v
		case dtRelaSize:
			size = v
		case dtRelaEnt:
			ent = v
		}
	}
	if size == 0 {
		return nil
	}
	t, ok := img.at(rela, size)
	if !ok || ent != 24 {
		return fmt.Errorf("bad relocation table at %#x", rela)
	}
	orig := img.data
	img.data = slices.Clone(orig)
	for ; len(t) >= 24; t = t[24:] {
		if uint32(le.Uint64(t[8:])) != img.relas {
			continue
		}
		b, ok := img.at(le.Uint64(t), 8)
		if !ok {
			return fmt.Errorf("relocation of %#x, which is not in the file", le.Uint64(t))
		}
		le.PutUint64(b, le.Uint64(t[16:]))
	}
	return nil
}
