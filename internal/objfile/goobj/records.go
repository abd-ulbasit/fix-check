package goobj

import (
	"encoding/binary"
	"fmt"
)

// str reads the string reference at off. checkStrings has checked them all.
func (o *Object) str(off int) string {
	n, at := int(o.u32(off)), int(o.u32(off+4))
	return o.s[at : at+n]
}

func (o *Object) checkStrings() error {
	// Real objects hold each name once, so the names that all records point at
	// add up to about the size of the object. A crafted one could point many
	// records at one huge name and make every user of the names quadratic.
	total := uint64(0)
	check := func(off int) error {
		n, at := uint64(o.u32(off)), uint64(o.u32(off+4))
		if total += n; total > 16*uint64(len(o.b))+1<<16 {
			return fmt.Errorf("names add up to more than 16 times the object of %d bytes", len(o.b))
		}
		if n+at > uint64(len(o.b)) {
			return fmt.Errorf("string of %d bytes at %d is outside the object", n, at)
		}
		return nil
	}
	for _, t := range []struct{ blk, end, size, at int }{
		{blkAutolib, blkPkgIdx, importSize, 0},
		{blkPkgIdx, blkFile, stringRefSize, 0},
		{blkFile, blkSymdef, stringRefSize, 0},
		{blkSymdef, blkRefFlags, symSize, 0},
		{blkRefName, blkEnd, refNameSize, 8},
	} {
		for off := o.off[t.blk]; off < o.off[t.end]; off += t.size {
			if err := check(off + t.at); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *Object) strings(blk, size int) []string {
	var r []string
	for off := o.off[blk]; off < o.off[blk+1]; off += size {
		r = append(r, o.str(off))
	}
	return r
}

// Packages lists the imported packages by index. Index 0 is never used.
func (o *Object) Packages() []string { return o.strings(blkPkgIdx, stringRefSize) }

// Files is the file table that function info numbers point into.
func (o *Object) Files() []string { return o.strings(blkFile, stringRefSize) }

// The raw bytes of the blocks that are not symbols.
func (o *Object) Autolib() []byte   { return o.block(blkAutolib) }
func (o *Object) Imports() []string { return o.strings(blkAutolib, importSize) }
func (o *Object) RefFlags() []byte  { return o.block(blkRefFlags) }

func (o *Object) block(blk int) []byte { return o.b[o.off[blk]:o.off[blk+1]] }

// Sym is a symbol record.
type Sym struct {
	Name              string
	ABI               uint16
	Type, Flag, Flag2 uint8
	Size, Align       uint32
}

// Sym reads the record of the i-th symbol, 0 <= i < NSym()+NRef.
func (o *Object) Sym(i int) Sym {
	off := o.off[blkSymdef] + i*symSize
	r := o.b[off : off+symSize]
	return Sym{Name: o.str(off), ABI: binary.LittleEndian.Uint16(r[8:]), Type: r[10], Flag: r[11], Flag2: r[12],
		Size: binary.LittleEndian.Uint32(r[13:]), Align: binary.LittleEndian.Uint32(r[17:])}
}

// Hash is the content hash of the i-th definition, nil if it has none.
func (o *Object) Hash(i int) []byte {
	switch j := i - o.NDef; {
	case j < 0:
		return nil
	case j < o.NHashed64:
		off := o.off[blkHash64] + j*hash64Size
		return o.b[off : off+hash64Size]
	case j < o.NHashed64+o.NHashed:
		off := o.off[blkHash] + (j-o.NHashed64)*o.hashSize
		return o.b[off : off+o.hashSize]
	}
	return nil
}

func (o *Object) span(idx, i int) (int, int) {
	off := o.off[idx] + 4*i
	return int(o.u32(off)), int(o.u32(off + 4))
}

// Data is the content of the i-th definition.
func (o *Object) Data(i int) []byte {
	from, to := o.span(blkDataIdx, i)
	return o.b[o.off[blkData]+from : o.off[blkData]+to : o.off[blkData]+to]
}

// Ref names a symbol by package index and symbol index.
type Ref struct{ Pkg, Idx uint32 }

// IsZero reports whether the reference points at nothing.
func (r Ref) IsZero() bool { return r == Ref{} }

func ref(b []byte) Ref {
	return Ref{binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])}
}

// Reloc is a relocation record.
type Reloc struct {
	Off  int32
	Size uint8
	Type uint16
	Add  int64
	Sym  Ref
}

// NReloc counts the relocations of the i-th definition.
func (o *Object) NReloc(i int) int { from, to := o.span(blkRelocIdx, i); return to - from }

// Reloc is the j-th relocation of the i-th definition, j < NReloc(i).
func (o *Object) Reloc(i, j int) Reloc {
	from, _ := o.span(blkRelocIdx, i)
	off := o.off[blkReloc] + (from+j)*relocSize
	r := o.b[off : off+relocSize]
	return Reloc{Off: int32(binary.LittleEndian.Uint32(r)), Size: r[4], Type: binary.LittleEndian.Uint16(r[5:]),
		Add: int64(binary.LittleEndian.Uint64(r[7:])), Sym: ref(r[15:])}
}

// Aux is an auxiliary reference record.
type Aux struct {
	Type uint8
	Sym  Ref
}

// NAux counts the auxiliary references of the i-th definition.
func (o *Object) NAux(i int) int { from, to := o.span(blkAuxIdx, i); return to - from }

// Aux is the j-th auxiliary reference of the i-th definition, j < NAux(i).
func (o *Object) Aux(i, j int) Aux {
	from, _ := o.span(blkAuxIdx, i)
	off := o.off[blkAux] + (from+j)*auxSize
	return Aux{Type: o.b[off], Sym: ref(o.b[off+1:])}
}

// RefNames gives the names of the symbols that are referenced by number in
// other packages. The compiler writes them for tools.
func (o *Object) RefNames() map[Ref]string {
	m := map[Ref]string{}
	for off := o.off[blkRefName]; off < o.off[blkRefName+1]; off += refNameSize {
		m[ref(o.b[off:])] = o.str(off + 8)
	}
	return m
}
