package goobj

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// build writes an object with one definition of each sort and one reference.
func build() []byte {
	le := binary.LittleEndian
	strs := "namepkgfile.gox"
	base := uint32(headerSize)
	str := func(s string) []byte {
		return le.AppendUint32(le.AppendUint32(nil, uint32(len(s))), base+uint32(strings.Index(strs, s)))
	}
	sym := func(name string, abi uint16, typ, flag, flag2 uint8, size, align uint32) []byte {
		b := le.AppendUint16(str(name), abi)
		b = append(b, typ, flag, flag2)
		return le.AppendUint32(le.AppendUint32(b, size), align)
	}
	u32s := func(v ...uint32) (b []byte) {
		for _, x := range v {
			b = le.AppendUint32(b, x)
		}
		return b
	}
	var blocks [nBlk][]byte
	blocks[blkAutolib] = append(str("pkg"), 1, 2, 3, 4, 5, 6, 7, 8)
	blocks[blkPkgIdx] = append(str(""), str("pkg")...)
	blocks[blkFile] = str("file.go")
	blocks[blkSymdef] = sym("name", 1, 1, 0, 0, 4, 8)
	blocks[blkHashed64def] = sym("x", 0, 3, 0, 0, 2, 1)
	blocks[blkHasheddef] = sym("x", 0, 3, 0, 0, 1, 1)
	blocks[blkNonpkgdef] = sym("name", 0, 3, 0, 0, 0, 0)
	blocks[blkNonpkgref] = sym("pkg", 0, 0, 0, 0, 0, 0)
	blocks[blkRefFlags] = make([]byte, refFlagsSize)
	blocks[blkHash64] = []byte("12345678")
	blocks[blkHash] = []byte("abcdefghijklmnop")
	blocks[blkRelocIdx] = u32s(0, 1, 1, 1, 1)
	blocks[blkAuxIdx] = u32s(0, 1, 1, 1, 1)
	blocks[blkDataIdx] = u32s(0, 4, 6, 7, 7)
	r := le.AppendUint32(nil, 2)
	r = append(r, 4)
	r = le.AppendUint16(r, 7)
	r = le.AppendUint64(r, ^uint64(0))
	blocks[blkReloc] = append(r, u32s(PkgNone, 1)...)
	blocks[blkAux] = append([]byte{9}, u32s(PkgHashed, 0)...)
	blocks[blkData] = []byte("codeyzq")
	blocks[blkRefName] = append(u32s(1, 5), str("name")...)
	out := append([]byte("\x00go120ld12345678"), u32s(4)...)
	off := base + uint32(len(strs))
	for _, b := range blocks {
		out = append(out, u32s(off)...)
		off += uint32(len(b))
	}
	out = append(out, strs...)
	for _, b := range blocks {
		out = append(out, b...)
	}
	return out
}

func TestOpen(t *testing.T) {
	o, err := Open(build(), 16)
	if err != nil {
		t.Fatal(err)
	}
	if o.Magic != "\x00go120ld" || o.Flags != 4 || o.NSym() != 4 || o.NRef != 1 || o.End() != len(build()) {
		t.Fatalf("header %+v", o)
	}
	if got := o.Sym(0); got != (Sym{"name", 1, 1, 0, 0, 4, 8}) {
		t.Errorf("sym %+v", got)
	}
	if o.Sym(4).Name != "pkg" {
		t.Errorf("reference %+v", o.Sym(4))
	}
	if string(o.Data(0)) != "code" || string(o.Data(1)) != "yz" || string(o.Data(2)) != "q" {
		t.Errorf("data %q %q %q", o.Data(0), o.Data(1), o.Data(2))
	}
	if o.Hash(0) != nil || o.Hash(3) != nil || string(o.Hash(1)) != "12345678" || string(o.Hash(2)) != "abcdefghijklmnop" {
		t.Errorf("hashes")
	}
	if o.NReloc(0) != 1 || o.NReloc(1) != 0 || o.Reloc(0, 0) != (Reloc{2, 4, 7, -1, Ref{PkgNone, 1}}) {
		t.Errorf("reloc %+v", o.Reloc(0, 0))
	}
	if o.NAux(0) != 1 || o.Aux(0, 0) != (Aux{9, Ref{PkgHashed, 0}}) || !(Ref{}).IsZero() {
		t.Errorf("aux %+v", o.Aux(0, 0))
	}
	if o.RefNames()[Ref{1, 5}] != "name" || o.Files()[0] != "file.go" || o.Packages()[1] != "pkg" || o.Imports()[0] != "pkg" {
		t.Errorf("tables")
	}
	if len(o.Autolib()) != importSize || !bytes.Equal(o.RefFlags(), make([]byte, refFlagsSize)) {
		t.Errorf("raw blocks")
	}
}

// Every damaged object must give an error, and none may panic.
func TestOpenDamaged(t *testing.T) {
	good := build()
	walk := func(o *Object) {
		for i := range o.NSym() {
			o.Sym(i)
			o.Data(i)
			o.Hash(i)
			for j := range o.NReloc(i) {
				o.Reloc(i, j)
			}
			for j := range o.NAux(i) {
				o.Aux(i, j)
			}
		}
		o.RefNames()
		o.Files()
		o.Packages()
		o.Imports()
	}
	errs := 0
	try := func(b []byte) {
		o, err := Open(b, 16)
		if err != nil {
			errs++
			return
		}
		walk(o)
	}
	for n := range good {
		try(good[:n])
	}
	for i := range good {
		for _, v := range []byte{0, 1, 0x7f, 0xff} {
			b := bytes.Clone(good)
			b[i] = v
			try(b)
		}
	}
	// A block moved by one breaks the sizes of two blocks.
	for i := range nBlk {
		for _, d := range []int{-1, 1, 21, 23} {
			b := bytes.Clone(good)
			p := b[20+4*i:]
			binary.LittleEndian.PutUint32(p, uint32(int(binary.LittleEndian.Uint32(p))+d))
			try(b)
		}
	}
	if errs < len(good) {
		t.Errorf("only %d errors", errs)
	}
	if _, err := Open(good, 20); err == nil {
		t.Error("wrong hash size was accepted")
	}
}

func TestFuncInfo(t *testing.T) {
	le := binary.LittleEndian
	var b []byte
	for _, v := range []uint32{8, 16, 0x0201, 42, 2, 0, 1, 1, ^uint32(0), 1, 7, 3, 4, 20} {
		b = le.AppendUint32(b, v)
	}
	f, err := ParseFuncInfo(b, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.Args != 8 || f.Locals != 16 || f.FuncID != 1 || f.FuncFlag != 2 || f.StartLine != 42 || len(f.Files) != 2 ||
		f.Files[1] != 1 || len(f.Inl) != 1 || f.Inl[0] != (InlNode{-1, 1, 7, Ref{3, 4}, 20}) {
		t.Fatalf("%+v", f)
	}
	old := append(append([]byte{}, b[:12]...), b[16:]...)
	if f, err := ParseFuncInfo(old, false); err != nil || f.StartLine != 0 || len(f.Inl) != 1 {
		t.Fatal(f, err)
	}
	for n := range len(b) {
		if _, err := ParseFuncInfo(b[:n], true); err == nil {
			t.Errorf("cut to %d was accepted", n)
		}
	}
	if _, err := ParseFuncInfo(append(b, 0), true); err == nil {
		t.Error("extra byte was accepted")
	}
}

// Many records that point at one long name are refused.
func TestOpenNamesTooBig(t *testing.T) {
	b := build()
	o, err := Open(b, 16)
	if err != nil {
		t.Fatal(err)
	}
	long := make([]byte, 1<<20)
	b = append(b, long...)
	le := binary.LittleEndian
	for i := range o.NSym() {
		off := o.off[blkSymdef] + i*symSize
		le.PutUint32(b[off:], uint32(len(long))*20)
	}
	le.PutUint32(b[o.off[blkSymdef]:], uint32(len(long)))
	for i := 1; i < 3; i++ {
		le.PutUint32(b[o.off[blkSymdef]+i*symSize:], uint32(len(b)))
	}
	if _, err := Open(b, 16); err == nil {
		t.Fatal("accepted")
	}
}
