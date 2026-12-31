package objfile

// A writer of small objects, so that tests can make the cases that the
// compiler never writes, or writes only in old releases.

import (
	"encoding/binary"
	"fmt"

	"fixcheck/internal/objfile/goobj"
)

type tsym struct {
	name              string
	abi               uint16
	kind, flag, flag2 uint8
	size              uint32
	data              []byte
	relocs            []goobj.Ref
	aux               []goobj.Aux
}

type tobj struct {
	magic, version, member string
	flags                  uint32
	hashSize               int
	defs                   []tsym // package definitions
	nonPkg, refs           []tsym
	imports, pkgs, files   []string
	refNames               map[goobj.Ref]string
}

func (o tobj) object() []byte {
	le := binary.LittleEndian
	const nBlk, header = 19, 8 + 8 + 4 + 4*19
	var strs []byte
	str := func(b []byte, s string) []byte {
		b = le.AppendUint32(le.AppendUint32(b, uint32(len(s))), uint32(header+len(strs)))
		strs = append(strs, s...)
		return b
	}
	var blk [nBlk][]byte
	for _, p := range o.imports {
		blk[0] = append(str(blk[0], p), 1, 2, 3, 4, 5, 6, 7, 8)
	}
	for _, p := range o.pkgs {
		blk[1] = str(blk[1], p)
	}
	for _, f := range o.files {
		blk[2] = str(blk[2], f)
	}
	record := func(n int, s tsym) {
		b := str(blk[n], s.name)
		b = le.AppendUint16(b, s.abi)
		b = append(b, s.kind, s.flag, s.flag2)
		blk[n] = le.AppendUint32(le.AppendUint32(b, s.size), 1)
	}
	for _, s := range o.defs {
		record(3, s)
	}
	for _, s := range o.nonPkg {
		record(6, s)
	}
	for _, s := range o.refs {
		record(7, s)
	}
	ref := func(b []byte, r goobj.Ref) []byte { return le.AppendUint32(le.AppendUint32(b, r.Pkg), r.Idx) }
	var nr, na, nd uint32
	for _, s := range append(append([]tsym{}, o.defs...), o.nonPkg...) {
		blk[11], blk[12], blk[13] = le.AppendUint32(blk[11], nr), le.AppendUint32(blk[12], na), le.AppendUint32(blk[13], nd)
		for _, r := range s.relocs {
			b := append(le.AppendUint32(blk[14], 0), 8)
			blk[14] = ref(le.AppendUint64(le.AppendUint16(b, 1), 0), r)
			nr++
		}
		for _, a := range s.aux {
			blk[15] = ref(append(blk[15], a.Type), a.Sym)
			na++
		}
		blk[16] = append(blk[16], s.data...)
		nd += uint32(len(s.data))
	}
	blk[11], blk[12], blk[13] = le.AppendUint32(blk[11], nr), le.AppendUint32(blk[12], na), le.AppendUint32(blk[13], nd)
	for r, name := range o.refNames {
		blk[17] = str(ref(blk[17], r), name)
	}
	magic := o.magic
	if magic == "" {
		magic = "\x00go120ld"
	}
	out := le.AppendUint32(append([]byte(magic), 9, 9, 9, 9, 9, 9, 9, 9), o.flags)
	off := header + len(strs)
	for _, b := range blk {
		out = le.AppendUint32(out, uint32(off))
		off += len(b)
	}
	out = append(out, strs...)
	for _, b := range blk {
		out = append(out, b...)
	}
	return out
}

func arMember(name string, body []byte) []byte {
	h := fmt.Appendf(nil, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0o644, len(body))
	h = append(h, body...)
	if len(body)%2 == 1 {
		h = append(h, 0)
	}
	return h
}

func (o tobj) memberBytes() []byte {
	v, name := o.version, o.member
	if v == "" {
		v = "go1.26.2"
	}
	if name == "" {
		name = "_go_.o"
	}
	return arMember(name, append([]byte("go object linux amd64 "+v+"\n\n!\n"), o.object()...))
}

func archive(objs ...tobj) []byte {
	out := []byte("!<arch>\n")
	for _, o := range objs {
		out = append(out, o.memberBytes()...)
	}
	return out
}

// funcInfo is the content of a function info symbol.
func funcInfo(startLine bool, files []uint32, inl ...goobj.InlNode) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(le.AppendUint32(nil, 8), 16)
	b = append(b, 0, 0, 0, 0)
	if startLine {
		b = le.AppendUint32(b, 3)
	}
	b = le.AppendUint32(b, uint32(len(files)))
	for _, f := range files {
		b = le.AppendUint32(b, f)
	}
	b = le.AppendUint32(b, uint32(len(inl)))
	for _, n := range inl {
		for _, v := range []uint32{uint32(n.Parent), uint32(n.File), uint32(n.Line), n.Func.Pkg, n.Func.Idx, uint32(n.ParentPC)} {
			b = le.AppendUint32(b, v)
		}
	}
	return b
}
