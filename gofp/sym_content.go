package gofp

import (
	"encoding/binary"

	"fixcheck/internal/objfile"
)

// Every digest of a Sym is two halves of 16 bytes. The first half is of the "shape": everything that can be read
// without knowing any name (bytes, sizes, offsets, relocation types and addends). The second half is of the whole.
// Sym has no field for the shape, and the comparison needs it: a reference without a name must not turn into a claim
// of "different", while other bytes must.
//
// The bytes are hashed as they are, relocation fields included. A compiled package holds no linked addresses there,
// and on arm64 the fields hold opcodes and registers: a load and a store of one variable have the same relocation.
//
// The ABI of a reference. A reference by number into another package does not say the ABI unless Resolve was used.
// Such a reference never puts the ABI into the digest, resolved or not, so that the same build gives the same digest
// both ways. The ABI is kept in Ref.Target, and CompareSym says "different" when both sides know it and it differs.
// All other references (same archive, by name, runtime builtins) always know it, and it is in the digest.

const (
	relocWeak   = 0x8000
	relocCall   = 7 // R_CALL, R_CALLARM, R_CALLARM64, R_CALLPOWER, R_CALLMIPS: stable numbers since go1.18
	relocCallA  = 8
	relocCall64 = 9
	relocCallP  = 11
	relocCallM  = 12
	noABI       = 0xff
)

func isCall(t uint16) bool {
	switch t &^ relocWeak {
	case relocCall, relocCallA, relocCall64, relocCallP, relocCallM:
		return true
	}
	return false
}

func halves(shape, full []byte) Digest {
	var d Digest
	s, f := sum(shape), sum(full)
	copy(d[:16], s[:16])
	copy(d[16:], f[:16])
	return d
}

// walk serializes one definition together with every unnamed or file-local object it gets to. The objects are numbered
// in the order of first use, so "two pointers to one object" and "two equal objects" give different bytes. It uses a
// queue and no recursion, so cycles and long chains are no problem.
type walk struct {
	b     *builder
	res   *Sym // collects the doubts
	part  Parts
	buf   []byte
	queue []*objfile.Sym
	num   map[*objfile.Sym]int
}

// content is the digest of root without its own name.
func (b *builder) content(root *objfile.Sym, res *Sym, part Parts) Digest {
	w := &walk{b: b, res: res, part: part, queue: []*objfile.Sym{root}}
	w.buf = binary.AppendUvarint(nil, uint64(b.minor))
	var shape []byte
	for i := 0; i < len(w.queue); i++ {
		at := len(w.buf)
		w.node(w.queue[i], i == 0)
		if i == 0 {
			shape = w.shapeOf(root, at)
		}
	}
	return halves(shape, w.buf)
}

// shapeOf is the part of the root that needs no name.
func (w *walk) shapeOf(s *objfile.Sym, at int) []byte {
	shape := appendHeader(append([]byte(nil), w.buf[:at]...), s)
	for _, r := range s.Relocs {
		shape = appendReloc(shape, r)
	}
	for _, x := range s.Aux {
		if x.Type == auxGotype || x.Type >= auxWasmFirst && x.Type <= auxWasmLast {
			shape = append(shape, x.Type)
		}
	}
	return shape
}

// appendHeader adds kind, size, flags and the bytes.
func appendHeader(b []byte, s *objfile.Sym) []byte {
	b = append(b, byte(s.Kind), s.Flag, s.Flag2)
	b = binary.AppendVarint(b, s.Size)
	b = binary.AppendUvarint(b, uint64(s.Align))
	b = binary.AppendUvarint(b, uint64(len(s.Data)))
	b = append(b, s.Data...)
	return binary.AppendUvarint(b, uint64(len(s.Relocs)))
}

func appendReloc(b []byte, r objfile.Reloc) []byte {
	b = binary.AppendVarint(b, int64(r.Off))
	b = append(b, r.Size)
	b = binary.AppendUvarint(b, uint64(r.Type))
	return binary.AppendVarint(b, r.Add)
}

func (w *walk) node(s *objfile.Sym, root bool) {
	w.buf = appendHeader(w.buf, s)
	for _, r := range s.Relocs {
		w.buf = appendReloc(w.buf, r)
		off := r.Off
		if !root {
			off = -1
		}
		code := "data-name"
		if isCall(r.Type) {
			code = "call"
		}
		w.target(r.Target, code, off)
	}
	for _, x := range s.Aux {
		if x.Type == auxGotype || x.Type >= auxWasmFirst && x.Type <= auxWasmLast {
			w.buf = append(w.buf, x.Type)
			w.target(x.Target, "data-name", -1)
		}
	}
}

// definitionOf is the definition of a target, if it is at hand.
func definitionOf(t objfile.Target) *objfile.Sym {
	if t.Local != nil {
		return t.Local
	}
	return t.Dep
}

// target writes what a reference points at. Never an index, never a number of a positional name.
func (w *walk) target(t objfile.Target, code string, off int32) {
	def := definitionOf(t)
	switch {
	case t.Nil:
		w.buf = append(w.buf, 'n')
	case !t.Known:
		w.buf = append(w.buf, '?')
		w.res.doubt(w.part, code, off, t.Why)
	case def != nil && isPositional(def.Name, def.ContentAddressed) || isPositional(t.Name, false):
		w.buf = append(w.buf, 'p')
		if def == nil {
			w.res.doubt(w.part, "data-content", off, "the content of "+t.Name+" is not in this archive")
			return
		}
		w.child(def)
	case t.Static:
		// Names that are local to a file can repeat, so the content counts too.
		w.buf = appendString(append(w.buf, 'l'), t.Name)
		w.buf = appendString(w.buf, w.b.a.path)
		if w.b.a.path == "" {
			w.res.doubt(w.part, code, off, "file-local name "+t.Name+" and the package path is not known")
		}
		if def != nil {
			w.child(def)
		}
	default:
		abi := byte(noABI)
		if t.Pkg == "" && t.ABIKnown {
			abi = byte(abiOf(t.ABI))
		}
		w.buf = appendString(append(w.buf, 's', abi), t.Name)
	}
}

func (w *walk) child(s *objfile.Sym) {
	n, ok := w.num[s]
	if s == w.queue[0] {
		n, ok = 0, true
	}
	w.b.used[s] = true
	if !ok {
		if w.num == nil {
			w.num = map[*objfile.Sym]int{}
		}
		n = len(w.queue)
		w.num[s] = n
		w.queue = append(w.queue, s)
	}
	w.buf = binary.AppendUvarint(w.buf, uint64(n))
}

// refs lists the address fields of s.
func (b *builder) refs(s *objfile.Sym) []Ref {
	var res []Ref
	for _, r := range s.Relocs {
		t := r.Target
		if t.Nil {
			continue
		}
		ref := Ref{Off: r.Off, Add: r.Add, Weak: r.Type&relocWeak != 0, Known: t.Known}
		def := definitionOf(t)
		isFunc := def != nil && def.Kind.IsText()
		switch {
		case isCall(r.Type) && r.Add == 0:
			ref.Kind = RefCall
		case (isCall(r.Type) || isFunc) && r.Add != 0:
			ref.Kind = RefFuncMiddle
		case isFunc:
			ref.Kind = RefFuncAddr
		}
		switch {
		case !t.Known:
		case def != nil && isPositional(def.Name, def.ContentAddressed):
			ref.Anon = b.anon(def)
		case isPositional(t.Name, false):
			ref.Known = false
		default:
			ref.Target = b.key(t)
		}
		res = append(res, ref)
	}
	return res
}

func (b *builder) key(t objfile.Target) Key {
	k := Key{Name: t.Name}
	if t.ABIKnown {
		k.ABI = abiOf(t.ABI)
	}
	if t.Static {
		k.Pkg = b.a.path
	}
	return k
}
