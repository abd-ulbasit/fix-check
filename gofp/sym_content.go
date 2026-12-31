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
	queue []*objfile.Sym
	num   map[*objfile.Sym]int
}

// node is what one definition says by itself. Each object it points at is a mark in buf and an entry in children.
type node struct {
	buf      []byte // of the root: everything. Of an object: its hash
	children []*objfile.Sym
	doubts   []Reason
}

// content is the digest of root without its own name.
func (b *builder) content(root *objfile.Sym, res *Sym, part Parts) Digest {
	w := &walk{queue: []*objfile.Sym{root}, num: map[*objfile.Sym]int{root: 0}}
	buf := binary.AppendUvarint(nil, uint64(b.minor))
	shape := shapeOf(buf, root)
	for i := 0; i < len(w.queue); i++ {
		n := b.object(w.queue[i], i == 0)
		buf = append(buf, n.buf...)
		for _, c := range n.children {
			buf = binary.AppendUvarint(buf, uint64(w.number(c)))
		}
		for _, d := range n.doubts {
			res.doubt(part, d.Code, d.Off, d.Detail)
		}
	}
	return halves(shape, buf)
}

func (w *walk) number(s *objfile.Sym) int {
	n, ok := w.num[s]
	if !ok {
		n = len(w.queue)
		w.num[s] = n
		w.queue = append(w.queue, s)
	}
	return n
}

// object is the node of s. An object is hashed once, however many definitions use it. Otherwise the time is its size
// times the number of its users.
func (b *builder) object(s *objfile.Sym, root bool) *node {
	if root {
		return b.node(s, true)
	}
	n := b.nodes[s]
	if n == nil {
		n = b.node(s, false)
		h := sum(n.buf)
		n.buf = h[:]
		if b.nodes == nil {
			b.nodes = map[*objfile.Sym]*node{}
		}
		b.nodes[s] = n
	}
	return n
}

// shapeOf is the part of the root that needs no name.
func shapeOf(start []byte, s *objfile.Sym) []byte {
	shape := appendHeader(append([]byte(nil), start...), s)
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

func (b *builder) node(s *objfile.Sym, root bool) *node {
	n := &node{}
	n.buf = appendHeader(n.buf, s)
	for _, r := range s.Relocs {
		n.buf = appendReloc(n.buf, r)
		off := r.Off
		if !root {
			off = -1
		}
		code := "data-name"
		if isCall(r.Type) {
			code = "call"
		}
		b.target(n, r.Target, code, off)
	}
	for _, x := range s.Aux {
		if x.Type == auxGotype || x.Type >= auxWasmFirst && x.Type <= auxWasmLast {
			n.buf = append(n.buf, x.Type)
			b.target(n, x.Target, "data-name", -1)
		}
	}
	return n
}

// definitionOf is the definition of a target, if it is at hand.
func definitionOf(t objfile.Target) *objfile.Sym {
	if t.Local != nil {
		return t.Local
	}
	return t.Dep
}

// target writes what a reference points at. Never an index, never a number of a positional name.
func (b *builder) target(n *node, t objfile.Target, code string, off int32) {
	def := definitionOf(t)
	switch {
	case t.Nil:
		n.buf = append(n.buf, 'n')
	case !t.Known:
		n.buf = append(n.buf, '?')
		n.doubt(code, off, t.Why)
	case def != nil && isUnnamed(def) || isPositional(t.Name, false):
		n.buf = append(n.buf, 'p')
		if def == nil {
			n.doubt("data-content", off, "the content of "+t.Name+" is not in this archive")
			return
		}
		b.child(n, def)
	case t.Static:
		// Names that are local to a file can repeat, so the content counts too.
		n.buf = appendString(append(n.buf, 'l'), t.Name)
		n.buf = appendString(n.buf, b.a.path)
		if b.a.path == "" {
			n.doubt(code, off, "file-local name "+t.Name+" and the package path is not known")
		}
		if def != nil {
			b.child(n, def)
		}
	default:
		abi := byte(noABI)
		if t.Pkg == "" && t.ABIKnown {
			abi = byte(abiOf(t.ABI))
		}
		n.buf = appendString(append(n.buf, 's', abi), t.Name)
	}
}

func (b *builder) child(n *node, s *objfile.Sym) {
	b.used[s] = true
	n.children = append(n.children, s)
}

func (n *node) doubt(code string, off int32, detail string) {
	n.doubts = append(n.doubts, Reason{Code: code, Off: off, Detail: detail})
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
		case def != nil && isUnnamed(def):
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
