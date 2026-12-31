package gofp

import (
	"encoding/binary"
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// isTypeName says whether name is that of a type descriptor: type:T, or type.T before Go 1.20. The names that start
// with another dot are the helpers of types: names, import paths and functions.
func isTypeName(name string) bool {
	rest, ok := cutType(name)
	return ok && !strings.HasPrefix(rest, ".")
}

func cutType(name string) (string, bool) {
	if rest, ok := strings.CutPrefix(name, "type:"); ok {
		return rest, true
	}
	return strings.CutPrefix(name, "type.")
}

// typeData judges a type descriptor. With its definition at hand everything that the compiler wrote is compared,
// including the hash of the full type name, and the name strings behind the offsets. Without it only a type whose
// name has no package in it can be identified, by the string that the program keeps for it.
func (c *linkCmp) typeData(it dataItem) {
	if def := definitionOf(it.t); def != nil {
		c.content(it, def)
		return
	}
	want, _ := cutType(it.t.Name)
	if !plainType(want) {
		c.doubt("type", it.off, "the definition of %s is not at hand", it.t.Name)
		return
	}
	got, ok := c.p.typeString(it.addr)
	switch {
	case !ok:
		c.doubt("type", it.off, "the name of the type at %#x cannot be read", it.addr)
	case got != want:
		c.differ("data-content", it.off, "type %s where %s belongs", got, want)
	}
}

// plainType says whether a type name means the same type everywhere: no package, no unexported field or method.
func plainType(name string) bool {
	rest := strings.NewReplacer("interface {}", "", "unsafe.Pointer", "").Replace(name)
	return name != "" && !strings.ContainsAny(rest, "./{·")
}

// rtype.PtrToThis (internal/abi.Type) is the offset of the type "pointer to this one".
const ptrToThisOff, kindPointer = 44, 22

// ptrToThisOpen says whether a definition leaves that field empty. The compiler fills it for a pointer type only if
// the package being compiled has made the pointer to it (reflectdata: "!t.IsPtr() || t.IsPtrElem()"), and type
// descriptors are DUPOK: the linker may keep the copy of a package that did.
func ptrToThisOpen(def *objfile.Sym) bool {
	return def.Size >= ptrToThisOff+4 &&
		!slices.ContainsFunc(def.Relocs, func(r objfile.Reloc) bool { return r.Off == ptrToThisOff && r.Size > 0 })
}

// ptrToThis checks a value that the definition does not have: it must lead to a pointer type whose element (at byte
// 48 of a ptrtype) is the very descriptor at hand.
func (c *linkCmp) ptrToThis(it dataItem, got []byte) {
	v := int32(le.Uint32(got[ptrToThisOff:]))
	if v == 0 {
		return
	}
	if c.p.types == 0 {
		c.doubt("type", it.off, "the start of the types was not found")
		return
	}
	head, ok := c.p.lp.Bytes(c.p.types+uint64(int64(v)), 56)
	switch {
	case ok && head[23]&0x1f == kindPointer && le.Uint64(head[48:]) == it.addr:
	case ok && head[23]&0x1f == kindPointer && le.Uint64(head[48:]) == 0:
		c.doubt("type", it.off, "the pointer type of %s has no element in the file", it.t.Name)
	default:
		c.differ("data-content", it.off, "%s names something else as its pointer type", it.t.Name)
	}
}

// typeString reads rtype.str (internal/abi.Type): the offset at byte 40 leads to a flag byte, a length and the text.
// The flag 2 of rtype.tflag, at byte 20, says that the text starts with a star that is not part of the name.
func (p *Program) typeString(addr uint64) (string, bool) {
	head, ok := p.lp.Bytes(addr, 48)
	if !ok || p.types == 0 {
		return "", false
	}
	at := p.types + uint64(int64(int32(le.Uint32(head[40:]))))
	start, ok := p.lp.Bytes(at, 2)
	if !ok {
		return "", false
	}
	if long, ok := p.lp.Bytes(at+1, binary.MaxVarintLen32); ok {
		start = append(start[:1], long...)
	}
	n, used := binary.Uvarint(start[1:])
	if used <= 0 || n > 1<<12 {
		return "", false
	}
	text, ok := p.lp.Bytes(at+1+uint64(used), int(n))
	if !ok {
		return "", false
	}
	if head[20]&2 != 0 {
		return strings.TrimPrefix(string(text), "*"), true
	}
	return string(text), true
}
