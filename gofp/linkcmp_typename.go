package gofp

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// A program keeps the name of every type that it can ask at run time: the text of the type, and for a named type the
// import path of its package. Together they are the name that the compiler gives the descriptor. So a type of a package
// that is not at hand can still be told from every other one. The layouts are those of internal/abi.Type and its
// relatives; the offsets have been the same since Go 1.18, except for maps.
const (
	tflagUncommon, tflagExtraStar, tflagNamed = 1, 2, 4

	kindArray, kindChan, kindFunc, kindInterface, kindMap = 17, 18, 19, 20, 21
	kindSlice, kindStruct, kindUnsafePointer, kindMask    = 23, 25, 26, 0x1f
)

// typeSteps is enough for every type that people write. It bounds the whole walk and not only its depth: in a crafted file
// a map type can be its own key and its own element, and each level would double the work.
const typeSteps = 256

// typeName returns the name that the compiler gives the type at addr, without "type:". It is not ok for types whose name
// says too little or cannot be put together again: local types, structs, and interfaces with methods.
func (p *Program) typeName(addr uint64) (string, bool) {
	steps := typeSteps
	return p.typeNameIn(addr, &steps)
}

func (p *Program) typeNameIn(addr uint64, steps *int) (string, bool) {
	if *steps--; *steps < 0 {
		return "", false
	}
	head, ok := p.lp.Bytes(addr, 48)
	if !ok {
		return "", false
	}
	kind := int(head[23] & kindMask)
	if head[20]&tflagNamed != 0 {
		return p.namedType(addr, kind, head[20])
	}
	part := func(at uint64) (string, bool) {
		b, ok := p.lp.Bytes(addr+at, 8)
		if !ok {
			return "", false
		}
		return p.typeNameIn(le.Uint64(b), steps)
	}
	switch kind {
	case kindPointer:
		e, ok := part(48)
		return "*" + e, ok
	case kindSlice:
		e, ok := part(48)
		return "[]" + e, ok
	case kindArray:
		e, ok := part(48)
		n, read := p.lp.Bytes(addr+64, 8)
		if !ok || !read {
			return "", false
		}
		return fmt.Sprintf("[%d]%s", le.Uint64(n), e), true
	case kindMap:
		k, ok := part(48)
		if !ok {
			return "", false
		}
		e, ok := part(56)
		return "map[" + k + "]" + e, ok
	case kindFunc:
		return p.funcType(addr, head[20], steps)
	}
	text, ok := p.typeString(addr)
	return text, ok && plainType(text)
}

// uncommonAt is where the record with the import path starts. The map record has grown, so both places are tried.
func uncommonAt(kind int) []uint64 {
	switch kind {
	case kindPointer, kindSlice, kindFunc:
		return []uint64{56}
	case kindArray:
		return []uint64{72}
	case kindChan:
		return []uint64{64}
	case kindInterface, kindStruct:
		return []uint64{80}
	case kindMap:
		return []uint64{88, 112}
	}
	return []uint64{48}
}

// namedType puts import path and name together: net/http.Request. The text of the type only has http.Request.
func (p *Program) namedType(addr uint64, kind int, flags byte) (string, bool) {
	text, ok := p.typeString(addr)
	if !ok || strings.ContainsAny(text, "[\u00b7") { // type arguments are shortened there, and local types share names
		return "", false
	}
	pkg, name, hasPkg := strings.Cut(text, ".")
	if !hasPkg || kind == kindUnsafePointer {
		return text, true // int, error
	}
	if flags&tflagUncommon == 0 || p.types == 0 {
		return "", false
	}
	for _, at := range uncommonAt(kind) {
		off, ok := p.lp.Bytes(addr+at, 4)
		if !ok {
			continue
		}
		path, ok := p.typeText(int32(le.Uint32(off)))
		// The path must fit the package name in one letter at least: the wrong one of two places gives anything.
		if ok && path != "" && (kind != kindMap || looksLikePath(path, pkg)) {
			return escapePath(path) + "." + name, true
		}
	}
	return "", false
}

// looksLikePath says whether path can be the import path of a package with this name.
func looksLikePath(path, pkg string) bool {
	return strings.Contains(path, pkg) && !strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r == 0xfffd })
}

// funcType reads the parameters: their number is at 48, that of the results at 50, with the top bit for "...".
func (p *Program) funcType(addr uint64, flags byte, steps *int) (string, bool) {
	b, ok := p.lp.Bytes(addr+48, 4)
	if !ok || flags&tflagUncommon != 0 {
		return "", false
	}
	in, out := int(le.Uint16(b)), int(le.Uint16(b[2:]))
	dots := out&(1<<15) != 0
	out &^= 1 << 15
	if in+out > 64 {
		return "", false
	}
	list, ok := p.lp.Bytes(addr+56, (in+out)*8)
	if !ok {
		return "", false
	}
	names := make([]string, in+out)
	for i := range names {
		if names[i], ok = p.typeNameIn(le.Uint64(list[i*8:]), steps); !ok {
			return "", false
		}
	}
	if dots && in > 0 {
		names[in-1] = "..." + strings.TrimPrefix(names[in-1], "[]")
	}
	text := "func(" + strings.Join(names[:in], ", ") + ")"
	switch {
	case out == 1:
		text += " " + names[in]
	case out > 1:
		text += " (" + strings.Join(names[in:], ", ") + ")"
	}
	return text, true
}

// typeString reads rtype.str (internal/abi.Type): the offset at byte 40 leads to the text. The flag says that the text
// starts with a star that is not part of the name.
func (p *Program) typeString(addr uint64) (string, bool) {
	head, ok := p.lp.Bytes(addr, 48)
	if !ok || p.types == 0 {
		return "", false
	}
	text, ok := p.typeText(int32(le.Uint32(head[40:])))
	if head[20]&tflagExtraStar != 0 {
		text = strings.TrimPrefix(text, "*")
	}
	return text, ok
}

// typeText reads a name record: a flag byte, a length and the text.
func (p *Program) typeText(off int32) (string, bool) {
	at := p.types + uint64(int64(off))
	start, ok := p.lp.Bytes(at, 2)
	if !ok {
		return "", false
	}
	if long, ok := p.lp.Bytes(at+1, binary.MaxVarintLen32); ok {
		start = append(start[:1:1], long...)
	}
	n, used := binary.Uvarint(start[1:])
	if used <= 0 || n > 1<<12 {
		return "", false
	}
	text, ok := p.lp.Bytes(at+1+uint64(used), int(n))
	return string(text), ok
}

// escapePath writes an import path as the compiler does in names (cmd/internal/objabi.PathToPrefix): a dot in the last
// part, as in gopkg.in/yaml.v3, is %2e there.
func escapePath(path string) string {
	slash := strings.LastIndexByte(path, '/')
	var b strings.Builder
	for i := range len(path) {
		if c := path[i]; c <= ' ' || c == '.' && i > slash || c == '%' || c == '"' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
