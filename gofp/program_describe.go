package gofp

import (
	"encoding/binary"
	"slices"
	"strings"

	"fixcheck/internal/decode"
)

// Describe is a fingerprint of a function from the program alone. internal/decode finds the address fields; they are
// blanked, and functions are named. What data holds cannot be told from the program, so every use of data is a doubt.
// Compare a description only with another description, never with a compiled Sym: the digests are made differently.
func (p *Program) Describe(f *LinkedFunc) *Sym {
	s := &Sym{Key: Key{Name: f.Name, ABI: f.ABI}, Kind: Func, Size: f.Size, Wrapper: f.Wrapper}
	s.doubt(Meta|Lines|LinesNoVersion, "no-bytes", -1, "a description has no frame and line information")
	s.Inline = p.describeInline(f, s)
	code, ok := p.lp.Bytes(f.lf.Entry, int(f.Size))
	if !ok {
		s.doubt(Content, "code", -1, "the file does not hold the code of the function")
		return s
	}
	fields, err := decode.Fields(p.lp.Arch(), code, f.lf.Entry)
	if err != nil {
		s.doubt(Content, "decode", -1, err.Error())
		return s
	}
	names := []byte{}
	for _, x := range fields {
		if x.Kind == decode.TLS {
			continue // the value stays in the bytes: it is not an address
		}
		blank(code, x.Off, int(x.Size), x.Mask)
		if x.Off2 != 0 {
			blank(code, x.Off2, 4, x.Mask2)
		}
		r := p.describeRef(s, x)
		s.Refs = append(s.Refs, r)
		names = appendString(binary.AppendVarint(names, int64(r.Off)), r.Target.Name)
		names = binary.AppendVarint(names, r.Add)
	}
	shape := binary.AppendUvarint(nil, uint64(len(code)))
	shape = append(shape, code...)
	s.Content = halves(shape, append(slices.Clone(shape), names...))
	return s
}

// blank clears the bits of mask in a field. A field of more than 4 bytes is blanked as a whole.
func blank(code []byte, off int32, size int, mask uint32) {
	for i := range size {
		if at := int(off) + i; at >= 0 && at < len(code) {
			m := byte(0xff)
			if size <= 4 {
				m = byte(mask >> (8 * i))
			}
			code[at] &^= m
		}
	}
}

func (p *Program) describeRef(s *Sym, x decode.Field) Ref {
	r := Ref{Off: x.Off, Kind: RefData}
	g, off, ok := p.funcAt(x.Target)
	if ok && g.lf.Trampoline && off == 0 {
		if at, readable := p.lp.Leads(g.lf); readable {
			g, off, ok = p.funcAt(at)
		} else {
			s.doubt(Content, "call", x.Off, g.Name+" cannot be read")
		}
	}
	if ok {
		r.Kind, r.Add, r.Known = RefFuncAddr, int64(off), true
		if x.Kind == decode.Call {
			r.Kind = RefCall
		}
		if off != 0 {
			r.Kind = RefFuncMiddle
		}
		r.Target = Key{Name: g.Name, ABI: g.ABI}
		if full := fullName(g); full != "" {
			r.Target.Name = full
		} else if strings.Contains(g.Name, "[") {
			r.Known = false
			s.doubt(Content, "generic", x.Off, "instances of "+g.Name+" share one name")
		}
		if g.ABI == ABIUnknown && p.twins(g, func(*LinkedFunc) bool { return true }) {
			r.Known = false
			s.doubt(Content, "abi", x.Off, "several functions are called "+g.Name)
		}
		return r
	}
	if name, start, _, ok := p.lp.DataSymbol(x.Target); ok {
		r.Target, r.Add = Key{Name: name}, int64(x.Target-start)
	}
	s.doubt(Content, "data-content", x.Off, "what the data holds cannot be told from the program")
	return r
}

func (p *Program) describeInline(f *LinkedFunc, s *Sym) Digest {
	if f.lf.InlineErr != nil {
		s.doubt(Inline, "inline", -1, f.lf.InlineErr.Error())
	}
	var b []byte
	for _, r := range f.lf.Inline {
		b = binary.AppendUvarint(binary.AppendUvarint(b, r.Start), r.End)
		for _, fr := range r.Stack {
			b = binary.AppendVarint(appendString(b, shorten(fr.Name)), int64(fr.ParentPC))
		}
		b = append(b, 0)
	}
	return halves(b, b)
}
