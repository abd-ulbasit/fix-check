package gofp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// The stored form of an Archive: magic, format version, the fields in a fixed order, then the sha256 of all that.
// A string is written once; later uses give its number.
const (
	encodeMagic   = "gofp-arc"
	encodeVersion = 2
)

type encoder struct {
	b       []byte
	strings map[string]int
}

func (e *encoder) num(v uint64) { e.b = binary.AppendUvarint(e.b, v) }
func (e *encoder) int(v int64)  { e.b = binary.AppendVarint(e.b, v) }

func (e *encoder) str(s string) {
	if n, ok := e.strings[s]; ok {
		e.num(uint64(n))
		return
	}
	n := len(e.strings)
	e.strings[s] = n
	e.num(uint64(n))
	e.b = appendString(e.b, s)
}

func (e *encoder) flag(v bool) {
	if v {
		e.b = append(e.b, 1)
	} else {
		e.b = append(e.b, 0)
	}
}

// Encode writes the archive. DecodeArchive reads it back, much faster than the compiled package can be read again.
func (a *Archive) Encode(w io.Writer) error {
	e := &encoder{b: []byte(encodeMagic), strings: map[string]int{}}
	e.num(encodeVersion)
	e.str(a.GoVersion)
	e.str(a.GOOS)
	e.str(a.GOARCH)
	e.str(a.path)
	e.b = append(e.b, a.Hash[:]...)
	e.b = append(e.b, a.rest[:]...)
	e.records(a.Foreign)
	e.records(a.Other)
	e.num(uint64(len(a.Syms)))
	for _, s := range a.Syms {
		e.sym(s)
	}
	e.num(uint64(len(a.anon)))
	for i, s := range a.anon {
		e.flag(a.equal[i])
		e.sym(s)
	}
	h := sha256.Sum256(e.b)
	if _, err := w.Write(append(e.b, h[:]...)); err != nil {
		return fmt.Errorf("writing the record of %s: %w", a.path, err)
	}
	return nil
}

func (e *encoder) records(rs []Record) {
	e.num(uint64(len(rs)))
	for _, r := range rs {
		e.str(r.Name)
		e.b = append(e.b, r.Hash[:]...)
		e.flag(r.Repeats)
	}
}

func (e *encoder) key(k Key) {
	e.str(k.Name)
	e.b = append(e.b, byte(k.ABI))
	e.str(k.Pkg)
}

func (e *encoder) sym(s *Sym) {
	e.key(s.Key)
	e.b = append(e.b, byte(s.Kind))
	e.int(s.Size)
	e.flag(s.Wrapper)
	e.b = append(e.b, s.Content[:]...)
	// Data has no other parts, so their zeros are not stored.
	rest := []Digest{s.Meta, s.Inline, s.Lines, s.LinesNoVersion}
	some := !bytes.Equal(s.Meta[:], make([]byte, 32)) || s.Kind == Func
	e.flag(some)
	if some {
		for _, d := range rest {
			e.b = append(e.b, d[:]...)
		}
	}
	e.num(uint64(len(s.Refs)))
	for _, r := range s.Refs {
		e.int(int64(r.Off))
		e.b = append(e.b, byte(r.Kind))
		e.key(r.Target)
		e.int(r.Add)
		e.num(uint64(r.Anon))
		e.flag(r.Weak)
		e.flag(r.Known)
	}
	e.num(uint64(len(s.Unknown)))
	for _, d := range s.Unknown {
		e.b = append(e.b, byte(d.Parts))
		e.str(d.Reason.Code)
		e.int(int64(d.Reason.Off))
		e.str(d.Reason.Detail)
	}
}
