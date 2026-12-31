package objfile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"fixcheck/internal/objfile/goobj"
)

// reader holds what is needed while one archive is read.
type reader struct {
	a       *Archive
	b       *Builtins
	format  format
	objects []*object
	byName  map[nameKey][]*Sym // definitions that other objects can name
	anon    int
}

type nameKey struct {
	name string
	abi  uint16
}

// object is one Go object member.
type object struct {
	member   string
	index    int
	o        *goobj.Object
	syms     []*Sym
	pkgs     []string
	files    []string
	refNames map[goobj.Ref]string
	infos    map[*Sym]*FuncInfo
}

const (
	objectStart       = "\n!\n"
	flagNameExpansion = 1 << 1 // Go 1.18 and 1.19: names hold `"".`
	flagFromAssembly  = 1 << 2
	placeholder       = `"".`
)

// header checks the text line "go object <os> <arch> <version> ...".
func (r *reader) header(text []byte) error {
	line, _, _ := bytes.Cut(text, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 {
		return fmt.Errorf("short object header %q", line)
	}
	goos, goarch, version := f[2], f[3], f[4]
	if r.a.GoVersion == "" {
		format, err := formatOf(version)
		if err != nil {
			return err
		}
		r.format, r.a.GOOS, r.a.GOARCH, r.a.GoVersion = format, goos, goarch, version
	} else if goos != r.a.GOOS || goarch != r.a.GOARCH || version != r.a.GoVersion {
		return fmt.Errorf("header %q differs from %s %s %s of an earlier member", line, r.a.GOOS, r.a.GOARCH, r.a.GoVersion)
	}
	return nil
}

func (r *reader) object(m member) error {
	i := bytes.Index(m.body, []byte(objectStart))
	if i < 0 {
		return fmt.Errorf("Go object without the line that ends its header")
	}
	if err := r.header(m.body[:i]); err != nil {
		return err
	}
	body := m.body[i+len(objectStart):]
	if !bytes.HasPrefix(body, []byte(r.format.magic)) {
		return fmt.Errorf("object magic %q, but %s writes %q", body[:min(len(body), 8)], r.a.GoVersion, r.format.magic)
	}
	g, err := goobj.Open(body, r.format.hashSize)
	if err != nil {
		return err
	}
	o := &object{member: m.name, index: len(r.objects), o: g, pkgs: g.Packages(), files: g.Files(),
		refNames: g.RefNames(), infos: map[*Sym]*FuncInfo{}}
	r.others(o, m.body[:i], body)
	for i := range g.NSym() {
		s, err := r.symbol(o, i)
		if err != nil {
			return err
		}
		o.syms = append(o.syms, s)
		r.a.Syms = append(r.a.Syms, s)
	}
	r.objects = append(r.objects, o)
	return nil
}

// others records the parts of an object that are not symbols.
func (r *reader) others(o *object, header, body []byte) {
	add := func(what string, b []byte) { r.a.Other = append(r.a.Other, blob(o.member+":"+what, b)) }
	add("header", header)
	add("flags", append(binary.LittleEndian.AppendUint32(nil, o.o.Flags), o.o.Fingerprint[:]...))
	if o.o.Flags&flagFromAssembly == 0 {
		r.a.Fingerprint = o.o.Fingerprint
	}
	// Strings are hashed, not their offsets, which move when anything moves.
	var imports []byte
	for i, name := range o.o.Imports() {
		im := Import{Path: name, Fingerprint: [8]byte(o.o.Autolib()[i*16+8:])} // after the string reference
		r.a.Imports = append(r.a.Imports, im)
		imports = append(append(append(imports, name...), 0), im.Fingerprint[:]...)
	}
	add("autolib", imports)
	add("files", []byte(strings.Join(o.files, "\x00")))
	add("packages", []byte(strings.Join(o.pkgs, "\x00")))
	add("refflags", o.o.RefFlags())
	if rest := body[o.o.End():]; len(rest) > 0 {
		add("trailing", rest)
	}
}

func (r *reader) symbol(o *object, i int) (*Sym, error) {
	g := o.o.Sym(i)
	if int(g.Type) >= len(r.format.kinds) {
		return nil, fmt.Errorf("symbol %d %q: kind %d is not known for %s", i, g.Name, g.Type, r.a.GoVersion)
	}
	s := &Sym{
		Name: g.Name, ABI: g.ABI, Static: g.ABI == StaticABI, Kind: r.format.kinds[g.Type], RawType: g.Type,
		Flag: g.Flag, Flag2: g.Flag2, Dup: g.Flag&1 != 0, Size: int64(g.Size), Align: g.Align,
		Data: o.o.Data(i), Hash: o.o.Hash(i), Object: o.index, Index: -1,
	}
	if i < o.o.NDef && o.o.Flags&flagFromAssembly == 0 {
		s.Index = i
	}
	s.ContentAddressed = s.Hash != nil
	if s.Name == "" {
		r.anon++
		s.Anon = r.anon
	}
	if o.o.Flags&flagNameExpansion != 0 && strings.Contains(s.Name, placeholder) {
		r.a.Unexpanded = true
	}
	// Content-addressed symbols are found by their hash, never by name.
	if s.Name != "" && !s.Static && !s.ContentAddressed {
		k := nameKey{s.Name, s.ABI}
		r.byName[k] = append(r.byName[k], s)
	}
	return s, nil
}
