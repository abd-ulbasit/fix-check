package gofp

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"strings"

	"fixcheck/internal/objfile"
)

// builder turns the records of objfile into Syms.
type builder struct {
	a       *Archive
	minor   int // Go minor version: relocation numbers differ between versions
	anonID  map[*objfile.Sym]int
	queue   []*objfile.Sym // unnamed objects still to build, in the order of their numbers
	files   []map[int32]string
	debug   map[*objfile.Sym]bool // symbols that only hold debug data
	tables  map[*objfile.Sym]bool // symbols that functions point at from their aux entries
	used    map[*objfile.Sym]bool // unnamed objects that are part of some digest
	inlined map[numbered]string
	nodes   map[*objfile.Sym]*node // objects that are hashed already
}

// Auxiliary entries (cmd/internal/goobj): the types that carry meaning for data.
const (
	auxGotype     = 0 // the linker builds the garbage collector's map of a variable from it
	auxDwarfFirst = 3
	auxDwarfLast  = 6
	auxWasmFirst  = 12
	auxWasmLast   = 13
)

func (a *Archive) build(data []byte) {
	src := a.src
	*a = Archive{GoVersion: src.GoVersion, GOOS: src.GOOS, GOARCH: src.GOARCH, Hash: src.Hash, path: a.path, src: src, data: data}
	b := &builder{a: a, anonID: map[*objfile.Sym]int{}}
	b.minor, _ = strconv.Atoi(strings.Split(src.GoVersion+"..", ".")[1])
	b.learnFiles()
	b.learnInlined()
	b.debug, b.tables, b.used = debugSyms(src), tableSyms(src), map[*objfile.Sym]bool{}
	dwarf, scratch := sha256.New(), []byte(nil)
	for _, s := range src.Syms {
		switch {
		case s.Kind == objfile.KindDWARF || b.debug[s]:
			scratch = appendDebug(scratch[:0], s)
			dwarf.Write(scratch)
		case !isUnnamed(s):
			a.Syms = append(a.Syms, b.sym(s))
		}
	}
	for i := 0; i < len(b.queue); i++ { // building one can add more
		a.anon = append(a.anon, b.sym(b.queue[i]))
		a.equal = append(a.equal, b.queue[i].ContentAddressed)
	}
	for _, x := range src.Foreign {
		a.Foreign = append(a.Foreign, record(x.Name, x.Hash))
	}
	// Of the records of objfile these are kept: they hash what is said, not where it is. The others are replaced by
	// the byte ranges, which leave the build id out.
	for _, x := range src.Other {
		switch _, what, _ := strings.Cut(x.Name, ":"); what {
		case "flags", "autolib", "refflags", "trailing":
			a.Other = append(a.Other, record(x.Name, x.Hash))
		case "files", "packages":
			a.Other = append(a.Other, Record{Name: x.Name, Hash: x.Hash, Repeats: true})
		}
	}
	a.Other = append(a.Other, record("debug-data", [32]byte(dwarf.Sum(nil))))
	b.records(data)
	a.index()
}

// debugSyms finds the unnamed symbols that only hold debug data.
func debugSyms(src *objfile.Archive) map[*objfile.Sym]bool {
	res := map[*objfile.Sym]bool{}
	for _, s := range src.Syms {
		for _, x := range s.Aux {
			if x.Type >= auxDwarfFirst && x.Type <= auxDwarfLast && x.Target.Local != nil {
				res[x.Target.Local] = true
			}
		}
	}
	return res
}

// appendDebug collects debug data into one record, so that a change in it (a renamed local variable) is explained.
func appendDebug(b []byte, s *objfile.Sym) []byte {
	b = appendString(b, s.Name)
	b = appendString(b, string(s.Data))
	for _, r := range s.Relocs {
		b = binary.AppendVarint(b, int64(r.Off))
		b = binary.AppendUvarint(b, uint64(r.Type))
		b = binary.AppendVarint(b, r.Add)
		b = appendString(b, r.Target.Name)
	}
	return b
}

func appendString(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

// anon gives an unnamed object its number in this archive.
func (b *builder) anon(s *objfile.Sym) int {
	b.used[s] = true
	n, ok := b.anonID[s]
	if !ok {
		b.queue = append(b.queue, s)
		n = len(b.queue)
		b.anonID[s] = n
	}
	return n
}

func (b *builder) sym(s *objfile.Sym) *Sym {
	res := &Sym{Kind: kindOf(s, b.minor < 20), Size: s.Size, def: s, from: b.a}
	if !isUnnamed(s) {
		res.Key = Key{Name: s.Name, ABI: abiOf(s.ABI)}
		if s.Static {
			res.Key.Pkg = b.a.path
			if b.a.path == "" {
				res.doubt(Content, "data-name", -1, "file-local name and the package path is not known")
			}
		}
	}
	res.Content = b.content(s, res, Content)
	res.Refs = b.refs(s)
	if s.Kind.IsText() {
		b.function(s, res)
	}
	return res
}

func (s *Sym) doubt(parts Parts, code string, off int32, detail string) {
	d := Doubt{Parts: parts, Reason: Reason{Code: code, Off: off, Detail: detail}}
	for _, x := range s.Unknown {
		if x == d {
			return
		}
	}
	s.Unknown = append(s.Unknown, d)
}
