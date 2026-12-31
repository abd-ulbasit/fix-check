package gofp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"fixcheck/internal/objfile"
)

// Builtins holds the names behind the compiler's numbered runtime calls, for one Go version.
type Builtins = objfile.Builtins

// LoadBuiltins reads the list from the sources of a Go installation.
func LoadBuiltins(goroot string) (*Builtins, error) {
	return objfile.LoadBuiltins(goroot)
}

// Archive is one compiled package.
type Archive struct {
	GoVersion, GOOS, GOARCH string
	Hash                    [32]byte // of the whole file
	Syms                    []*Sym   // every definition, in file order, duplicates kept
	Foreign                 []Record // members that are not Go objects
	Other                   []Record // export data, flags, file table, import list, debug data

	path  string           // import path, "" if not known
	anon  []*Sym           // objects without a lasting name. Ref.Anon is the index plus 1
	equal []bool           // same index as anon: the linker merges equal ones, so sharing means nothing
	src   *objfile.Archive // nil after DecodeArchive
	data  []byte           // the file, nil after DecodeArchive
	rest  Digest           // of the file without its build ids
	names map[string][]*Sym
	deps  []*Archive        // what Resolve was given
	short map[string][]*Sym // functions with type arguments or an array length in the name, by the name with [...]

	referrers func() (byName map[string][]referrer, byAnon map[int][]referrer) // see findReferrers; found once, when asked
}

// ReadArchive reads the archive at path. b may be nil: numbered runtime calls are then unknown.
func ReadArchive(path string, b *Builtins) (*Archive, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading archive: %w", err)
	}
	a, err := ParseArchive(data, b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// ParseArchive reads an archive that is in memory. The result keeps a view of data.
func ParseArchive(data []byte, b *Builtins) (*Archive, error) {
	src, err := objfile.Parse(data, b)
	if err != nil {
		return nil, fmt.Errorf("parsing compiled package: %w", err)
	}
	a := &Archive{src: src, path: pathOf(src)}
	a.build(data)
	return a, nil
}

// pathOf finds the import path. The compiler writes it into the name of a debug symbol. An archive built without
// debug data, or only by the assembler, does not say it.
func pathOf(src *objfile.Archive) string {
	for _, s := range src.Syms {
		if p, ok := strings.CutPrefix(s.Name, "go:cuinfo.producer."); ok {
			return p
		}
	}
	return ""
}

// SetPath says which package this is. Go 1.18 and 1.19 archives leave it out of their names. It has no effect on an
// archive that came from DecodeArchive: what was unknown when it was stored stays unknown.
func (a *Archive) SetPath(importPath string) {
	if a.src == nil {
		return
	}
	a.path = importPath
	a.src.Expand(importPath)
	a.build(a.data)
}

// Resolve gives references by number into other packages their ABI and name. dep returns the archive of an import
// path (plain, as in an import) from the same build, or nil. References by name get their definition, for
// CompareLinked. A package that is part of two programs needs a call for each: the last one counts for names.
// Content digests do not change for the ABI, see sym_content.go.
func (a *Archive) Resolve(dep func(path string) *Archive) error {
	if a.src == nil {
		return fmt.Errorf("resolving %s: a decoded archive has no relocations left to follow", a.path)
	}
	var deps []*Archive
	err := a.src.Resolve(func(path string) *objfile.Archive {
		if d := dep(path); d != nil {
			if !slices.Contains(deps, d) {
				deps = append(deps, d)
			}
			return d.src
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("resolving references of %s: %w", a.path, err)
	}
	a.build(a.data)
	a.deps = deps
	return nil
}

// Named returns all definitions with this name, in file order.
func (a *Archive) Named(name string) []*Sym {
	return a.names[name]
}

func (a *Archive) index() {
	a.names, a.short = make(map[string][]*Sym, len(a.Syms)), map[string][]*Sym{}
	for _, s := range a.Syms {
		n := s.Key.Name
		a.names[n] = append(a.names[n], s)
		if s.Kind == Func && strings.Contains(n, "[") {
			a.short[shorten(n)] = append(a.short[shorten(n)], s)
		}
	}
	a.referrers = sync.OnceValues(a.findReferrers)
}

// SharedAnon lists the groups of definitions that point, directly or through other unnamed data, at one unnamed
// object. Two equal objects are not one object, and a program can tell the two apart.
func (a *Archive) SharedAnon() [][]Key {
	users := make([][]Key, len(a.anon))
	for _, s := range a.Syms {
		for _, n := range a.reachAnon(s) {
			users[n] = append(users[n], s.Key)
		}
	}
	var res [][]Key
	for i, keys := range users {
		if a.equal[i] {
			continue
		}
		slices.SortFunc(keys, compareKeys)
		if keys = slices.Compact(keys); len(keys) > 1 {
			res = append(res, keys)
		}
	}
	slices.SortFunc(res, func(x, y []Key) int { return slices.CompareFunc(x, y, compareKeys) })
	return res
}

// reachAnon lists the unnamed objects that s gets to without passing a named one.
func (a *Archive) reachAnon(s *Sym) []int {
	var queue []int
	seen := map[int]bool{}
	add := func(refs []Ref) {
		for _, r := range refs {
			if n := r.Anon - 1; n >= 0 && !seen[n] {
				seen[n] = true
				queue = append(queue, n)
			}
		}
	}
	add(s.Refs)
	for i := 0; i < len(queue); i++ {
		add(a.anon[queue[i]].Refs)
	}
	return queue
}

func record(name string, h [32]byte) Record { return Record{Name: name, Hash: h} }

func sum(b []byte) Digest { return sha256.Sum256(b) }
