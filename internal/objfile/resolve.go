package objfile

import (
	"fmt"
	"strings"
)

// Resolve follows the references by number into other packages. It gives them
// their definition (Dep), ABI and name, and makes the ones known that had no
// name here. dep returns the archive of an import path, built by the same
// build as a, or nil.
//
// References by name into other packages (from assembly, go:linkname, or to
// variables of the runtime that the compiler knows) get their definition too.
//
// A number only means something against the very build that the package was
// compiled against, so the fingerprints of the imports are compared and a
// difference is an error. A name that the archive holds and that disagrees
// with the definition is an error too.
func (a *Archive) Resolve(dep func(path string) *Archive) error {
	r := &resolver{a: a, dep: dep, defs: map[*Archive]map[uint32]*Sym{}, named: map[*Archive]map[nameKey]*Sym{},
		checked: map[*Archive]bool{}}
	if err := r.check(a); err != nil {
		return err
	}
	for _, s := range a.Syms {
		if err := r.sym(a, s); err != nil {
			return fmt.Errorf("symbol %q: %w", s.Name, err)
		}
	}
	return nil
}

type resolver struct {
	a       *Archive
	dep     func(string) *Archive
	named   map[*Archive]map[nameKey]*Sym
	defs    map[*Archive]map[uint32]*Sym
	checked map[*Archive]bool
}

// check compares the fingerprints that a was compiled with against the
// archives that dep returns.
func (r *resolver) check(a *Archive) error {
	if r.checked[a] {
		return nil
	}
	r.checked[a] = true
	for _, im := range a.Imports {
		d := r.dep(im.Path)
		if d == nil {
			continue
		}
		if d.Fingerprint != im.Fingerprint || d.GoVersion != a.GoVersion || d.GOARCH != a.GOARCH {
			return fmt.Errorf("the archive given for %s is not the one this package was compiled against", im.Path)
		}
		if err := r.check(d); err != nil {
			return err
		}
	}
	return nil
}

// target resolves one reference. A missing package leaves it as it was.
func (r *resolver) target(t *Target) error {
	if t.Pkg == "" {
		// Looked up again each time: a name can mean another definition in the next program.
		t.Dep = r.byName(t)
		return nil
	}
	if t.Dep != nil {
		return nil
	}
	d := r.dep(t.Pkg)
	if d == nil {
		return nil
	}
	m := r.defs[d]
	if m == nil {
		m = map[uint32]*Sym{}
		for _, s := range d.Syms {
			if s.Index >= 0 {
				m[uint32(s.Index)] = s
			}
		}
		r.defs[d] = m
	}
	s := m[t.Index]
	if s == nil || t.Name != "" && s.Name != t.Name || s.Name == "" {
		return fmt.Errorf("definition %d of %s is not %q", t.Index, t.Pkg, t.Name)
	}
	t.Dep, t.Name, t.ABI, t.ABIKnown, t.Static = s, s.Name, s.ABI, true, s.Static
	t.Known, t.Why = true, ""
	return nil
}

func (r *resolver) sym(a *Archive, s *Sym) error {
	var all []*Target
	for i := range s.Relocs {
		all = append(all, &s.Relocs[i].Target)
	}
	for i := range s.Aux {
		all = append(all, &s.Aux[i].Target)
	}
	if f := s.Func; f != nil {
		for i := range f.FuncData {
			all = append(all, &f.FuncData[i])
		}
		for i := range f.Inl {
			all = append(all, &f.Inl[i].Func)
		}
	}
	for _, t := range all {
		if err := r.target(t); err != nil {
			return err
		}
	}
	return nil
}

// Owner returns the import path of the package that a symbol name belongs to,
// "" if the name does not say.
func Owner(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i] // type arguments hold paths too
	}
	slash := strings.LastIndexByte(name, '/') + 1
	dot := strings.IndexByte(name[slash:], '.')
	if dot <= 0 || strings.IndexByte(name[:slash+dot], ':') >= 0 {
		return ""
	}
	return PlainPath(name[:slash+dot])
}

// byName finds the definition behind a name of another package. A definition
// here without content is only a declaration of that name (go:linkname).
func (r *resolver) byName(t *Target) *Sym {
	if !t.Known || t.Nil || t.Static || t.Several || t.Local != nil && (t.Local.Func != nil || len(t.Local.Data) > 0) {
		return nil
	}
	owner := Owner(t.Name)
	if owner == "" {
		return nil
	}
	d := r.dep(owner)
	if d == nil || d == r.a || d.GoVersion != r.a.GoVersion || d.GOARCH != r.a.GOARCH {
		return nil
	}
	if r.named[d] == nil {
		r.named[d] = exported(d)
	}
	return r.named[d][nameKey{t.Name, t.ABI}]
}

// exported lists what other packages can name. A variable that is filled in
// assembly is defined twice, and the definition with content counts. A name
// with two of those is left out.
func exported(a *Archive) map[nameKey]*Sym {
	res := map[nameKey]*Sym{}
	for _, s := range a.Syms {
		if s.Name == "" || s.Static || s.ContentAddressed {
			continue
		}
		k := nameKey{s.Name, s.ABI}
		switch old, ok := res[k]; {
		case !ok || old != nil && len(old.Data) == 0:
			res[k] = s
		case len(s.Data) > 0:
			res[k] = nil
		}
	}
	return res
}
