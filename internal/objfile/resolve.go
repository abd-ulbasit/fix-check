package objfile

import "fmt"

// Resolve follows the references by number into other packages. It gives them
// their definition (Dep), ABI and name, and makes the ones known that had no
// name here. dep returns the archive of an import path, built by the same
// build as a, or nil.
//
// A number only means something against the very build that the package was
// compiled against, so the fingerprints of the imports are compared and a
// difference is an error. A name that the archive holds and that disagrees
// with the definition is an error too.
func (a *Archive) Resolve(dep func(path string) *Archive) error {
	r := &resolver{dep: dep, defs: map[*Archive]map[uint32]*Sym{}, checked: map[*Archive]bool{}}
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
	dep     func(string) *Archive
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
	if t.Pkg == "" || t.Dep != nil {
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
