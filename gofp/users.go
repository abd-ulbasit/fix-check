package gofp

import (
	"slices"
	"strings"
)

// Path is the import path of the package, "" if the archive does not say it and nobody called SetPath.
func (a *Archive) Path() string { return a.path }

// Deps returns the packages that Resolve was given.
func (a *Archive) Deps() []*Archive { return slices.Clip(a.deps) }

// InlineUnknown returns how many functions have inlining records that cannot be read. If it is not 0, a function that
// is not found may still be there as a part of another one.
func (p *Program) InlineUnknown() int { return p.lp.InlineUnknown() }

// Holds says whether the file contains this text anywhere.
func (p *Program) Holds(text string) bool { return p.lp.Holds(text) }

// Users returns the definitions of this package that get to a variable or function with one of these names without a
// call: directly, through unnamed objects, or through other data. It does not look behind a function. The names
// themselves are in the result only if another definition leads back to them.
func (a *Archive) Users(names ...string) []*Sym {
	byName, byAnon := a.referrers()
	found, queue := map[*Sym]bool{}, []referrer{}
	for _, n := range names {
		queue = append(queue, byName[n]...)
	}
	seenAnon := map[int]bool{}
	var res []*Sym
	for i := 0; i < len(queue); i++ {
		switch r := queue[i]; {
		case r.sym == nil && !seenAnon[r.anon]:
			seenAnon[r.anon] = true
			queue = append(queue, byAnon[r.anon]...)
		case r.sym != nil && !found[r.sym]:
			found[r.sym] = true
			res = append(res, r.sym)
			if r.sym.Kind != Func {
				queue = append(queue, byName[r.sym.Key.Name]...)
			}
		}
	}
	slices.SortFunc(res, func(x, y *Sym) int { return strings.Compare(x.Key.Name, y.Key.Name) })
	return res
}

// referrer is what holds a reference: a named definition, or an unnamed object by its number.
type referrer struct {
	sym  *Sym
	anon int
}

func (a *Archive) findReferrers() (byName map[string][]referrer, byAnon map[int][]referrer) {
	byName, byAnon = map[string][]referrer{}, map[int][]referrer{}
	add := func(from referrer, refs []Ref) {
		for _, r := range refs {
			if r.Anon != 0 {
				byAnon[r.Anon] = append(byAnon[r.Anon], from)
			} else {
				byName[r.Target.Name] = append(byName[r.Target.Name], from)
			}
		}
	}
	for _, s := range a.Syms {
		add(referrer{sym: s}, s.Refs)
	}
	for i, s := range a.anon {
		add(referrer{anon: i + 1}, s.Refs)
	}
	return byName, byAnon
}
