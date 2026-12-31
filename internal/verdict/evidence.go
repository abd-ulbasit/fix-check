package verdict

import (
	"slices"
	"sort"
	"strings"

	"fixcheck/gofp"
)

// job holds what one call of Judge needs.
type job struct {
	p        *gofp.Program
	fix      Fix
	deltas   []delta
	hidden   map[string]string // changed name -> why it can be in the program without a trace
	outer    map[string]string // changed closure -> the function around it
	inlining int64             // functions up to this size may be inlined
}

func newJob(p *gofp.Program, fix Fix) *job {
	j := &job{p: p, fix: fix, hidden: map[string]string{}, outer: map[string]string{}, inlining: inlineSize}
	if b := p.Build(); b != nil {
		for _, s := range b.Settings {
			if s.Key == "-pgo" && s.Value != "" && s.Value != "off" { // with a profile, large functions are inlined too
				j.inlining = 1 << 62
			}
		}
	}
	for _, c := range fix.Contexts {
		j.add(c)
	}
	return j
}

// delta is a context with the functions that the fix changes in it.
type delta struct {
	Context
	changed map[string]bool
}

// add lists what differs, or may differ, between the two sides of a context: functions, functions that use a variable
// whose start value differs, and such variables themselves if other packages can use them. The code of the users can be
// equal: a fix may only add an entry to a table.
func (j *job) add(c Context) {
	d := delta{c, map[string]bool{}}
	b, a := byName(c.Before, j.fix.Packages), byName(c.After, j.fix.Packages)
	var data []string
	for n := range union(b, a) {
		if gofp.CompareAll(b[n], a[n], gofp.Content).Answer == gofp.Same {
			continue
		}
		if isFunc(b[n]) || isFunc(a[n]) {
			d.changed[n] = true
			continue
		}
		data = append(data, n)
		if exported(n) && len(b[n]) > 0 { // a variable that only the fix has cannot stand for the flaw
			d.changed[n] = true
			j.hidden[n] = "a variable that other packages can use directly"
		}
	}
	for _, side := range []map[string][]*gofp.Sym{b, a} {
		for n := range usersOf(side, data) {
			d.changed[n] = true
		}
	}
	for n := range d.changed {
		if why := j.leavesNoTrace(n, b, a); why != "" {
			j.hidden[n] = why
		}
	}
	j.deltas = append(j.deltas, d)
}

func union(x, y map[string][]*gofp.Sym) map[string]bool {
	u := map[string]bool{}
	for n := range x {
		u[n] = true
	}
	for n := range y {
		u[n] = true
	}
	return u
}

func isFunc(ss []*gofp.Sym) bool { return len(ss) > 0 && ss[0].Kind == gofp.Func }

// usersOf returns the functions that reach one of these variables, directly or through other variables.
func usersOf(syms map[string][]*gofp.Sym, data []string) map[string]bool {
	users := map[string][]string{} // target -> names that refer to it
	for n, ss := range syms {
		for _, s := range ss {
			for _, r := range s.Refs {
				t := short(r.Target.Name)
				users[t] = append(users[t], n)
			}
		}
	}
	found, seen := map[string]bool{}, map[string]bool{}
	for len(data) > 0 {
		n := data[0]
		data = data[1:]
		if seen[n] {
			continue
		}
		seen[n] = true
		for _, u := range users[n] {
			if isFunc(syms[u]) {
				found[u] = true
			} else {
				data = append(data, u)
			}
		}
	}
	return found
}

// byName collects the functions and variables that belong to one of the packages. All instances of a generic function
// have one name, as in a program. Helpers that the compiler makes in many packages (type:.eq.*, instances of another package's generics) are left out: any other package can bring them in, and one of
// them once gave a wrong "fixed".
func byName(as []*gofp.Archive, pkgs []string) map[string][]*gofp.Sym {
	m := map[string][]*gofp.Sym{}
	for _, a := range as {
		for _, s := range a.Syms {
			if own(s.Key.Name, pkgs) {
				n := short(s.Key.Name)
				m[n] = append(m[n], s)
			}
		}
	}
	return m
}

// evidence judges every changed name, and every instance of a generic function that no reference has.
func (j *job) evidence() []Evidence {
	names := map[string]bool{}
	for _, d := range j.deltas {
		for n := range d.changed {
			names[n] = true
		}
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	ev := make([]Evidence, 0, len(list))
	for _, n := range list {
		ev = append(ev, j.side(n, names))
	}
	for _, n := range j.strangers() {
		ev = append(ev, Evidence{n, Undecided, "a generic function that no reference has: it was compiled in another package"})
	}
	return ev
}

// strangers returns the generic functions of the changed packages that are in the program, but in no reference.
func (j *job) strangers() []string {
	known := map[string]bool{}
	for _, d := range j.deltas {
		for _, side := range [][]*gofp.Archive{d.Before, d.After} {
			for n := range byName(side, j.fix.Packages) {
				known[n] = true
			}
		}
	}
	found := map[string]bool{}
	see := func(n string) {
		if n = short(n); strings.Contains(n, "[") && !known[n] && own(n, j.fix.Packages) {
			found[n] = true
		}
	}
	for _, f := range j.p.Funcs() {
		see(f.Name)
		for _, n := range f.Inlined {
			see(n)
		}
	}
	list := make([]string, 0, len(found))
	for n := range found {
		list = append(list, n)
	}
	sort.Strings(list)
	return list
}

// side says where the program's copies of one function belong.
func (j *job) side(name string, judged map[string]bool) Evidence {
	fs := j.p.Named(name)
	if len(fs) == 0 {
		return j.missing(name, judged)
	}
	e := Evidence{Func: name}
	for i, f := range fs {
		s, detail := j.sideOf(name, f)
		if i > 0 && s != e.Side {
			return Evidence{name, Neither, "several copies in the program that do not agree"}
		}
		e.Side, e.Detail = s, detail
	}
	return e
}

// missing handles a name that the program does not have as a function. If it was inlined, the functions around it speak
// for it: those of the changed packages are judged on their own, others by hosted. If there is no trace, it may still be
// there for the kinds of names in hidden.
func (j *job) missing(name string, judged map[string]bool) Evidence {
	outer := name
	if o := j.outer[name]; o != "" && len(j.p.Named(o)) == 0 {
		outer = o // the closure is compiled with the function around it, under the name of whatever that was inlined into
	}
	hosts := j.p.HostsOf(outer)
	res := Evidence{Func: name}
	for _, h := range hosts {
		if judged[short(h.Name)] {
			continue
		}
		side, detail := j.hosted(h)
		detail = outer + " was inlined into " + h.Name + ", " + detail
		if side != Before && side != After || res.Side != Absent && res.Side != side {
			return Evidence{name, Undecided, detail}
		}
		res.Side, res.Detail = side, detail
	}
	if why := j.hidden[name]; why != "" && len(hosts) == 0 {
		return Evidence{name, Undecided, "not found, but it may be there: " + why}
	}
	return res
}

// hosted judges a function of another package that took in changed code. This needs that package in the contexts.
func (j *job) hosted(f *gofp.LinkedFunc) (Side, string) {
	name, known := short(f.Name), false
	for _, d := range j.deltas {
		b, a := allOf(d.Before, name), allOf(d.After, name)
		known = known || len(b)+len(a) > 0
		if gofp.CompareAll(b, a, gofp.Content).Answer != gofp.Same {
			d.changed[name] = true
		}
	}
	if !known {
		return Undecided, "which is not compared"
	}
	return j.sideOf(name, f)
}

func allOf(as []*gofp.Archive, name string) []*gofp.Sym {
	var res []*gofp.Sym
	for _, a := range as {
		res = append(res, definitions(a, name)...)
	}
	return res
}

func (j *job) sideOf(name string, f *gofp.LinkedFunc) (Side, string) {
	var before, after, neutral match
	var whyB, whyA string
	for _, d := range j.deltas {
		b := j.matches(f, name, d.Context, d.Before)
		if !b.ok {
			whyB = b.text
		}
		if !d.changed[name] { // both sides are the same here
			neutral = neutral.or(b)
			continue
		}
		before = before.or(b)
		a := j.matches(f, name, d.Context, d.After)
		if !a.ok {
			whyA = a.text
		}
		after = after.or(a)
	}
	switch {
	case before.ok && after.ok:
		return Undecided, "the difference cannot be seen in this program"
	case neutral.ok && before.ok:
		return Undecided, "the old version, but also one that the fix does not change: " + neutral.text
	case neutral.ok:
		return Neutral, neutral.text
	case before.ok:
		return Before, before.text + "; against the fixed version: " + whyA
	case after.ok && !after.solid:
		return Undecided, "perhaps the fixed version, but too little could be checked: " + after.text
	case after.ok:
		return After, after.text + "; against the old version: " + whyB
	}
	return Neither, "against the old version: " + whyB + "; against the fixed version: " + whyA
}

// match says whether a function can be one of some definitions: nothing contradicts it. A name that a stripped program
// does not hold is no contradiction. The other side must be contradicted for certain before a function counts as
// evidence. A match is solid if it can carry the answer "fixed".
type match struct {
	ok, solid bool
	text      string // the context and what could not be checked, or why it does not match
}

// or keeps the better of two matches.
func (m match) or(o match) match {
	if !o.ok || m.ok && (m.solid || !o.solid) {
		return m
	}
	return o
}

func (j *job) matches(f *gofp.LinkedFunc, name string, c Context, as []*gofp.Archive) match {
	best := match{text: "not there"}
	for _, a := range as {
		for _, s := range definitions(a, name) {
			switch r := gofp.CompareLinked(j.p, f, s); r.Answer {
			case gofp.Same:
				return match{true, true, "context " + c.Name + " (all checked)"}
			case gofp.Unknown:
				codes, solid := doubts(r)
				best = best.or(match{true, solid, "context " + c.Name + " (not checked: " + codes + ", for example " + r.Why[0].String() + ")"})
			default:
				if !best.ok {
					best.text = r.Why[0].String()
				}
			}
		}
	}
	return best
}

// doubts lists the kinds of doubt in a result. In a stripped program the names of variables and types are gone, and the
// instances of a generic function share one name. A match can carry these. Any other doubt is about the code itself.
func doubts(r gofp.Result) (list string, solid bool) {
	var codes []string
	solid = true
	for _, w := range r.Why {
		if !slices.Contains(codes, w.Code) {
			codes = append(codes, w.Code)
			solid = solid && slices.Contains([]string{"data-name", "type", "generic"}, w.Code)
		}
	}
	return strings.Join(codes, "+"), solid
}
