package verdict

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"fixcheck/gofp"
)

// fit is how the program relates to one context.
type fit struct {
	name          string
	both          int        // functions that equal the versions without and with the fix
	before, after []Evidence // functions that equal one of them and differ from the other
	unsure        []Evidence // functions that equal one of them, as far as could be checked, which is not enough
	neither       []Evidence // functions that equal none: this context does not explain the program
}

func (f fit) count() int {
	return f.both + len(f.before) + len(f.after) + len(f.unsure) + len(f.neither)
}

// says is Undecided if the context fits but does not settle the question.
func (f fit) says() Side {
	switch b, a := len(f.before), len(f.after); {
	case len(f.unsure) > 0 || b > 0 && a > 0:
		return Undecided
	case b > 0:
		return Before
	case a > 0:
		return After
	}
	return Undecided
}

// open says why a context that fits does not settle the question.
func (f fit) open() string {
	switch {
	case len(f.unsure) > 0:
		return f.unsure[0].String()
	case len(f.before) > 0:
		return fmt.Sprintf("in context %s some changed functions have the fix and some do not: %s has it, %s does not", f.name, f.after[0].Func, f.before[0].Func)
	}
	return fmt.Sprintf("the program equals context %s without and with the fix: what the fix changes there cannot be seen in this program", f.name)
}

func (f fit) evidence() []Evidence {
	return slices.Concat(f.neither, f.unsure, f.before, f.after)
}

func (j *job) fits() []fit {
	var res []fit
	for _, w := range j.worlds {
		res = append(res, j.fit(w))
	}
	return res
}

// fit holds every function of the changed packages against both sides of a context.
func (j *job) fit(w *world) fit {
	res := fit{name: w.Name}
	b, a := j.matchAll(w.before), j.matchAll(w.after)
	for _, f := range j.judged {
		res.add(f.Name, b[f], a[f])
	}
	for _, m := range j.missingInit(w) {
		res.add(m.name, m.before, m.after)
	}
	return res
}

func (f *fit) add(name string, b, a match) {
	switch {
	case !b.ok && !a.ok:
		f.neither = append(f.neither, Evidence{name, Neither, "against the version without the fix: " + b.why + "; with the fix: " + a.why})
	case b.ok && a.ok:
		if why, same := sameVersions(b.sym, a.sym); !same {
			f.unsure = append(f.unsure, Evidence{name, Undecided, "the fix changes it, and the program fits both versions: " + why})
			return
		}
		f.both++
	case b.ok && b.certain:
		f.before = append(f.before, Evidence{name, Before, "the version with the fix differs: " + a.why})
	case a.ok && a.certain:
		f.after = append(f.after, Evidence{name, After, "the version without the fix differs: " + b.why})
	case b.ok:
		f.unsure = append(f.unsure, Evidence{name, Undecided, "perhaps the version without the fix, but too little could be checked: " + b.why})
	default:
		f.unsure = append(f.unsure, Evidence{name, Undecided, "perhaps the version with the fix, but too little could be checked: " + a.why})
	}
}

// sameVersions says whether the fix leaves a function as it is. If it does not, a program that fits both versions has not
// said which one it has: a stripped program does not name its variables, and the fix may only have taken another one.
func sameVersions(b, a *gofp.Sym) (why string, same bool) {
	if b == a { // one archive serves both sides, or this is a start-up function that both lack
		return "", true
	}
	if b == nil || a == nil {
		return "only one of them is there", false
	}
	r := gofp.CompareSym(b, a, gofp.Content|gofp.Meta|gofp.Inline)
	if r.Answer == gofp.Same {
		return "", true
	}
	return r.Why[0].String(), false
}

// match says whether a function of the program can be one of the definitions of a side.
type match struct {
	ok      bool // nothing contradicts it, and what could not be checked are only names
	certain bool // everything was checked. Only then can it carry an answer
	why     string
	sym     *gofp.Sym
	unnamed []string // variables that the program does not name
}

// matchAll finds the definition of every judged function on one side of a context. In a stripped program the names of
// variables are gone. But the functions have to agree where each variable is: that is how a swap of two variables shows.
func (j *job) matchAll(s *side) map[*gofp.LinkedFunc]match {
	res := map[*gofp.LinkedFunc]match{}
	names := j.p.NewNames()
	var open []*gofp.LinkedFunc
	asked := map[string]bool{}
	for _, f := range j.judged {
		m := j.match(f, s)
		res[f] = m
		if !m.ok || m.certain {
			continue
		}
		open = append(open, f)
		for _, v := range m.unnamed {
			if asked[v] {
				continue
			}
			asked[v] = true
			for _, l := range j.owners(v, s) {
				_ = names.Learn(l.f, l.s) // if it contradicts the ones before, it only teaches less
			}
		}
	}
	for _, f := range open {
		if err := names.Learn(f, res[f].sym); errors.Is(err, gofp.ErrConflict) {
			res[f] = match{why: err.Error()}
		}
	}
	for _, f := range open {
		if m := res[f]; m.ok {
			res[f] = s.weigh(f, m.sym, gofp.CompareLinkedNames(j.p, f, m.sym, names))
		}
	}
	return res
}

func (j *job) match(f *gofp.LinkedFunc, s *side) match {
	best := match{why: "it is not there"}
	for _, d := range s.defs[short(f.Name)] {
		m := s.weigh(f, d, j.compare(f, d))
		if m.certain {
			return m
		}
		if m.ok && !best.ok || best.sym == nil {
			best = m
		}
	}
	return best
}

type compared struct {
	f *gofp.LinkedFunc
	s *gofp.Sym
}

// compare remembers results: contexts share the packages that they do not change.
func (j *job) compare(f *gofp.LinkedFunc, s *gofp.Sym) gofp.Result {
	k := compared{f, s}
	r, ok := j.results[k]
	if !ok {
		r = gofp.CompareLinked(j.p, f, s)
		j.results[k] = r
	}
	return r
}

// Doubts about names only. A stripped program does not hold the names of variables and types, the instances of a generic
// function share one name, and an assembly function shares its name with its wrapper.
var nameDoubts = []string{"data-name", "type", "generic", "abi", "local"}

// weigh turns a comparison into a match.
func (s *side) weigh(f *gofp.LinkedFunc, d *gofp.Sym, r gofp.Result) match {
	if r.Answer == gofp.Same {
		return match{ok: true, certain: true, sym: d}
	}
	m := match{ok: r.Answer == gofp.Unknown, certain: r.Answer == gofp.Unknown, why: r.Why[0].String(), sym: d}
	for _, w := range r.Why {
		if !slices.Contains(nameDoubts, w.Code) {
			return match{why: w.String(), sym: d}
		}
		if w.Code != "data-name" || w.Name == "" || !s.private(w.Name, d.Key.Name) && !s.unmistakable(w.Name) {
			m.certain, m.why = false, w.String()
			if w.Code == "data-name" && w.Name != "" {
				m.unnamed = append(m.unnamed, w.Name)
			}
		}
	}
	return m
}

// private says whether nothing but one function uses a variable. Then no other variable of the source can be meant, and
// its content was compared.
func (s *side) private(variable, user string) bool {
	if exported(variable) {
		return false
	}
	for _, u := range s.users(variable) {
		if u.Key.Name != user && !strings.HasPrefix(u.Key.Name, "go:") {
			return false
		}
	}
	return true
}

// unmistakable says whether no other variable of the package holds the same start value. The value was compared.
func (s *side) unmistakable(variable string) bool {
	return slices.ContainsFunc(s.as, func(a *gofp.Archive) bool { return own(variable, []string{a.Path()}) && a.Unmistakable(variable) })
}
