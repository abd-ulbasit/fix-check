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
	worlds   []*world
	changed  map[string]bool   // every name that the fix changes in some context
	hidden   map[string]string // changed name of the old version -> why it can be in the program without a trace
	outer    map[string]string // changed closure -> the function around it
	methods  map[string]bool   // methods that only one version has, in some context
	defined  map[string]bool   // functions that some context has
	pushed   map[string]bool   // functions of the changed packages that carry the name of another package (go:linkname)
	present  map[string]bool   // changed packages of which the program shows something
	alone    map[string]bool   // names of the functions of the program
	inlined  map[string]bool   // names of the functions that are parts of others
	inlining int64             // functions up to this size may be inlined

	judged  []*gofp.LinkedFunc // compared with every context
	outside []Evidence         // functions that hold changed code and cannot be compared
	results map[compared]gofp.Result
	// unreadable counts the functions of the program whose inline records cannot be read.
	unreadable int
	taught     map[string][]lesson // variable of another package -> functions that show where it is
}

// world is a context that is ready to compare.
type world struct {
	Context
	before, after *side
	changed       map[string]bool
}

// side is the packages of a context, without or with the fix.
type side struct {
	as   []*gofp.Archive
	defs map[string][]*gofp.Sym // every function, by the name that a program shows
	own  map[string][]*gofp.Sym // functions and variables that belong to the changed packages
	seen map[string][]*gofp.Sym // for users
}

func newJob(p *gofp.Program, fix Fix) *job {
	j := &job{p: p, fix: fix, changed: map[string]bool{}, hidden: map[string]string{}, outer: map[string]string{},
		methods: map[string]bool{}, defined: map[string]bool{}, pushed: map[string]bool{}, present: map[string]bool{},
		alone: map[string]bool{}, inlined: map[string]bool{}, inlining: inlineSize, results: map[compared]gofp.Result{},
		taught: map[string][]lesson{}, unreadable: p.InlineUnknown()}
	for _, f := range p.Funcs() {
		j.alone[short(f.Name)] = true
		for _, n := range f.Inlined {
			j.inlined[short(n)] = true
		}
	}
	if b := p.Build(); b != nil {
		for _, s := range b.Settings {
			if s.Key == "-pgo" && s.Value != "" && s.Value != "off" { // with a profile, large functions are inlined too
				j.inlining = 1 << 62
			}
		}
	}
	for _, c := range fix.Contexts {
		w := &world{Context: c, before: j.newSide(c.Before), after: j.newSide(c.After)}
		j.learnChanges(w)
		j.worlds = append(j.worlds, w)
	}
	for _, k := range present(p, fix.Packages) {
		j.present[k] = true
	}
	j.choose()
	return j
}

func (j *job) newSide(as []*gofp.Archive) *side {
	s := &side{as: as, defs: map[string][]*gofp.Sym{}, own: map[string][]*gofp.Sym{}, seen: map[string][]*gofp.Sym{}}
	for _, a := range as {
		ours := slices.Contains(j.fix.Packages, a.Path())
		for _, x := range a.Syms {
			n := short(x.Key.Name)
			if x.Kind == gofp.Func {
				s.defs[n] = append(s.defs[n], x)
				j.defined[n] = true
			}
			if ours && x.Kind == gofp.Func && !own(n, j.fix.Packages) && !helper(n) {
				j.pushed[n] = true
			}
			if own(n, j.fix.Packages) || j.pushed[n] {
				s.own[n] = append(s.own[n], x)
			}
		}
	}
	return s
}

// helper says whether the compiler makes this function in every package that needs it: any package can bring it in.
func helper(name string) bool {
	return strings.Contains(name, "[") || strings.HasPrefix(name, "type:") || strings.HasPrefix(name, "type..") ||
		strings.HasPrefix(name, "go:") || strings.HasPrefix(name, "go.")
}

// users returns the definitions that reach a name without a call.
func (s *side) users(name string) []*gofp.Sym {
	if u, ok := s.seen[name]; ok {
		return u
	}
	// Data of one package can lead to data of another: go on until nothing new is found.
	names, known, res := []string{name}, map[string]bool{name: true}, []*gofp.Sym(nil)
	for len(names) > 0 {
		var next []string
		for _, a := range s.as {
			for _, u := range a.Users(names...) {
				if !known[u.Key.Name] {
					known[u.Key.Name] = true
					res = append(res, u)
					if u.Kind != gofp.Func {
						next = append(next, u.Key.Name)
					}
				}
			}
		}
		names = next
	}
	s.seen[name] = res
	return res
}

func isFunc(ss []*gofp.Sym) bool { return len(ss) > 0 && ss[0].Kind == gofp.Func }

// choose picks the functions of the program that are judged: all of the changed packages, and those of other packages
// that hold a changed function which is not there on its own.
func (j *job) choose() {
	inside := map[string]bool{}
	for n := range j.changed {
		if j.alone[n] {
			continue // it speaks for itself: a copy inside another function comes from the same source
		}
		inside[n] = true
		if o := j.outer[n]; o != "" && !j.alone[o] {
			inside[o] = true // a closure is compiled with the function around it, under the name of whatever took that in
		}
	}
	for _, f := range j.p.Funcs() {
		n := short(f.Name)
		ours := own(n, j.fix.Packages) || j.pushed[n]
		elsewhere := !j.defined[n] && (strings.HasSuffix(n, "-fm") || strings.Contains(n, "[")) // made by the package that uses it
		if ours && !elsewhere {
			j.judged = append(j.judged, f)
			continue
		}
		if ours && strings.Contains(n, "[") {
			j.outside = append(j.outside, Evidence{n, Undecided, stranger})
			continue
		}
		i := slices.IndexFunc(f.Inlined, func(x string) bool { return inside[short(x)] })
		switch {
		case i < 0:
		case j.defined[n]:
			j.judged = append(j.judged, f)
		default:
			j.outside = append(j.outside, Evidence{short(f.Inlined[i]), Undecided, "it was inlined into " + n + ", which is not compared"})
		}
	}
	for _, n := range sorted(j.inlined) {
		if strings.Contains(n, "[") && !j.defined[n] && own(n, j.fix.Packages) {
			j.outside = append(j.outside, Evidence{n, Undecided, stranger})
		}
	}
}

const stranger = "a generic function that no reference has: it was compiled in another package"

func sorted(m map[string]bool) []string {
	list := make([]string, 0, len(m))
	for n := range m {
		list = append(list, n)
	}
	sort.Strings(list)
	return list
}
