package verdict

import (
	"fmt"
	"go/ast"
	"slices"
	"strings"

	"fixcheck/gofp"
)

// learnChanges lists what differs, or may differ, between the two sides of a context: functions, functions that use a
// variable whose start value differs, and such variables themselves if other packages can use them. The code of the users
// can be equal: a fix may only add an entry to a table.
//
// This list does not decide anything: every function of the changed packages is compared. It says where to look for changed
// code that has no function of its own in the program.
func (j *job) learnChanges(w *world) {
	w.changed = map[string]bool{}
	b, a := w.before.own, w.after.own
	var data []string
	for n := range union(b, a) {
		if gofp.CompareAll(b[n], a[n], gofp.Content).Answer == gofp.Same {
			continue
		}
		if isFunc(b[n]) || isFunc(a[n]) {
			w.changed[n] = true
		} else {
			data = append(data, n)
		}
	}
	for _, s := range []*side{w.before, w.after} {
		for _, d := range data {
			if s == w.before && exported(d) && len(b[d]) > 0 {
				j.hidden[d] = usable
			}
			for _, u := range s.users(d) {
				n := short(u.Key.Name)
				switch {
				case len(s.own[n]) == 0:
				case u.Kind == gofp.Func:
					w.changed[n] = true
				case exported(n) && len(b[n]) > 0:
					j.hidden[n] = usable
				}
			}
		}
	}
	for n := range w.changed {
		j.changed[n] = true
		if (len(b[n]) == 0) != (len(a[n]) == 0) && method(n, j.fix.Packages) && w.canAsk(n, j.fix.Packages) {
			j.methods[n] = true
		}
		if len(b[n]) == 0 {
			continue // a function that only the fixed version has cannot stand for the flaw
		}
		if why := j.leavesNoTrace(n, b, a); why != "" {
			j.hidden[n] = why
		}
	}
}

// shown says whether the program has a function with this name, alone or as a part of another one.
func (j *job) shown(name string) bool { return j.alone[name] || j.inlined[name] }

const usable = "a variable that other packages can use directly"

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

// doubts lists what the fix changes and the program may hold without showing it. Each one blocks every definite answer:
// if a part of a fix is not seen, a program can have the rest and still be open to attack, or the other way round.
func (j *job) doubts(fits []fit) []Evidence {
	var res []Evidence
	add := func(name, why string) { res = append(res, Evidence{name, Undecided, why}) }
	if j.unreadable > 0 {
		add("inlined functions", fmt.Sprintf("the records of %d functions cannot be read", j.unreadable))
	}
	res = append(res, j.outside...)
	gone := map[string]bool{}
	for _, k := range j.fix.Packages {
		gone[k] = j.surelyAbsent(k)
	}
	inGone := func(name string) bool {
		for k, is := range gone {
			if is && own(name, []string{k}) {
				return true
			}
		}
		return false
	}
	names := map[string]bool{}
	for n := range j.hidden {
		names[n] = true
	}
	for n := range j.methods {
		names[n] = true
	}
	for _, n := range sorted(names) {
		switch why := j.hidden[n]; {
		case inGone(n) || j.shown(n) || j.outer[n] != "" && j.shown(j.outer[n]): // judged, or listed in outside
		case why == usable && j.settled(n, fits):
		case why != "":
			add(n, "it was not found, but it may be there: "+why)
		default:
			add(n, "only one version has this method, and the program does not show whether the type has it")
		}
	}
	told := map[string]bool{}
	for _, w := range j.worlds {
		if !w.SourceRead && !told["source"] {
			told["source"] = true
			add("the source of the fix", "nobody looked for changes that leave no trace, such as constants")
		}
		for _, c := range w.Unseen {
			if key := c.Name + c.Why; !told[key] && !inGone(c.Name+".") && !inGone(c.Name) {
				told[key] = true
				add(c.Name, "the fix changes it, and a program does not show it: "+c.Why)
			}
		}
	}
	return res
}

// settled says whether a changed variable was compared: in every context that explains the program, a function that uses
// it is there and fits one version only.
func (j *job) settled(variable string, fits []fit) bool {
	explained := false
	for i, f := range fits {
		if len(f.neither) > 0 {
			continue
		}
		explained = true
		users := map[string]bool{}
		for _, s := range []*side{j.worlds[i].before, j.worlds[i].after} {
			for _, u := range s.users(variable) {
				users[short(u.Key.Name)] = true
			}
		}
		found := false
		for _, e := range append(f.before[:len(f.before):len(f.before)], f.after...) {
			found = found || users[short(e.Func)]
		}
		if !found {
			return false
		}
	}
	return explained
}

// missing is a function that a package always has when it is in a program, and that is not there.
type missing struct {
	name          string
	before, after match
}

// missingInit looks for the start-up functions of the changed packages. The linker never drops one of a package that is in
// the program. So if one is not there, the program was built from a version that does not have it.
func (j *job) missingInit(w *world) []missing {
	var res []missing
	for _, k := range j.fix.Packages {
		if !j.present[k] {
			continue
		}
		before, after := w.before.startUp(k), w.after.startUp(k)
		for _, n := range sorted(both(before, after)) {
			if j.alone[n] {
				continue
			}
			lacks := func(has bool) match {
				if has {
					return match{why: "it has this start-up function, the program does not"}
				}
				return match{ok: true, certain: true}
			}
			res = append(res, missing{n, lacks(before[n]), lacks(after[n])})
		}
	}
	return res
}

func both(x, y map[string]bool) map[string]bool {
	u := map[string]bool{}
	for n := range x {
		u[n] = true
	}
	for n := range y {
		u[n] = true
	}
	return u
}

// canAsk says whether some code may find out at run time that a type has this method. Everybody can write an interface with
// an exported method. For the others the source of the package tells. The compiler also makes functions for the methods of
// an interface, but no value has an interface as its own type.
func (w *world) canAsk(name string, pkgs []string) bool {
	m := name[strings.LastIndexByte(name, '.')+1:]
	if !w.SourceRead {
		return true
	}
	if w.Interfaces.Types[strings.TrimSuffix(name, "."+m)] {
		return false
	}
	if ast.IsExported(m) {
		return true
	}
	for _, p := range pkgs {
		if own(name, []string{p}) {
			return w.Interfaces.Asked[p+"."+m]
		}
	}
	return true
}

// startUp returns the functions that run when a program with this package starts. The list is in the start-up record of the
// package. A function with such a name that is not in the list does nothing, and the linker drops it.
func (s *side) startUp(pkg string) map[string]bool {
	res := map[string]bool{}
	for _, a := range s.as {
		if a.Path() != pkg {
			continue
		}
		for _, task := range a.Named(symbolPath(pkg) + "..inittask") {
			for _, r := range task.Refs {
				if startUp(r.Target.Name, pkg) {
					res[r.Target.Name] = true
				}
			}
		}
	}
	return res
}

// startUp says whether name is a start-up function of the package: init, init.0, init.1, ...
func startUp(name, pkg string) bool {
	rest, ok := strings.CutPrefix(name, symbolPath(pkg)+".init")
	return ok && (rest == "" || rest[0] == '.' && strings.Trim(rest[1:], "0123456789") == "" && rest != ".")
}

// surelyAbsent says whether a package cannot be in the program, not even with a constant or a type: every version of it has
// a start-up function, and the program shows nothing of it.
func (j *job) surelyAbsent(pkg string) bool {
	if j.present[pkg] || len(j.worlds) == 0 {
		return false
	}
	for _, w := range j.worlds {
		old := slices.ContainsFunc(w.before.as, func(a *gofp.Archive) bool { return a.Path() == pkg })
		if old && len(w.before.startUp(pkg)) == 0 || len(w.after.startUp(pkg)) == 0 {
			return false
		}
	}
	return true
}
