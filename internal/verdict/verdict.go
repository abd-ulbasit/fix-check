// Package verdict answers one question about one program: is this fix in it?
//
// It gets the changed packages built from public source, without and with the fix, in several contexts (other upstream
// changes to the same files), and looks which side each changed function of the program belongs to. It exists as its own
// package so that the rule is in one place and can be read in a minute. If it is wrong, a vulnerable program is called
// fixed. So every case that is not clear is CannotTell, and that is the zero value.
package verdict

import (
	"fmt"
	"strings"

	"fixcheck/gofp"
)

// Answer is what can be said about one fix in one program.
type Answer int

// The answers. CannotTell is the zero value on purpose.
const (
	CannotTell Answer = iota
	Fixed
	Vulnerable
	NotInProgram
)

func (a Answer) String() string {
	return [...]string{"cannot tell", "fixed", "vulnerable", "not in this program"}[a]
}

// Context is one state of the public source, compiled without and with the fix. Everything else is equal. It can hold more
// packages than the ones the fix changes: code of the fix that was inlined into one of those can then be judged there.
type Context struct {
	Name          string
	Before, After []*gofp.Archive
}

// Fix is a public fix, ready to compare.
type Fix struct {
	ID       string
	Packages []string // the packages that the fix changes. Only their own functions count
	Systems  []string // operating systems for which the flaw counts. Empty: all
	// OtherCopies are packages outside of Packages that hold the same flawed code, for example golang.org/x/net/http2
	// next to the copy in the standard library. They are not judged, so they block "fixed" if the program has them.
	OtherCopies []string
	Contexts    []Context
}

// Side is what one function of the program says.
type Side int

// The sides.
const (
	Absent    Side = iota // not in the program, as far as names show
	Before                // equal to versions without the fix only
	After                 // equal to versions with the fix only
	Undecided             // equal to both, or only there as a part of other functions that are not compared
	Neither               // equal to none: another patch, or something this tool does not know
	Neutral               // equal to a version in which the fix does not change this function. It says nothing
)

func (s Side) String() string {
	return [...]string{"not found", "without the fix", "with the fix", "undecided", "matches no known version", "not changed by the fix here"}[s]
}

// Evidence is one changed function and what it says.
type Evidence struct {
	Func   string
	Side   Side
	Detail string
}

// Report is the answer with its reasons.
type Report struct {
	Answer   Answer
	Reason   string
	Evidence []Evidence
}

// Judge compares the program with every context of the fix.
func Judge(p *gofp.Program, fix Fix) Report {
	if !countsFor(fix.Systems, "linux") { // gofp reads linux programs only
		return Report{Answer: NotInProgram, Reason: "this flaw counts only on " + strings.Join(fix.Systems, ", ")}
	}
	if len(fix.Contexts) == 0 {
		return Report{Reason: "no reference could be built from public source"}
	}
	j := newJob(p, fix)
	ev := j.evidence()
	a, why := decide(ev)
	copies := present(p, fix.OtherCopies)
	switch {
	case a == NotInProgram && len(copies) > 0:
		a, why = CannotTell, "another copy of the code was not judged: "+strings.Join(copies, ", ")
	case a == NotInProgram && len(present(p, fix.Packages)) == 0:
		why = "none of the changed packages is in the program"
	case a == Fixed && len(copies) > 0:
		a, why = CannotTell, "Go has the fix, but another copy of the code was not judged: "+strings.Join(copies, ", ")
	case a == Fixed:
		if s := switchedOff(p, fix); s != "" {
			a, why = CannotTell, "the fix is there, but the program sets "+s+", which the fixed package reads"
		}
	}
	return Report{a, why, ev}
}

// decide is the rule for the functions. One function that matches no known version is enough for "cannot tell": the
// program was built from a source this tool has not seen, and the unseen change may undo the fix.
func decide(ev []Evidence) (Answer, string) {
	n := map[Side]int{}
	first := map[Side]string{}
	for _, e := range ev {
		if n[e.Side]++; first[e.Side] == "" {
			first[e.Side] = e.Func
		}
	}
	switch {
	case n[Neither] > 0:
		return CannotTell, fmt.Sprintf("%d changed function(s) match no known version, for example %s", n[Neither], first[Neither])
	case n[Before] > 0 && n[After] > 0:
		return CannotTell, "some changed functions have the fix and some do not"
	case n[Before] > 0:
		return Vulnerable, fmt.Sprintf("the upstream fix is not in this program: %d changed function(s) are the old version. A fix made in another way cannot be seen", n[Before])
	case n[Undecided] > 0:
		return CannotTell, fmt.Sprintf("%d changed function(s) cannot be decided, for example %s", n[Undecided], first[Undecided])
	case n[After] > 0:
		return Fixed, fmt.Sprintf("%d changed function(s) are the fixed version, none is the old one", n[After])
	case n[Neutral] > 0:
		return CannotTell, "only functions were found that the fix does not change in this version"
	case n[Absent] > 0:
		return NotInProgram, fmt.Sprintf("none of the %d changed function(s) is in the program", n[Absent])
	}
	return CannotTell, "the fix changes no function and no variable. A changed constant leaves no trace"
}

func countsFor(systems []string, system string) bool {
	for _, s := range systems {
		if s == system {
			return true
		}
	}
	return len(systems) == 0
}

// present returns the packages of which the program has at least one function, alone or inlined.
func present(p *gofp.Program, pkgs []string) []string {
	var found []string
	for _, k := range pkgs {
		if hasPackage(p, k) {
			found = append(found, k)
		}
	}
	return found
}

func hasPackage(p *gofp.Program, pkg string) bool {
	one := []string{pkg}
	for _, f := range p.Funcs() {
		if own(f.Name, one) {
			return true
		}
		for _, n := range f.Inlined {
			if own(n, one) {
				return true
			}
		}
	}
	return false
}

// switchedOff returns a GODEBUG setting that the program sets for itself and that a changed package reads. Such a setting
// can bring the old behaviour back while the fixed code is there. The setting's name is a text in the compiled package.
func switchedOff(p *gofp.Program, fix Fix) string {
	b := p.Build()
	if b == nil {
		return "settings that cannot be read"
	}
	for _, s := range b.Settings {
		if s.Key != "DefaultGODEBUG" {
			continue
		}
		for _, kv := range strings.Split(s.Value, ",") {
			key, _, _ := strings.Cut(kv, "=")
			for _, c := range fix.Contexts {
				for _, a := range c.After {
					for _, k := range []string{key, "#" + key} { // "#": a setting that is left out of the documentation
						if len(a.Named(fmt.Sprintf("go:string.%q", k))) > 0 {
							return kv
						}
					}
				}
			}
		}
	}
	return ""
}
