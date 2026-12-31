// Package verdict answers one question about one program: is this fix in it?
//
// It gets the changed packages built from public source, without and with the fix, in several contexts (other upstream
// changes to the same packages), and asks which context explains the program: every function of the changed packages that
// the program holds must be one of that context. It exists as its own package so that the rule is in one place and can be
// read in a minute. If it is wrong, a vulnerable program is called fixed. So every case that is not clear is CannotTell,
// and that is the zero value.
package verdict

import (
	"fmt"
	"strings"

	"fixcheck/gofp"
	"fixcheck/internal/source"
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
	// Unseen is what the fix changes in the source without a trace in a program: see internal/source. It only counts if
	// SourceRead is true. If it is false, nobody looked, and no answer is certain.
	Unseen []source.Change
	// Interfaces is what the source of the changed packages, of both versions together, tells about them. It counts like Unseen.
	Interfaces source.Interfaces
	SourceRead bool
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
	Undecided Side = iota // the change may be there without a trace, or too little could be checked
	Before                // equal to the version without the fix, different from the one with it
	After                 // equal to the version with the fix, different from the one without it
	Neither               // different from both: another patch, or something this tool does not know
)

func (s Side) String() string {
	return [...]string{"undecided", "without the fix", "with the fix", "matches no known version"}[s]
}

// Evidence is one function or change and what it says.
type Evidence struct {
	Func   string
	Side   Side
	Detail string
}

// Report is the answer with its reasons.
type Report struct {
	Answer   Answer
	Reason   string
	Context  string // the context that explains the program, if there is one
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
	copies := append(present(p, fix.OtherCopies), j.lookalikes()...)
	if !j.anyPresent() {
		return j.absent(copies)
	}
	fits := j.fits()
	res := decide(fits, j.doubts(fits))
	if res.Answer != Fixed {
		return res
	}
	if len(copies) > 0 {
		res.Answer, res.Reason = CannotTell, "the fix is there, but another copy of the code was not judged: "+strings.Join(copies, ", ")
	} else if s := switchedOff(p, fix); s != "" {
		res.Answer, res.Reason = CannotTell, "the fix is there, but "+s
	}
	return res
}

// absent answers for a program without any function of the changed packages.
func (j *job) absent(copies []string) Report {
	doubts := j.doubts(nil)
	switch {
	case len(doubts) > 0:
		return Report{Reason: "no function of the changed packages was found, but: " + doubts[0].String(), Evidence: doubts}
	case len(copies) > 0:
		return Report{Reason: "another copy of the code was not judged: " + strings.Join(copies, ", ")}
	}
	return Report{Answer: NotInProgram, Reason: "none of the changed packages is in the program"}
}

func (e Evidence) String() string { return e.Func + ": " + e.Detail }

// decide is the rule. A context explains the program if every function of the changed packages is one of its versions. A
// definite answer needs all contexts that explain the program to say the same, and no open question: an unseen change in
// one place may undo what is seen in another.
func decide(fits []fit, doubts []Evidence) Report {
	var closest fit
	var old, fixed []fit
	explained := 0
	for _, f := range fits {
		if len(f.neither) > 0 {
			if len(closest.neither) == 0 || len(f.neither) < len(closest.neither) {
				closest = f
			}
			continue
		}
		explained++
		switch f.says() {
		case Before:
			old = append(old, f)
		case After:
			fixed = append(fixed, f)
		default:
			return Report{CannotTell, f.open(), f.name, f.evidence()}
		}
	}
	switch {
	case explained == 0 && len(closest.neither) == 0:
		return Report{Reason: "there is nothing to compare with"}
	case explained == 0:
		return Report{CannotTell, fmt.Sprintf("no known version explains the program. The closest is context %s, where %d function(s) match no version, for example %s",
			closest.name, len(closest.neither), closest.neither[0]), closest.name, closest.evidence()}
	case len(old) > 0 && len(fixed) > 0:
		return Report{CannotTell, fmt.Sprintf("the program equals context %s without the fix, and also context %s with it", old[0].name, fixed[0].name), "",
			append(old[0].evidence(), fixed[0].evidence()...)}
	case len(doubts) > 0:
		f := append(old, fixed...)[0]
		return Report{CannotTell, fmt.Sprintf("what can be seen is %s, but this is open: %s", f.says(), doubts[0]), f.name, append(doubts, f.evidence()...)}
	case len(fixed) > 0:
		f := fixed[0]
		return Report{Fixed, fmt.Sprintf("all %d functions of the changed packages in the program are those of context %s with the fix, and %d of them differ without it",
			f.count(), f.name, len(f.after)), f.name, f.evidence()}
	}
	f := old[0]
	return Report{Vulnerable, fmt.Sprintf("all %d functions of the changed packages in the program are those of context %s without the fix, and %d of them differ with it",
		f.count(), f.name, len(f.before)), f.name, f.evidence()}
}

func countsFor(systems []string, system string) bool {
	for _, s := range systems {
		if s == system {
			return true
		}
	}
	return len(systems) == 0
}
