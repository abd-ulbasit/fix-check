package verdict

import (
	"fmt"
	"strings"
	"testing"

	"fixcheck/gofp"
)

// fitOf makes a fit from one letter per function: b before, a after, = both, ? unsure, ! neither.
func fitOf(name, functions string) fit {
	f := fit{name: name}
	sure, not := match{ok: true, certain: true}, match{why: "it differs"}
	for i, c := range functions {
		n := fmt.Sprint("p.F", i)
		switch c {
		case 'b':
			f.add(n, sure, not)
		case 'a':
			f.add(n, not, sure)
		case '=':
			f.add(n, sure, match{ok: true, why: "a name"})
		case '?':
			f.add(n, not, match{ok: true, why: "a name"})
		case '!':
			f.add(n, not, not)
		}
	}
	return f
}

func TestDecide(t *testing.T) {
	for _, c := range []struct {
		fits  string // one word per context
		want  Answer
		doubt Answer // the answer with an open question: never a definite one
	}{
		{"", CannotTell, CannotTell},
		{"b", Vulnerable, CannotTell}, {"a", Fixed, CannotTell}, {"=", CannotTell, CannotTell}, {"?", CannotTell, CannotTell}, {"!", CannotTell, CannotTell},
		{"b=", Vulnerable, CannotTell}, {"a=", Fixed, CannotTell}, {"ab", CannotTell, CannotTell},
		{"a?", CannotTell, CannotTell}, {"b?", CannotTell, CannotTell}, {"a!", CannotTell, CannotTell}, {"b!", CannotTell, CannotTell},
		// Several contexts. One that does not explain the program says nothing.
		{"a !", Fixed, CannotTell}, {"b !", Vulnerable, CannotTell}, {"! !!", CannotTell, CannotTell}, {"a! b", Vulnerable, CannotTell}, {"b! a", Fixed, CannotTell},
		{"a a", Fixed, CannotTell}, {"b b", Vulnerable, CannotTell},
		{"a b", CannotTell, CannotTell}, {"b a", CannotTell, CannotTell}, {"a =", CannotTell, CannotTell}, {"= b", CannotTell, CannotTell},
		{"a ab", CannotTell, CannotTell}, {"b ab", CannotTell, CannotTell}, {"a ?", CannotTell, CannotTell}, {"b ?", CannotTell, CannotTell},
	} {
		var fits []fit
		for i, w := range strings.Fields(c.fits) {
			fits = append(fits, fitOf(fmt.Sprint(i), w))
		}
		if r := decide(fits, nil); r.Answer != c.want || r.Reason == "" {
			t.Errorf("%q: got %v (%q), want %v", c.fits, r.Answer, r.Reason, c.want)
		}
		if r := decide(fits, []Evidence{{Func: "p.C", Detail: "a constant"}}); r.Answer != c.doubt || r.Reason == "" {
			t.Errorf("%q with an open question: got %v (%q), want %v", c.fits, r.Answer, r.Reason, c.doubt)
		}
	}
	if r := decide([]fit{fitOf("far", "a!!!"), fitOf("near", "a!"), fitOf("far", "!!")}, nil); r.Context != "near" {
		t.Errorf("the closest context is near, not %s", r.Context)
	}
}

func TestWeigh(t *testing.T) {
	name := func(n string) gofp.Reason { return gofp.Reason{Code: "data-name", Name: n} }
	code := func(c string) gofp.Reason { return gofp.Reason{Code: c} }
	d := &gofp.Sym{Key: gofp.Key{Name: "p.F"}}
	s := &side{seen: map[string][]*gofp.Sym{
		"p.alone":  {d, {Key: gofp.Key{Name: "go:cuinfo"}}},
		"p.shared": {d, {Key: gofp.Key{Name: "p.G"}}},
		"p.Usable": {d},
	}}
	for _, c := range []struct {
		answer      gofp.Answer
		why         []gofp.Reason
		ok, certain bool
	}{
		{gofp.Same, nil, true, true},
		{gofp.Different, []gofp.Reason{name("p.alone")}, false, false},
		{gofp.Different, []gofp.Reason{code("code")}, false, false},
		{gofp.Unknown, []gofp.Reason{name("p.alone")}, true, true},
		{gofp.Unknown, []gofp.Reason{name("p.alone"), name("p.shared")}, true, false},
		{gofp.Unknown, []gofp.Reason{name("p.shared"), name("p.alone")}, true, false},
		{gofp.Unknown, []gofp.Reason{name("p.Usable")}, true, false},
		{gofp.Unknown, []gofp.Reason{name("")}, true, false},
		{gofp.Unknown, []gofp.Reason{code("type")}, true, false},
		{gofp.Unknown, []gofp.Reason{code("abi")}, true, false},
		{gofp.Unknown, []gofp.Reason{code("generic")}, true, false},
		{gofp.Unknown, []gofp.Reason{code("call")}, false, false},
		{gofp.Unknown, []gofp.Reason{code("abi"), code("x-flag")}, false, false},
		{gofp.Unknown, []gofp.Reason{code("version")}, false, false},
		{gofp.Unknown, []gofp.Reason{code("a new code")}, false, false},
	} {
		m := s.weigh(nil, d, gofp.Result{Answer: c.answer, Why: c.why})
		if m.ok != c.ok || m.certain != c.certain || m.sym != d || !m.certain && m.why == "" {
			t.Errorf("%v %v: got %+v", c.answer, c.why, m)
		}
	}
}

func TestNamesOfFunctions(t *testing.T) {
	pkgs := []string{"m/lib.v3"}
	for name, want := range map[string]struct {
		pkg     string
		method  bool
		startUp bool
	}{
		"m/lib%2ev3.F":              {"m/lib%2ev3", false, false},
		"m/lib%2ev3.T.M":            {"m/lib%2ev3", true, false},
		"m/lib%2ev3.(*T).M":         {"m/lib%2ev3", true, false},
		"m/lib%2ev3.(*T[...]).M":    {"m/lib%2ev3", true, false},
		"m/lib%2ev3.(*T).M-fm":      {"m/lib%2ev3", false, false},
		"m/lib%2ev3.(*T).M.func1":   {"m/lib%2ev3", false, false},
		"m/lib%2ev3.F.func1":        {"m/lib%2ev3", false, false},
		"m/lib%2ev3.init":           {"m/lib%2ev3", false, true},
		"m/lib%2ev3.init.0":         {"m/lib%2ev3", false, true},
		"m/lib%2ev3.init.12":        {"m/lib%2ev3", false, true},
		"m/lib%2ev3.init.0.func1":   {"m/lib%2ev3", false, false},
		"m/lib%2ev3.initial":        {"m/lib%2ev3", false, false},
		"m/lib%2ev3.map.init.0":     {"m/lib%2ev3", false, false},
		"m/other.T.M":               {"m/other", false, false},
		"m/other.F[m/lib%2ev3.T].x": {"m/other", false, false},
		"type:.eq.m/lib%2ev3.T":     {"", false, false},
	} {
		pkg, rest := split(name)
		if pkg != want.pkg || pkg != "" && pkg+"."+rest != short(name) {
			t.Errorf("%s: package %q, rest %q", name, pkg, rest)
		}
		if got := method(name, pkgs); got != want.method {
			t.Errorf("%s is a method: %v", name, got)
		}
		if got := startUp(name, pkgs[0]); got != want.startUp {
			t.Errorf("%s is a start-up function: %v", name, got)
		}
	}
}
