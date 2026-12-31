package gofp

import (
	"strings"
	"testing"

	"fixcheck/internal/objfile"
)

const jumpSrc = `package main

import "os"

//go:noinline
func say(s string) int { println(s); return len(s) }

//go:noinline
func check(op int) int {
	switch op {
	case 0, 4, 8, 12:
		return say("read") + 1
	case 1, 5, 9, 13:
		return say("write") * 2
	case 2, 6, 10, 14:
		return say("allowed") ^ 3
	case 3, 7, 11, 15:
		return say("denied") - 4
	}
	return -1
}

func main() { check(len(os.Args) + 5) }
`

// Two case labels change places. The code is equal, and only the jump table of the function says so. Found in review:
// from Go 1.19 to 1.21 the table counted by its name.
func TestJumpTable(t *testing.T) {
	changed := strings.NewReplacer("2, 6, 10", "2, 7, 10", "3, 7, 11", "3, 6, 11").Replace(jumpSrc)
	for _, tc := range lcToolchains(t) {
		o := opts{arch: "amd64"}
		a := tc.compiled(t, o, lcModule(t, map[string]string{"main.go": jumpSrc}))["main"]
		b := tc.compiled(t, o, lcModule(t, map[string]string{"main.go": changed}))["main"]
		want(t, tc.name+": swapped labels", CompareAll(a.Named("main.check"), b.Named("main.check"), Content), Different)
		for _, c := range Changes(a, b) {
			if strings.Contains(c.Key.Name, ".jump") {
				t.Errorf("%s: %s is a change of its own: %v", tc.name, c.Key.Name, c.Why)
			}
		}
		p, _ := tc.link(t, o, lcModule(t, map[string]string{"main.go": changed}))
		if r := CompareLinked(p, p.Named("main.check")[0], a.Named("main.check")[0]); r.Answer != Different {
			t.Errorf("%s: in a program: %v %v", tc.name, r.Answer, r.Why)
		}
		if r := CompareLinked(p, p.Named("main.check")[0], b.Named("main.check")[0]); r.Answer != Same {
			t.Errorf("%s: unchanged in a program: %v %v", tc.name, r.Answer, r.Why)
		}
	}
}

func TestIsJumpTable(t *testing.T) {
	to := func(name string) []objfile.Reloc { return []objfile.Reloc{{Target: objfile.Target{Name: name}}} }
	for want, list := range map[bool][]objfile.Sym{
		true: {{Name: "p.F.jump12", Kind: objfile.KindROData, Relocs: to("p.F")},
			{Name: "p.F[a.b/c].jump1", Kind: objfile.KindROData, Relocs: to("p.F[a.b/c]")}},
		false: {{Name: "p.T.jump5", Kind: objfile.KindText, Relocs: to("p.T")}, // a method
			{Name: "p.jump5", Kind: objfile.KindData, Relocs: to("p.F")}, // a variable
			{Name: "p.F.jump5", Kind: objfile.KindROData},
			{Name: "p.F.jumpy", Kind: objfile.KindROData, Relocs: to("p.F")},
			{Name: "p.F.jump", Kind: objfile.KindROData, Relocs: to("p.F")}},
	} {
		for _, s := range list {
			if isUnnamed(&s) != want {
				t.Errorf("%s (kind %d): %v", s.Name, s.Kind, !want)
			}
		}
	}
}
