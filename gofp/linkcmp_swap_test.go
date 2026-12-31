package gofp

import (
	"errors"
	"strings"
	"testing"
)

const twoVarsSrc = `package main

var left, right int
var sink int

//go:noinline
func setLeft(v int) { left = v }

//go:noinline
func setRight(v int) { right = v }

//go:noinline
func get() int { return left }

//go:noinline
func both() int { return left*3 + right }

func main() {
	setLeft(sink)
	setRight(sink + 1)
	sink = get() + both()
}
`

// Two variables swap. A program with symbols says so by itself. A stripped one only through functions that are
// trusted: Names.
func swapped(t *testing.T, tc toolchain, o opts) {
	before := lcModule(t, map[string]string{"main.go": twoVarsSrc})
	after := lcModule(t, map[string]string{"main.go": strings.Replace(
		strings.Replace(twoVarsSrc, "return left }", "return right }", 1), "left*3 + right", "right*3 + left", 1)})
	pkgs := tc.compiled(t, o, before)
	b := built{pkgs: pkgs}
	b.p, _ = tc.link(t, o, after)
	for _, name := range []string{"main.get", "main.both"} {
		want := Different
		if o.strip {
			want = Unknown
		}
		if r := b.named(t, pkgs["main"], name, nil); r.Answer != want {
			t.Errorf("%s: %s: %v %v, want %v", o, name, r.Answer, r.Why, want)
		}
	}
	names := b.p.NewNames()
	for _, name := range []string{"main.setLeft", "main.setRight"} {
		if err := names.Learn(b.p.Named(name)[0], pkgs["main"].Named(name)[0]); err != nil {
			t.Fatalf("%s: %v", o, err)
		}
	}
	for _, name := range []string{"main.get", "main.both"} {
		if r := b.named(t, pkgs["main"], name, names); r.Answer != Different || r.Why[0].Code != "data-name" {
			t.Errorf("%s: %s with names: %v %v", o, name, r.Answer, r.Why)
		}
		// Learning from the swapped function is refused.
		if err := names.Learn(b.p.Named(name)[0], pkgs["main"].Named(name)[0]); err == nil {
			t.Errorf("%s: learned from the swapped %s", o, name)
		}
	}
	// In the unchanged program the trusted functions turn the doubt into proof.
	b.p, _ = tc.link(t, o, before)
	names = b.p.NewNames()
	for _, name := range []string{"main.setLeft", "main.setRight"} {
		if err := names.Learn(b.p.Named(name)[0], pkgs["main"].Named(name)[0]); err != nil {
			t.Fatalf("%s: %v", o, err)
		}
	}
	for _, name := range []string{"main.get", "main.both"} {
		if r := b.named(t, pkgs["main"], name, names); r.Answer != Same {
			t.Errorf("%s: unchanged %s with names: %v %v", o, name, r.Answer, r.Why)
		}
	}
	other, _ := tc.link(t, o, before)
	if r := CompareLinkedNames(other, other.Named("main.get")[0], pkgs["main"].Named("main.get")[0], names); o.strip &&
		r.Answer != Unknown {
		t.Errorf("%s: names of one program proved something in another: %v", o, r.Answer)
	}
}

func TestSwappedVariables(t *testing.T) {
	for _, o := range modes() {
		swapped(t, lcLocal(t), o)
	}
	for _, tc := range lcToolchains(t)[1:] {
		for _, o := range []opts{{arch: "amd64", strip: true}, {arch: "arm64", strip: true}} {
			swapped(t, tc, o)
		}
	}
}

// Found in review: a swapped function was taught to Names, and its own lesson then settled its own doubt.
func TestOwnLessonProvesNothing(t *testing.T) {
	before := lcModule(t, map[string]string{"main.go": twoVarsSrc})
	after := lcModule(t, map[string]string{"main.go": strings.Replace(twoVarsSrc, "return left }", "return right }", 1)})
	tc, o := lcLocal(t), opts{arch: "amd64", strip: true}
	b := built{pkgs: tc.compiled(t, o, before)}
	b.p, _ = tc.link(t, o, after)
	learn := func(names *Names, fn string) error {
		return names.Learn(b.p.Named(fn)[0], b.pkgs["main"].Named(fn)[0])
	}
	names := b.p.NewNames()
	if err := learn(names, "main.get"); err != nil {
		t.Fatal(err) // nothing contradicts it yet
	}
	r := b.named(t, b.pkgs["main"], "main.get", names)
	if r.Answer != Unknown || r.Why[0].Name != "main.left" {
		t.Errorf("the swapped function after its own lesson: %v %v", r.Answer, r.Why)
	}
	conflicts := 0
	for _, fn := range []string{"main.setLeft", "main.setRight", "main.both"} {
		if err := learn(names, fn); errors.Is(err, ErrConflict) {
			conflicts++
		} else if err != nil {
			t.Error(err)
		}
	}
	if conflicts == 0 {
		t.Error("nobody contradicts the swapped function")
	}
}
