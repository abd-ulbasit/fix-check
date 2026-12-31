package gofp

import (
	"errors"
	"strings"
	"testing"
)

const sharedSrc = `package main

type limits struct{ max, min int }

var users = &limits{max: 10}
var admins = &limits{max: 10}

//go:noinline
func raiseAdmins(n int) { admins.max = n }

//go:noinline
func user() int { return users.max }

//go:noinline
func both(n int) int {
	admins.max = n
	return users.max
}

func main() {
	raiseAdmins(1000)
	println(user(), both(2000))
}
`

// Found in review: two equal objects became one shared object, and every function was called the same.
func sharedObject(t *testing.T, tc toolchain, o opts) {
	oneSrc := strings.Replace(sharedSrc, "admins = &limits{max: 10}", "admins = users", 1)
	two := lcModule(t, map[string]string{"main.go": sharedSrc})
	one := lcModule(t, map[string]string{"main.go": oneSrc})
	for what, dirs := range map[string][2]string{"two became one": {two, one}, "one became two": {one, two}} {
		b := built{pkgs: tc.compiled(t, o, dirs[0])}
		b.p, _ = tc.link(t, o, dirs[1])
		if r := b.named(t, b.pkgs["main"], "main.both", nil); r.Answer != Different || r.Why[0].Code != "data-name" {
			t.Errorf("%s %s, %s: main.both is %v %v", tc.name, o, what, r.Answer, r.Why)
		}
		// Each of these uses one of the two. Together they contradict each other.
		names := b.p.NewNames()
		learn := func(fn string) error { return names.Learn(b.p.Named(fn)[0], b.pkgs["main"].Named(fn)[0]) }
		if err := learn("main.raiseAdmins"); err != nil {
			t.Fatal(err)
		}
		if r := b.named(t, b.pkgs["main"], "main.user", names); r.Answer != Different {
			t.Errorf("%s %s, %s: main.user with names is %v %v", tc.name, o, what, r.Answer, r.Why)
		}
		if err := learn("main.user"); !errors.Is(err, ErrConflict) {
			t.Errorf("%s %s, %s: learning from main.user: %v", tc.name, o, what, err)
		}
		// The same source on both sides has no contradiction.
		b.p, _ = tc.link(t, o, dirs[0])
		names = b.p.NewNames()
		for _, fn := range []string{"main.raiseAdmins", "main.user", "main.both"} {
			if err := learn(fn); err != nil {
				t.Errorf("%s %s, unchanged %s: %v", tc.name, o, fn, err)
			}
		}
	}
}

func TestSharedObject(t *testing.T) {
	for _, o := range modes() {
		sharedObject(t, lcLocal(t), o)
	}
	for _, tc := range lcToolchains(t)[1:] {
		for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
			sharedObject(t, tc, o)
		}
	}
}

// Two builds of one package number their unnamed objects on their own. What one build said about an address must not
// contradict the other build.
func TestUnnamedOfTwoBuilds(t *testing.T) {
	tc, o := lcLocal(t), opts{arch: "amd64", strip: true}
	dir := lcModule(t, map[string]string{"main.go": sharedSrc})
	other := lcModule(t, map[string]string{"main.go": strings.Replace(sharedSrc, "var users", "var more = &limits{min: 1}\nvar users", 1) +
		"\nfunc init() { println(more.min) }\n"})
	b, c := tc.compiled(t, o, dir)["main"], tc.compiled(t, o, other)["main"]
	p, _ := tc.link(t, o, dir)
	names := p.NewNames()
	for _, a := range []*Archive{b, c} {
		for _, fn := range []string{"main.raiseAdmins", "main.user"} {
			if err := names.Learn(p.Named(fn)[0], a.Named(fn)[0]); err != nil {
				t.Errorf("%s: %v", fn, err)
			}
		}
	}
}
