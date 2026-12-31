package gofp

import (
	"strings"
	"testing"
)

// hiddenBuilds holds the packages of before against the program of after, in which no instance has its name.
func hiddenBuilds(t *testing.T, before, after string, test func(what string, b built)) {
	t.Helper()
	eachHidden(t, func(tc toolchain, o opts, link func(dir string) *Program) {
		pkgs := tc.compiled(t, o, lcModule(t, map[string]string{"main.go": before}))
		p := link(lcModule(t, map[string]string{"main.go": after}))
		test(tc.name+" "+o.String(), built{pkgs: pkgs, p: p})
	})
}

const twoShapesSrc = `package main

//go:noinline
func inc[T int | uint](x T) T { return x + 1 }

//go:noinline
func use() int { return inc(1) }

func main() { println(use(), inc(uint(2))) }
`

// Two instances can have the same code. Then the body does not say which one is called, but it does the same.
func TestEqualInstances(t *testing.T) {
	hiddenBuilds(t, twoShapesSrc, twoShapesSrc, func(what string, b built) {
		if r := b.named(t, b.pkgs["main"], "main.use", nil); r.Answer != Same {
			t.Errorf("%s: %v %v", what, r.Answer, r.Why)
		}
	})
}

const dictionarySrc = `package main

type a int
type b int

//go:noinline
func name[T a | b](x T) bool { _, ok := any(x).(a); return ok }

//go:noinline
func use(n int) bool { return name(a(n)) }

//go:noinline
func other(n int) bool { return name(b(n)) }

func main() { println(use(1), other(2)) }
`

// What instances with one body do differently comes from the dictionary, and that is an argument of the caller. If it is
// another one, the caller must not be the same.
func TestInstanceWithAnotherDictionary(t *testing.T) {
	changed := strings.Replace(dictionarySrc, "return name(a(n))", "return name(b(n))", 1)
	hiddenBuilds(t, dictionarySrc, changed, func(what string, b built) {
		if r := b.named(t, b.pkgs["main"], "main.use", nil); r.Answer == Same {
			t.Errorf("%s: main.use passes another type, and is called the same", what)
		}
		if r := b.named(t, b.pkgs["main"], "main.other", nil); r.Answer == Different {
			t.Errorf("%s: main.other is unchanged: %v", what, r.Why)
		}
	})
}

const circleSrc = `package main

//go:noinline
func ping[T int | string](x T, n int) int {
	if n == 0 {
		return 7
	}
	return pong(x, n-1) + 1
}

//go:noinline
func pong[T int | string](x T, n int) int {
	if n == 0 {
		return 5
	}
	return ping(x, n-1) * 3
}

func main() { println(ping(1, 9), pong(2, 9)) }
`

// pong is unchanged and leads to ping, which changed. While ping is being compared nothing is known about it yet, and
// what is found about pong in that time is remembered. It must not be "same".
func TestGenericCircle(t *testing.T) {
	hiddenBuilds(t, circleSrc, strings.Replace(circleSrc, "return 7", "return 8", 1), func(what string, b built) {
		pkg := b.pkgs["main"]
		c := &linkCmp{p: b.p, f: b.p.Named("main.main")[0], s: pkg.Named("main.main")[0]}
		body := func(name string) Result { return c.body(b.p.Named(name)[0], pkg.instances(name)[0]) }
		if r := body("main.ping[...]"); r.Answer != Different {
			t.Errorf("%s: ping: %v %v", what, r.Answer, r.Why)
		}
		if r := body("main.pong[...]"); r.Answer == Same {
			t.Errorf("%s: pong leads to another ping, and is called the same", what)
		}
	})
}
