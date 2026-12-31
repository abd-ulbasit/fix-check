package gofp

import (
	"strings"
	"testing"
)

// A trap is two programs that differ in one thing. The packages of "before" are held against the program of "after":
// the function must never be Same. With symbols it must be Different; stripped, the program may not say enough.
type trap struct {
	name          string
	before, after map[string]string
	funcs         []string // the functions that changed
	unknown       bool     // a stripped program cannot do better than Unknown
}

// edit is one program and a copy with a piece replaced.
func edit(name, src, old, new string, funcs ...string) trap {
	if !strings.Contains(src, old) {
		panic(name + ": nothing to replace")
	}
	return trap{name: name, before: map[string]string{"main.go": src},
		after: map[string]string{"main.go": strings.Replace(src, old, new, 1)}, funcs: funcs}
}

const plainSrc = `package main

var sink int
var fsink float64
var ssink string

//go:noinline
func g(x int) int { return x + 100 }

//go:noinline
func h(x int) int { return x - 100 }

//go:noinline
func scale(x int) int { return x*7 + 3 }

//go:noinline
func call(x int) int { return g(x) + 1 }

//go:noinline
func text() string { return "hello, world" }

//go:noinline
func ratio(x float64) float64 { return x * 1.2345678 }

//go:noinline
func less(a, b int) bool { return a < b }

func main() {
	sink = scale(sink) + call(sink) + h(sink)
	ssink = text()
	fsink = ratio(fsink)
	if less(sink, 3) {
		println(sink, ssink, fsink)
	}
}
`

const inlineSrc = `package main

import "runtime"

func alpha(pc []uintptr) int { return runtime.Callers(1, pc) }
func bravo(pc []uintptr) int { return runtime.Callers(1, pc) }

var keep = []func([]uintptr) int{alpha, bravo}

func main() {
	pc := make([]uintptr, 8)
	println(alpha(pc), keep[len(pc)%2](pc))
}
`

const closureSrc = `package main

var sink int

//go:noinline
func use(f func(int) int) { sink += f(sink) }

//go:noinline
func run(k int) {
	f := func(x int) int { return x + k }
	g := func(x int) int { return x - k }
	use(f)
	if k > 3 {
		use(g)
	}
}

func main() { run(sink) }
`

const genericSrc = `package main

type A int
type B int

var sink any

//go:noinline
func show[T any](v T) any { return v }

//go:noinline
func use() { sink = show(A(1000)) }

func main() {
	use()
	sink = show(B(1000))
}
`

const shapeSrc = `package main

var sink int

//go:noinline
func size[T any](v T) int {
	var a [4]T
	a[sink%4] = v
	return len([]any{a[0], a[1]})
}

//go:noinline
func use() { sink += size(1000) }

func main() {
	use()
	sink += size("x") + size(1000)
}
`

const typeSrc = `package main

type one struct{ a, b int }
type two struct{ a, b int }

var sink any

//go:noinline
func box(n int) { sink = one{n, n} }

func main() {
	box(3)
	sink = two{1, 2}
	sink = one{1, 2}
}
`

const tableSrc = `package main

var table = []string{"alpha", "bravo"}

//go:noinline
func known(s string) bool {
	for _, t := range table {
		if t == s {
			return true
		}
	}
	return false
}

func main() { println(known("x")) }
`

const asmGo = `package main

var sink int

func add(a, b int) int

func main() {
	f := add
	sink = f(sink, 2)
}
`

func asmTrap() trap {
	amd := "#include \"textflag.h\"\nTEXT ·add(SB),NOSPLIT,$0-24\n\tMOVQ a+0(FP), AX\n\tMOVQ b+8(FP), CX\n\tADDQ CX, AX\n\tMOVQ AX, ret+16(FP)\n\tRET\n"
	arm := "#include \"textflag.h\"\nTEXT ·add(SB),NOSPLIT,$0-24\n\tMOVD a+0(FP), R0\n\tMOVD b+8(FP), R1\n\tADD R1, R0\n\tMOVD R0, ret+16(FP)\n\tRET\n"
	return trap{name: "assembly body", funcs: []string{"main.add"},
		before: map[string]string{"main.go": asmGo, "a_amd64.s": amd, "a_arm64.s": arm},
		after: map[string]string{"main.go": asmGo, "a_amd64.s": strings.Replace(amd, "ADDQ", "SUBQ", 1),
			"a_arm64.s": strings.Replace(arm, "ADD R1", "SUB R1", 1)}}
}

func traps() []trap {
	table := edit("table gets an entry", tableSrc, `"bravo"}`, `"bravo", "charlie"}`, "main.known")
	entry := edit("table entry changes", tableSrc, `"bravo"}`, `"brave"}`, "main.known")
	return append(append(metaTraps(), fieldTraps()...),
		edit("constant", plainSrc, "x*7 + 3", "x*9 + 3", "main.scale"),
		edit("other function", plainSrc, "return g(x) + 1", "return h(x) + 1", "main.call"),
		edit("string of equal length", plainSrc, "hello, world", "hello, werld", "main.text"),
		edit("float constant", plainSrc, "1.2345678", "1.2345679", "main.ratio"),
		edit("less or equal", plainSrc, "a < b", "a <= b", "main.less"),
		edit("only inlining", inlineSrc, "println(alpha(pc)", "println(bravo(pc)", "main.main"),
		edit("closure", closureSrc, "use(f)\n\tif k > 3 {\n\t\tuse(g)", "use(g)\n\tif k > 3 {\n\t\tuse(f)", "main.run"),
		edit("generic instance", genericSrc, "show(A(1000)) }", "show(B(1000)) }", "main.use"),
		edit("generic of another shape", shapeSrc, "sink += size(1000) }", `sink += size("x") }`, "main.use"),
		edit("type descriptor", typeSrc, "sink = one{n, n} }", "sink = two{n, n} }", "main.box"),
		table, entry, asmTrap())
}

// verdict compares every definition of a function of "before" with every function of that name in the program. Same
// means that one definition was found again.
func verdict(t *testing.T, b built, name string, names *Names) Result {
	t.Helper()
	syms := funcSyms(b.pkgs["main"])[name]
	fs := instances(b.p, name)
	if len(syms) == 0 || len(fs) == 0 {
		t.Fatalf("%s: %d definitions, %d functions", name, len(syms), len(fs))
	}
	if len(syms) > 1 { // body and wrapper: the changed one is the one with the code, ABI0 here
		for _, s := range syms {
			if s.Key.ABI == ABI0 {
				syms = []*Sym{s}
			}
		}
	}
	res := best(b.p, names, fs[0], syms)
	for _, f := range fs[1:] {
		if r := best(b.p, names, f, syms); r.Answer == Same || r.Answer == Unknown && res.Answer == Different {
			res = r
		}
	}
	return res
}

func runTrap(t *testing.T, tc toolchain, o opts, tr trap) {
	before, after := lcModule(t, clone(tr.before)), lcModule(t, clone(tr.after))
	pkgs := tc.compiled(t, o, before)
	p, _ := tc.link(t, o, after)
	same, _ := tc.link(t, o, before)
	for _, name := range tr.funcs {
		if r := verdict(t, built{p: same, pkgs: pkgs}, name, nil); r.Answer == Different {
			t.Errorf("%s: unchanged %s: %v", o, name, r.Why)
		}
		r := verdict(t, built{p: p, pkgs: pkgs}, name, nil)
		t.Logf("%s: %s %s %v", o, name, r.Answer, r.Why)
		switch {
		case r.Answer == Same:
			t.Errorf("%s: %s is called the same", o, name)
		case r.Answer == Unknown && !(o.strip && tr.unknown):
			t.Errorf("%s: %s is only unknown: %v", o, name, r.Why)
		}
	}
}

func clone(m map[string]string) map[string]string {
	res := map[string]string{}
	for k, v := range m {
		res[k] = v
	}
	return res
}

func TestTraps(t *testing.T) {
	for _, tr := range traps() {
		t.Run(tr.name, func(t *testing.T) {
			for _, o := range modes() {
				runTrap(t, lcLocal(t), o, tr)
			}
		})
	}
}

func TestTrapsOldToolchains(t *testing.T) {
	for _, tc := range lcToolchains(t)[1:] {
		t.Run(tc.name, func(t *testing.T) {
			for _, tr := range traps() {
				t.Run(tr.name, func(t *testing.T) {
					for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
						runTrap(t, tc, o, tr)
					}
				})
			}
		})
	}
}
