package gofp

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// hideInstances makes a program say F[...] for every instance, as stripped programs of Go 1.18 to 1.20 do. With it the
// search among instances runs on the local toolchain too.
func hideInstances(p *Program) {
	p.named = map[string][]*LinkedFunc{}
	for _, f := range p.funcs {
		if strings.Contains(f.Name, "[") {
			f.Name, f.lf.FullName = shorten(f.Name), ""
		}
		p.named[f.Name] = append(p.named[f.Name], f)
	}
}

// eachHidden runs a test on stripped programs that do not name their instances.
func eachHidden(t *testing.T, test func(tc toolchain, o opts, link func(dir string) *Program)) {
	for _, tc := range lcToolchains(t) {
		for _, arch := range []string{"amd64", "arm64"} {
			o := opts{arch: arch, strip: true}
			test(tc, o, func(dir string) *Program {
				p, _ := tc.link(t, o, dir)
				hideInstances(p)
				return p
			})
		}
	}
}

func chainSrc(call string) string {
	var b strings.Builder
	b.WriteString("package main\n\ntype small interface{ ~int8 | ~uint8 }\n")
	for i := range 6 {
		body := fmt.Sprintf("f%d(x)", i+1)
		if i == 5 {
			body = "x>>7 == 1"
		}
		fmt.Fprintf(&b, "\n//go:noinline\nfunc f%d[T small](x T) bool { return %s }\n", i, body)
	}
	return b.String() + "\n//go:noinline\nfunc check(p *uint8) bool { return " + call +
		" }\n\nfunc main() { x := uint8(0x80); println(check(&x)) }\n"
}

// The instances at the end of a chain of calls differ, and nothing else does. Found in review: the doubt about the
// inner instance was dropped on the way up, and the functions above it were called the same.
func TestDeepGenericChain(t *testing.T) {
	eachHidden(t, func(tc toolchain, o opts, link func(string) *Program) {
		if o.arch == "arm64" {
			return // int8 and uint8 are widened in other ways there, so every function differs in its code
		}
		dir := lcModule(t, map[string]string{"main.go": chainSrc("f0(*p)")})
		b := built{pkgs: tc.compiled(t, o, dir)}
		b.p = link(lcModule(t, map[string]string{"main.go": chainSrc("f0(int8(*p))")}))
		for i := range 6 {
			name := fmt.Sprintf("main.f%d[...]", i)
			r := b.named(t, b.pkgs["main"], name, nil)
			// Only the last one is known to differ. That f4 calls another instance cannot be proven: it may also be the
			// right instance with another body.
			if want := map[bool]Answer{true: Different, false: Unknown}[i == 5]; r.Answer != want || i < 5 && codes(r) != "generic" {
				t.Errorf("%s %s: %s is %v %v, want %v", tc.name, o, name, r.Answer, r.Why, want)
			}
		}
		b.p = link(dir)
		for i := range 6 {
			name := fmt.Sprintf("main.f%d[...]", i)
			if r := b.named(t, b.pkgs["main"], name, nil); r.Answer != Same {
				t.Errorf("%s %s: unchanged %s is %v %v", tc.name, o, name, r.Answer, r.Why)
			}
		}
	})
}

var copySrc = map[string]string{
	"main.go": `package main

import (
	"main/lib"
	"main/user"
)

//go:noinline
func local(xs []int) int { return lib.Sum(xs) }

func main() { println(local([]int{1, 2}), user.Total([]int{3})) }
`,
	"user/user.go": `package user

import "main/lib"

//go:noinline
func Total(xs []int) int { return lib.Sum(xs) }
`,
	"lib/lib.go": `package lib

//go:noinline
func Sum[T ~int | ~int64](xs []T) T {
	var s T
	for _, x := range xs {
		s += x*x + 1
	}
	return s
}
`}

// The linker keeps one copy of an instance, and the packages may have been compiled with other flags. Found in review:
// the caller was called different although its source and flags are the same.
func TestGenericCopyWithOtherFlags(t *testing.T) {
	eachHidden(t, func(tc toolchain, o opts, link func(string) *Program) {
		o.flags = []string{"-gcflags=-N -l"} // they reach only the main package
		dir := lcModule(t, clone(copySrc))
		b := built{pkgs: tc.compiled(t, o, dir)}
		b.p, _ = tc.link(t, o, dir)
		hideInstances(b.p)
		if r := b.named(t, b.pkgs["main"], "main.local", nil); r.Answer == Different {
			t.Errorf("%s %s: main.local is %v %v", tc.name, o, r.Answer, r.Why)
		}
		if r := b.named(t, b.pkgs["main/user"], "main/user.Total", nil); r.Answer != Unknown || codes(r) != "generic" {
			t.Errorf("%s %s: user.Total is %v %v", tc.name, o, r.Answer, r.Why)
		}
	})
}

// manySrc has n instances at each of six levels, and each function calls three of the next level.
func manySrc(n int) string {
	var b strings.Builder
	b.WriteString("package main\n\nimport \"os\"\n\n")
	for i := range n {
		fmt.Fprintf(&b, "type t%d [%d]int\n", i, i+1)
	}
	for k := range 5 {
		fmt.Fprintf(&b, "\n//go:noinline\nfunc f%d[T any](p *T, n int) int {\n\tif n == 0 {\n\t\treturn 0\n\t}\n"+
			"\treturn f%d(p, n-1) + f%d(p, n-2) + f%d(p, n-3)\n}\n", k, k+1, k+1, k+1)
	}
	b.WriteString("\n//go:noinline\nfunc f5[T any](p *T, n int) int { var a [2]T; a[n&1] = *p; return len(any(&a[1]).(interface{ s() string }).s()) }\n" +
		"\nfunc main() {\n\tn := len(os.Args)\n")
	for i := range n {
		fmt.Fprintf(&b, "\t{\n\t\tvar v t%d\n\t\tn += f0(&v, n)\n\t}\n", i)
	}
	return b.String() + "\tprintln(n)\n}\n"
}

// Found in review: every call compared all instances again, and each of those all of the next level.
func TestManyInstances(t *testing.T) {
	const n = 16
	eachHidden(t, func(tc toolchain, o opts, link func(string) *Program) {
		dir := lcModule(t, map[string]string{"main.go": manySrc(n)})
		b := built{pkgs: tc.compiled(t, o, dir), p: link(dir)}
		done := make(chan int, 1)
		go func() {
			same := 0
			for _, s := range b.pkgs["main"].instances("main.f0[...]") {
				if CompareLinked(b.p, b.p.Named("main.f0[...]")[0], s).Answer == Same {
					same++
				}
			}
			done <- same
		}()
		select {
		case same := <-done: // their code is equal, and only the last function of each chain tells them apart
			if same > 1 {
				t.Errorf("%s %s: the program has one instance here, and %d definitions are the same", tc.name, o, same)
			}
		case <-time.After(time.Minute): // it takes a tenth of a second, or years
			t.Fatalf("%s %s: no answer", tc.name, o)
		}
	})
}
