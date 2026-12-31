package gofp

import (
	"strings"
	"testing"
)

const describeSrc = `package main

var sink int

//go:noinline
func leaf(x int) int { return x + 100 }

//go:noinline
func other(x int) int { return x - 100 }

//go:noinline
func caller(x int) int { return leaf(x) * 3 }

//go:noinline
func reader() int { return sink }

type box[T any] struct{ v T }

//go:noinline
func (b box[T]) get() T { return b.v }

//go:noinline
func generic() int { return box[int]{sink}.get() }

func main() { sink = caller(sink) + other(sink) + reader() + generic() }
`

func replaced(s, old, new string) string { return strings.Replace(s, old, new, 1) }

// Describe may only say Same where every reference is a function that the program names.
func TestDescribe(t *testing.T) {
	tc := lcLocal(t)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, strip := range []bool{false, true} {
			o := opts{arch: arch, strip: strip}
			one := tc.build(t, o, map[string]string{"main.go": describeSrc}).p
			moved := replaced(describeSrc, "func main() {", "//go:noinline\nfunc aaa() { println(1, 2, 3) }\n\nfunc main() {\n\taaa()\n\t")
			two := tc.build(t, o, map[string]string{"main.go": moved}).p
			changed := tc.build(t, o, map[string]string{
				"main.go": replaced(moved, "return leaf(x) * 3", "return other(x) * 3")}).p
			compare := func(a, b *Program, name string) Result {
				return CompareSym(a.Describe(a.Named(name)[0]), b.Describe(b.Named(name)[0]), Content|Inline)
			}
			if r := compare(one, two, "main.caller"); r.Answer != Same {
				t.Errorf("%s: moved caller: %v %v", o, r.Answer, r.Why)
			}
			if r := compare(one, changed, "main.caller"); r.Answer != Different {
				t.Errorf("%s: changed caller: %v %v", o, r.Answer, r.Why)
			}
			if r := compare(one, two, "main.reader"); r.Answer != Unknown {
				t.Errorf("%s: a variable: %v %v", o, r.Answer, r.Why)
			}
			if r := compare(one, one, "main.generic"); r.Answer == Same && strip {
				t.Errorf("%s: a generic callee is Same", o)
			}
			d := one.Describe(one.Named("main.caller")[0])
			if r := CompareSym(d, d, Meta); r.Answer != Unknown {
				t.Errorf("%s: a description has no frame information, yet %v", o, r.Answer)
			}
			if r := CompareLinked(one, one.Named("main.caller")[0], d); r.Answer != Unknown || codes(r) != "no-bytes" {
				t.Errorf("%s: a description has no bytes: %v", o, r)
			}
		}
	}
}
