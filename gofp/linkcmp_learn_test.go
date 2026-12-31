package gofp

import (
	"strings"
	"testing"
)

// A function that calls a generic one is in doubt in a program that does not name the instances. But the variables that it
// uses are where they are. The function that sets up the variables of a package is often like this.
func TestLearnFromFunctionWithNameDoubt(t *testing.T) {
	src := `package main

import (
	"os"
	"sync/atomic"
)

type a struct{ n int }
type b struct{ n *int }

var first, second int
var pa atomic.Pointer[a]
var pb atomic.Pointer[b]
var sink []any

//go:noinline
func set(n int) { first = n; sink = []any{&pa, &pb}; pa.Store(&a{n}); pb.Store(&b{&n}); second = n * 2 }

//go:noinline
func show() int { return first*3 + second }

func main() {
	set(len(os.Args))
	println(show(), sink[0].(interface{ Load() *a }).Load().n, *sink[1].(interface{ Load() *b }).Load().n)
}
`
	inDoubt := 0
	eachHidden(t, func(tc toolchain, o opts, link func(string) *Program) {
		if strings.HasPrefix(tc.name, "go1.18.") {
			return // it has no atomic.Pointer
		}
		dir := lcModule(t, map[string]string{"main.go": src})
		b := built{pkgs: tc.compiled(t, o, dir), p: link(dir)}
		get := func(name string) (*LinkedFunc, *Sym) { return b.p.Named(name)[0], b.pkgs["main"].Named(name)[0] }
		set, setDef := get("main.set")
		if r := CompareLinked(b.p, set, setDef); r.Answer == Unknown && strings.Contains(codes(r), "generic") {
			inDoubt++
		}
		names := b.p.NewNames()
		if err := names.Learn(set, setDef); err != nil {
			t.Fatalf("%s %s: %v", tc.name, o, err)
		}
		show, def := get("main.show")
		if r := CompareLinkedNames(b.p, show, def, names); r.Answer != Same {
			t.Errorf("%s %s: main.show is %v %v", tc.name, o, r.Answer, r.Why)
		}
	})
	if inDoubt == 0 {
		t.Error("no program has this doubt, so nothing was tested")
	}
}
