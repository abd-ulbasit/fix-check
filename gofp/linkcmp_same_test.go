package gofp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const sameSrc = `package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type shape interface{ area() float64 }
type square struct{ a float64 }

func (s square) area() float64 { return s.a * s.a }

type list[T any] struct{ items []T }

func (l *list[T]) push(v T) { l.items = append(l.items, v) }

var (
	counter int
	table   = map[string]int{"a": 1, "b": 2}
	words   = []string{"x", "y"}
	version = "dev"
)

//go:noinline
func work(n int) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = fmt.Sprint(r)
		}
	}()
	var l list[int]
	l.push(n)
	var ls list[string]
	ls.push(version)
	var sh shape = square{float64(n) * 1.5}
	ch := make(chan int, 1)
	go func() { ch <- n }()
	counter += <-ch
	m := map[square]int{{1}: 2}
	switch v := any(sh).(type) {
	case fmt.Stringer:
		return v.String()
	case square:
		return strconv.Itoa(m[v]+table["a"]+counter) + words[n%2] + strings.Repeat("=", n)
	}
	return fmt.Sprintf("%v %v %T", sh.area(), l.items, sh)
}

func main() {
	addr, err := netip.ParseAddr(os.Args[0])
	fmt.Println(work(len(os.Args)), addr, err, netip.AddrPortFrom(addr, 80).String())
	x, _ := strconv.ParseFloat("1.5", 64)
	fmt.Println(x, strconv.Quote("q"))
}
`

// sameSource compares every function of a program with a build of the very same source. A function may be compiled in
// another package than its name says (go:linkname), so all packages are searched for each.
func sameSource(t *testing.T, tc toolchain, o opts) {
	b := tc.build(t, o, map[string]string{"main.go": sameSrc})
	counts, byCode, total, missing := map[Answer]int{}, map[string]int{}, 0, []string(nil)
	syms := map[string][]*Sym{}
	for _, a := range b.pkgs {
		for name, list := range funcSyms(a) {
			syms[name] = append(syms[name], list...)
		}
	}
	for _, f := range b.p.Funcs() {
		c := candidates(syms, f)
		if len(c) == 0 {
			if !strings.HasPrefix(f.Name, "go:") {
				missing = append(missing, f.Name)
			}
			continue
		}
		r := best(b.p, nil, f, c)
		counts[r.Answer]++
		total++
		if r.Answer == Different {
			t.Errorf("%s %s: %s differs: %v", tc.name, o, f.Name, r.Why)
		}
		if r.Answer == Unknown {
			byCode[codes(r)]++
			if strings.Contains(codes(r), "meta") {
				t.Logf("%s: %v", f.Name, r.Why)
			}
		}
	}
	if total < 1400 {
		t.Errorf("%s %s: only %d functions compared", tc.name, o, total)
	}
	var keys []string
	for k := range byCode {
		keys = append(keys, fmt.Sprintf("%s=%d", k, byCode[k]))
	}
	slices.Sort(keys)
	t.Logf("%s %s: %d functions: same %d, unknown %d, different %d, unknown by code %v", tc.name, o, total,
		counts[Same], counts[Unknown], counts[Different], keys)
	t.Logf("%d functions without a definition: %.300v", len(missing), missing)
}

func TestSameSource(t *testing.T) {
	for _, o := range modes() {
		t.Run("local/"+o.String(), func(t *testing.T) { sameSource(t, lcLocal(t), o) })
	}
	for _, tc := range lcToolchains(t)[1:] {
		for _, o := range []opts{{arch: "amd64"}, {arch: "amd64", strip: true}, {arch: "arm64"},
			{arch: "arm64", strip: true}} {
			t.Run(tc.name+"/"+o.String(), func(t *testing.T) { sameSource(t, tc, o) })
		}
	}
}
