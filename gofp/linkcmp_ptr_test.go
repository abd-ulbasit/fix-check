package gofp

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ptrMain = `package main

import (
	"main/lib"
	"main/other"
)

func main() { println(lib.Box(nil), other.Box(nil)) }
`

// lib puts a *[]struct{ Zq int } in an interface and never makes **[]struct{ Zq int }. other does.
const ptrLib = `package lib

var Sink any

//go:noinline
func Box(p *[]struct{ Zq int }) bool {
	Sink = p
	return p == nil
}
`

const ptrOther = `package other

import "reflect"

var Sink any
var Name string

//go:noinline
func Box(p *[]struct{ Zq int }) bool {
	Sink = p
	var pp **[]struct{ Zq int }
	Sink = pp
	Name = reflect.PtrTo(reflect.TypeOf(p)).String()
	return p == nil
}
`

// The linker keeps the first copy that it loads, and it loads the imports of main in the order in which main names
// them. So the package that makes **T is once after lib and once before it.
var ptrOrders = []string{"other", "early"}

func ptrSources(maker string) map[string]string {
	main := strings.ReplaceAll(ptrMain, "other", maker)
	if maker == "early" {
		main = replaced(main, "\t\"main/lib\"\n\t\"main/early\"\n", "\t\"main/early\"\n\t\"main/lib\"\n")
	}
	return map[string]string{"main.go": main, "lib/lib.go": ptrLib,
		maker + "/maker.go": replaced(ptrOther, "package other", "package "+maker)}
}

// ptrTo returns the address of the descriptor of a type that a function uses.
func ptrTo(t *testing.T, p *Program, fn string, s *Sym, typ string) uint64 {
	c := &linkCmp{p: p, f: p.Named(fn)[0], s: s, seen: map[seenKey]bool{}}
	c.run()
	for _, it := range c.queue {
		if rest, ok := cutType(it.t.Name); ok && rest == typ {
			return it.addr
		}
	}
	t.Fatalf("%s does not lead to %s", fn, typ)
	return 0
}

// patched is the program with four bytes written at an address.
func patched(t *testing.T, path string, addr uint64, value uint32) *Program {
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Progs {
		if s.Type == elf.PT_LOAD && addr >= s.Vaddr && addr+4 <= s.Vaddr+s.Filesz {
			binary.LittleEndian.PutUint32(data[s.Off+addr-s.Vaddr:], value)
			out := filepath.Join(t.TempDir(), "patched")
			if err := os.WriteFile(out, data, 0o600); err != nil {
				t.Fatal(err)
			}
			p, err := OpenProgram(out)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	t.Fatalf("%#x is not in the file", addr)
	return nil
}

// A type descriptor is compiled by several packages, and only some of them fill in "pointer to this".
func TestPointerToThis(t *testing.T) {
	set := 0
	for _, tc := range lcToolchains(t) {
		for _, order := range ptrOrders {
			for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
				dir := lcModule(t, ptrSources(order))
				p, path := tc.link(t, o, dir)
				pkgs := tc.compiled(t, o, dir)
				for _, pkg := range []string{"lib", order} {
					name := "main/" + pkg + ".Box"
					r := CompareLinked(p, p.Named(name)[0], pkgs["main/"+pkg].Named(name)[0])
					for _, why := range r.Why {
						if r.Answer == Different || why.Code == "type" && strings.Contains(why.Detail, "Zq") {
							t.Errorf("%s %s %s: %s: %v %v", tc.name, o, order, name, r.Answer, why)
						}
					}
				}
				s := pkgs["main/lib"].Named("main/lib.Box")[0]
				at := ptrTo(t, p, "main/lib.Box", s, "*[]struct { Zq int }")
				v, _ := p.word(at+ptrToThisOff, 4)
				t.Logf("%s %s %s: field %#x", tc.name, o, order, v)
				if v == 0 {
					continue
				}
				set++
				// Another type, the type itself and a place outside: none of them is **[]uint8.
				for _, wrong := range []uint64{at - p.types, 64, 1 << 30} {
					bad := patched(t, path, at+ptrToThisOff, uint32(wrong))
					if r := CompareLinked(bad, bad.Named("main/lib.Box")[0], s); r.Answer != Different {
						t.Errorf("%s %s %s: planted %#x: %v %v", tc.name, o, order, wrong, r.Answer, r.Why)
					}
				}
			}
		}
	}
	if set == 0 {
		t.Error("no program filled the field, so nothing was tested")
	}
}
