package gofp

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

const trampSrc = `package main

import (
	"main/lib"
	"os"
)

//go:noinline
func caller(n int) int { return lib.One(n) + 1 }

func main() { println(caller(len(os.Args)), lib.Two(len(os.Args))) }
`

const trampLib = `package lib

//go:noinline
func One(n int) int { return n * 3 }

//go:noinline
func Two(n int) int { return n * 5 }
`

// In a large arm64 program a call can go through three instructions that the linker adds, because its target is too far
// away. The linker's -debugtramp=2 does that to every call into another package.
func TestTrampolines(t *testing.T) {
	t.Parallel()
	for _, tc := range lcToolchains(t) {
		for _, strip := range []bool{false, true} {
			o := opts{arch: "arm64", strip: strip, ldflags: "-debugtramp=2"}
			t.Run(tc.name+"/"+o.String(), func(t *testing.T) {
				b := tc.build(t, o, map[string]string{"main.go": trampSrc, "lib/lib.go": trampLib})
				if n := b.trampolines(); n < 100 {
					t.Fatalf("only %d trampolines in the program", n)
				}
				for _, path := range []string{"main", "os", "internal/bytealg", "runtime"} {
					for name := range funcSyms(b.pkgs[path]) {
						if len(instances(b.p, name)) == 0 || strings.Contains(name, "[") {
							continue
						}
						if r := b.named(t, b.pkgs[path], name, nil); r.Answer == Different {
							t.Errorf("%s: %v", name, r)
						}
					}
				}
				if r := b.named(t, b.pkgs["main"], "main.caller", nil); r.Answer != Same {
					t.Errorf("caller: %v", r)
				}
				other := lcModule(t, map[string]string{"lib/lib.go": trampLib,
					"main.go": replaced(trampSrc, "return lib.One(n) + 1", "return lib.Two(n) + 1")})
				if r := b.named(t, tc.compiled(t, o, other)["main"], "main.caller", nil); r.Answer != Different {
					t.Errorf("caller that calls another function: %v", r)
				}
				b.brokenTrampoline(t)
			})
		}
	}
}

func (b built) trampolines() (n int) {
	for _, f := range b.p.lp.Funcs() {
		if f.Trampoline {
			n++
		}
	}
	return n
}

// brokenTrampoline changes the last instruction of the trampoline to lib.One. Where it leads is unknown then.
func (b built) brokenTrampoline(t *testing.T) {
	data, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	changed := 0
	for _, f := range b.p.lp.Funcs() {
		if !f.Trampoline || !strings.HasPrefix(f.Name, "main/lib.One") {
			continue
		}
		code, ok := b.p.lp.Bytes(f.Entry, 12)
		at := bytes.Index(data, code)
		if !ok || at < 0 {
			t.Fatal("cannot find the trampoline in the file")
		}
		longer := slices.Clone(data)
		longer[at+12] = 1 // more code than a trampoline has
		if _, err := openBytes(t, longer); err == nil || !strings.Contains(err.Error(), "no pc table") {
			t.Errorf("code behind a trampoline: %v", err)
		}
		data[at+8] ^= 0x20 // br x17
		changed++
	}
	if changed != 1 {
		t.Fatalf("%d trampolines to main/lib.One", changed)
	}
	p, err := openBytes(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if r := (built{p: p, pkgs: b.pkgs}).named(t, b.pkgs["main"], "main.caller", nil); r.Answer != Unknown || codes(r) != "call" {
		t.Errorf("caller through an unreadable trampoline: %v", r)
	}
}

func openBytes(t *testing.T, data []byte) (*Program, error) {
	path := t.TempDir() + "/program"
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return OpenProgram(path)
}
