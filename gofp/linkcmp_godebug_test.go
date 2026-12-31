package gofp

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const debugSrc = `package main

func main() { println(recover() == nil) }
`

// The go command gives the runtime its GODEBUG settings through a variable. They come from go.mod and from
// //go:debug lines, and they change what the program does. Found in review: that was never mentioned.
func TestDefaultGODEBUG(t *testing.T) {
	tc := lcLocal(t)
	version := fmt.Sprintf("1.%d", minorOf(runtime.Version())) // with an older one there are always settings
	for _, strip := range []bool{false, true} {
		o := opts{arch: "amd64", strip: strip}
		for text, asked := range map[string]bool{debugSrc: false, "//go:debug panicnil=1\n" + debugSrc: true} {
			b := tc.build(t, o, map[string]string{"main.go": text, "go.mod": "module main\n\ngo " + version + "\n"})
			r := b.named(t, b.pkgs["runtime"], "runtime.parseRuntimeDebugVars", nil)
			doubt := slices.ContainsFunc(r.Why, func(w Reason) bool {
				return w.Code == "x-flag" && strings.Contains(w.Detail, "runtime.godebugDefault")
			})
			if doubt != asked || r.Answer == Different || asked && r.Answer != Unknown {
				t.Errorf("%s, settings asked for: %v: %v %v", o, asked, r.Answer, r.Why)
			}
		}
	}
}

const emptySrc = `package main

type late struct{}

func (*late) Error() string { return "late" }

var errLate error = &late{}
var nothing struct{}

//go:noinline
func get() error { return errLate }

//go:noinline
func take(p *struct{}) { println(p != nil) }

//go:noinline
func give() { take(&nothing) }

func main() { println(get().Error()); give(); errLate = nil }
`

// An object without any bytes has nothing to read. It can lie where the file holds nothing.
func TestEmptyObject(t *testing.T) {
	for _, tc := range lcToolchains(t) {
		for _, arch := range []string{"amd64", "arm64"} {
			b := tc.build(t, opts{arch: arch}, map[string]string{"main.go": emptySrc})
			if r := b.named(t, b.pkgs["main"], "main.get", nil); r.Answer != Same {
				t.Errorf("%s %s: an unnamed one: %v %v", tc.name, arch, r.Answer, r.Why)
			}
			// Many empty variables share one address, so the name stays open.
			if r := b.named(t, b.pkgs["main"], "main.give", nil); r.Answer != Same && codes(r) != "data-name" {
				t.Errorf("%s %s: a variable: %v %v", tc.name, arch, r.Answer, r.Why)
			}
		}
	}
}
