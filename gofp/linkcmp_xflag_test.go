package gofp

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"fixcheck/internal/objfile"
)

func TestMayBeSet(t *testing.T) {
	for _, x := range []struct {
		settings string // key and value, separated by |
		version  string
		want     bool
	}{
		{"-compiler|gc", "", false},
		{"-compiler|gc|-trimpath|true", "", true}, // the go command leaves the flags out then
		{"-compiler|gc", "go1.18.10", true},       // the same, and this release does not even record -trimpath
		{"", "", true},                            // not built by the go command
		{"-ldflags|-s -w|-trimpath|true", "", false},
		{"-ldflags|-s -w", "go1.18.10", false},
		{"-ldflags|-X a/b.v1.x=1", "", true},
		{"-ldflags|-X=a/b.v1.x=1", "", true},
		{"-ldflags|--X a/b.v1.x=1", "", true},
		{"-ldflags|--X=a/b.v1.x=1", "", true},
		{"-ldflags|-X 'a/b.v1.x=one two'", "", true},
		{`-ldflags|-X="a/b.v1.x=1"`, "", true},
		{"-ldflags|-X a/b.v1.xy=1", "", false},
		{"-ldflags|-X a/b.v1=x", "", false},
		{"-ldflags|all=-X a/b.v1.x=1", "", true},
		{"-ldflags| all = -s -X a/b.v1.x=1", "", true},
		{"-ldflags|all=-s -w", "", false},
		{"-ldflags|all=-X a/b.other=1", "", false},
		{"-ldflags|a/...=-X a/b.v1.x=1", "", true},
		{"-ldflags|a/...=-s", "", true}, // an earlier -ldflags may count for the main package, and is not recorded
		{"-ldflags|-s @flags.txt", "", true},
	} {
		info := &debug.BuildInfo{GoVersion: "go1.22.5"}
		if x.version != "" {
			info.GoVersion = x.version
		}
		for w := strings.Split(x.settings, "|"); len(w) > 1; w = w[2:] {
			info.Settings = append(info.Settings, debug.BuildSetting{Key: w[0], Value: w[1]})
		}
		if got := maySet(info, "a/b%2ev1.x"); got != x.want {
			t.Errorf("%s with %q: %v", info.GoVersion, x.settings, got)
		}
	}
}

// Forms of -X as they are written in the wild, on the same source. Found in review: they gave a wrong "different".
func TestFormsOfX(t *testing.T) {
	tc, src := lcLocal(t), map[string]string{"main.go": flagSrc}
	for _, flags := range []string{"all=-X main.version=v1", "--X=main.version=v1", "main/...=-X main.version=v1",
		"-X main.version=rel"} { // the last one is as long as the text in the source
		o := opts{arch: "amd64", ldflags: flags}
		b := tc.build(t, o, clone(src))
		if r := b.named(t, b.pkgs["main"], "main.get", nil); r.Answer != Unknown || codes(r) != "x-flag" {
			t.Errorf("%s: %v %v", flags, r.Answer, r.Why)
		}
	}
}

// linkByHand links the program of dir with nothing but the linker, as Bazel does. Nothing about the build is recorded.
func (tc toolchain) linkByHand(t *testing.T, o opts, dir string, flags ...string) *Program {
	t.Helper()
	out, err := tc.run(o, dir, "list", "-export", "-deps", "-f", "{{if .Export}}packagefile {{.ImportPath}}={{.Export}}{{end}}", ".")
	if err != nil {
		t.Fatal(err)
	}
	cfg, bin := filepath.Join(t.TempDir(), "importcfg"), filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(cfg, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	object, err := tc.run(o, dir, "list", "-export", "-f", "{{.Export}}", ".")
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"tool", "link", "-importcfg", cfg, "-o", bin}, flags...)
	if _, err := tc.run(o, dir, append(args, strings.TrimSpace(object))...); err != nil {
		t.Fatal(err)
	}
	p, err := OpenProgram(bin)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLinkedByHand(t *testing.T) {
	tc, o := lcLocal(t), opts{arch: "amd64"}
	dir := lcModule(t, map[string]string{"main.go": flagSrc})
	b := built{pkgs: tc.compiled(t, o, dir), p: tc.linkByHand(t, o, dir, "-X", "main.version=v1")}
	if n := len(b.p.Build().Settings); n != 0 {
		t.Fatalf("%d settings are recorded", n)
	}
	if r := b.named(t, b.pkgs["main"], "main.get", nil); r.Answer != Unknown || codes(r) != "x-flag" {
		t.Errorf("%v %v", r.Answer, r.Why)
	}
}

const shapesSrc = `package main

import "errors"

var pair = [2]int{1, 2}
var text = "dev"
var err error

func init() { err = errors.New(text) }

//go:noinline
func sum() int { return pair[0] + pair[1] }

//go:noinline
func say() string { return text }

func main() { pair[1]++; text += "x"; println(sum(), say(), err) }
`

// Only a variable of type string can be set. Two numbers have the same size, and there a difference is a difference.
func TestOnlyStringsAreSet(t *testing.T) {
	changed := strings.NewReplacer("{1, 2}", "{1, 3}", `"dev"`, `"rel"`).Replace(shapesSrc)
	for _, tc := range lcToolchains(t) {
		o := opts{arch: "amd64", flags: []string{"-trimpath"}}
		b := built{pkgs: tc.compiled(t, o, lcModule(t, map[string]string{"main.go": shapesSrc}))}
		b.p, _ = tc.link(t, o, lcModule(t, map[string]string{"main.go": changed}))
		for name, want := range map[string]Answer{"main.sum": Different, "main.say": Unknown} {
			if r := b.named(t, b.pkgs["main"], name, nil); r.Answer != want {
				t.Errorf("%s: %s: %v %v, want %v", tc.name, name, r.Answer, r.Why, want)
			}
		}
	}
}

func TestStringVariable(t *testing.T) {
	typed := func(name string, known bool, size int64) *objfile.Sym {
		return &objfile.Sym{Kind: objfile.KindData, Size: size, Aux: []objfile.Aux{{Type: auxGotype, Target: objfile.Target{Name: name, Known: known}}}}
	}
	v := objfile.Target{Name: "main.v", Known: true}
	for i, x := range []struct {
		t    objfile.Target
		def  *objfile.Sym
		want bool
	}{
		{v, typed("type:string", true, 16), true},
		{v, typed("type.string", true, 16), true},
		{v, typed("type:string", true, 64), true}, // with the red zone of the address sanitizer
		{v, typed("type:error", true, 16), false},
		{v, typed("type:main.string", true, 16), false},
		{v, typed("", false, 16), true}, // the type is not known: the shape has to do
		{v, typed("", false, 8), false},
		{v, &objfile.Sym{Kind: objfile.KindData, Size: 16}, true},
		{v, &objfile.Sym{Kind: objfile.KindROData, Size: 16}, false},
		{objfile.Target{Name: "main..stmp_1", Known: true}, typed("type:string", true, 16), false},
	} {
		if got := stringVariable(x.t, x.def); got != x.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}
