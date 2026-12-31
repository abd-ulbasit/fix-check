package verdict

import (
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
)

func TestSourceNotRead(t *testing.T) {
	t.Parallel()
	b := one(oldCheck, newCheck, newCheck, useCheck)
	b.unread = true
	expect(t, "fixed", b, CannotTell, CannotTell)
	b.built = oldCheck
	expect(t, "old", b, CannotTell, CannotTell)
	big := func(v string) files {
		return lib("func Check(n int) bool {\n" + strings.Repeat(large, 8) + "\treturn n < " + v + "\n}\n")
	}
	b = one(big("100"), big("10"), big("100"), noLib)
	b.unread = true
	expect(t, "not there", b, CannotTell, CannotTell)
}

// A fork under another path holds the old code.
func TestForkNextToTheFix(t *testing.T) {
	t.Parallel()
	twoMains := func(use string) string {
		return "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\tfork \"m/other/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n\tprintln(lib.Check(n), " + use + ")\n}\n"
	}
	fork := func(src string) files {
		return files{"lib/lib.go": newCheck["lib/lib.go"], "other/lib/lib.go": "package lib\n\n" + src}
	}
	old := "//go:noinline\nfunc Check(n int) bool { return n > 0 }\n"
	expect(t, "old fork", one(oldCheck, newCheck, fork(old), twoMains("fork.Check(n)")), CannotTell, CannotTell)
	// One common name among several does not make a copy.
	more := old + "\n//go:noinline\nfunc A(n int) int { return n * 3 }\n\n//go:noinline\nfunc B(n int) int { return n * 5 }\n"
	expect(t, "another package", one(oldCheck, newCheck, fork(more), twoMains("fork.Check(n), fork.A(n), fork.B(n)")), Fixed, Fixed)
}

// The fix changes two packages. The second one is not in the program, and that is certain because it has something to do
// when a program starts. So its changes do not matter, not even the constant.
func TestSecondPackageSurelyAbsent(t *testing.T) {
	t.Parallel()
	ver := func(v, start string) files {
		return files{"lib/lib.go": "package lib\n\n//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n",
			"lib2/lib2.go": "package lib2\n\nconst Limit = " + v + "\n\nfunc Small(n int) bool { return n < Limit }\n\n" + start}
	}
	start := "func init() { println(2) }\n"
	for name, c := range map[string]struct {
		start string
		want  Answer
	}{"starts": {start, Fixed}, "does not start": {"", CannotTell}} {
		b := one(ver("100", c.start), ver("10", c.start), ver("10", c.start), useCheck)
		b.pkgs = []string{"m/lib", "m/lib2"}
		expect(t, name, b, c.want, c.want)
	}
}

// With a profile the compiler inlines functions of any size.
func TestProfile(t *testing.T) {
	t.Parallel()
	needsGo121(t)
	profile := filepath.Join(t.TempDir(), "cpu.pgo")
	f, err := os.Create(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		t.Fatal(err)
	}
	pprof.StopCPUProfile()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	big := func(v string) files {
		return lib("func Check(n int) bool {\n" + strings.Repeat(large, 8) + "\treturn n < " + v + "\n}\n")
	}
	b := one(big("100"), big("10"), big("100"), noLib)
	if r := judge(t, b, variants[0]); r.Answer != NotInProgram {
		t.Errorf("without a profile: %v (%s)", r.Answer, r.Reason)
	}
	if r := judge(t, b, variant{"profile", nil, []string{"-pgo=" + profile}}); r.Answer != CannotTell {
		t.Errorf("with a profile: %v (%s)", r.Answer, r.Reason)
	}
}

// Two functions use one variable and only one of them is in the program. In a stripped program nobody else says which
// variable it is, but no other one holds a pointer to these bytes.
func TestVariableKnownByItsValue(t *testing.T) {
	t.Parallel()
	ver := func(other, use string) files {
		return lib("import \"bytes\"\n\nvar lax, strict = []byte(\"lax\"), []byte(\"" + other + "\")\n\n//go:noinline\nfunc Check(b []byte) bool { return bytes.Equal(b, " + use +
			") }\n\n//go:noinline\nfunc Unused(b []byte) bool { return bytes.Equal(b, lax) && bytes.Equal(b, strict) }\n")
	}
	main := mainWith("println(lib.Check([]byte(os.Args[n-1])))")
	expect(t, "fixed", one(ver("strict", "lax"), ver("strict", "strict"), ver("strict", "strict"), main), Fixed, Fixed)
	expect(t, "old", one(ver("strict", "lax"), ver("strict", "strict"), ver("strict", "lax"), main), Vulnerable, Vulnerable)
	expect(t, "same value, fixed", one(ver("lax", "lax"), ver("lax", "strict"), ver("lax", "strict"), main), Fixed, CannotTell)
	expect(t, "same value, old", one(ver("lax", "lax"), ver("lax", "strict"), ver("lax", "lax"), main), Vulnerable, CannotTell)
}
