package verdict

import (
	"path/filepath"
	"strings"
	"testing"

	"fixcheck/gofp"
)

// Each test here catches a planted change of this package that made it bolder and that no other test noticed.

// An exported variable of the fix can be used from anywhere. If its users in the package are in the program, the program
// shows which start value it has.
func TestExportedVariableThatWasCompared(t *testing.T) {
	t.Parallel()
	ver := func(limit string) files {
		return lib("var Limits = []int{" + limit + ", 7}\n\n//go:noinline\nfunc Check(n int) bool { return n < Limits[0] }\n")
	}
	old, fixed := ver("100"), ver("10")
	expect(t, "fixed", one(old, fixed, fixed, useCheck), Fixed, Fixed)
	expect(t, "old", one(old, fixed, old, useCheck), Vulnerable, Vulnerable)
}

// A package that starts something is surely there or surely absent. If it is there, its small functions stay a doubt.
func TestPackageWithStartThatIsThere(t *testing.T) {
	t.Parallel()
	ver := func(limit string) files {
		return lib("func init() { println(2) }\n\nfunc Max() int { return " + limit + " }\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n")
	}
	old, fixed := ver("100"), ver("10")
	half := lib(strings.Replace(strings.TrimPrefix(fixed["lib/lib.go"], "package lib\n"), "return 10 }", "return 100 }", 1))
	expect(t, "nobody says which Max", one(old, fixed, half, useCheck), CannotTell, CannotTell)
}

// The old version of a function is small enough to disappear, the new one is not.
func TestOneVersionCanDisappear(t *testing.T) {
	t.Parallel()
	check := func(limit string) string {
		return "//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n"
	}
	small, big := "func Max(n int) int { return 100 }\n", "func Max(n int) int {\n"+strings.Repeat(large, 12)+"\treturn 10\n}\n"
	main := mainWith("\tif lib.Max(n) == 100 {\n\t\tprintln(lib.Check(n))\n\t}")
	expect(t, "grows", one(lib(check("100")+small), lib(check("10")+big), lib(check("10")+small), main), CannotTell, CannotTell)
	expect(t, "shrinks", one(lib(check("100")+big), lib(check("10")+small), lib(check("100")+small), main), CannotTell, CannotTell)
}

// A copy of the package under another path, with several functions. One of them is the changed one.
func TestForkWithMoreFunctions(t *testing.T) {
	t.Parallel()
	more := "\n//go:noinline\nfunc A(n int) int { return n * 3 }\n\n//go:noinline\nfunc B(n int) int { return n * 5 }\n\n//go:noinline\nfunc C(n int) int { return n * 7 }\n"
	src := func(limit string) string {
		return "package lib\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n" + more
	}
	old, fixed := files{"lib/lib.go": src("100")}, files{"lib/lib.go": src("10")}
	built := files{"lib/lib.go": src("10"), "other/lib/lib.go": src("100")}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\tfork \"m/other/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n\tprintln(lib.Check(n), fork.Check(n), fork.A(n), fork.B(n), fork.C(n))\n}\n"
	expect(t, "next to the fix", one(old, fixed, built, main), CannotTell, CannotTell)
	// The package itself is surely absent. The copy is there.
	start := func(f files) files { return files{"lib/lib.go": f["lib/lib.go"] + "\nfunc init() { println(2) }\n"} }
	main = strings.Replace(strings.Replace(main, "\t\"m/lib\"\n", "", 1), "lib.Check(n), ", "", 1)
	b := one(start(old), start(fixed), files{"other/lib/lib.go": src("100")}, main)
	expect(t, "alone", b, CannotTell, CannotTell)
	b.copies = []string{"m/other/lib"}
	expect(t, "alone and listed", b, CannotTell, CannotTell)
}

// A program can change its environment without the package os.
func TestSetenvOfSyscall(t *testing.T) {
	t.Parallel()
	src := func(limit string) files {
		return lib("import \"syscall\"\n\n//go:noinline\nfunc Setting() bool {\n\tv, _ := syscall.Getenv(\"GODEBUG\")\n\treturn v == \"httpold=\"+v[1:] || v == name\n}\n\nvar name = \"httpold\"\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n")
	}
	main := "package main\n\nimport (\n\t\"syscall\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tsyscall.Setenv(\"GODEBUG\", \"httpold=1\")\n\tprintln(lib.Check(syscall.Getpid()), lib.Setting())\n}\n"
	expect(t, "sets it", one(src("100"), src("10"), src("10"), main), CannotTell, CannotTell)
}

// The fix changes a closure. The function around it was inlined into main, so the closure has the name of main.
func TestClosureOfAnInlinedFunction(t *testing.T) {
	t.Parallel()
	ver := func(limit, check string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return n < " + check + " }\n\n//go:noinline\nfunc each(n int, f func(int)) {\n\tfor i := 0; i < n; i++ {\n\t\tf(i)\n\t}\n}\n\n" +
			"func Print(n int) {\n\teach(n, func(n int) {\n" + strings.Repeat(large, 3) + "\t\tprintln(n < " + limit + ")\n\t})\n}\n")
	}
	old, fixed := ver("100", "100"), ver("10", "10")
	main := mainWith("\tlib.Print(n)\n\tprintln(lib.Check(n))")
	expect(t, "old closure", one(old, fixed, ver("100", "10"), main), CannotTell, CannotTell)
	expect(t, "new closure", one(old, fixed, ver("10", "100"), main), CannotTell, CannotTell)
}

// A generic function is compiled where it is used, so the reference of its package does not have it. The fix leaves it
// alone, but the program has another version of it: that is not the code that was compared.
func TestGenericFunctionOfAnotherVersion(t *testing.T) {
	t.Parallel()
	ver := func(limit, generic string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n" + generic)
	}
	for name, mark := range map[string]string{"alone": "//go:noinline\n", "inlined": ""} {
		gen := func(k string) string {
			return mark + "func Pick[T int | int64](n T) T {\n\tif n > " + k + " {\n\t\treturn n\n\t}\n\treturn 0\n}\n"
		}
		old, fixed := ver("100", gen("3")), ver("10", gen("3"))
		expect(t, name, one(old, fixed, ver("10", gen("5")), mainWith("println(lib.Check(n), lib.Pick(n))")), CannotTell, CannotTell)
	}
}

func TestNoContextNoPackage(t *testing.T) {
	t.Parallel()
	b := build{built: oldCheck, main: noLib, pkgs: []string{"m/lib"}}
	expect(t, "nothing to compare with", b, CannotTell, CannotTell)
}

func TestNames(t *testing.T) {
	for name, want := range map[string]bool{"a/b.F": true, "a/b.f": false, "a/b.(*T).F": true, "a/b.(*T).f": false, "a/b.F[...]": true,
		"a/b.f[...]": false, "a/b.(*T[...]).F": true, "a/b.F[a/c.t]": true, "a/b.f[a/c.T]": false} {
		if exported(name) != want {
			t.Errorf("exported(%q) = %v", name, !want)
		}
	}
	for path, want := range map[string]string{"gopkg.in/yaml.v3": "gopkg.in/yaml%2ev3", "a.b/c": "a.b/c", "a.b": "a%2eb", "a b": "a%20b",
		`a"b%`: "a%22b%25", "a\x7f": "a%7f", "é": "%c3%a9", ".a": "%2ea", "a/.b": "a/%2eb"} {
		if got := symbolPath(path); got != want {
			t.Errorf("symbolPath(%q) = %q, want %q", path, got, want)
		}
	}
	for name, want := range map[string]string{"a.F": "a.F", "a.F[int]": "a.F[...]", "a.F[b.G[int]].func1": "a.F[...].func1", "a.F]x[": "a.F]x["} {
		if got := short(name); got != want {
			t.Errorf("short(%q) = %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string][2]string{"a/b.F": {"a/b", "F"}, "a/b.(*T).F": {"a/b", "(*T).F"}, "a/b.F[x/y.T]": {"a/b", "F[...]"},
		"go:buildid": {}, "type:.eq.a/b.T": {}, "F": {}} {
		if pkg, rest := split(name); pkg != want[0] || rest != want[1] {
			t.Errorf("split(%q) = %q %q", name, pkg, rest)
		}
	}
}

// Records that cannot be read may hold code of the fix.
func TestUnreadableInlineRecordsAreADoubt(t *testing.T) {
	if d := (&job{unreadable: 1}).doubts(nil); len(d) != 1 || !strings.Contains(d[0].Detail, "1 functions") {
		t.Errorf("doubts: %v", d)
	}
}

// The fix changes a variable that only other data leads to. An exported variable leads to that data, and main reads it.
func TestDataBehindExportedData(t *testing.T) {
	t.Parallel()
	ver := func(limit, check string) files {
		return lib("type entry struct{ N int }\n\nvar inner = entry{" + limit + "}\n\nvar middle = []*entry{&inner}\n\nvar Outer = []*[]*entry{&middle}\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + check + " }\n")
	}
	old, fixed := ver("100", "100"), ver("10", "10")
	main := mainWith("println(lib.Check(n), (*lib.Outer[0])[0].N)")
	expect(t, "old data", one(old, fixed, ver("100", "10"), main), CannotTell, CannotTell)
	expect(t, "new data", one(old, fixed, ver("10", "100"), main), CannotTell, CannotTell)
}

func TestStartUpNames(t *testing.T) {
	for name, want := range map[string]bool{"a/b.init": true, "a/b.init.0": true, "a/b.init.12": true, "a/b.init.": false,
		"a/b.init.x1": false, "a/b.init.0.func1": false, "a/b.initial": false, "a/c.init": false} {
		if startUp(name, "a/b") != want {
			t.Errorf("startUp(%q) = %v", name, !want)
		}
	}
}

// A stripped program does not name the variable of another package that a function uses. The functions of that package do.
func TestVariableOfAnotherPackage(t *testing.T) {
	t.Parallel()
	dep := func(use string) string {
		return "package dep\n\nvar A, B int\n\n//go:noinline\nfunc SetA(n int) { A = n }\n\n//go:noinline\nfunc SetB(n int) { B = n }\n" + use
	}
	ver := func(limit, use string) files {
		return files{"dep/dep.go": dep(use), "lib/lib.go": "package lib\n\nimport \"m/dep\"\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " && dep.A > 0 }\n"}
	}
	main := func(set string) string {
		return "package main\n\nimport (\n\t\"os\"\n\t\"m/dep\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n\t" + set + "\n\tprintln(lib.Check(n))\n}\n"
	}
	old, fixed := ver("100", ""), ver("10", "")
	expect(t, "fixed", one(old, fixed, fixed, main("dep.SetA(n)")), Fixed, Fixed)
	expect(t, "old", one(old, fixed, old, main("dep.SetA(n)")), Vulnerable, Vulnerable)
	expect(t, "nobody shows it", one(old, fixed, fixed, main("dep.SetB(n)")), Fixed, CannotTell)
	// The program has another version of the function that could show it.
	other := files{"dep/dep.go": strings.Replace(dep(""), "A = n }", "A = n * 3 }", 1), "lib/lib.go": fixed["lib/lib.go"]}
	expect(t, "an unknown function shows it", one(old, fixed, other, main("dep.SetA(n)")), Fixed, CannotTell)
}

// The fix changes Check and the start value of a private variable. Under uses the variable. It is not changed itself, but it
// is so small that nothing of it is left except in main, where nobody compares it.
func TestSmallUserOfAChangedVariable(t *testing.T) {
	t.Parallel()
	ver := func(check, limit string) files {
		return lib("var limit = " + limit + "\n\n//go:noinline\nfunc Check(n int) bool { return n < " + check + " }\n\n" +
			"func Under(n int) bool { return n < limit }\n")
	}
	old, fixed := ver("100", "100"), ver("10", "10")
	main := mainWith("println(lib.Check(n), lib.Under(n))")
	expect(t, "old variable", one(old, fixed, ver("10", "100"), main), CannotTell, CannotTell)
	expect(t, "new variable", one(old, fixed, ver("100", "10"), main), CannotTell, CannotTell)
}

// The program has a function in the changed package that no version has. Everything else fits. Nobody knows what the vendor
// did there, so no version explains the program.
func TestFunctionThatNoVersionHas(t *testing.T) {
	t.Parallel()
	more := files{"lib/lib.go": newCheck["lib/lib.go"] + "\n//go:noinline\nfunc Extra(n int) bool { return n < 100 }\n"}
	main := mainWith("println(lib.Check(n), lib.Extra(n))")
	expect(t, "fixed and more", one(oldCheck, newCheck, more, main), CannotTell, CannotTell)
}

// The closure of a function that is inlined into another one is called after both: m/lib.Outer.keep.func1. Whether it can
// be in a program without that name depends on Outer.
func TestClosureNamedAfterTwoFunctions(t *testing.T) {
	t.Parallel()
	ver := func(limit, body string) files {
		return lib("var kept func(int) bool\n\nfunc keep() { kept = func(x int) bool { return x < " + limit + " } }\n\n" +
			"func Outer(n int) bool {\n" + body + "\tkeep()\n\treturn kept(n)\n}\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n")
	}
	both, check := mainWith("println(lib.Check(n), lib.Outer(n))"), useCheck
	for name, c := range map[string]struct {
		body, main    string
		fixed, before Answer
	}{
		"there":                        {strings.Repeat(large, 8), both, Fixed, Vulnerable},
		"not there, too large to hide": {strings.Repeat(large, 8), check, Fixed, Vulnerable},
		"not there, can be hidden":     {"", check, CannotTell, CannotTell},
	} {
		old, fixed := ver("100", c.body), ver("10", c.body)
		expect(t, name+", fixed", one(old, fixed, fixed, c.main), c.fixed, c.fixed)
		expect(t, name+", old", one(old, fixed, old, c.main), c.before, c.before)
	}
}

// A start-up function that the fix removes, and nothing else, is enough for both answers.
func TestRemovedInitIsEvidence(t *testing.T) {
	t.Parallel()
	base := "var debug bool\n\n//go:noinline\nfunc Check(n int) bool { return n > 5 || debug }\n"
	old, fixed := lib(base+"\nfunc init() { debug = true }\n"), lib(base)
	expect(t, "fixed", one(old, fixed, fixed, useCheck), Fixed, Fixed)
	expect(t, "old", one(old, fixed, old, useCheck), Vulnerable, Vulnerable)
}

// Several packages can bring a function of one name. The program has one of them, wherever it is in the list.
func TestMatchAmongSeveralDefinitions(t *testing.T) {
	t.Parallel()
	ver := func(limit string) files {
		return lib("import \"io\"\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " && io.EOF != nil }\n")
	}
	dir := module(t, ver("10"), useCheck)
	gocmd(t, dir, "build", "-ldflags=-s -w", "-o", "prog", ".")
	p, err := gofp.OpenProgram(filepath.Join(dir, "prog"))
	if err != nil {
		t.Fatal(err)
	}
	const name = "m/lib.Check"
	pkgs := []string{"m/lib"}
	def := func(limit string) *gofp.Sym {
		return archives(t, ver(limit), pkgs, variants[1])[0].Named(name)[0]
	}
	right, wrong := def("10"), def("100")
	f := p.Named(name)[0]
	for what, c := range map[string]struct {
		defs []*gofp.Sym
		want *gofp.Sym
	}{"right, wrong": {[]*gofp.Sym{right, wrong}, right}, "wrong, right": {[]*gofp.Sym{wrong, right}, right}, "wrong": {[]*gofp.Sym{wrong}, nil}} {
		j := newJob(p, Fix{ID: "test", Packages: pkgs})
		m := j.match(f, &side{defs: map[string][]*gofp.Sym{name: c.defs}})
		if m.certain {
			t.Errorf("%s: the program does not name io.EOF, so this cannot be certain yet", what)
		}
		if m.ok != (c.want != nil) || m.ok && m.sym != c.want {
			t.Errorf("%s: %+v", what, m)
		}
	}
}

// A function of exactly inlineSize bytes still leaves a doubt, and so does a closure in a function that nobody knows.
func TestWhatCanDisappear(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		name string
		size int64 // of the function that can be inlined. 0: no version has it
		want bool
	}{
		"at the limit":                   {"m/lib.F", inlineSize, true},
		"above it":                       {"m/lib.F", inlineSize + 1, false},
		"private":                        {"m/lib.f", 1, false},
		"closure at the limit":           {"m/lib.F.func1", inlineSize, true},
		"closure above it":               {"m/lib.F.func1", inlineSize + 1, false},
		"closure in a private function":  {"m/lib.f.func1", 1, false},
		"closure in an unknown function": {"m/lib.F.func1", 0, true},
	} {
		defs := map[string][]*gofp.Sym{c.name: {{Size: 1}}}
		if outer, _, _ := strings.Cut(c.name, ".func1"); c.size > 0 {
			defs[outer] = []*gofp.Sym{{Size: c.size}}
		}
		j := &job{outer: map[string]string{}, inlining: inlineSize}
		if why := j.leavesNoTrace(c.name, defs, nil); (why != "") != c.want {
			t.Errorf("%s: got %q", what, why)
		}
	}
}

// A private function with a changed closure reaches main inside of an exported one that is a bit too large for the rule
// and is inlined all the same. The function that took it in has to be looked at.
func TestClosureThroughALargeFunction(t *testing.T) {
	t.Parallel()
	ver := func(limit, check string) files {
		return lib("var Kept func(int) bool\n\nfunc keep() { Kept = func(x int) bool { return x < " + limit + " } }\n\n" +
			"func Print(n int) {\n\tkeep()\n\tprintln(" + strings.Repeat("n, ", 57) + "n)\n}\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + check + " }\n")
	}
	main := mainWith("\tlib.Print(n)\n\tprintln(lib.Check(n), lib.Kept(n))")
	expect(t, "half", one(ver("100", "100"), ver("10", "10"), ver("100", "10"), main), CannotTell, CannotTell)
}

// The fixed package has the text of a setting in the tag of a struct. That is no text that the code looks for.
// 9 is the last digit that the rule tries.
func TestSettingInATypeName(t *testing.T) {
	t.Parallel()
	src := func(limit string) files {
		return lib("import \"syscall\"\n\nvar Table any = struct {\n\tF int \"httpold=9\"\n}{3}\n\n" +
			"//go:noinline\nfunc Setting() bool {\n\tv, _ := syscall.Getenv(\"GODEBUG\")\n\treturn v == \"httpold=\"+v[1:] || v == name\n}\n\nvar name = \"httpold\"\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n")
	}
	main := "package main\n\nimport (\n\t\"syscall\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tsyscall.Setenv(\"GODEBUG\", \"httpold=9\")\n\tprintln(lib.Check(syscall.Getpid()), lib.Setting())\n}\n"
	expect(t, "sets it", one(src("100"), src("10"), src("10"), main), CannotTell, CannotTell)
}
