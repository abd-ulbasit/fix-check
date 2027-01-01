package verdict

import (
	"strings"
	"testing"
)

// The fix of the simplest case: one function gets a second bound.
var (
	oldCheck = lib("//go:noinline\nfunc Check(n int) bool { return n > 0 }\n")
	newCheck = lib("//go:noinline\nfunc Check(n int) bool { return n > 0 && n < 100 }\n")
	useCheck = mainWith("println(lib.Check(n))")
)

const noLib = "package main\n\nfunc main() { println(1) }\n"

// Case 1.
func TestPlain(t *testing.T) {
	t.Parallel()
	expect(t, "fixed", one(oldCheck, newCheck, newCheck, useCheck), Fixed, Fixed)
	expect(t, "old", one(oldCheck, newCheck, oldCheck, useCheck), Vulnerable, Vulnerable)
}

// Case 2.
func TestNotThere(t *testing.T) {
	t.Parallel()
	check := func(more, v string) files {
		return lib(more + "func Check(n int) bool {\n" + strings.Repeat(large, 8) + "\treturn n < " + v + "\n}\n")
	}
	expect(t, "large function", one(check("", "100"), check("", "10"), check("", "100"), noLib), NotInProgram, NotInProgram)
	// The package has something to do when a program starts, so it would show.
	starts := func(v string) files {
		return lib("func init() { println(1) }\n\nfunc Check(n int) bool { return n < " + v + " }\n")
	}
	expect(t, "start-up function", one(starts("100"), starts("10"), starts("100"), noLib), NotInProgram, NotInProgram)
	expect(t, "start-up function of the fix", one(oldCheck, starts("10"), oldCheck, noLib), CannotTell, CannotTell)
	// A function this small could be inlined without a trace, so its absence proves nothing.
	expect(t, "tiny", one(oldCheck, newCheck, oldCheck, noLib), CannotTell, CannotTell)
	other := "//go:noinline\nfunc Other(n int) int { return n * 3 }\n"
	before := lib(other + "func Check(n int) bool { return n > 0 }\n")
	after := lib(other + "func Check(n int) bool { return n > 0 && n < 100 }\n")
	expect(t, "function", one(before, after, before, mainWith("println(lib.Other(n))")), CannotTell, CannotTell)
}

// Case 3: only the table changes, the function that reads it does not.
func TestTable(t *testing.T) {
	t.Parallel()
	slice := func(more string) files {
		return lib(`type rule struct {
	name string
	max  int
}

var rules = []rule{{"a", 1}` + more + `}

//go:noinline
func Allowed(n int) bool {
	for _, r := range rules {
		if len(r.name) == n && r.max > n {
			return true
		}
	}
	return false
}
`)
	}
	table := func(more string) files {
		return lib("var deny = map[string]bool{\"a\": true" + more + "}\n\n" +
			"//go:noinline\nfunc Allowed(n int) bool { return !deny[string(rune(n))] }\n")
	}
	main := mainWith("println(lib.Allowed(n))")
	for name, v := range map[string][2]files{
		"slice": {slice(""), slice(`, {"bb", 5}`)},
		"map":   {table(""), table(`, "b": true`)},
	} {
		expect(t, name+" fixed", one(v[0], v[1], v[1], main), Fixed, Fixed)
		expect(t, name+" old", one(v[0], v[1], v[0], main), Vulnerable, Vulnerable)
	}
}

// Case 4.
func TestHalfFix(t *testing.T) {
	t.Parallel()
	two := func(a, b string) files {
		return lib("//go:noinline\nfunc A(n int) bool { return n < " + a + " }\n\n" +
			"//go:noinline\nfunc B(n int) bool { return n > " + b + " }\n")
	}
	main := mainWith("println(lib.A(n), lib.B(n))")
	expect(t, "half", one(two("10", "1"), two("5", "2"), two("5", "1"), main), CannotTell, CannotTell)
}

// Case 5: constants leave a trace only where they are used.
func TestConstant(t *testing.T) {
	t.Parallel()
	inside := func(v string) files {
		return lib("const limit = " + v + "\n\n//go:noinline\nfunc Check(n int) bool { return n < limit }\n")
	}
	expect(t, "folded fixed", one(inside("100"), inside("10"), inside("10"), useCheck), Fixed, Fixed)
	expect(t, "folded old", one(inside("100"), inside("10"), inside("100"), useCheck), Vulnerable, Vulnerable)

	outside := func(v string) files {
		f := lib("const Limit = " + v + "\n\n//go:noinline\nfunc Other(n int) int { return n * 3 }\n")
		f["user/user.go"] = "package user\n\nimport \"m/lib\"\n\n//go:noinline\nfunc Check(n int) bool { return n < lib.Limit }\n"
		return f
	}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/user\"\n\t\"m/lib\"\n)\n\n" +
		"func main() { println(user.Check(len(os.Args)), lib.Other(len(os.Args))) }\n"
	for _, built := range []string{"100", "10"} {
		// A definite answer would be right, but the changed package shows nothing.
		expect(t, "other package "+built, one(outside("100"), outside("10"), outside(built), main), CannotTell, CannotTell)
	}
	only := "package main\n\nimport (\n\t\"os\"\n\t\"m/user\"\n)\n\nfunc main() { println(user.Check(len(os.Args))) }\n"
	// The old limit is in the program, so "not in this program" is wrong.
	expect(t, "no function of lib", one(outside("100"), outside("10"), outside("100"), only), CannotTell, CannotTell)
}

// Case 6.
func TestInlined(t *testing.T) {
	t.Parallel()
	own := func(v string) files {
		return lib("func small(n int) bool { return n < " + v + " }\n\n" +
			"//go:noinline\nfunc Serve(n int) bool { return small(n) }\n")
	}
	main := mainWith("println(lib.Serve(n))")
	expect(t, "into own fixed", one(own("100"), own("10"), own("10"), main), Fixed, Fixed)
	expect(t, "into own old", one(own("100"), own("10"), own("100"), main), Vulnerable, Vulnerable)

	tiny := func(v string) files { return lib("func Small(n int) bool { return n < " + v + " }\n") }
	for _, built := range []string{"100", "10"} {
		// A definite answer would be right. main is not compared, so it stays open.
		expect(t, "into main "+built, one(tiny("100"), tiny("10"), tiny(built), mainWith("println(lib.Small(n))")),
			CannotTell, CannotTell)
	}
}

// Case 7: a generic function has no code in its own package.
func TestGeneric(t *testing.T) {
	t.Parallel()
	gen := func(v string) files {
		return lib("//go:noinline\nfunc Under[T ~int](n T) bool { return n < " + v + " }\n")
	}
	main := mainWith("println(lib.Under(n))")
	for _, built := range []string{"100", "10"} {
		// A definite answer would be right.
		expect(t, "only generic "+built, one(gen("100"), gen("10"), gen(built), main), CannotTell, CannotTell)
	}

	// The fix is in a plain function and in a generic one. The program has only the plain half.
	// "instantiated in main"
	both := func(plain, generic, more string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return n < " + plain + " }\n\n" +
			"//go:noinline\nfunc Under[T ~int](n T) bool { return n < " + generic + " }\n" + more)
	}
	use := mainWith("println(lib.Check(n), lib.Under(n))")
	expect(t, "half, instantiated in main", one(both("100", "100", ""), both("10", "10", ""), both("10", "100", ""), use),
		CannotTell, CannotTell)
	// The same, but lib instantiates the generic too, so the reference holds its code.
	inLib := "\nfunc Ref(n int) bool { return Under(n) }\n"
	expect(t, "half, instantiated in lib", one(both("100", "100", inLib), both("10", "10", inLib), both("10", "100", inLib), use),
		CannotTell, CannotTell)
}

// Case 8: the fix is to use the other variable.
func TestSwappedVariables(t *testing.T) {
	t.Parallel()
	start := func(v string) files {
		return lib("var lax, strict = 100, 10\n\nfunc Set(a, b int) { lax, strict = a, b }\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n")
	}
	main := mainWith("lib.Set(n, n+1)\n\tprintln(lib.Check(n))")
	// Set is inlined into main. In a stripped program nothing is left that says which variable is which. The start value
	// differs from the other version, but that only shows that it is not the old variable.
	expect(t, "other start value fixed", one(start("lax"), start("strict"), start("strict"), main), Fixed, CannotTell)
	expect(t, "other start value old", one(start("lax"), start("strict"), start("lax"), main), Vulnerable, CannotTell)

	zero := func(v string) files {
		return lib("var lax, strict int\n\n//go:noinline\nfunc Set(a, b int) { lax, strict = a, b }\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n")
	}
	// Without symbols a variable has no name. But Set says which one is which.
	expect(t, "equal fixed", one(zero("lax"), zero("strict"), zero("strict"), main), Fixed, Fixed)
	expect(t, "equal old", one(zero("lax"), zero("strict"), zero("lax"), main), Vulnerable, Vulnerable)
	// Set is inlined into main, and no function of lib is left that could say it.
	hidden := func(v string) files {
		return lib("var lax, strict int\n\nfunc Set(a, b int) { lax, strict = a, b }\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n")
	}
	expect(t, "nobody says, fixed", one(hidden("lax"), hidden("strict"), hidden("strict"), main), Fixed, CannotTell)
	expect(t, "nobody says, old", one(hidden("lax"), hidden("strict"), hidden("lax"), main), Vulnerable, CannotTell)
}

// Case 9: the program switches the fix off with a GODEBUG setting that the package names.
func TestSetting(t *testing.T) {
	t.Parallel()
	name := "\n//go:noinline\nfunc Setting() string { return \"http2client\" }\n"
	before, after := lib(oldCheck["lib/lib.go"][len("package lib\n"):]+name), lib(newCheck["lib/lib.go"][len("package lib\n"):]+name)
	main := mainWith("println(lib.Check(n), lib.Setting())")
	expect(t, "not set", one(before, after, after, main), Fixed, Fixed)
	expect(t, "set", one(before, after, after, "//go:debug http2client=0\n"+main), CannotTell, CannotTell)
	setenv := mainWith("os.Setenv(\"GODEBUG\", \"http2client=0\")\n\tprintln(lib.Check(n), lib.Setting())")
	expect(t, "set by the program itself", one(before, after, after, setenv), CannotTell, CannotTell)
	other := mainWith("os.Setenv(\"HOME\", \"client=0\")\n\tprintln(lib.Check(n), lib.Setting())")
	expect(t, "sets something else", one(before, after, after, other), Fixed, Fixed)
}

// Case 10.
func TestOtherCopies(t *testing.T) {
	t.Parallel()
	with := func(f files) files {
		return files{"lib/lib.go": f["lib/lib.go"],
			"oldlib/oldlib.go": "package oldlib\n\n//go:noinline\nfunc Check(n int) bool { return n > 0 }\n"}
	}
	both := "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\t\"m/oldlib\"\n)\n\n" +
		"func main() { println(lib.Check(len(os.Args)), oldlib.Check(len(os.Args))) }\n"
	for name, c := range map[string]struct {
		main string
		want Answer
	}{"copy used": {both, CannotTell}, "copy unused": {useCheck, Fixed}} {
		b := one(oldCheck, newCheck, with(newCheck), c.main)
		b.copies = []string{"m/oldlib"}
		expect(t, name, b, c.want, c.want)
	}
	old := one(oldCheck, newCheck, with(oldCheck), both) // one old copy is enough
	old.copies = []string{"m/oldlib"}
	expect(t, "old, and a copy", old, Vulnerable, Vulnerable)
	copyOnly := "package main\n\nimport (\n\t\"os\"\n\t\"m/oldlib\"\n)\n\nfunc main() { println(oldlib.Check(len(os.Args))) }\n"
	b := one(oldCheck, newCheck, with(newCheck), copyOnly)
	b.copies = []string{"m/oldlib"}
	expect(t, "only the copy", b, CannotTell, CannotTell)
}

// Case 11.
func TestOtherSystem(t *testing.T) {
	t.Parallel()
	b := one(oldCheck, newCheck, oldCheck, useCheck)
	b.systems = []string{"windows"}
	expect(t, "windows", b, NotInProgram, NotInProgram)
	b.systems = []string{"windows", "linux"}
	expect(t, "windows and linux", b, Vulnerable, Vulnerable)
}

// Case 12: another patch on top, first unknown and then known as a context.
func TestLaterPatch(t *testing.T) {
	t.Parallel()
	ver := func(bound string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return " + bound + " }\n")
	}
	v0, v1 := ver("n > 0"), ver("n > 0 && n < 100")
	p0, p1 := ver("n > 0 && n != 7"), ver("n > 0 && n < 100 && n != 7")
	expect(t, "unknown patch", one(v0, v1, p1, useCheck), CannotTell, CannotTell)
	two := build{contexts: []ctxSrc{{v0, v1}, {p0, p1}}, built: p1, main: useCheck}
	expect(t, "known patch", two, Fixed, Fixed)
	two.built = p0
	expect(t, "known patch without fix", two, Vulnerable, Vulnerable)
}

// Case 13: a later change puts the old code back, written in other words.
func TestReverted(t *testing.T) {
	t.Parallel()
	back := lib("// reverted\n//go:noinline\nfunc Check(value int) bool {\n\tresult := value > 0\n\treturn result\n}\n")
	expect(t, "reverted", one(oldCheck, newCheck, back, useCheck), Vulnerable, Vulnerable)
}

// Case 14: closures and method values.
func TestClosure(t *testing.T) {
	t.Parallel()
	closure := func(pragma, v string) files {
		return lib(pragma + "func F() func(int) bool {\n\treturn func(n int) bool { return n < " + v + " }\n}\n")
	}
	main := mainWith("f := lib.F()\n\tprintln(f(n))")
	for _, built := range []struct {
		v    string
		want Answer
	}{{"10", Fixed}, {"100", Vulnerable}} {
		p := "//go:noinline\n"
		expect(t, "closure "+built.v, one(closure(p, "100"), closure(p, "10"), closure(p, built.v), main), built.want, built.want)
		// F and its closure are inlined into main and no name of lib is left. "cannot tell" is the least that is right.
		expect(t, "closure of inlined "+built.v, one(closure("", "100"), closure("", "10"), closure("", built.v), main),
			CannotTell, CannotTell)
	}

	// The fix is in a plain function and in the closure. The program has only the plain half.
	both := func(plain, inner string) files {
		f := closure("", inner)
		f["lib/lib.go"] += "\n//go:noinline\nfunc Check(n int) bool { return n < " + plain + " }\n"
		return f
	}
	use := mainWith("f := lib.F()\n\tprintln(f(n), lib.Check(n))")
	expect(t, "half, closure of inlined", one(both("100", "100"), both("10", "10"), both("10", "100"), use), CannotTell, CannotTell)

	method := func(v string) files {
		return lib("type T struct{ N int }\n\n//go:noinline\nfunc (t *T) Ok(n int) bool { return n+t.N < " + v + " }\n")
	}
	value := mainWith("t := &lib.T{N: n}\n\tf := t.Ok\n\tprintln(f(n))")
	expect(t, "method value fixed", one(method("100"), method("10"), method("10"), value), Fixed, Fixed)
	expect(t, "method value old", one(method("100"), method("10"), method("100"), value), Vulnerable, Vulnerable)
}

// Case 15.
func TestNoContext(t *testing.T) {
	t.Parallel()
	b := build{built: newCheck, main: useCheck}
	expect(t, "none", b, CannotTell, CannotTell)
}
