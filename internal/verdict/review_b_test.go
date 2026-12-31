package verdict

import "testing"

// B1: a function of the changed package whose name in the program belongs to another package (go:linkname push).
func TestB1Linkname(t *testing.T) {
	t.Parallel()
	ver := func(limit, n string) files {
		return files{
			"lib/lib.go": "package lib\n\nimport _ \"unsafe\"\n\n" + uses +
				"\n//go:linkname allowed m/api.Allowed\n//go:noinline\nfunc allowed(n int) bool { return n < " + limit + " }\n" + farGone + n + "\n}\n",
			"api/api.go":  "package api\n\nimport _ \"m/lib\"\n\nfunc Allowed(n int) bool\n",
			"api/empty.s": "",
		}
	}
	main := func(more string) string {
		return "package main\n\nimport (\n\t\"os\"\n\t\"m/api\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n\tprintln(api.Allowed(n), lib.Other(n)" + more + ")\n}\n"
	}
	attack(t, "old", one(ver("1000", "100"), ver("10", "10"), ver("1000", "100"), main("")), Vulnerable)
	attack(t, "half", one(ver("1000", "100"), ver("10", "10"), ver("1000", "10"), main(", lib.Unused(n)")), Vulnerable)
}

// B2: the upstream fix needs an earlier upstream commit K, which added a helper. The vendor takes the fix and writes a
// helper of his own, which is wrong. The fixed function is the same, the helper is never looked at.
func TestB2Prerequisite(t *testing.T) {
	t.Parallel()
	ver := func(check, helper string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return " + check + " }\n\n//go:noinline\nfunc Use(n int) bool { return inRange(n) }\n\n" +
			"//go:noinline\nfunc inRange(n int) bool { return " + helper + " }\n")
	}
	k, fixed := ver("n > 0", "n > 0 && n < 100"), ver("n > 0 && inRange(n)", "n > 0 && n < 100")
	vendor := ver("n > 0 && inRange(n)", "n > 0")
	b := one(k, fixed, vendor, useCheck)
	attack(t, "own helper", b, Vulnerable)
	// with the plain source as a further context, where the fix does not compile and is dropped, nothing changes
}

// B3: the changed function is the fixed one, but an unchanged function of the package was changed so that it is bypassed.
func TestB3Bypass(t *testing.T) {
	t.Parallel()
	ver := func(limit, call string) files {
		return lib("//go:noinline\nfunc check(n int) bool { return n < " + limit + " }\n\n//go:noinline\nfunc Serve(n int) bool { return " + call + " }\n")
	}
	attack(t, "bypassed", one(ver("100", "check(n)"), ver("10", "check(n)"), ver("10", "check(n) || n > 50"), mainWith("println(lib.Serve(n))")), Vulnerable)
}

// B4: stripped, two variables that start equal. The new code is there but asks the wrong variable.
func TestB4WrongVariable(t *testing.T) {
	t.Parallel()
	ver := func(cond string) files {
		return lib("var lax, strict int\n\n//go:noinline\nfunc Set(a, b int) { lax, strict = a, b }\n\n//go:noinline\nfunc Check(n int) bool { return " + cond + " }\n")
	}
	main := mainWith("lib.Set(1000, 10)\n\tprintln(lib.Check(n))")
	attack(t, "wrong variable", one(ver("n > 0"), ver("n > 0 && n < strict"), ver("n > 0 && n < lax"), main), Vulnerable)
	errs := func(cond string) files {
		return lib("import \"errors\"\n\nvar errStop, errIgnored = errors.New(\"stop\"), errors.New(\"ignored\")\n\nfunc Stop(e error) bool { return e == errStop }\n\n" +
			"//go:noinline\nfunc Check(n int) error {\n\t" + cond + "\n\tif n == 0 {\n\t\treturn errStop\n\t}\n\treturn nil\n}\n")
	}
	attack(t, "wrong error", one(errs(""), errs("if n > 1000 {\n\t\treturn errStop\n\t}"), errs("if n > 1000 {\n\t\treturn errIgnored\n\t}"),
		mainWith("println(lib.Stop(lib.Check(n)))")), Vulnerable)
}

// B5: the part that matters is fixed but cannot be judged, a harmless part was left out. The truth is not "vulnerable".
func TestB5VulnerableWithDoubt(t *testing.T) {
	t.Parallel()
	ver := func(limit, text string) files {
		return lib("func Small(n int) bool { return n < " + limit + " }\n\n//go:noinline\nfunc Log(n int) { println(\"" + text + "\", n) }\n")
	}
	attack(t, "harmless part left out", one(ver("1000", "bad"), ver("10", "too large"), ver("10", "bad"), mainWith("println(lib.Small(n))\n\tlib.Log(n)")), Fixed)
}

// B6: contexts that contradict each other. K moves the check from Outer to Inner. The program has the emptied Outer of K,
// but not K's new Inner: no check anywhere.
func TestB6MixedContexts(t *testing.T) {
	t.Parallel()
	ver := func(outer, inner, extra string) files {
		return lib("//go:noinline\nfunc Outer(n int) bool { return " + outer + "Inner(n) }\n\n//go:noinline\nfunc Inner(n int) bool { return " + inner + "n != 7 }\n\n" +
			"//go:noinline\nfunc Extra(n int) bool { return n > " + extra + " }\n")
	}
	plain := ctxSrc{ver("n < 1000 && ", "", "1"), ver("n < 10 && ", "", "2")}
	moved := ctxSrc{ver("", "n < 1000 && ", "1"), ver("", "n < 10 && ", "2")}
	b := build{contexts: []ctxSrc{plain, moved}, built: ver("", "", "2"), main: mainWith("println(lib.Outer(n), lib.Extra(n))")}
	attack(t, "no check at all", b, Vulnerable)
}

// B7: assembly. A plain answer should be possible.
func TestB7Assembly(t *testing.T) {
	t.Parallel()
	ver := func(v string) files {
		return files{"lib/lib.go": "package lib\n\nfunc Limit() int\n\nvar F = Limit\n",
			"lib/lib_amd64.s": "TEXT ·Limit(SB), 4, $0-8\n\tMOVQ $" + v + ", ret+0(FP)\n\tRET\n"}
	}
	attack(t, "fixed", one(ver("1000"), ver("10"), ver("10"), mainWith("println(n < lib.Limit(), lib.F())")), Fixed)
	attack(t, "old", one(ver("1000"), ver("10"), ver("1000"), mainWith("println(n < lib.Limit(), lib.F())")), Vulnerable)
}

// B8: an embedded file is the fix.
func TestB8Embed(t *testing.T) {
	t.Parallel()
	ver := func(text, n string) files {
		return files{"lib/list.txt": text, "lib/lib.go": "package lib\n\nimport \"embed\"\n\n//go:embed list.txt\nvar fs embed.FS\n\n" +
			"//go:noinline\nfunc Deny() string {\n\tb, _ := fs.ReadFile(\"list.txt\")\n\treturn string(b)\n}\n" + farGone + n + "\n}\n"}
	}
	attack(t, "old", one(ver("a", "100"), ver("a\nb", "10"), ver("a", "100"), mainWith("println(n, lib.Deny())")), Vulnerable)
	attack(t, "half", one(ver("a", "100"), ver("a\nb", "10"), ver("a", "10"), mainWith("println(lib.Unused(n), lib.Deny())")), Vulnerable)
}

// B9: a generic function that folds away in main. No reference holds it.
func TestB9GenericFolds(t *testing.T) {
	t.Parallel()
	ver := func(v, n string) files {
		return lib(uses + "func Limit[T ~int]() T { return " + v + " }\n" + farGone + n + "\n}\n")
	}
	attack(t, "old", one(ver("1000", "100"), ver("10", "10"), ver("1000", "100"), mainWith("println(n < lib.Limit[int](), lib.Other(n))")), Vulnerable)
	attack(t, "half", one(ver("1000", "100"), ver("10", "10"), ver("1000", "10"), mainWith("println(n < lib.Limit[int](), lib.Unused(n))")), Vulnerable)
}

// B10: the documented hole (exported constant), but without half a fix: another changed function is just not linked.
func TestB10ConstantAndUnlinked(t *testing.T) {
	t.Parallel()
	ver := func(v, n string) files { return lib(uses + "const Limit = " + v + "\n" + farGone + n + "\n}\n") }
	attack(t, "old", one(ver("1000", "100"), ver("10", "10"), ver("1000", "100"), mainWith("println(n < lib.Limit, lib.Other(n))")), Vulnerable)
}

// B11: the same source under another path, a fork that no database knows.
func TestB11Fork(t *testing.T) {
	t.Parallel()
	src := func(v string) string {
		return "package lib\n\n//go:noinline\nfunc Check(n int) bool {\n" + large + "\treturn n < " + v + "\n}\n"
	}
	built := files{"lib/lib.go": src("10"), "forked/lib/lib.go": src("100")}
	main := func(l string) string {
		return "package main\n\nimport (\n\t\"os\"\n\t\"m/forked/lib\"\n" + l + ")\n\nfunc main() { println(lib.Check(len(os.Args))) }\n"
	}
	attack(t, "only the fork", one(files{"lib/lib.go": src("100")}, files{"lib/lib.go": src("10")}, built, main("")), Vulnerable)
}
