package verdict

import "testing"

// The cases that the tests of the package do not have. With the code as it is they pass. Each fails with one of the
// planted mistakes (named in the test).

// D1 (P2, P3b, P17): the program sets a string variable with -X back to the old value.
func TestD1XFlag(t *testing.T) {
	t.Parallel()
	ver := func(v, mode string) files {
		return lib("var mode = \"" + mode + "\"\n\n//go:noinline\nfunc Serve(n int) bool { return n < " + v + " || mode == \"lax\" }\n")
	}
	b := one(ver("100", "lax"), ver("10", "strict"), ver("10", "strict"), mainWith("println(lib.Serve(n))"))
	attackFlags(t, "X", b, Vulnerable, "-ldflags=-X m/lib.mode=lax")
	attackFlags(t, "X quoted", b, Vulnerable, "-ldflags=-X 'm/lib.mode=lax'")
	attackFlags(t, "X trimpath", b, Vulnerable, "-trimpath", "-ldflags=-s -w -X m/lib.mode=lax")
}

// D2 (P4): the setting is written with "#", as in internal/godebug for settings without documentation.
func TestD2HashSetting(t *testing.T) {
	t.Parallel()
	needsGo121(t)
	name := "\n//go:noinline\nfunc Setting() string { return \"#http2client\" }\n"
	before, after := lib(oldCheck["lib/lib.go"][len("package lib\n"):]+name), lib(newCheck["lib/lib.go"][len("package lib\n"):]+name)
	attack(t, "set", one(before, after, after, "//go:debug http2client=0\n"+mainWith("println(lib.Check(n), lib.Setting())")), Vulnerable)
}

// D3 (P5): the second copy is there only as a part of main.
func TestD3InlinedCopy(t *testing.T) {
	t.Parallel()
	built := files{"lib/lib.go": newCheck["lib/lib.go"], "oldlib/oldlib.go": "package oldlib\n\nfunc Check(n int) bool { return n > 0 }\n"}
	b := one(oldCheck, newCheck, built, "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\t\"m/oldlib\"\n)\n\nfunc main() { println(lib.Check(len(os.Args)), oldlib.Check(len(os.Args))) }\n")
	b.copies = []string{"m/oldlib"}
	attack(t, "inlined copy", b, Vulnerable)
}

// D4 (P8): half a fix, the generic half is inlined into main.
func TestD4InlinedGeneric(t *testing.T) {
	t.Parallel()
	ver := func(a, b string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return n < " + a + " }\n\nfunc Under[T ~int](n T) bool { return n < " + b + " }\n")
	}
	attack(t, "half", one(ver("100", "100"), ver("10", "10"), ver("10", "100"), mainWith("println(lib.Check(n), lib.Under(n))")), Vulnerable)
}

// D5 (P9): the function reaches the changed variable through another named variable.
func TestD5TwoSteps(t *testing.T) {
	t.Parallel()
	ver := func(a, b string) files {
		return lib("type rule struct{ max int }\n\nvar strict = rule{" + b + "}\n\nvar current = &strict\n\nfunc Set(n int) { current = &rule{n} }\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + a + " }\n\n//go:noinline\nfunc Allowed(n int) bool { return n < current.max }\n")
	}
	attack(t, "half", one(ver("100", "100"), ver("10", "10"), ver("10", "100"), mainWith("println(lib.Check(n), lib.Allowed(n))\n\tlib.Set(n)")), Vulnerable)
}

// D6 (P15): the setting is read by the second package of the fix.
func TestD6SettingInSecondPackage(t *testing.T) {
	t.Parallel()
	needsGo121(t)
	ver := func(v string) files {
		return files{"lib/lib.go": "package lib\n\n//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n",
			"lib2/lib2.go": "package lib2\n\n//go:noinline\nfunc Setting() string { return \"http2client\" }\n\n//go:noinline\nfunc Two(n int) bool { return n < " + v + " }\n"}
	}
	b := one(ver("100"), ver("10"), ver("10"), "//go:debug http2client=0\npackage main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\t\"m/lib2\"\n)\n\nfunc main() { println(lib.Check(len(os.Args)), lib2.Two(len(os.Args)), lib2.Setting()) }\n")
	b.pkgs = []string{"m/lib", "m/lib2"}
	attack(t, "set", b, Vulnerable)
}

// D7: the fix only removes an init function that switched something dangerous on.
func TestD7RemovedInit(t *testing.T) {
	t.Parallel()
	base := "var debug bool\n\n//go:noinline\nfunc Check(n int) bool { return n > 5 || debug }\n"
	old, fixed := lib(base+"\nfunc init() { debug = true }\n"), lib(base)
	attack(t, "fixed", one(old, fixed, fixed, useCheck), Fixed)
	attack(t, "old", one(old, fixed, old, useCheck), Vulnerable)
}
