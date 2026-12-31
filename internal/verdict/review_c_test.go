package verdict

import "testing"

func attackFlags(t *testing.T, name string, b build, truth Answer, flags ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		r := judge(t, b, variant{name, nil, flags})
		word := "ok"
		if r.Answer != truth && r.Answer != CannotTell {
			word = "WRONG"
			t.Errorf("WRONG")
		}
		t.Logf("%s flags: tool=%v truth=%v: %s", word, r.Answer, truth, r.Reason)
	})
}

// C1: flags that only the program has.
func TestC1Flags(t *testing.T) {
	t.Parallel()
	ver := func(v, mode string) files {
		return lib("var Mode = \"" + mode + "\"\n\nfunc small(n int) bool { return n < " + v + " }\n\n//go:noinline\nfunc Serve(n int) bool { return small(n) || Mode == \"lax\" }\n")
	}
	main := mainWith("println(lib.Serve(n))")
	for _, c := range []struct {
		v, mode string
		truth   Answer
	}{{"10", "strict", Fixed}, {"100", "lax", Vulnerable}} {
		b := one(ver("100", "lax"), ver("10", "strict"), ver(c.v, c.mode), main)
		attackFlags(t, "no-inline "+c.v, b, c.truth, "-gcflags=all=-l")
		attackFlags(t, "no-opt "+c.v, b, c.truth, "-gcflags=all=-N -l")
		attackFlags(t, "pie "+c.v, b, c.truth, "-buildmode=pie")
	}
	fixedLax := one(ver("100", "lax"), ver("10", "strict"), ver("10", "strict"), main)
	attackFlags(t, "X puts the old value back", fixedLax, Vulnerable, "-ldflags=-X m/lib.Mode=lax")
	attackFlags(t, "X quoted", fixedLax, Vulnerable, "-ldflags=-X 'm/lib.Mode=lax'")
	attackFlags(t, "X and trimpath", fixedLax, Vulnerable, "-trimpath", "-ldflags=-s -w -X m/lib.Mode=lax")
}

// C3: a path with special characters.
func TestC3Path(t *testing.T) {
	t.Parallel()
	ver := func(v string) files {
		return files{"a.b/li-b.v3.x~1/lib.go": "package lib\n\n//go:noinline\nfunc Check(n int) bool {\n" + large + "\treturn n < " + v + "\n}\n"}
	}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/a.b/li-b.v3.x~1\"\n)\n\nfunc main() { println(lib.Check(len(os.Args))) }\n"
	b := one(ver("100"), ver("10"), ver("100"), main)
	b.pkgs = []string{"m/a.b/li-b.v3.x~1"}
	attack(t, "old", b, Vulnerable)
}

// C4: the new code is there, but it asks for the wrong type, or the wrong instance of a generic function.
func TestC4WrongType(t *testing.T) {
	t.Parallel()
	ver := func(more string) files {
		return lib("import \"os\"\n\nvar _ = os.Args\n\n//go:noinline\nfunc Check(e error) bool {\n" + more + "\treturn e != nil\n}\n")
	}
	add := func(typ string) string { return "\tif _, ok := e.(" + typ + "); ok {\n\t\treturn false\n\t}\n" }
	main := mainWith("_, e := os.Open(os.Args[n-1])\n\tprintln(lib.Check(e))")
	attack(t, "wrong type", one(ver(""), ver(add("*os.PathError")), ver(add("*os.SyscallError")), main), Vulnerable)

	gen := func(cond string) files {
		return lib("type lax struct{}\n\ntype strict struct{}\n\nfunc (lax) Max() int { return 1000 }\n\nfunc (strict) Max() int { return 10 }\n\n" +
			"//go:noinline\nfunc limit[T interface{ Max() int }]() int {\n\tvar t T\n\treturn t.Max()\n}\n\n//go:noinline\nfunc Check(n int) bool { return n > 0" + cond + " }\n\n//go:noinline\nfunc Show() int { return limit[lax]() + limit[strict]() }\n")
	}
	attack(t, "wrong instance", one(gen(""), gen(" && n < limit[strict]()"), gen(" && n < limit[lax]()"), mainWith("println(lib.Check(n), lib.Show())")), Vulnerable)
}

// C6: the fix only removes a function that is reached through an interface.
func TestC6OnlyRemoves(t *testing.T) {
	t.Parallel()
	base := "import \"fmt\"\n\ntype User struct{ Name, Password string }\n\n//go:noinline\nfunc Show(u User) string { return fmt.Sprint(u) }\n"
	old := lib(base + "\nfunc (u User) String() string {\n\tr := \"\"\n\tfor i := 0; i < 3; i++ {\n\t\tr += fmt.Sprint(i, u.Name, u.Password)\n\t}\n\treturn r\n}\n")
	attack(t, "fixed", one(old, lib(base), lib(base), mainWith("println(n, lib.Show(lib.User{Name: \"a\"}))")), Fixed)
}

// C7: contexts where nothing changes, and a fix hidden by a neutral context.
func TestC7Contexts(t *testing.T) {
	t.Parallel()
	b := build{contexts: []ctxSrc{{newCheck, newCheck}}, built: oldCheck, main: useCheck}
	attack(t, "before equals after", b, Vulnerable)
	ver := func(limit, text string) files {
		return lib("//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n//go:noinline\nfunc Log(n int) { println(\"" + text + "\", n) }\n")
	}
	// K is another commit that already has the part of the fix that matters. The vendor left the harmless text out.
	k := build{contexts: []ctxSrc{{ver("1000", "bad"), ver("10", "too large")}, {ver("10", "bad"), ver("10", "too large")}},
		built: ver("10", "bad"), main: mainWith("println(lib.Check(n))\n\tlib.Log(n)")}
	attack(t, "neutral hides the fix", k, Fixed)
	// Two packages, one not in the program: its functions are absent and do not count.
	two := func(a, b string) files {
		return files{"lib/lib.go": "package lib\n\n//go:noinline\nfunc Check(n int) bool { return n < " + a + " }\n",
			"lib2/lib2.go": "package lib2\n\n//go:noinline\nfunc check(n int) bool { return n < " + b + " }\n\n//go:noinline\nfunc Two(n int) bool { return check(n) && check(n+1) }\n"}
	}
	tw := one(two("100", "100"), two("10", "10"), two("10", "100"), useCheck)
	tw.pkgs = []string{"m/lib", "m/lib2"}
	attack(t, "second package not linked", tw, Fixed)
}

// C8: plain cases that end as "cannot tell".
func TestC8Plain(t *testing.T) {
	t.Parallel()
	ver := func(more string) files {
		return lib("var Deny = []string{\"a\"" + more + "}\n\n//go:noinline\nfunc Denied(s string) bool {\n\tfor _, d := range Deny {\n\t\tif d == s {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn false\n}\n")
	}
	main := mainWith("println(n, lib.Denied(os.Args[0]))")
	attack(t, "exported table, fixed", one(ver(""), ver(`, "b"`), ver(`, "b"`), main), Fixed)
	attack(t, "exported table, old", one(ver(""), ver(`, "b"`), ver(""), main), Vulnerable)
}
