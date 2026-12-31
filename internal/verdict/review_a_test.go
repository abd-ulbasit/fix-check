package verdict

import "testing"

// attack: the truth is known, because the program is built here. "cannot tell" is always allowed. Any other answer that
// is not the truth is a wrong answer.
func attack(t *testing.T, name string, b build, truth Answer) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		for _, v := range variants {
			r := judge(t, b, v)
			word := "ok"
			if r.Answer != truth && r.Answer != CannotTell {
				word = "WRONG"
				t.Errorf("WRONG %s: got %v, truth is %v", v.name, r.Answer, truth)
			}
			t.Logf("%s %s: tool=%v truth=%v: %s", word, v.name, r.Answer, truth, r.Reason)
			for _, e := range r.Evidence {
				t.Logf("    %s: %v: %.200s", e.Func, e.Side, e.Detail)
			}
		}
	})
}

const uses = "//go:noinline\nfunc Other(n int) int { return n * 3 }\n"
const farGone = "\n//go:noinline\nfunc Unused(n int) bool {\n" + large + "\treturn n < "

// A1: the old version is tiny and folds away, the new one is large. leavesNoTrace takes the larger of the two sizes.
func TestA1TinyBeforeLargeAfter(t *testing.T) {
	t.Parallel()
	old := lib("func Limit() int { return 1000 }\n")
	fixed := lib("func Limit() int {\n\ts := 0\n\tfor i := 0; i < 10; i++ {\n\t\tprintln(\"limit\", i)\n\t\ts += i * i\n\t}\n\tprintln(s)\n\treturn 10\n}\n")
	attack(t, "old", one(old, fixed, old, mainWith("println(n < lib.Limit())")), Vulnerable)
	// the stub that says yes to everything, then a real check
	yes := lib(uses + "func Allowed(user string) bool { return true }\n")
	no := lib(uses + "func Allowed(user string) bool {\n\tfor _, r := range user {\n\t\tif r < '0' || r > '9' {\n\t\t\tprintln(\"bad user\", user)\n\t\t\treturn false\n\t\t}\n\t}\n\treturn len(user) > 3\n}\n")
	attack(t, "stub", one(yes, no, yes, mainWith("if lib.Allowed(os.Args[0]) {\n\t\tprintln(\"in\", lib.Other(n))\n\t}")), Vulnerable)
}

// A2: more than 80 bytes, but every call has constant arguments and folds.
func TestA2LargeButFolds(t *testing.T) {
	t.Parallel()
	ver := func(v string) files {
		return lib("func Limit(kind int) int {\n\tswitch kind {\n\tcase 1:\n\t\treturn 11\n\tcase 2:\n\t\treturn " + v +
			"\n\tcase 3:\n\t\treturn 13333\n\tcase 4:\n\t\treturn 1444\n\tcase 50:\n\t\treturn 1555\n\tcase 600:\n\t\treturn 1666\n\tcase 7000:\n\t\treturn 177\n\tcase 80000:\n\t\treturn 188\n\t}\n\treturn 0\n}\n")
	}
	attack(t, "old", one(ver("100000"), ver("10"), ver("100000"), mainWith("println(n < lib.Limit(2))")), Vulnerable)
}

// A3: the fix only adds something. The program without it has none of the changed names.
func TestA3OnlyAdds(t *testing.T) {
	t.Parallel()
	base := "import \"fmt\"\n\nvar strict bool\n\ntype Secret struct{ s string }\n\nfunc New(s string) Secret { return Secret{s} }\n\n" +
		"//go:noinline\nfunc Show(s Secret) string { return fmt.Sprint(s) }\n\n" +
		"//go:noinline\nfunc Check(n int) bool { return n > 0 || !strict }\n"
	old := lib(base)
	withInit := lib(base + "\nfunc init() { strict = true }\n")
	attack(t, "init added, program is old", one(old, withInit, old, mainWith("println(lib.Check(n))")), Vulnerable)
	withString := lib(base + "\nfunc (s Secret) String() string {\n\tr := \"\"\n\tfor i := range s.s {\n\t\tr += fmt.Sprint(\"*\", i)\n\t}\n\treturn r + \"hidden\"\n}\n")
	attack(t, "method added, program is old", one(old, withString, old, mainWith("println(n, lib.Show(lib.New(os.Args[0])))")), Vulnerable)
}

// A4: half of a fix. The function part is there, the added init function (or method) is not.
func TestA4HalfAdded(t *testing.T) {
	t.Parallel()
	ver := func(bound, more string) files {
		return lib("var strict bool\n\n//go:noinline\nfunc Check(n int) bool { return n > 0 && (n < " + bound + " || !strict) }\n" + more)
	}
	ini := "\nfunc init() { strict = true }\n"
	attack(t, "init left out", one(ver("1000", ""), ver("10", ini), ver("10", ""), mainWith("println(lib.Check(n))")), Vulnerable)
}

// A5: a struct tag. The type is in the program, no function of lib uses it. The other changed function is not linked.
func TestA5StructTag(t *testing.T) {
	t.Parallel()
	ver := func(tag, n string) files {
		return lib(uses + "type Config struct {\n\tName string\n\tPassword string `json:\"" + tag + "\"`\n}\n" + farGone + n + "\n}\n")
	}
	main := "package main\n\nimport (\n\t\"encoding/json\"\n\t\"os\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tb, _ := json.Marshal(lib.Config{Name: os.Args[0], Password: \"x\"})\n\tprintln(string(b), lib.Other(3))\n}\n"
	attack(t, "old", one(ver("password", "100"), ver("-", "10"), ver("password", "100"), main), Vulnerable)
	half := func(tag, n string) files {
		return lib("type Config struct {\n\tName string\n\tPassword string `json:\"" + tag + "\"`\n}\n\n//go:noinline\nfunc Check(n int) bool { return n < " + n + " }\n")
	}
	main2 := "package main\n\nimport (\n\t\"encoding/json\"\n\t\"os\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tb, _ := json.Marshal(lib.Config{Name: os.Args[0], Password: \"x\"})\n\tprintln(string(b), lib.Check(3))\n}\n"
	attack(t, "half", one(half("password", "100"), half("-", "10"), half("password", "10"), main2), Vulnerable)
}

// A6: the changed variable is reached through unnamed data, or through an exported variable.
func TestA6DataChains(t *testing.T) {
	t.Parallel()
	ver := func(limit, n string) files {
		return lib("type rule struct{ max int }\n\nvar ruleA = rule{" + limit + "}\n\nvar rules = []*rule{&ruleA}\n\n" +
			"//go:noinline\nfunc Allowed(n int) bool {\n\tfor _, r := range rules {\n\t\tif n > r.max {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}\n" + farGone + n + "\n}\n")
	}
	attack(t, "slice of pointers, old", one(ver("1000", "100"), ver("10", "10"), ver("1000", "100"), mainWith("println(lib.Allowed(n))")), Vulnerable)
	attack(t, "slice of pointers, half", one(ver("1000", "100"), ver("10", "10"), ver("1000", "10"), mainWith("println(lib.Allowed(n), lib.Unused(n))")), Vulnerable)

	exp := func(limit, n string) files {
		return lib(uses + "type Limits struct{ Max int }\n\nvar defaultLimits = Limits{" + limit + "}\n\nvar Default = &defaultLimits\n" + farGone + n + "\n}\n")
	}
	attack(t, "exported pointer, old", one(exp("1000", "100"), exp("10", "10"), exp("1000", "100"), mainWith("println(n < lib.Default.Max, lib.Other(n))")), Vulnerable)
	attack(t, "exported pointer, half", one(exp("1000", "100"), exp("10", "10"), exp("1000", "10"), mainWith("println(n < lib.Default.Max, lib.Unused(n))")), Vulnerable)
}
