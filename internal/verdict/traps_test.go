package verdict

import "testing"

// Own case 1: a dot in the last part of an import path (gopkg.in/yaml.v3) is written as %2e in names of functions.
func TestDotInPath(t *testing.T) {
	t.Parallel()
	ver := func(v string) files {
		return files{"lib.v3/lib.go": "package lib\n\n//go:noinline\nfunc Check(n int) bool { return n < " + v + " }\n"}
	}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/lib.v3\"\n)\n\nfunc main() { println(lib.Check(len(os.Args))) }\n"
	for _, c := range []struct {
		name, v string
		want    Answer
	}{{"fixed", "10", Fixed}, {"old", "100", Vulnerable}} {
		b := one(ver("100"), ver("10"), ver(c.v), main)
		b.pkgs = []string{"m/lib.v3"}
		expect(t, c.name, b, c.want, c.want)
	}
}

// Own case 2: the fix adds to an exported table that only main reads. No function of the package exists, but its
// flawed data is in the program.
func TestDataOnlyPackage(t *testing.T) {
	t.Parallel()
	ver := func(more string) files { return lib("var Deny = []string{\"a\"" + more + "}\n") }
	main := mainWith("println(lib.Deny[n-1])")
	expect(t, "old", one(ver(""), ver(`, "b"`), ver(""), main), CannotTell, CannotTell)
}

// Own case 3: a function that only returns a constant is inlined into main and may leave no trace at all.
func TestNoTrace(t *testing.T) {
	t.Parallel()
	ver := func(v string) files { return lib("func Limit() int { return " + v + " }\n") }
	main := mainWith("println(n < lib.Limit())")
	expect(t, "old", one(ver("1000"), ver("10"), ver("1000"), main), CannotTell, CannotTell)
}
