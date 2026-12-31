package verdict

import "testing"

// The changed function is there only as a part of functions of another package. If that package is in the contexts, it
// speaks for the fix.
func TestHostInAnotherPackage(t *testing.T) {
	t.Parallel()
	user := func(more string) string {
		return "package user\n\nimport \"m/lib\"\n\n//go:noinline\nfunc Ask(n int) bool { return lib.Check(n*3)" + more + " }\n"
	}
	ver := func(limit, more string) files {
		f := lib("func Check(n int) bool { return n < " + limit + " }\n")
		f["user/user.go"] = user(more)
		return f
	}
	before, after := ver("100", ""), ver("10", "")
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/user\"\n)\n\nfunc main() { println(user.Ask(len(os.Args))) }\n"
	with := func(built files) build {
		b := one(before, after, built, main)
		b.hosts = []string{"m/user"}
		return b
	}
	expect(t, "fixed", with(after), Fixed, Fixed)
	expect(t, "old", with(before), Vulnerable, Vulnerable)
	expect(t, "without the other package", one(before, after, after, main), CannotTell, CannotTell)
	expect(t, "the other package has a change of its own", with(ver("10", " || n == 77")), CannotTell, CannotTell)
	expect(t, "third version", with(ver("50", "")), CannotTell, CannotTell)

	both := with(before)
	both.main = "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n\t\"m/user\"\n)\n\n" +
		"func main() { println(user.Ask(len(os.Args)), lib.Check(len(os.Args))) }\n"
	expect(t, "also inlined into main", both, CannotTell, CannotTell)
}
