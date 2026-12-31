package verdict

import "testing"

// The fix changes two functions. In one of them it changes nothing but the variable that is used, and a stripped program
// does not say which one that is. A program with half of the fix must not be called fixed, nor vulnerable.
func TestHalfOfAFixThatFitsBoth(t *testing.T) {
	t.Parallel()
	ver := func(limit, variable string) files {
		return lib("var first, second int\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n" +
			"//go:noinline\nfunc Keep(n int) { " + variable + " = n }\n\n//go:noinline\nfunc Show() int { return first*3 + second }\n")
	}
	alone := func(limit, variable string) files { // each variable has one user
		return lib("var first, second int\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n" +
			"//go:noinline\nfunc Keep(n int) { " + variable + " = n }\n\n//go:noinline\nfunc Show() int { return 3 }\n")
	}
	two := func(limit, variable string) files { // two functions agree on the wrong variable
		return lib("var first, second int\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n\n" +
			"//go:noinline\nfunc Keep(n int) { " + variable + " = n }\n\n//go:noinline\nfunc Show() int { return " + variable + " }\n")
	}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n)\n\nfunc main() {\n\tn := len(os.Args)\n\tprintln(lib.Check(n))\n\tlib.Keep(n)\n\tprintln(lib.Show())\n}\n"
	for name, v := range map[string]func(limit, variable string) files{"a third function knows": ver, "one user": alone, "two users": two} {
		before, after := v("100", "first"), v("10", "second")
		for half, built := range map[string]files{"only the number": v("10", "first"), "only the variable": v("100", "second")} {
			expect(t, name+", "+half, one(before, after, built, main), CannotTell, CannotTell)
		}
	}
}
