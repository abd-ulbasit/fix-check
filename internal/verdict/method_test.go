package verdict

import "testing"

// The fix brings a new method that the program does not have by name. Whether the type has it could count: code can ask
// for it with an interface. For a method with a small first letter only its own package can do that.
func TestNewMethodThatNobodyCalls(t *testing.T) {
	t.Parallel()
	ver := func(cond, more string) files {
		return lib("type T struct{ n int }\n\n//go:noinline\nfunc (t T) Check(n int) bool { return n < " + cond + " }\n\n" + more)
	}
	main := "package main\n\nimport (\n\t\"os\"\n\t\"m/lib\"\n)\n\nvar t lib.T\n\nfunc main() { println(t.Check(len(os.Args))) }\n"
	small, large := "//go:noinline\nfunc (t T) limit() int { return t.n }\n", "//go:noinline\nfunc (t T) Limit() int { return t.n }\n"
	for name, c := range map[string]struct {
		more    string // what the fix brings
		both    string // what both versions have
		certain bool
	}{
		"only the package could ask":  {small, "", true},
		"the package asks":            {small, "func Ask(x any) bool {\n\t_, ok := x.(interface{ limit() int })\n\treturn ok\n}\n", false},
		"another method is asked for": {small, "type other interface{ limits() int }\n", true},
		"everybody can ask":           {large, "", false},
		"of a pointer, everybody":     {"//go:noinline\nfunc (t *T) Limit() int { return t.n }\n", "", false}, // no wrapper leads to it
	} {
		before, after := ver("100", c.both), ver("10", c.both+"\n"+c.more)
		fixed, open := Fixed, Vulnerable
		if !c.certain {
			fixed, open = CannotTell, CannotTell
		}
		expect(t, name+", fixed", one(before, after, after, main), fixed, fixed)
		expect(t, name+", old", one(before, after, before, main), open, open)
	}
}

// The compiler makes a function for each method of an interface. The fix brings a new interface, or an interface gets a
// method. No value has an interface as its own type, so this is no question.
func TestMethodOfAnInterface(t *testing.T) {
	t.Parallel()
	ver := func(limit, writer string) files {
		return lib("type writer interface{ " + writer + " }\n\ntype T struct{}\n\nfunc (T) Write(n int) int { return n }\n\nfunc (T) Close() {}\n\nvar W writer = T{}\n\n" +
			"//go:noinline\nfunc Check(n int) bool { return n < " + limit + " }\n")
	}
	old, fixed := ver("100", "Write(int) int"), ver("10", "Write(int) int; Close()")
	expect(t, "fixed", one(old, fixed, fixed, useCheck), Fixed, Fixed)
	expect(t, "old", one(old, fixed, old, useCheck), Vulnerable, Vulnerable)
	j := &job{fix: Fix{Packages: []string{"a/lib"}}}
	w := &world{}
	w.SourceRead, w.Interfaces.Types, w.Interfaces.Asked = true, map[string]bool{"a/lib.writer": true}, map[string]bool{"a/lib.ask": true}
	for name, want := range map[string]bool{"a/lib.writer.Write": false, "a/lib.T.Write": true, "a/lib.(*T).ask": true, "a/lib.(*T).other": false,
		"a/other.T.other": true} {
		if got := w.canAsk(name, j.fix.Packages); got != want {
			t.Errorf("canAsk(%q) = %v", name, got)
		}
	}
	w.SourceRead = false
	if !w.canAsk("a/lib.writer.Write", j.fix.Packages) {
		t.Error("nobody read the source, so nobody knows that this is an interface")
	}
}
