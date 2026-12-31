package verdict

import "testing"

// limit is a case where the answer is wrong and the program does not hold what would be needed to do better. If one of
// these changes, docs/DESIGN.md, "What this rule cannot see", has to change too.
func limit(t *testing.T, name string, b build, truth, answer Answer) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		for _, v := range variants {
			if r := judge(t, b, v); r.Answer != answer && !lookAt(t, r, answer) {
				t.Errorf("%s: got %v (%s), used to be %v. The truth is %v", v.name, r.Answer, r.Reason, answer, truth)
			}
		}
	})
}

// A setting switches the fix off, and it is read by a package that the fix does not touch.
func TestLimitSettingReadElsewhere(t *testing.T) {
	t.Parallel()
	ver := func(limit string) files {
		f := lib("import \"m/knobs\"\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " || knobs.Off() }\n")
		f["knobs/knobs.go"] = "package knobs\n\nimport \"os\"\n\n//go:noinline\nfunc Off() bool { return os.Getenv(\"GODEBUG\") == \"http2client=0\" }\n"
		return f
	}
	limit(t, "go:debug", one(ver("100"), ver("10"), ver("10"), "//go:debug http2client=0\n"+mainWith("println(lib.Check(n))")), Vulnerable, Fixed)
	limit(t, "Setenv", one(ver("100"), ver("10"), ver("10"), mainWith("os.Setenv(\"GODEBUG\", \"http2client=0\")\n\tprintln(lib.Check(n))")), Vulnerable, Fixed)
}

// The vendor swaps two fields of a struct and takes only half of the fix. The machine code only knows offsets.
func TestLimitFieldOrder(t *testing.T) {
	t.Parallel()
	ver := func(fields, use string) files {
		return lib("type Conf struct{ " + fields + " int }\n\n//go:noinline\nfunc Check(c *Conf, n int) bool { return n < c." + use + " }\n")
	}
	main := mainWith("println(lib.Check(&lib.Conf{Lax: 1000, Strict: 10}, n))")
	limit(t, "swapped fields", one(ver("Lax, Strict", "Lax"), ver("Lax, Strict", "Strict"), ver("Strict, Lax", "Lax"), main), Vulnerable, Fixed)
}

// A package outside of the fix was changed so that the fix has no effect. It is taken as it is.
func TestLimitOtherPackage(t *testing.T) {
	t.Parallel()
	ver := func(limit, helper string) files {
		f := lib("import \"m/helper\"\n\n//go:noinline\nfunc Check(n int) bool { return n < " + limit + " || helper.Trusted(n) }\n")
		f["helper/helper.go"] = "package helper\n\n//go:noinline\nfunc Trusted(n int) bool { return " + helper + " }\n"
		return f
	}
	limit(t, "helper", one(ver("100", "n == 7"), ver("10", "n == 7"), ver("10", "n > 0"), useCheck), Vulnerable, Fixed)
}
