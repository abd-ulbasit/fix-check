package verdict

import "testing"

// pair is a package with the function of the fix, F, and a second one, h.
func pair(f, h string) files {
	return lib("//go:noinline\nfunc F(n int) bool {\n" + large + "\treturn n < " + f + "\n}\n\n" +
		"//go:noinline\nfunc H(n int) bool { return " + h + " }\n")
}

// Two contexts. In plain source the fix changes F only. Another commit rewrites H so that the fix has to change H too.
var (
	plain = ctxSrc{pair("100", "n > 5"), pair("10", "n > 5")}
	other = ctxSrc{pair("100", "n > 5 && n < 100"), pair("10", "n > 5 && n < 10")}
)

func twoContexts(built files, main string) build {
	return build{contexts: []ctxSrc{plain, other}, built: built, main: main}
}

var useBoth = mainWith("println(lib.F(n), lib.H(n))")

func TestExtraFunctionInOneContext(t *testing.T) {
	t.Parallel()
	expect(t, "official fix", twoContexts(plain.after, useBoth), Fixed, Fixed)
	expect(t, "official old", twoContexts(plain.before, useBoth), Vulnerable, Vulnerable)
	expect(t, "other commit and fix", twoContexts(other.after, useBoth), Fixed, Fixed)
	expect(t, "other commit, H left old", twoContexts(pair("10", "n > 5 && n < 100"), useBoth), CannotTell, CannotTell)
}

// The other commit does not touch H itself, but in its tree the fix must change H. A program with H left old then has
// the same F and H as the official fix, so "cannot tell" is all that can be said for both.
func TestExtraFunctionSameOldForm(t *testing.T) {
	t.Parallel()
	same := ctxSrc{plain.before, pair("10", "n > 5 && n < 10")}
	b := build{contexts: []ctxSrc{plain, same}, built: plain.after, main: useBoth}
	expect(t, "F fixed, H old", b, CannotTell, CannotTell)
}

func TestOnlyNeutral(t *testing.T) {
	t.Parallel()
	b := twoContexts(plain.after, mainWith("println(lib.H(n))"))
	for _, v := range variants {
		r := judge(t, b, v)
		if r.Answer != CannotTell {
			t.Errorf("%s: got %v (%s), want cannot tell", v.name, r.Answer, r.Reason)
		}
		// The case only counts if H really is the one thing found.
		for _, e := range r.Evidence {
			want := Absent
			if e.Func == "m/lib.H" {
				want = Neutral
			}
			if e.Side != want {
				t.Errorf("%s: %s is %v, want %v", v.name, e.Func, e.Side, want)
			}
		}
		if len(r.Evidence) != 2 {
			t.Errorf("%s: %d functions judged, want 2", v.name, len(r.Evidence))
		}
	}
}
