package verdict

import (
	"testing"

	"fixcheck/gofp"
)

func TestDoubts(t *testing.T) {
	why := func(codes ...string) (r gofp.Result) {
		for _, c := range codes {
			r.Why = append(r.Why, gofp.Reason{Code: c})
		}
		return r
	}
	for _, c := range []struct {
		r     gofp.Result
		list  string
		solid bool
	}{
		{why("data-name", "type", "data-name", "generic"), "data-name+type+generic", true},
		{why("data-name", "call"), "data-name+call", false},
		{why("reloc"), "reloc", false},
		{why("version"), "version", false},
	} {
		if list, solid := doubts(c.r); list != c.list || solid != c.solid {
			t.Errorf("got %s, %v, want %s, %v", list, solid, c.list, c.solid)
		}
	}
}

func TestBetterMatch(t *testing.T) {
	no, weak, solid := match{text: "no"}, match{ok: true, text: "weak"}, match{true, true, "solid"}
	for _, c := range []struct{ a, b, want match }{
		{no, weak, weak}, {weak, no, weak}, {weak, solid, solid}, {solid, weak, solid}, {no, no, no}, {no, solid, solid},
	} {
		if got := c.a.or(c.b); got != c.want {
			t.Errorf("%s or %s: got %s", c.a.text, c.b.text, got.text)
		}
	}
}
