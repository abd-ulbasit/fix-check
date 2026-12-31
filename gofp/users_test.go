package gofp

import (
	"strings"
	"testing"
)

func TestUsers(t *testing.T) {
	a := lcLocal(t).compiled(t, opts{arch: "amd64"}, lcModule(t, map[string]string{"main.go": `package main

type rule struct{ max int }

var limit = rule{10}
var rules = []*rule{&limit}
var all = &rules
var alone = 5

//go:noinline
func direct() int { return limit.max }

//go:noinline
func through() int { return (*all)[0].max }

//go:noinline
func calls() int { return direct() }

//go:noinline
func apart() int { return alone }

func main() { println(direct(), through(), calls(), apart()) }
`}))["main"]
	names := func(of ...string) string {
		var res []string
		for _, s := range a.Users(of...) {
			if n := strings.TrimPrefix(s.Key.Name, "main."); n != "init" && !strings.HasPrefix(n, ".") {
				res = append(res, n)
			}
		}
		return strings.Join(res, " ")
	}
	for of, want := range map[string]string{
		"main.limit": "all direct rules through", // rules gets there through an unnamed array
		"main.all":   "through",
		"main.alone": "apart",
		"main.none":  "",
	} {
		if got := names(of); got != want {
			t.Errorf("users of %s: got %q, want %q", of, got, want)
		}
	}
	if got := names("main.all", "main.alone"); got != "apart through" {
		t.Errorf("two names: %q", got)
	}
}
