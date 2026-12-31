package verdict

import (
	"slices"
	"testing"
)

// The way from a variable to the functions that use it can lead through the data of other packages.
func TestUsersThroughOtherPackages(t *testing.T) {
	src := files{
		"a/a.go": "package a\n\nvar Limit = 3\n\n//go:noinline\nfunc Own() int { return Limit }\n",
		"b/b.go": "package b\n\nimport \"m/a\"\n\ntype Node struct {\n\tNext *Node\n\tN    *int\n}\n\n" +
			"var First = Node{&Second, &a.Limit}\nvar Second = Node{nil, nil}\n",
		"c/c.go": "package c\n\nimport \"m/b\"\n\nvar Entry = &b.First\n",
		"d/d.go": "package d\n\nimport \"m/c\"\n\n//go:noinline\nfunc Far() int { return *c.Entry.N }\n\n//go:noinline\nfunc Not() int { return 1 }\n",
	}
	pkgs := []string{"m/a", "m/b", "m/c", "m/d"}
	j := &job{fix: Fix{Packages: pkgs}, defined: map[string]bool{}, pushed: map[string]bool{}}
	var got []string
	for _, u := range j.newSide(archives(t, src, pkgs, variants[0])).users("m/a.Limit") {
		got = append(got, u.Key.Name)
	}
	slices.Sort(got)
	if want := []string{"m/a.Own", "m/b.First", "m/c.Entry", "m/d.Far"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
