package source

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReadInterfaces(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte("package p\n"+text), 0o644); err != nil {
			t.Fatal(err)
		}
		return f
	}
	one := write("one.go", "type a interface {\n\tnamed()\n\tb\n}\nfunc (T) method() {}\ntype s struct{ field interface{ inStruct() } }\n")
	two := write("two.go", "func f[X interface{ constraint(); ~int }](v any) {\n\tswitch v.(type) {\n\tcase interface{ inside(func(interface{ deep() })) }:\n\t}\n}\n")
	// The other version of the package: one name is an interface here and a struct there.
	three := write("three.go", "type (\n\ta interface{ named() }\n\tboth interface{}\n\tg[T any] interface{ generic() T }\n)\n")
	four := write("four.go", "type both struct{}\n\nfunc f() { type local interface{} }\n")
	got, err := ReadInterfaces("x/p", []string{one, two, three, four})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		got  map[string]bool
		want []string
	}{
		{got.Asked, []string{"x/p.constraint", "x/p.deep", "x/p.generic", "x/p.inStruct", "x/p.inside", "x/p.named"}},
		{got.Types, []string{"x/p.a"}},
	} {
		if list := slices.Sorted(maps.Keys(c.got)); !slices.Equal(list, c.want) {
			t.Errorf("got %v, want %v", list, c.want)
		}
		for name, yes := range c.got {
			if !yes {
				t.Errorf("%s is in the list with the value false", name)
			}
		}
	}
	if _, err := ReadInterfaces("x/p", []string{write("bad.go", "func {")}); err == nil {
		t.Error("a broken file has no interfaces")
	}
}
