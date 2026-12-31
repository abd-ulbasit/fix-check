package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, src string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(f, []byte("package p\n"+src), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func unseen(t *testing.T, before, after string) string {
	t.Helper()
	list, err := Unseen("m/p", []string{write(t, "a.go", before)}, []string{write(t, "a.go", after)})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range list {
		if c.Why == "" {
			t.Errorf("%s has no reason", c.Name)
		}
		names = append(names, strings.TrimPrefix(c.Name, "m/p."))
	}
	return strings.Join(names, " ")
}

func TestUnseen(t *testing.T) {
	for name, c := range map[string]struct{ before, after, want string }{
		"nothing": {"const A = 1", "const A = 1", ""},
		"layout and comments": {"const A = 1\ntype T struct{ X, Y int }\nfunc F[P any](p P) {}",
			"// new\nconst (\n\tA = 1 // same\n)\n\ntype T struct {\n\tX int\n\n\t// second\n\tY int\n}\n\nfunc F[P any](p P) {\n\t// nothing\n}", ""},
		"plain function": {"func F() int { return 1 }", "func F() int { return 2 }", ""},
		"through six others": {"const (\n\tA = B\n\tB = C\n\tC = D\n\tD = E\n\tE = F\n\tF = G\n\tG = 1\n)", // in whatever order the map gives them
			"const (\n\tA = B\n\tB = C\n\tC = D\n\tD = E\n\tE = F\n\tF = G\n\tG = 2\n)", "A B C D E F G"},
		"variable":              {"var V = 1", "var V = 2", ""},
		"constant":              {"const A, B = 1, 2", "const A, B = 1, 3", "B"},
		"unexported constant":   {"const a = 1", "const a = 2", ""},
		"typed constant":        {"const A int = 1", "const A int8 = 1", "A"},
		"added constant":        {"", "const A = 1", ""},
		"removed constant":      {"const A = 1", "", "A"},
		"computed constant":     {"const a = 1\nconst b = a + 1\nconst C = b * 2", "const a = 2\nconst b = a + 1\nconst C = b * 2", "C"},
		"constant of a type":    {"type t [1]int\nconst A = unsafe.Sizeof(t{})", "type t [2]int\nconst A = unsafe.Sizeof(t{})", "A"},
		"shifted iota":          {"const (\n\tA = iota\n\tB\n)", "const (\n\tz = iota\n\tA\n\tB\n)", "A B"},
		"iota with blank":       {"const (\n\t_ = iota\n\tB\n)", "const (\n\t_ = iota\n\t_\n\tB\n)", "B"},
		"moved without iota":    {"const (\n\tA = 1\n\tB = 2\n)", "const (\n\tB = 2\n\tA = 1\n)", ""},
		"constant, other type":  {"type t int\nconst A t = 1", "type t uint8\nconst A t = 1", "A"},
		"too few values":        {"const A, B = 1", "const A, B = 2", "A"},
		"repeated without iota": {"const (\n\tA = 1\n\tB\n)", "const (\n\tA = 2\n\tB\n)", "A B"},

		"tag":                   {"type T struct{ P string `json:\"p\"` }", "type T struct{ P string `json:\"-\"` }", "T"},
		"tag inside":            {"type t struct{ P string `json:\"p\"` }\ntype T struct{ t }", "type t struct{ P string `json:\"-\"` }\ntype T struct{ t }", "T"},
		"unexported type":       {"type t struct{ P string `json:\"p\"` }", "type t struct{ P string `json:\"-\"` }", ""},
		"more fields":           {"type T struct{ A int; C int }", "type T struct{ A int; b int; C int; D int }", ""},
		"field with tag":        {"type T struct{ A int }", "type T struct{ A int; B int `json:\"b\"` }", "T"},
		"embedded field":        {"type T struct{ A int }", "type T struct{ A int; error }", "T"},
		"swapped fields":        {"type T struct{ A, B int }", "type T struct{ B, A int }", "T"},
		"renamed field":         {"type T struct{ A int }", "type T struct{ B int }", "T"},
		"retyped field":         {"type T struct{ A int }", "type T struct{ A string }", "T"},
		"type parameters":       {"type T[P any] struct{ A P }", "type T[P comparable] struct{ A P }", "T"},
		"type of one parameter": {"type T[P any] struct{ A P }", "type T[P any] struct{ A P; B int }", ""},
		"alias":                 {"type T struct{ A int }", "type T = struct{ A int }", "T"},
		"other type":            {"type T int", "type T string", "T"},
		"struct to other":       {"type T struct{}", "type T int", "T"},
		"interface":             {"type I interface{ M() }", "type I interface{ M(); N() }", "I"},
		"array size":            {"const n = 1\ntype T [n]int", "const n = 2\ntype T [n]int", "T"},

		"generic":            {"func F[P any]() int { return 1 }", "func F[P any]() int { return 2 }", "F"},
		"unexported generic": {"func f[P any]() int { return 1 }", "func f[P any]() int { return 2 }", ""},
		"generic uses":       {"func g() int { return 1 }\nfunc F[P any]() int { return g() }", "func g() int { return 2 }\nfunc F[P any]() int { return g() }", "F"},
		"generic with type":  {"type t struct{ a int }\nfunc F[P any]() { _ = t{} }", "type t struct{ b int }\nfunc F[P any]() { _ = t{} }", ""},
		"generic method": {"type t[K, V any] struct{}\nfunc (x *t[K, V]) M() int { return 1 }",
			"type t[K, V any] struct{}\nfunc (x *t[K, V]) M() int { return 2 }", "t.M"},
		"generic method, one": {"type T[K any] struct{}\nfunc (x (T[K])) M() int { return 1 }",
			"type T[K any] struct{}\nfunc (x (T[K])) M() int { return 2 }", "T.M"},
		"plain method": {"type T struct{}\nfunc (x *T) M() int { return 1 }", "type T struct{}\nfunc (x *T) M() int { return 2 }", ""},
		"two init":     {"func init() { a() }\nfunc init() { b() }", "func init() { b() }\nfunc init() { a() }", ""},

		"import for start-up": {"import _ \"x\"", "", "m/p"},
		"plain import":        {"import \"x\"", "", ""},
	} {
		if got := unseen(t, c.before, c.after); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestSeveralFiles(t *testing.T) {
	a, b := write(t, "a.go", "const a = 1"), write(t, "b.go", "const B = a")
	if list, err := Unseen("m/p", []string{a, b}, []string{b, a}); err != nil || len(list) != 0 {
		t.Errorf("the order of the files matters: %v %v", list, err)
	}
	list, err := Unseen("m/p", []string{a, b}, []string{write(t, "a.go", "const a = 2"), b})
	if err != nil || len(list) != 1 || list[0].Name != "m/p.B" {
		t.Errorf("a constant from another file: %v %v", list, err)
	}
	if list, err = Unseen("m/p", nil, []string{a, b}); err != nil || len(list) != 0 {
		t.Errorf("a new package: %v %v", list, err)
	}
}

func TestBrokenSource(t *testing.T) {
	good, bad := write(t, "a.go", ""), write(t, "b.go", "func {")
	for _, c := range [][2]string{{good, bad}, {bad, good}, {good, "missing.go"}} {
		if _, err := Unseen("m/p", c[:1], c[1:]); err == nil {
			t.Errorf("no error for %v", c)
		}
	}
}
