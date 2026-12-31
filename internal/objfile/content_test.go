package objfile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDuplicateNames(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		a := parseFile(t, local(), export(t, local(), arch, allFiles(arch)))
		// The assembly body and the wrapper the compiler made for it.
		add := named(a, "tm.Add")
		if len(add) != 2 || add[0].ABI == add[1].ABI {
			t.Fatalf("%s: tm.Add: %d definitions", arch, len(add))
		}
		for _, s := range add {
			if !s.Kind.IsText() || s.Func == nil || !s.Func.WrapperKnown || s.Func.Wrapper != (s.ABI == 1) {
				t.Errorf("%s: tm.Add abi %d: wrapper mark wrong", arch, s.ABI)
			}
		}
		// Two file-local functions with one name, one per assembly file.
		loc := named(a, "loc")
		if len(loc) != 2 || !loc[0].Static || !loc[1].Static || loc[0].ABI != StaticABI || loc[0].Object == loc[1].Object {
			t.Fatalf("%s: loc: %d definitions", arch, len(loc))
		}
		// Each call goes to the one of its own file.
		for _, fn := range []string{"tm.Add", "tm.Add2"} {
			var body *Sym
			for _, s := range named(a, fn) {
				if s.ABI == 0 {
					body = s
				}
			}
			found := false
			for _, r := range body.Relocs {
				if r.Target.Name == "loc" {
					found = r.Target.Static && r.Target.Local != nil && r.Target.Local.Object == body.Object
				}
			}
			if !found {
				t.Errorf("%s: %s does not point at its own loc", arch, fn)
			}
		}
		// The wrapper calls the body, which is in another object of the archive.
		for _, s := range add {
			if s.ABI != 1 {
				continue
			}
			ok := false
			for _, r := range s.Relocs {
				if r.Target.Name == "tm.Add" {
					ok = r.Target.ABI == 0 && r.Target.Local != nil && r.Target.Local != s && r.Target.Local.ABI == 0
				}
			}
			if !ok {
				t.Errorf("%s: wrapper does not resolve to the body", arch)
			}
		}
	}
}

func TestSymbolsThatMustAppear(t *testing.T) {
	a := parseFile(t, local(), export(t, local(), "amd64", allFiles("amd64")))
	has := func(part string) *Sym {
		t.Helper()
		for _, s := range a.Syms {
			if strings.Contains(s.Name, part) {
				return s
			}
		}
		t.Errorf("no symbol with %q in its name", part)
		return &Sym{}
	}
	has("tm.max2[go.shape.int]")
	has("tm.max2[go.shape.float64]")
	has("tm.(*list[go.shape.string]).push")
	has("..dict.max2[int]")
	has("tm.Counter.func1")
	has("..stmp_")
	has("tm..inittask")
	has("type:map[string]int")
	has("tm.files")
	// The embedded file and the string constant are there as bytes.
	for _, text := range []string{"hello from the embedded file\n", "a string constant that is easy to find"} {
		ok := slices.ContainsFunc(a.Syms, func(s *Sym) bool { return bytes.Contains(s.Data, []byte(text)) })
		if !ok {
			t.Errorf("no symbol holds %q", text)
		}
	}
	f := has("$f64.3ff8000000000000")
	if !f.ContentAddressed || len(f.Hash) != 8 || f.Size != 8 {
		t.Errorf("$f64: %+v", f)
	}
	str := has(`go:string."a string constant`)
	if !str.ContentAddressed || string(str.Data) != "a string constant that is easy to find" || !str.Dup {
		t.Errorf("go:string: %+v", str)
	}
	// Unnamed symbols carry a number that is theirs alone.
	seen := map[int]bool{}
	for _, s := range a.Syms {
		if (s.Name == "") != (s.Anon != 0) || seen[s.Anon] && s.Anon != 0 {
			t.Fatalf("anon numbers wrong at %q %d", s.Name, s.Anon)
		}
		seen[s.Anon] = true
	}
	if len(seen) < 3 {
		t.Error("expected unnamed symbols")
	}
}

func TestFuncInfo(t *testing.T) {
	a := parseFile(t, local(), export(t, local(), "amd64", allFiles("amd64")))
	in, oth := one(t, a, "tm.inlined"), one(t, a, "tm.other")
	if !bytes.Equal(in.Data, oth.Data) {
		t.Fatalf("expected equal machine code:\n%x\n%x", in.Data, oth.Data)
	}
	// The function of another package has no name until Resolve.
	if c := in.Func.Inl[1].Func; c.Known || c.Why == "" || c.Pkg != "runtime" || c.Name != "" {
		t.Errorf("before Resolve: %+v", c)
	}
	deps := allDeps(t, local(), "amd64")
	if err := a.Resolve(func(p string) *Archive { return deps[p] }); err != nil {
		t.Fatal(err)
	}
	calls := func(s *Sym) (r []string) {
		for _, c := range s.Func.Inl {
			if !c.Func.Known || c.Line == 0 || c.File == "" || c.Parent < -1 {
				t.Errorf("%s: inline entry %+v", s.Name, c)
			}
			r = append(r, c.Func.Name)
		}
		return r
	}
	if x, y := calls(in), calls(oth); !slices.Equal(x, []string{"tm.alpha", "runtime.Callers"}) ||
		!slices.Equal(y, []string{"tm.bravo", "runtime.Callers"}) {
		t.Errorf("inline tables %v and %v", x, y)
	}
	f := in.Func
	if f.Args != 24 || f.Locals == 0 || !f.HasStartLine || f.StartLine == 0 {
		t.Errorf("func info %+v", f)
	}
	if len(f.PCSP) == 0 || len(f.PCFile) == 0 || len(f.PCLine) == 0 || len(f.PCInline) == 0 || len(f.PCData) == 0 {
		t.Errorf("pc tables missing: %+v", f)
	}
	if !slices.ContainsFunc(f.Files, func(s string) bool { return strings.HasSuffix(s, "a.go") }) {
		t.Errorf("files %v", f.Files)
	}
	data := 0
	for _, d := range f.FuncData {
		if d.Local != nil && len(d.Local.Data) > 0 {
			data++
		} else if !d.Nil {
			t.Errorf("funcdata without content: %+v", d)
		}
	}
	if data < 2 {
		t.Errorf("funcdata: %d with content", data)
	}
	if len(one(t, a, "tm.table").Relocs) != 0 && one(t, a, "tm.table").Func != nil {
		t.Error("data must not have func info")
	}
}

func TestForeignAndOther(t *testing.T) {
	path := export(t, local(), "amd64", map[string]string{
		"a.go": "package tm\n\nimport \"fmt\"\n\nfunc F() { fmt.Println(1) }\n",
	})
	plain := parseFile(t, local(), path)
	if len(plain.Foreign) != 0 {
		t.Fatalf("foreign in a plain archive: %v", plain.Foreign)
	}
	names := map[string]bool{}
	for _, o := range plain.Other {
		names[o.Name] = true
	}
	for _, n := range []string{"__.PKGDEF", "_go_.o:header", "_go_.o:flags", "_go_.o:autolib", "_go_.o:files", "_go_.o:packages"} {
		if !names[n] {
			t.Errorf("Other lacks %s: %v", n, names)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Hash != sha256.Sum256(raw) {
		t.Error("hash of the file")
	}
	member := func(name string, body []byte) []byte {
		h := fmt.Appendf(nil, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0o644, len(body))
		h = append(h, body...)
		if len(body)%2 == 1 {
			h = append(h, 0)
		}
		return h
	}
	garbage := []byte("\x7fELF and then some bytes that are no Go object")
	more := slices.Concat(raw, member("x.syso", garbage), member("go object", []byte{}))
	a, err := Parse(more, builtins(t, local()))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Foreign) != 2 || a.Foreign[0].Name != "x.syso" || a.Foreign[0].Size != len(garbage) ||
		a.Foreign[0].Hash != sha256.Sum256(garbage) {
		t.Fatalf("foreign: %+v", a.Foreign)
	}
	if len(a.Syms) != len(plain.Syms) {
		t.Errorf("symbols changed")
	}
}
