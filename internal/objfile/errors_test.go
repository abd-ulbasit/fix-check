package objfile

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fixcheck/internal/objfile/goobj"
)

var tb = &Builtins{GoVersion: "go1.26.2", list: []builtin{{"runtime.newobject", 1}}}

func self(i uint32) goobj.Ref   { return goobj.Ref{Pkg: goobj.PkgSelf, Idx: i} }
func byName(i uint32) goobj.Ref { return goobj.Ref{Pkg: goobj.PkgNone, Idx: i} }

// fn is a package with one function that has the given aux entries and info.
func fn(info []byte, more ...goobj.Aux) tobj {
	aux := append([]goobj.Aux{{Type: auxInfo, Sym: self(1)}}, more...)
	return tobj{files: []string{"a.go"}, defs: []tsym{{name: "p.F", abi: 1, kind: 1, aux: aux}, {kind: 3, data: info}}}
}

func wantError(t *testing.T, data []byte, b *Builtins, part string) {
	t.Helper()
	a, err := Parse(data, b)
	if err == nil || a != nil || !strings.Contains(err.Error(), part) {
		t.Errorf("error %v, want one with %q", err, part)
	}
}

func TestRefusals(t *testing.T) {
	ok := tobj{defs: []tsym{{name: "p.V", kind: 3}}}
	with := func(f func(*tobj)) []byte {
		o := ok
		o.defs = []tsym{{name: "p.V", kind: 3}}
		f(&o)
		return archive(o)
	}
	ref := func(r goobj.Ref) []byte { return with(func(o *tobj) { o.defs[0].relocs = []goobj.Ref{r} }) }
	for part, data := range map[string][]byte{
		"not an archive":            []byte("ELF"),
		"broken member header":      []byte("!<arch>\nshort"),
		"bad size":                  append(archive(ok)[:56], []byte("999999999 `\n")...),
		"no Go object":              []byte("!<arch>\n"),
		"ends its header":           []byte("!<arch>\n" + string(arMember("_go_.o", []byte("go object linux amd64 go1.26.2\n")))),
		"short object header":       []byte("!<arch>\n" + string(arMember("_go_.o", []byte("go object linux\n\n!\n")))),
		"go1.28.0\" is not in":      with(func(o *tobj) { o.version = "go1.28.0" }),
		"go1.17\" is not in":        with(func(o *tobj) { o.version = "go1.17" }),
		"go1.26rc1\" is not in":     with(func(o *tobj) { o.version = "go1.26rc1" }),
		`"devel" is not in`:         with(func(o *tobj) { o.version = "devel go1.27-abc" }),
		"object magic":              with(func(o *tobj) { o.magic = "\x00go118ld" }),
		"shorter than its header":   []byte("!<arch>\n" + string(arMember("_go_.o", []byte("go object linux amd64 go1.26.2\n\n!\n\x00go120ld")))),
		"differs from":              append(archive(ok), tobj{version: "go1.26.3", member: "a.o"}.memberBytes()...),
		"kind 200 is not known":     with(func(o *tobj) { o.defs[0].kind = 200 }),
		"reference to package 0":    ref(goobj.Ref{Idx: 1}),
		"symbol 7 of group":         ref(self(7)),
		"symbol 0 of group":         ref(goobj.Ref{Pkg: goobj.PkgHashed}),
		"symbol 1 of group":         ref(goobj.Ref{Pkg: goobj.PkgHashed64, Idx: 1}),
		"symbol 2 of group":         ref(byName(2)),
		"reference to package 3":    ref(goobj.Ref{Pkg: 3}),
		"builtin 9 of 1":            ref(goobj.Ref{Pkg: goobj.PkgBuiltin, Idx: 9}),
		"unknown kind":              with(func(o *tobj) { o.defs[0].aux = []goobj.Aux{{Type: 99}} }),
		"aux 0: symbol 5":           with(func(o *tobj) { o.defs[0].aux = []goobj.Aux{{Type: 1, Sym: self(5)}} }),
		"given twice":               archive(fn(funcInfo(true, nil), goobj.Aux{Type: auxInfo, Sym: self(1)})),
		"does not add up":           archive(fn([]byte{1, 2})),
		"file 4 of 1":               archive(fn(funcInfo(true, []uint32{4}))),
		"file 5 of 1":               archive(fn(funcInfo(true, nil, goobj.InlNode{Parent: -1, File: 5}))),
		"has parent 0":              archive(fn(funcInfo(true, nil, goobj.InlNode{Parent: 0}))),
		"inlined call 0: symbol 9":  archive(fn(funcInfo(true, nil, goobj.InlNode{Parent: -1, Func: self(9)}))),
		"pc table of kind 7":        archive(fn(funcInfo(true, nil), goobj.Aux{Type: auxPcsp, Sym: byName(0)})),
		"no Go object in the archi": []byte("!<arch>\n" + string(arMember("x.syso", []byte("abc")))),
	} {
		if part == "pc table of kind 7" {
			o := fn(funcInfo(true, nil), goobj.Aux{Type: auxPcsp, Sym: byName(0)})
			o.refs = []tsym{{name: "other.table"}}
			data = archive(o)
		}
		wantError(t, data, tb, part)
	}
}

// Names that are not there are unknown with a reason, and never a guess.
func TestUnknownTargets(t *testing.T) {
	o := tobj{
		pkgs: []string{"", "q"},
		defs: []tsym{{name: "p.V", kind: 3, relocs: []goobj.Ref{
			{Pkg: 1, Idx: 4}, byName(0), byName(1), byName(2), {}, {Pkg: 1, Idx: 5}, {Pkg: goobj.PkgBuiltin},
		}}},
		refs:     []tsym{{}, {name: "p.two"}, {name: "p.gone", abi: StaticABI}},
		refNames: map[goobj.Ref]string{{Pkg: 1, Idx: 5}: "q.Named"},
	}
	two := tobj{member: "a.o", flags: flagFromAssembly, nonPkg: []tsym{{name: "p.two", kind: 3}, {name: "p.two", kind: 3},
		{name: "p.gone", abi: StaticABI, kind: 3}}} // file-local: not to be found by name
	a, err := Parse(archive(o, two), tb)
	if err != nil {
		t.Fatal(err)
	}
	r := a.Syms[0].Relocs
	if x := r[0].Target; x.Known || x.Why != whyNoEntry || x.Pkg != "q" || x.Index != 4 || x.ABIKnown {
		t.Errorf("%+v", x)
	}
	if x := r[1].Target; x.Known || x.Why != whyNoName {
		t.Errorf("%+v", x)
	}
	if x := r[2].Target; !x.Known || !x.Several || x.Local != nil || x.Name != "p.two" {
		t.Errorf("%+v", x)
	}
	if x := r[3].Target; !x.Known || !x.Static || x.Local != nil {
		t.Errorf("%+v", x)
	}
	if x := r[4].Target; !x.Known || !x.Nil {
		t.Errorf("%+v", x)
	}
	if x := r[5].Target; !x.Known || x.Name != "q.Named" || x.ABIKnown {
		t.Errorf("%+v", x)
	}
	if x := r[6].Target; !x.Known || x.Name != "runtime.newobject" || x.ABI != 1 || !x.Builtin {
		t.Errorf("%+v", x)
	}
	if a.Syms[0].Index != 0 || a.Syms[1].Index != -1 || a.Syms[2].Index != -1 {
		t.Errorf("index numbers: assembly symbols have none")
	}
}

// Go 1.18 and 1.19 write `"".` for the package's own path.
func TestExpand(t *testing.T) {
	info := funcInfo(false, []uint32{0}, goobj.InlNode{Parent: -1, Func: byName(0), Line: 2})
	o := fn(info, goobj.Aux{Type: auxData, Sym: byName(0)})
	o.version, o.magic, o.flags = "go1.19.13", "\x00go118ld", flagNameExpansion
	o.defs[0].name = `"".F`
	o.defs[0].relocs = []goobj.Ref{byName(0), byName(1), {Pkg: 1, Idx: 0}}
	o.pkgs = []string{"", "q"}
	o.refs = []tsym{{name: `type."".T`}, {name: "other.X"}}
	a, err := Parse(archive(o), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := a.Syms[0]
	if !a.Unexpanded || f.Relocs[0].Target.Known || f.Relocs[0].Target.Why != whyExpand || !f.Relocs[1].Target.Known {
		t.Fatalf("before: %v %+v", a.Unexpanded, f.Relocs)
	}
	if f.Func.HasStartLine || f.Func.WrapperKnown || f.Func.StartLine != 0 || f.Func.Inl[0].Line != 2 {
		t.Errorf("old function info: %+v", f.Func)
	}
	a.Expand("gopkg.in/yaml.v3")
	want := "gopkg.in/yaml%2ev3"
	got := []string{f.Name, f.Relocs[0].Target.Name, f.Func.Inl[0].Func.Name, f.Func.FuncData[0].Name}
	if strings.Join(got, " ") != want+".F type."+want+".T type."+want+".T type."+want+".T" {
		t.Errorf("names %q", got)
	}
	if a.Unexpanded || !f.Relocs[0].Target.Known || f.Relocs[0].Target.Why != "" || f.Relocs[2].Target.Known {
		t.Errorf("after: %+v", f.Relocs)
	}
	a.Expand("again")
	if f.Name != want+".F" {
		t.Error("expanded twice")
	}
	if p := pathToPrefix("a.b/c d%\"é"); p != "a.b/c%20d%25%22%c3%a9" {
		t.Error(p)
	}
}

func TestResolve(t *testing.T) {
	lib := tobj{defs: []tsym{{name: "q.V", kind: 3}, {name: "q.F", abi: 1, kind: 1}}}
	user := tobj{imports: []string{"q"}, pkgs: []string{"", "q"}, defs: []tsym{{name: "p.V", kind: 3, relocs: []goobj.Ref{{Pkg: 1, Idx: 1}}}}}
	parse := func(o tobj) *Archive {
		t.Helper()
		a, err := Parse(archive(o), tb)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	good := parse(lib)
	good.Fingerprint = [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	a := parse(user)
	if err := a.Resolve(func(string) *Archive { return nil }); err != nil || a.Syms[0].Relocs[0].Target.Known {
		t.Fatal("a missing package must change nothing", err)
	}
	if err := a.Resolve(func(string) *Archive { return good }); err != nil {
		t.Fatal(err)
	}
	x := a.Syms[0].Relocs[0].Target
	if !x.Known || x.Name != "q.F" || !x.ABIKnown || x.ABI != 1 || x.Dep != good.Syms[1] || x.Why != "" {
		t.Fatalf("%+v", x)
	}
	fails := func(part string, user tobj, d *Archive) {
		t.Helper()
		err := parse(user).Resolve(func(string) *Archive { return d })
		if err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("error %v, want %q", err, part)
		}
	}
	stale := parse(lib)
	fails("not the one", user, stale)
	named := user
	named.refNames = map[goobj.Ref]string{{Pkg: 1, Idx: 1}: "q.Other"}
	fails("is not \"q.Other\"", named, good)
	far := user
	far.defs = []tsym{{name: "p.V", kind: 3, relocs: []goobj.Ref{{Pkg: 1, Idx: 9}}}}
	fails("definition 9", far, good)
	// A stale archive further down is noticed too.
	mid := parse(lib)
	mid.Fingerprint, mid.Imports = good.Fingerprint, []Import{{Path: "r"}}
	err := parse(user).Resolve(func(p string) *Archive {
		if p == "r" {
			return stale
		}
		return mid
	})
	if err == nil || !strings.Contains(err.Error(), "for r") {
		t.Error(err)
	}
}

func TestLoadBuiltinsAndRead(t *testing.T) {
	root := t.TempDir()
	list := filepath.Join(root, "src", "cmd", "internal", "goobj")
	try := func(part string) {
		t.Helper()
		if _, err := LoadBuiltins(root); err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("error %v, want %q", err, part)
		}
	}
	try("reading the Go version")
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte("go1.26.2\ntime x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	try("reading the builtin list")
	if err := os.MkdirAll(list, 0o755); err != nil {
		t.Fatal(err)
	}
	for part, body := range map[string]string{
		"understood 0 of 0":  "package goobj\n",
		"understood 1 of 2":  "x\n\t{\"runtime.a\", 1},\n\t{runtime.b, 1},\n",
		"value out of range": "x\n\t{\"runtime.a\", 70000},\n",
	} {
		writeFiles(t, list, map[string]string{"builtinlist.go": body})
		try(part)
	}
	writeFiles(t, list, map[string]string{"builtinlist.go": "x\n\t{\"runtime.a\", 1},\n"})
	b, err := LoadBuiltins(root)
	if err != nil || b.GoVersion != "go1.26.2" || len(b.list) != 1 {
		t.Fatal(b, err)
	}
	if _, err := Read(filepath.Join(root, "none.a"), nil); err == nil {
		t.Error("missing file")
	}
	if _, err := Read(filepath.Join(root, "VERSION"), nil); err == nil || !strings.Contains(err.Error(), "VERSION") {
		t.Error(err)
	}
}

func TestTrailingBytesAreReported(t *testing.T) {
	o := tobj{defs: []tsym{{name: "p.V", kind: 3}}}
	body := append([]byte("go object linux amd64 go1.26.2\n\n!\n"), o.object()...)
	a, err := Parse(append([]byte("!<arch>\n"), arMember("_go_.o", append(body, "more"...))...), nil)
	if err != nil {
		t.Fatal(err)
	}
	last := a.Other[len(a.Other)-1]
	if last.Name != "_go_.o:trailing" || last.Size != 4 {
		t.Errorf("%+v", last)
	}
	if bytes.Equal(a.Hash[:], make([]byte, 32)) {
		t.Error("no hash")
	}
}

func TestOwner(t *testing.T) {
	for name, want := range map[string]string{
		"runtime.writeBarrier": "runtime", "a.b/c%2ed.V": "a.b/c.d", "a/b.F[c.d/e.T].x": "a/b", "_cgo_init": "",
		"type:a.T": "", "go:string.\"a.b\"": "", "": "", ".x": "", "a/b": "", "a%zz.V": "a%zz", "a%.V": "a%",
	} {
		if got := Owner(name); got != want {
			t.Errorf("Owner(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestExported(t *testing.T) {
	empty, full, twin := &Sym{Name: "v"}, &Sym{Name: "v", Data: []byte{1}}, &Sym{Name: "v", Data: []byte{2}}
	hidden, hashed := &Sym{Name: "s", Static: true}, &Sym{Name: "h", ContentAddressed: true}
	for i, x := range []struct {
		syms []*Sym
		want *Sym
	}{{[]*Sym{empty, full}, full}, {[]*Sym{full, empty}, full}, {[]*Sym{full, twin}, nil}, {[]*Sym{full, twin, empty}, nil},
		{[]*Sym{hidden, hashed}, nil}} {
		if got := exported(&Archive{Syms: x.syms}); got[nameKey{"v", 0}] != x.want || got[nameKey{"s", 0}] != nil || got[nameKey{"h", 0}] != nil {
			t.Errorf("case %d: %v", i, got)
		}
	}
}

// A package can be part of several programs. The runtime names main..inittask, and that is another one in each of them.
func TestResolveAgain(t *testing.T) {
	target := Target{Name: "main..inittask", Known: true}
	a := &Archive{Syms: []*Sym{{Name: "runtime.main", Relocs: []Reloc{{Target: target}}}}}
	for i := range 2 {
		def := &Sym{Name: "main..inittask", Data: []byte{byte(i)}}
		if err := a.Resolve(func(string) *Archive { return &Archive{Syms: []*Sym{def}} }); err != nil {
			t.Fatal(err)
		}
		if got := a.Syms[0].Relocs[0].Target.Dep; got != def {
			t.Errorf("program %d: %+v", i, got)
		}
	}
}
