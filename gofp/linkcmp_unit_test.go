package gofp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"fixcheck/internal/objfile"
)

// The relocation tables are held against the sources of every Go installation at hand.
func TestRelocationNumbers(t *testing.T) {
	kinds := map[string]relKind{"R_ADDR": relAddr, "R_ADDRARM64": relPair, "R_ADDROFF": relAddrOff, "R_CALL": relCall,
		"R_CALLARM64": relCallA64, "R_CONST": relConst, "R_PCREL": relPCRel, "R_TLS_LE": relTLSLE, "R_TLS_IE": relTLSIE,
		"R_METHODOFF": relMethodOff, "R_GOTPCREL": relGOT, "R_ARM64_TLS_LE": relTLSLEA64, "R_ARM64_TLS_IE": relTLSIEA64,
		"R_ARM64_GOTPCREL": relGOT, "R_ARM64_GOT": relGOT, "R_ARM64_PCREL": relPair, "R_ARM64_PCREL_LDST8": relLdSt8,
		"R_ARM64_PCREL_LDST16": relLdSt16, "R_ARM64_PCREL_LDST32": relLdSt32, "R_ARM64_PCREL_LDST64": relLdSt64}
	for _, tc := range allToolchains(t) {
		file := filepath.Join(tc.goroot, "src/cmd/internal/objabi/reloctype.go")
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		names := relocNames(parsed)
		out, err := tc.run(opts{arch: "amd64"}, ".", "env", "GOVERSION")
		if err != nil {
			t.Fatal(err)
		}
		minor := minorOf(strings.TrimSpace(out))
		for i, name := range names {
			number := uint16(i + 1)
			if got, want := relocKind(minor, number), kinds[name]; got != want {
				t.Errorf("go1.%d: %s = %d is read as %d, want %d", minor, name, number, got, want)
			}
			if got := relocKind(minor, number|weakReloc); got != kinds[name] {
				t.Errorf("go1.%d: weak %s is read as %d", minor, name, got)
			}
		}
	}
	for _, c := range []struct {
		minor int
		typ   uint16
		want  relKind
	}{{17, 1, relUnknown}, {28, 1, relUnknown}, {23, 7, relCall}, {24, 33, relUnknown}, {23, 40, relUnknown}} {
		if got := relocKind(c.minor, c.typ); got != c.want {
			t.Errorf("go1.%d type %d: %d, want %d", c.minor, c.typ, got, c.want)
		}
	}
}

// relocNames is the first const block of reloctype.go: the names in the order of their numbers, which start at 1.
func relocNames(f *ast.File) []string {
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST {
			var res []string
			for _, s := range g.Specs {
				res = append(res, s.(*ast.ValueSpec).Names[0].Name)
			}
			return res
		}
	}
	return nil
}

// TestDataContent holds hand-made definitions against memory of a program: here the start of its types.
func TestDataContent(t *testing.T) {
	p, _ := lcLocal(t).link(t, opts{arch: "amd64"}, lcModule(t, map[string]string{"main.go": plainSrc}))
	f := p.Named("main.scale")[0]
	place := p.types
	mem, ok := p.lp.Bytes(place, 16)
	code16, ok2 := p.lp.Bytes(f.lf.Entry, 16)
	if place == 0 || !ok || !ok2 {
		t.Fatal("no types, or no code")
	}
	run := func(def *objfile.Sym, addr uint64) (Result, *linkCmp) {
		c := &linkCmp{p: p, f: f, s: &Sym{def: &objfile.Sym{}, from: &Archive{}}, seen: map[seenKey]bool{}}
		c.content(dataItem{t: objfile.Target{Name: "main.v", Known: true, Local: def}, addr: addr}, def)
		c.drain()
		return c.result(), c
	}
	def := func(data []byte, relocs ...objfile.Reloc) *objfile.Sym {
		return &objfile.Sym{Size: int64(len(data)), Data: data, Relocs: relocs, Kind: objfile.KindROData}
	}
	other := slices.Clone(mem)
	other[15]++
	ptr := func(typ uint16, size uint8, target objfile.Target) objfile.Reloc {
		return objfile.Reloc{Off: 0, Size: size, Type: typ, Target: target}
	}
	code := objfile.Target{Name: "main.scale", Known: true, Local: &objfile.Sym{Kind: objfile.KindText}}
	cases := []struct {
		name string
		def  *objfile.Sym
		addr uint64
		want Answer
		code string
	}{
		{"same bytes", def(mem), place, Same, ""},
		{"data inside a function", def(code16), f.lf.Entry, Different, "data-content"},
		{"nothing inside a function", def(nil), f.lf.Entry, Same, ""},
		{"other bytes", def(other), place, Different, "data-content"},
		{"not in the file", def(mem), 1, Unknown, "data-content"},
		{"too large", &objfile.Sym{Size: 1 << 30}, place, Unknown, "data-content"},
		{"more data than size", &objfile.Sym{Size: 4, Data: mem}, place, Unknown, "data-content"},
		{"pointer to a function", def(mem, ptr(1, 8, code)), place, Different, "call"},
		{"pointer without name", def(mem, ptr(1, 8, objfile.Target{})), place, Unknown, "data-content"},
		{"unknown relocation", def(mem, ptr(99, 4, code)), place, Unknown, "reloc"},
		{"marker", def(mem, ptr(99, 0, code)), place, Same, ""},
		{"dropped method", def(mem, ptr(26, 4, code)), 0, Unknown, "data-content"},
	}
	for _, x := range cases {
		r, _ := run(x.def, x.addr)
		if r.Answer != x.want || codes(r) != x.code {
			t.Errorf("%s: %v %v, want %v %q", x.name, r.Answer, r.Why, x.want, x.code)
		}
	}
}

func TestNamesOfThings(t *testing.T) {
	for in, want := range map[string]string{"a.F[int]": "a.F[...]", "a.(*T[go.shape.int]).M": "a.(*T[...]).M",
		"a.F": "a.F", "]a[": "]a["} {
		if got := shorten(in); got != want {
			t.Errorf("shorten(%q) = %q", in, got)
		}
	}
	for name, want := range map[string]bool{"int": true, "[]interface {}": true, "unsafe.Pointer": true, "main.T": false,
		"struct { a int }": false, "*a/b.T": false, "": false} {
		if plainType(name) != want {
			t.Errorf("plainType(%q) = %v", name, !want)
		}
	}
	for name, want := range map[string]bool{"type:int": true, "type.int": true, "type:.eq.T": false, "type..namedata.x": false,
		"main.v": false} {
		if isTypeName(name) != want {
			t.Errorf("isTypeName(%q) = %v", name, !want)
		}
	}
	for name, want := range map[string]string{"$f64.3ff0000000000000": "\x00\x00\x00\x00\x00\x00\xf0\x3f",
		"$f32.3f800000": "\x00\x00\x80\x3f", "$f64.zz000000": "", "$f64.123": "", "main.f64.00000000": ""} {
		if got, ok := constantOfName(name); string(got) != want || ok != (want != "") {
			t.Errorf("constantOfName(%q) = %x %v", name, got, ok)
		}
	}
	for version, want := range map[string]int{"go1.18.10": 18, "go1.26": 26, "go1.21.9 X:boringcrypto": 21, "devel": 0} {
		if got := minorOf(version); got != want {
			t.Errorf("minorOf(%q) = %d", version, got)
		}
	}
	for name, want := range map[string]bool{"main.v": true, "go:string.\"x\"": false, "$f64.00": false, "type:int": false,
		"main..stmp_3": false, "main..dict.F[int]": false, "main.f·f": false, "gclocals·x": false} {
		if isVariable(objfile.Target{Name: name}) != want {
			t.Errorf("isVariable(%q) = %v", name, !want)
		}
	}
}

func TestMayBeSet(t *testing.T) {
	info := &debug.BuildInfo{}
	check := func(flags, trim string, want bool) {
		t.Helper()
		info.Settings = []debug.BuildSetting{{Key: "-ldflags", Value: flags}, {Key: "-trimpath", Value: trim}}
		if got := maySet(info, "a/b%2ev1.x"); got != want {
			t.Errorf("-ldflags=%q -trimpath=%q: %v", flags, trim, got)
		}
	}
	check("", "", false)
	check("", "true", true)
	check("-s -w", "true", false)
	check("-X a/b.v1.x=1", "", true)
	check("-X=a/b.v1.x=1", "", true)
	check(`-X 'a/b.v1.x=one two'`, "", true)
	check(`-X="a/b.v1.x=1"`, "", true)
	check("-X a/b.v1.xy=1", "", false)
}

func TestNotComparable(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": plainSrc})
	f, s := b.p.Named("main.scale")[0], b.pkgs["main"].Named("main.scale")[0]
	with := func(change func(*Sym, *Archive)) *Sym {
		c, a := *s, *s.from
		c.from = &a
		change(&c, &a)
		return &c
	}
	cases := map[string]struct {
		s    *Sym
		want Answer
		code string
	}{
		"nothing":       {nil, Unknown, "no-bytes"},
		"no bytes":      {with(func(c *Sym, _ *Archive) { c.def = nil }), Unknown, "no-bytes"},
		"data":          {with(func(c *Sym, _ *Archive) { c.Kind = Data }), Unknown, "no-bytes"},
		"other arch":    {with(func(_ *Sym, a *Archive) { a.GOARCH = "arm64" }), Unknown, "version"},
		"other system":  {with(func(_ *Sym, a *Archive) { a.GOOS = "darwin" }), Unknown, "version"},
		"other version": {with(func(_ *Sym, a *Archive) { a.GoVersion = "go1.18.10" }), Unknown, "version"},
		"mad size":      {with(func(c *Sym, _ *Archive) { c.Size = 1 << 40 }), Unknown, "no-bytes"},
		"longer":        {with(func(c *Sym, _ *Archive) { c.Size += 64 }), Different, "code"},
		"shorter": {with(func(c *Sym, _ *Archive) {
			d := *c.def
			c.Size, d.Data, d.Relocs = 8, d.Data[:8], nil
			c.def = &d
		}), Different, ""},
	}
	for name, x := range cases {
		r := CompareLinked(b.p, f, x.s)
		if r.Answer != x.want || x.code != "" && !strings.Contains(codes(r), x.code) {
			t.Errorf("%s: %v %v", name, r.Answer, r.Why)
		}
	}
}

func TestNamesContradict(t *testing.T) {
	n := (&Program{}).NewNames()
	old, cur := &Archive{}, &Archive{}
	d1, d2, d3 := &objfile.Sym{}, &objfile.Sym{}, &objfile.Sym{}
	named := func(name string, addr uint64, sized bool) varRef {
		return varRef{id: varID{name: name}, from: old, label: name, addr: addr, sized: sized}
	}
	unnamed := func(d *objfile.Sym, from *Archive, addr uint64) varRef {
		return varRef{id: varID{def: d}, from: from, addr: addr, sized: true}
	}
	steps := []struct {
		ref  varRef
		fits bool
	}{
		{named("a", 8, true), true},
		{named("a", 8, true), true},
		{named("a", 16, true), false},
		{named("b", 8, true), false},
		{named("c", 8, false), true}, // a variable without a known size may share its address
		{unnamed(d1, old, 24), true},
		{unnamed(d1, old, 32), false}, // one object at two addresses
		{unnamed(d2, old, 24), false}, // two objects at one
		{unnamed(d3, cur, 24), true},  // the definition of another build may be the same object
		{unnamed(d2, old, 8), false},  // a variable is there
	}
	for i, s := range steps {
		if err := n.add(s.ref); (err == nil) != s.fits {
			t.Errorf("step %d: %v", i, err)
		}
	}
}
