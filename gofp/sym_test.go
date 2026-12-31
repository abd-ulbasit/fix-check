package gofp

import (
	"testing"

	"fixcheck/internal/objfile"
)

func TestPositionalNames(t *testing.T) {
	for name, want := range map[string]bool{
		"": true, "p..stmp_12": true, "p..gobytes.1": true, "p..typeAssert.0": true, "p..interfaceSwitch.3": true,
		"p.F.func1": false, "p..dict.F[int]": false, "p..stmp_x": false, "p.stmp_1": false, "p..inittask": false,
	} {
		if isPositional(name, false) != want {
			t.Errorf("%q", name)
		}
	}
	if !isPositional("type:.namedata.p..3", true) || isPositional("type:.namedata.X.", true) {
		t.Error("numbered name data")
	}
}

func TestPCTables(t *testing.T) {
	// Value 0 for 4 units, then 2 for 1 unit.
	got, ok := pcValues([]byte{2, 4, 4, 1, 0})
	if !ok || len(got) != 2 || got[0] != (pcRange{4, 0}) || got[1] != (pcRange{5, 2}) {
		t.Errorf("%v %v", got, ok)
	}
	if got, ok := pcValues([]byte{1, 4, 0}); !ok || got[0].val != -2 {
		t.Errorf("a step down: %v %v", got, ok)
	}
	for _, cut := range [][]byte{{2}, {0x80}, {2, 4}} {
		if _, ok := pcValues(cut); ok {
			t.Errorf("%v accepted", cut)
		}
	}
	if _, ok := pcValues(nil); !ok {
		t.Error("an empty table is not an error")
	}
}

// Planted: a debug record that does not fit the inline table must not name anything.
func TestDebugNamesMustFit(t *testing.T) {
	info := func(names ...string) *objfile.Sym {
		s := &objfile.Sym{}
		for _, n := range names {
			s.Relocs = append(s.Relocs, objfile.Reloc{Target: objfile.Target{Name: "go:info." + n + "$abstract"}})
		}
		return s
	}
	inl := []objfile.InlCall{{Parent: -1}, {Parent: -1}, {Parent: 0}}
	sym := func(in *objfile.Sym) *objfile.Sym {
		return &objfile.Sym{Func: &objfile.FuncInfo{Inl: inl},
			Aux: []objfile.Aux{{Type: auxDwarfInfo, Target: objfile.Target{Local: in}}}}
	}
	got := debugNames(sym(info("a", "c", "b")))
	if got[0] != "a" || got[2] != "c" || got[1] != "b" {
		t.Errorf("tree order: %v", got)
	}
	if got := debugNames(sym(info("a", "c"))); got != nil {
		t.Errorf("too few entries: %v", got)
	}
	inl[1].Func = objfile.Target{Known: true, Name: "z"}
	if got := debugNames(sym(info("a", "c", "b"))); got != nil {
		t.Errorf("another name than the archive holds: %v", got)
	}
	inl[1].Func = objfile.Target{}
	// Two functions that name one number differently name nothing.
	inl[0].Func, inl[1].Func, inl[2].Func = objfile.Target{Pkg: "q", Index: 1}, objfile.Target{Pkg: "q", Index: 2}, objfile.Target{Pkg: "q", Index: 3}
	b := &builder{a: &Archive{src: &objfile.Archive{Syms: []*objfile.Sym{sym(info("a", "c", "b")), sym(info("x", "c", "b"))}}}}
	b.learnInlined()
	if _, ok := b.inlined[numbered{"q", 1}]; ok {
		t.Error("a disputed name is kept")
	}
	if name, why := b.inlinedName(objfile.Target{Pkg: "q", Index: 3}); name != "c" || why != "" {
		t.Errorf("%q %q", name, why)
	}
}

// Planted: records that cannot be read become doubts in their own part.
func TestUnreadableFunctionRecords(t *testing.T) {
	b := &builder{a: &Archive{}, files: []map[int32]string{{}}}
	res := &Sym{}
	b.function(&objfile.Sym{}, res)
	if len(res.doubts(Meta|Inline|Lines)) != 1 {
		t.Errorf("no function record: %+v", res.Unknown)
	}
	res = &Sym{}
	b.function(&objfile.Sym{Func: &objfile.FuncInfo{PCInline: []byte{2, 4, 0}, PCFile: []byte{2, 4, 0},
		PCLine: []byte{2, 4, 0}, FuncData: []objfile.Target{{Nil: true}, {Why: "no name"}, {Known: true, Name: "q.r"}}}}, res)
	for _, p := range []Parts{Meta, Inline, Lines} {
		if len(res.doubts(p)) == 0 {
			t.Errorf("no doubt for part %d: %+v", p, res.Unknown)
		}
	}
	res = &Sym{}
	b.function(&objfile.Sym{Func: &objfile.FuncInfo{PCInline: []byte{0x80}, PCFile: []byte{2}}}, res)
	if len(res.doubts(Inline)) == 0 || len(res.doubts(Lines)) == 0 {
		t.Errorf("cut tables: %+v", res.Unknown)
	}
}

func TestTargetsWithoutContent(t *testing.T) {
	b := &builder{a: &Archive{}, anonID: map[*objfile.Sym]int{}}
	res := &Sym{}
	s := &objfile.Sym{Relocs: []objfile.Reloc{{Size: 8, Target: objfile.Target{Name: "q..stmp_1", Known: true}},
		{Off: 8, Target: objfile.Target{Name: "l", Static: true, Known: true, ABI: objfile.StaticABI, ABIKnown: true}},
		{Off: 8, Target: objfile.Target{Nil: true, Known: true}}}}
	b.content(s, res, Content)
	if len(res.Unknown) != 2 {
		t.Errorf("doubts %+v", res.Unknown)
	}
	if refs := b.refs(s); len(refs) != 2 || refs[0].Known {
		t.Errorf("refs %+v", refs)
	}
}
