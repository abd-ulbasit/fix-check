package gofp

import (
	"slices"
	"strings"
	"testing"

	"fixcheck/internal/objfile"
)

const stackMapSrc = `package main

import (
	"runtime"
	"unsafe"
)

type big struct{ a [64]int }

//go:noinline
func get() unsafe.Pointer { return unsafe.Pointer(&big{}) }

//go:noinline
func work() { runtime.GC() }

//go:noinline
func show(p unsafe.Pointer) { println((*big)(p).a[7]) }

//go:noinline
func run() {
	u := unsafe.Pointer(get())
	work()
	show(unsafe.Pointer(u))
}

func main() { run() }
`

const keepAliveSrc = `package main

import "runtime"

type file struct{ fd int }

//go:noinline
func prepare() { println("prepare") }

//go:noinline
func use(fd int) int { runtime.GC(); return fd + 1 }

//go:noinline
func (f *file) read() int {
	prepare()
	r := use(f.fd)
	runtime.KeepAlive(f)
	return r
}

func main() { println((&file{1}).read()) }
`

const stackObjectSrc = `package main

type pair struct {
	p *int
	q uintptr
	r uintptr
}

//go:noinline
func fill(x *pair) { x.q = 1 }

//go:noinline
func hold() uintptr {
	var x pair
	fill(&x)
	return x.q
}

func main() { println(hold()) }
`

// The same instructions, and another answer to "what is a pointer here?": the garbage collector frees what is still
// in use. Found in review.
func metaTraps() []trap {
	return []trap{
		edit("pointer kept as a number", stackMapSrc, "u := unsafe.Pointer(get())", "u := uintptr(get())", "main.run"),
		edit("no KeepAlive", keepAliveSrc, "\truntime.KeepAlive(f)\n", "\t_ = runtime.KeepAlive\n", "main.(*file).read"),
		edit("other stack object", stackObjectSrc, "p *int\n\tq uintptr\n\tr uintptr",
			"p uintptr\n\tq uintptr\n\tr *int", "main.hold"),
	}
}

// The code of main.run is equal in every release, so only the metadata can tell.
func TestStackMapIsMeta(t *testing.T) {
	tr := metaTraps()[0]
	for _, tc := range lcToolchains(t) {
		for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
			b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(tr.before)))}
			b.p, _ = tc.link(t, o, lcModule(t, clone(tr.after)))
			if r := b.named(t, b.pkgs["main"], "main.run", nil); r.Answer != Different || codes(r) != "meta" {
				t.Errorf("%s %s: main.run is %v %v, want a difference in meta", tc.name, o, r.Answer, r.Why)
			}
		}
	}
}

// Assembly functions have no stack maps of their own: the compiler makes them from the declaration in Go.
func TestAssemblyMeta(t *testing.T) {
	before := asmTrap().before
	after := clone(before)
	after["main.go"] = strings.NewReplacer("a, b int) int", "a int, b *int) int", "sink, 2", "sink, nil").Replace(asmGo)
	for _, tc := range lcToolchains(t) {
		for _, o := range []opts{{arch: "amd64"}, {arch: "arm64", strip: true}} {
			b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(before)))}
			b.p, _ = tc.link(t, o, lcModule(t, clone(after)))
			body := slices.IndexFunc(b.p.Named("main.add"), func(f *LinkedFunc) bool { return !f.Wrapper })
			def := slices.IndexFunc(b.pkgs["main"].Named("main.add"), func(s *Sym) bool { return s.Key.ABI == ABI0 })
			r := CompareLinked(b.p, b.p.Named("main.add")[body], b.pkgs["main"].Named("main.add")[def])
			if r.Answer != Different || codes(r) != "meta" {
				t.Errorf("%s %s: %v %v", tc.name, o, r.Answer, r.Why)
			}
		}
	}
}

// An assembly function that no Go file declares names maps of its arguments that nobody makes. The linker drops them
// from Go 1.22 on. If the program has them after all, another package may have made them: that is not certain.
func TestAssemblyWithoutDeclaration(t *testing.T) {
	src := asmTrap().before
	src["b_amd64.s"] = "#include \"textflag.h\"\nTEXT ·bare(SB),NOSPLIT,$0-8\n\tMOVQ $1, ret+0(FP)\n\tRET\n" +
		"DATA ·hook(SB)/8, $·bare(SB)\nGLOBL ·hook(SB), RODATA, $8\n"
	src["main.go"] = strings.Replace(asmGo, "var sink int", "var sink int\nvar hook uintptr", 1) + "\nfunc init() { println(hook) }\n"
	declared := clone(src)
	declared["main.go"] += "\nfunc bare() int\n"
	tc, o := lcLocal(t), opts{arch: "amd64"}
	b := built{pkgs: tc.compiled(t, o, lcModule(t, clone(src)))}
	for want, files := range map[Answer]map[string]string{Same: src, Unknown: declared} {
		b.p, _ = tc.link(t, o, lcModule(t, clone(files)))
		if r := b.named(t, b.pkgs["main"], "main.bare", nil); r.Answer != want {
			t.Errorf("main.bare is %v %v, want %v", r.Answer, r.Why, want)
		}
	}
}

// Every part of the record on its own: one change in the compiled function, and what is said about it.
func TestMetaParts(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": stackMapSrc})
	f, s := b.p.Named("main.run")[0], b.pkgs["main"].Named("main.run")[0]
	other := objfile.Target{Known: true, Name: "gclocals·x", Local: &objfile.Sym{Size: 8, Data: []byte("otherabc"), ContentAddressed: true}}
	cases := map[string]struct {
		change func(*objfile.FuncInfo)
		want   Answer
	}{
		"nothing":            {func(i *objfile.FuncInfo) {}, Same},
		"arguments":          {func(i *objfile.FuncInfo) { i.Args += 8 }, Different},
		"flags":              {func(i *objfile.FuncInfo) { i.Flags ^= 2 }, Different},
		"frame size":         {func(i *objfile.FuncInfo) { i.PCSP = []byte{2, 1, 0} }, Different},
		"no frame size":      {func(i *objfile.FuncInfo) { i.PCSP = nil }, Different},
		"pc table":           {func(i *objfile.FuncInfo) { i.PCData[1] = []byte{2, 1, 0} }, Different},
		"one table less":     {func(i *objfile.FuncInfo) { i.PCData = i.PCData[:1] }, Different},
		"one table more":     {func(i *objfile.FuncInfo) { i.PCData = append(i.PCData, nil, nil, nil, nil, nil) }, Different},
		"pointer map":        {func(i *objfile.FuncInfo) { i.FuncData[0] = other }, Different},
		"no pointer map":     {func(i *objfile.FuncInfo) { i.FuncData[0] = objfile.Target{Nil: true} }, Different},
		"one map less":       {func(i *objfile.FuncInfo) { i.FuncData = i.FuncData[:1] }, Different},
		"map without a name": {func(i *objfile.FuncInfo) { i.FuncData[0] = objfile.Target{Why: "test"} }, Unknown},
		"map not at hand":    {func(i *objfile.FuncInfo) { i.FuncData[0].Local = nil }, Unknown},
		"new map":            {func(i *objfile.FuncInfo) { i.FuncData = append(i.FuncData, other) }, Different},
	}
	for name, x := range cases {
		info, def, sym := *s.def.Func, *s.def, *s
		info.PCData, info.FuncData = slices.Clone(info.PCData), slices.Clone(info.FuncData)
		x.change(&info)
		def.Func, sym.def = &info, &def
		if r := CompareLinked(b.p, f, &sym); r.Answer != x.want || x.want != Same && codes(r) != "meta" {
			t.Errorf("%s: %v %v, want %v", name, r.Answer, r.Why, x.want)
		}
	}
}
