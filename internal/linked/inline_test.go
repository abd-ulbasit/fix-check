package linked

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"slices"
	"strings"
	"testing"
)

// dwarfStacks returns, per function entry, the inline stack at every offset,
// taken from DWARF. DWARF is written separately from pclntab, so it can judge it.
func dwarfStacks(t *testing.T, path string) map[uint64]map[uint64]string {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d, err := f.DWARF()
	if err != nil {
		t.Fatal(err)
	}
	names := map[dwarf.Offset]string{}
	type call struct {
		origin dwarf.Offset
		ranges [][2]uint64
		fn     uint64
	}
	var calls []call // parents come before children
	r := d.Reader()
	var fn uint64
	for {
		e, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if e == nil {
			break
		}
		switch e.Tag {
		case dwarf.TagSubprogram:
			if n, ok := e.Val(dwarf.AttrName).(string); ok {
				names[e.Offset] = n
			}
			fn, _ = e.Val(dwarf.AttrLowpc).(uint64)
		case dwarf.TagInlinedSubroutine:
			rs, err := d.Ranges(e)
			if err != nil {
				t.Fatal(err)
			}
			o, _ := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
			calls = append(calls, call{o, rs, fn})
		}
	}
	out := map[uint64]map[uint64]string{}
	for _, c := range calls {
		m := out[c.fn]
		if m == nil {
			m = map[uint64]string{}
			out[c.fn] = m
		}
		for _, rg := range c.ranges {
			for a := rg[0]; a < rg[1]; a++ {
				if m[a-c.fn] == "" {
					m[a-c.fn] = names[c.origin]
				} else {
					m[a-c.fn] = names[c.origin] + "<" + m[a-c.fn]
				}
			}
		}
	}
	return out
}

func ourStacks(f *Func) map[uint64]string {
	m := map[uint64]string{}
	for _, r := range f.Inline {
		var s []string
		for _, fr := range r.Stack {
			s = append(s, fr.Name)
		}
		for o := r.Start; o < r.End; o++ {
			m[o] = strings.Join(s, "<")
		}
	}
	return m
}

func checkAgainstDWARF(t *testing.T, path string) {
	t.Helper()
	p := open(t, path)
	want := dwarfStacks(t, path)
	bad, funcs, bytesChecked := 0, 0, 0
	for _, f := range p.Funcs() {
		got, w := ourStacks(f), want[f.Entry]
		if len(got) == 0 && len(w) == 0 {
			continue
		}
		// Up to Go 1.19 DWARF has no inlining for generated pointer wrappers.
		if p.minor <= 19 && f.Wrapper && len(w) == 0 {
			continue
		}
		funcs++
		for _, r := range f.Inline {
			for _, fr := range r.Stack {
				if !p.Mentions(fr.Name) {
					t.Errorf("%s: nobody mentions %s", f.Name, fr.Name)
				}
			}
		}
		for o := uint64(0); o < f.End-f.Entry; o++ {
			bytesChecked++
			if got[o] != collapse(p, w[o]) {
				if bad++; bad < 5 {
					t.Errorf("%s+%#x: got %q, DWARF has %q", f.Name, o, got[o], w[o])
				}
				break
			}
		}
	}
	if bad > 0 || funcs < 500 || p.InlineUnknown() != 0 {
		t.Errorf("%d of %d functions with inlining differ, %d unknown", bad, funcs, p.InlineUnknown())
	}
	t.Logf("%d functions, %d bytes agree with DWARF", funcs, bytesChecked)
}

func TestInlineAgainstDWARF(t *testing.T) {
	for _, arch := range arches {
		for _, k := range []string{"sym", "pie"} {
			t.Run(arch+"/"+k, func(t *testing.T) {
				t.Parallel()
				checkAgainstDWARF(t, testProg(t, arch, k))
			})
		}
	}
}

func callerProg(callee string) map[string]string {
	return map[string]string{
		"go.mod": "module prog\n\ngo 1.18\n",
		"main.go": `package main

import "runtime"

func alpha(pc []uintptr) int { return runtime.Callers(1, pc) }
func bravo(pc []uintptr) int { return runtime.Callers(1, pc) }

var N int

func init() {
	var pc [1]uintptr
	N = ` + callee + `(pc[:])
}

func main() { println(N) }
`,
	}
}

func TestSameCodeDifferentInline(t *testing.T) {
	for _, arch := range arches {
		var code [][]byte
		var inl []string
		for _, callee := range []string{"alpha", "bravo"} {
			path, err := buildOne("", callerProg(callee), arch+"-"+callee, arch, "-ldflags=-s -w")
			if err != nil {
				t.Fatal(err)
			}
			p := open(t, path)
			fs := p.Named("main.init.0")
			if len(fs) != 1 || fs[0].InlineErr != nil {
				t.Fatalf("init.0: %v", fs)
			}
			b, _ := p.Bytes(fs[0].Entry, int(fs[0].End-fs[0].Entry))
			code = append(code, b)
			var names []string
			for _, r := range fs[0].Inline {
				for _, fr := range r.Stack {
					if strings.HasPrefix(fr.Name, "main.") {
						names = append(names, fr.Name)
					}
				}
			}
			inl = append(inl, strings.Join(slices.Compact(names), ","))
			if !p.Mentions("main."+callee) || len(p.Named("main."+callee)) != 0 {
				t.Errorf("%s: Mentions(%s)", arch, callee)
			}
		}
		if len(code[0]) == 0 || !bytes.Equal(code[0], code[1]) {
			t.Errorf("%s: code differs:\n%x\n%x", arch, code[0], code[1])
		}
		if inl[0] != "main.alpha" || inl[1] != "main.bravo" {
			t.Errorf("%s: inline %q", arch, inl)
		}
	}
}
