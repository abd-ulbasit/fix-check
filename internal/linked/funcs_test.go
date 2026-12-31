package linked

import (
	"bufio"
	"bytes"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

type nmSym struct {
	addr, size uint64
	typ, name  string
}

func nm(t *testing.T, path string) []nmSym {
	t.Helper()
	out, err := exec.Command("go", "tool", "nm", "-n", "-size", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var r []nmSym
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		a, err1 := strconv.ParseUint(f[0], 16, 64)
		s, err2 := strconv.ParseUint(f[1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		r = append(r, nmSym{a, s, f[2], strings.Join(f[3:], " ")})
	}
	return r
}

// dot writes a name as the linker does in the symbol table.
func dot(name string) string { return strings.ReplaceAll(name, "·", ".") }

// collapse writes every bracketed part as [...], as pclntab does up to Go 1.20.
// Only programs that old are compared this way.
func collapse(p *Program, name string) string {
	if p.minor > 20 {
		return name
	}
	var b strings.Builder
	depth := 0
	for _, c := range name {
		switch {
		case c == '[':
			if depth == 0 {
				b.WriteString("[...]")
			}
			depth++
		case c == ']':
			depth--
		case depth == 0:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func base(name string) string {
	return strings.TrimSuffix(strings.TrimSuffix(name, ".abi0"), ".abiinternal")
}

// checkAgainstNM demands that the text symbols and the functions are the same list.
func checkAgainstNM(t *testing.T, p *Program, syms []nmSym) {
	t.Helper()
	text := map[uint64]nmSym{}
	for _, s := range syms {
		if (s.typ == "T" || s.typ == "t") && s.size > 0 {
			text[s.addr] = s
		}
	}
	bad := 0
	for _, f := range p.Funcs() {
		s, ok := text[f.Entry]
		delete(text, f.Entry)
		if f.End == f.Entry && strings.HasPrefix(f.Name, "go:textfips") {
			continue
		}
		if !ok || s.size != f.End-f.Entry || collapse(p, base(s.name)) != dot(f.Name) || f.FullName != base(s.name) {
			if bad++; bad < 8 {
				t.Errorf("func %q full %q at %#x size %d, nm has %v %+v", f.Name, f.FullName, f.Entry, f.End-f.Entry, ok, s)
			}
		}
	}
	for _, s := range text {
		if bad++; bad < 16 {
			t.Errorf("nm symbol not a func: %+v", s)
		}
	}
	if bad > 0 {
		t.Errorf("%d differences in %d funcs", bad, len(p.Funcs()))
	}
}

func TestFuncsAgainstNM(t *testing.T) {
	for _, arch := range arches {
		for _, mode := range []string{"", "pie"} {
			t.Run(arch+mode, func(t *testing.T) {
				symName, stripName := "sym", "stripped"
				if mode == "pie" {
					symName, stripName = "pie", "piestripped"
				}
				path := testProg(t, arch, symName)
				full := open(t, path)
				if full.Arch() != arch || !full.HasSymbols() || full.Build() == nil {
					t.Fatalf("arch %q symbols %v", full.Arch(), full.HasSymbols())
				}
				checkAgainstNM(t, full, nm(t, path))
				bare := open(t, testProg(t, arch, stripName))
				if bare.HasSymbols() {
					t.Fatal("stripped program has symbols")
				}
				a, b := full.Funcs(), bare.Funcs()
				if len(a) != len(b) || len(a) < 1000 {
					t.Fatalf("%d funcs with symbols, %d stripped", len(a), len(b))
				}
				for i := range a {
					x, y := a[i], b[i]
					if x.Name != y.Name || x.Entry != y.Entry || x.End != y.End || x.Wrapper != y.Wrapper || y.FullName != "" || y.ABI != "" && y.ABI != x.ABI || x.InlineErr != nil || y.InlineErr != nil {
						t.Fatalf("func %d: %+v / %+v", i, *x, *y)
					}
				}
			})
		}
	}
}

func TestWrappersABIAndLookup(t *testing.T) {
	for _, arch := range arches {
		p := open(t, testProg(t, arch, "sym"))
		add := p.Named("prog/asm.Add")
		if len(add) != 2 {
			t.Fatalf("%s: %d definitions of asm.Add", arch, len(add))
		}
		var wrappers, abi0 int
		for _, f := range add {
			if f.Wrapper {
				wrappers++
				if f.ABI != "ABIInternal" {
					t.Errorf("wrapper has ABI %q", f.ABI)
				}
			}
			if f.ABI == "ABI0" {
				abi0++
				if f.Wrapper {
					t.Error("assembly body marked as wrapper")
				}
			}
		}
		if wrappers != 1 || abi0 != 1 {
			t.Fatalf("%s: %d wrappers, %d ABI0", arch, wrappers, abi0)
		}
		f := p.Named("main.outer")[0]
		if g, off, ok := p.FuncAt(f.Entry + 5); !ok || g != f || off != 5 {
			t.Errorf("FuncAt inside: %v %d %v", g, off, ok)
		}
		if g, _, ok := p.FuncAt(f.End); ok && g == f {
			t.Error("FuncAt end belongs to the function")
		}
		if _, _, ok := p.FuncAt(1); ok {
			t.Error("FuncAt(1)")
		}
		if _, _, ok := p.FuncAt(^uint64(0)); ok {
			t.Error("FuncAt(max)")
		}
		for _, n := range []string{"main.outer", "main.middle", "main.inner", "main.alpha"} {
			if !p.Mentions(n) {
				t.Errorf("%s: Mentions(%s) false", arch, n)
			}
		}
		if len(p.Named("main.middle")) != 0 || p.Mentions("main.nothing") || p.InlineUnknown() != 0 {
			t.Errorf("%s: middle %d unknown %d", arch, len(p.Named("main.middle")), p.InlineUnknown())
		}
		var names []string
		for _, r := range f.Inline {
			var s []string
			for _, fr := range r.Stack {
				s = append(s, fr.Name)
				if fr.StartLine <= 0 {
					t.Errorf("start line %d", fr.StartLine)
				}
			}
			names = append(names, strings.Join(s, "<"))
		}
		all := " " + strings.Join(names, " ") + " "
		if !strings.Contains(all, " main.inner<main.middle ") || f.StartLine <= 0 {
			t.Errorf("%s: inline of outer: %s (start %d)", arch, all, f.StartLine)
		}
	}
}

func TestBytesAndData(t *testing.T) {
	for _, arch := range arches {
		for _, k := range []string{"sym", "pie"} {
			path := testProg(t, arch, k)
			p := open(t, path)
			syms := map[string]nmSym{}
			for _, s := range nm(t, path) {
				syms[s.name] = s
			}
			tab, z, g := syms["main.table"], syms["main.zeroes"], syms["main.global"]
			b, ok := p.Bytes(tab.addr, 32)
			if !ok || b[0] != 1 || b[8] != 2 || b[24] != 4 {
				t.Errorf("table bytes %v %v", b, ok)
			}
			if p.InBSS(tab.addr) || !p.InBSS(z.addr) || !p.InBSS(g.addr) {
				t.Errorf("%s %s: InBSS wrong", arch, k)
			}
			if _, ok := p.Bytes(z.addr, 1); ok {
				t.Error("bytes of bss")
			}
			for _, bad := range []struct {
				a uint64
				n int
			}{{1, 1}, {tab.addr, -1}, {tab.addr, 1 << 40}, {^uint64(0), 2}} {
				if _, ok := p.Bytes(bad.a, bad.n); ok {
					t.Errorf("Bytes(%#x, %d) ok", bad.a, bad.n)
				}
			}
			name, start, size, ok := p.DataSymbol(tab.addr + 9)
			if !ok || name != "main.table" || start != tab.addr || size != 32 {
				t.Errorf("DataSymbol: %q %#x %d %v", name, start, size, ok)
			}
			if name, _, _, ok := p.DataSymbol(z.addr + 4095); !ok || name != "main.zeroes" {
				t.Errorf("DataSymbol bss: %q %v", name, ok)
			}
			if _, _, _, ok := p.DataSymbol(1); ok {
				t.Error("DataSymbol(1)")
			}
			order, err := p.InitOrder()
			if err != nil {
				t.Fatal(err)
			}
			at := map[string]int{}
			for i, n := range order {
				at[n] = i + 1
			}
			if at["os"] == 0 || at["crypto/tls"] <= at["os"] || at["main"] <= at["crypto/tls"] {
				t.Errorf("%s %s: init order %v", arch, k, order)
			}
		}
		bare := open(t, testProg(t, arch, "stripped"))
		if _, err := bare.InitOrder(); err == nil {
			t.Error("InitOrder without symbols")
		}
		if _, _, _, ok := bare.DataSymbol(bare.Funcs()[0].Entry); ok {
			t.Error("DataSymbol without symbols")
		}
	}
}
