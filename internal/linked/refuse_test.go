package linked

import (
	"slices"
	"strings"
	"testing"
)

// Each case damages one field of a program that is fine otherwise. Reading on would be a guess.
func TestRefusesDamagedFields(t *testing.T) {
	const seg0, seg1, dynSeg = 64, 64 + 56, 64 + 112
	const fOff, fAddr, fFile, fMem = 8, 16, 32, 40 // fields of a program header
	head, mod := dataOff+pclnAt, dataOff+moduleOff
	names := head + headerSize
	pcln := names + 0x80 + 0x10 + 0x10 + 0x40
	pctab := pcln - 0x40
	record := func(i int) int { return pcln + 32 + []int{0, 44, 44 + 28 + 44}[i] }
	section := func(d []byte, i int) int { return int(le.Uint64(d[40:])) + 64*i }
	type change = func(d []byte)
	word := func(at int, v uint64) change { return func(d []byte) { put64(d, at, v) } }
	half := func(at int, v uint32) change { return func(d []byte) { put(d, at, v) } }
	inSection := func(i, at int, v uint64) change { return func(d []byte) { put64(d, section(d, i)+at, v) } }
	noModule, badRecord := "found 0", "function record"
	for name, c := range map[string]struct {
		change change
		want   string
	}{
		"big-endian":                        {func(d []byte) { d[5] = 2 }, "little-endian"},
		"32 bits":                           {func(d []byte) { d[4] = 1 }, "64-bit"},
		"no segments, no table":             {word(32, 0), "no loadable segment"},
		"segment table of nothing":          {func(d []byte) { d[56] = 0 }, "header table"},
		"segment table behind the end":      {word(32, 1<<40), "header table"},
		"segment headers of another size":   {func(d []byte) { d[54] = 57 }, "header table"},
		"segment behind the end":            {word(seg1+fOff, 1<<40), "bad ELF segment"},
		"segment larger in the file":        {word(seg1+fMem, dataSize-1), "bad ELF segment"},
		"segment around the address space":  {word(seg1+fMem, ^uint64(0)-0x1000), "bad ELF segment"},
		"segments overlap":                  {word(seg0+fMem, fakeData-fakeText+1), "overlap"},
		"section headers of another size":   {func(d []byte) { d[58] = 65 }, "header table"},
		"compressed section names":          {func(d []byte) { d[62] = 2; put64(d, section(d, 2)+8, shfCompressed) }, "compressed section name"},
		"compressed symbols":                {inSection(1, 8, shfCompressed), "symbol table section"},
		"symbols behind the end":            {inSection(1, 24, 1<<40), "symbol table section"},
		"compressed symbol names":           {inSection(2, 8, shfCompressed), "symbol table section"},
		"symbol names behind the end":       {inSection(2, 24, 1<<40), "symbol table section"},
		"symbol names nowhere":              {inSection(1, 40, 3), "symbol table section"},
		"two symbol tables":                 {func(d []byte) { copy(d[section(d, 0):], d[section(d, 1):section(d, 2)]) }, "symbol table section"},
		"dynamic segment behind the end":    {word(dynSeg+fOff, 1<<40), "dynamic segment"},
		"relocations of another size":       {word(dataOff+dynAt+40, 25), "relocation table"},
		"relocations behind the end":        {word(dataOff+dynAt+8, fakeData+dataSize-8), "relocation table"},
		"relocation of nothing":             {word(dataOff+relaAt, 1<<40), "not in the file"},
		"module: names elsewhere":           {word(mod+8, fakeData+uint64(names-dataOff)+1), noModule},
		"module: more units than room":      {word(mod+16+24, 1<<40), noModule},
		"module: fewer functions":           {word(head+8, 2), noModule},
		"module: no functions":              {func(d []byte) { put64(d, head+8, 0); put64(d, mod+16+24*5, 1) }, noModule},
		"module: other start":               {word(mod+20*8, fakeText+1), noModule},
		"module: other end":                 {word(mod+21*8, fakeText+47), noModule},
		"module: functions behind the text": {word(mod+23*8, fakeText+47), noModule},
		"module: text of another size":      {word(mod+23*8, fakeText+65), noModule},
		"module: text that cannot run":      {func(d []byte) { d[seg0+4] = 4 }, noModule},
		"module: text elsewhere":            {word(head+24, fakeText+1), noModule},
		"function record behind the end":    {half(pcln+4, 1<<30), badRecord},
		"function record with 2^30 tables":  {half(record(1)+28, 1<<30), "too many tables"},
		"tables of a record behind the end": {half(record(2)+28, 60), badRecord},
		"functions out of order":            {half(pcln+8, 40), "order in ftab"},
		"name inside another name":          {half(record(1)+4, 22), "bad name"},
		"name behind the end":               {half(record(1)+4, 1<<20), "bad name"},
		"pc tables of two lengths":          {func(d []byte) { d[pctab+5] = 15 }, "disagree on the size"},
		"no pc table":                       {func(d []byte) { put(d, record(1)+16, 0, 0, 0) }, "how long"},
		"pc table without an end":           {half(record(1)+16, 1<<20), "main.main"},
	} {
		d := fakeProgram(fakeSpec{25, "amd64", strings.Contains(name, "dynamic") || strings.Contains(name, "relocation")})
		if _, err := Parse(d); err != nil {
			t.Fatal(err)
		}
		c.change(d)
		if _, err := Parse(d); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// symbolAt returns where the entry of a symbol is in the file.
func symbolAt(d []byte, name string) int {
	sections := int(le.Uint64(d[40:]))
	syms, names := int(le.Uint64(d[sections+64+24:])), d[le.Uint64(d[sections+128+24:]):]
	for at := syms; ; at += 24 {
		if n := string(names[le.Uint32(d[at:]):][:len(name)+1]); n == name+"\x00" {
			return at
		}
	}
}

func TestSegmentsInAnyOrder(t *testing.T) {
	d := fakeProgram(fakeSpec{27, "amd64", false})
	a, b := slices.Clone(d[64:120]), slices.Clone(d[120:176])
	copy(d[64:], b)
	copy(d[120:], a)
	if _, err := Parse(d); err != nil {
		t.Error(err)
	}
}

func TestLinesThatAreNotThere(t *testing.T) {
	cu := dataOff + pclnAt + headerSize + 0x80
	lines := cu + 0x20 + 4 // the third table: +11, 16 instructions
	for name, change := range map[string]func(d []byte){
		"unit without the file": func(d []byte) { put(d, cu, ^uint32(0)) },
		"file name inside":      func(d []byte) { put(d, cu, 2) },
		"file name outside":     func(d []byte) { put(d, cu, 1<<20) },
		"negative line":         func(d []byte) { d[lines] = 1 },
	} {
		d := fakeProgram(fakeSpec{27, "amd64", false})
		change(d)
		p, err := Parse(d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if l, err := p.Lines(p.Funcs()[1]); err == nil {
			t.Errorf("%s: %v", name, l)
		}
	}
}

func TestFuncAtItsEdges(t *testing.T) {
	p, err := Parse(fakeProgram(fakeSpec{27, "amd64", false}))
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[uint64]string{fakeText - 1: "", fakeText: "runtime.systemstack", fakeText + 15: "runtime.systemstack", fakeText + 16: "main.main",
		fakeText + 47: "main.wrap", fakeText + 48: ""} {
		f, off, ok := p.FuncAt(addr)
		if ok != (want != "") || ok && (f.Name != want || off != (addr-fakeText)%16) {
			t.Errorf("%#x: %v, %d, %v, want %q", addr, f, off, ok, want)
		}
	}
	if to, ok := p.Leads(p.Funcs()[0]); ok {
		t.Errorf("a normal function leads to %#x", to)
	}
	if _, ok := p.Bytes(fakeText, -1); ok {
		t.Error("less than nothing was read")
	}
	if b, ok := p.Bytes(fakeText, 0); !ok || len(b) != 0 {
		t.Error("nothing could not be read")
	}
}

func TestTwoSymbolsForOneFunction(t *testing.T) {
	sym := func(name string, size uint64) symbol { return symbol{name: name, value: 16, size: size} }
	for name, c := range map[string]struct {
		syms      []symbol
		full, abi string
	}{
		"one":                 {[]symbol{sym("a.F", 8)}, "a.F", ""},
		"with its ABI":        {[]symbol{sym("a.F.abi0", 8)}, "a.F", "ABI0"},
		"with the other ABI":  {[]symbol{sym("a.F.abiinternal", 8)}, "a.F", "ABIInternal"},
		"the same twice":      {[]symbol{sym("a.F", 8), sym("a.F", 8)}, "a.F", ""},
		"another size":        {[]symbol{sym("a.F", 8), sym("a.G", 9)}, "a.F", ""},
		"two names":           {[]symbol{sym("a.F", 8), sym("a.G", 8)}, "", ""},
		"one name, two kinds": {[]symbol{sym("a.F", 8), sym("a.F.abi0", 8)}, "", ""},
	} {
		tab := symtab{funcs: c.syms}
		if full, abi := tab.funcName("a.F", 16, 24); full != c.full || abi != c.abi {
			t.Errorf("%s: %q %q, want %q %q", name, full, abi, c.full, c.abi)
		}
	}
}
