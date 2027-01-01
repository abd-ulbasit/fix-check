package linked

import (
	"errors"
	"reflect"
	"testing"
)

func TestPCTables(t *testing.T) {
	for name, c := range map[string]struct {
		tab  []byte // behind one byte that belongs to nobody
		want []run
	}{
		"one step":                     {[]byte{2, 16, 0}, []run{{0, 16, 0}}},
		"a step back":                  {[]byte{22, 4, 3, 12, 0}, []run{{0, 4, 10}, {4, 16, 8}}},
		"an empty step":                {[]byte{2, 0, 2, 16, 0}, []run{{0, 16, 1}}},
		"the first value stays":        {[]byte{0, 16, 0}, []run{{0, 16, -1}}},
		"no end":                       {[]byte{2, 16}, nil},
		"cut in a value":               {[]byte{2, 8, 0x80}, nil},
		"cut in a length":              {[]byte{2, 0x80}, nil},
		"a value of more than 32 bits": {[]byte{0x80, 0x80, 0x80, 0x80, 0x10, 16, 0}, nil},
		"longer than the function":     {[]byte{2, 17, 0}, nil},
		"longer in two steps":          {[]byte{2, 9, 2, 9, 0}, nil},
		"a length that wraps around":   {[]byte{2, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1, 0}, nil},
	} {
		got, err := pcRuns(append([]byte{0}, c.tab...), 1, 1, 16, &budget{100})
		if !reflect.DeepEqual(got, c.want) || (err != nil) != (c.want == nil) {
			t.Errorf("%s: %v, %v, want %v", name, got, err, c.want)
		}
	}
	if _, err := pcRuns([]byte{0}, 1, 1, 16, &budget{100}); err == nil {
		t.Error("a table behind the end was read")
	}
	for left, want := range map[int]error{1: errBudget, 2: nil} {
		if _, err := pcRuns([]byte{0, 2, 8, 2, 8, 0}, 1, 1, 16, &budget{left}); !errors.Is(err, want) {
			t.Errorf("two steps with a budget of %d: %v", left, err)
		}
	}
}

// A program whose inline records do not fit together has an unknown inline tree. It never has a shorter one.
func TestInlineTreesThatDoNotFit(t *testing.T) {
	const tree = dataOff + gofuncAt
	record := dataOff + pclnAt + headerSize + 0x80 + 0x60 + 32 + 44 // of main.main
	pctab := dataOff + pclnAt + headerSize + 0x80 + 0x20
	for name, c := range map[string]struct {
		minor  int
		change func(d []byte)
	}{
		"a table without a tree":          {27, func(d []byte) { put(d, record+44+12+12, ^uint32(0)) }},
		"no table":                        {27, func(d []byte) { put(d, record+44+8, 0) }},
		"a table that ends early":         {27, func(d []byte) { d[pctab+10] = 4 }},
		"a tree behind the end":           {27, func(d []byte) { put(d, record+44+12+12, 1<<30) }},
		"padding, second byte":            {27, func(d []byte) { d[tree+2] = 1 }},
		"padding, third byte":             {27, func(d []byte) { d[tree+3] = 1 }},
		"no name":                         {27, func(d []byte) { put(d, tree+4, 0) }},
		"padding of an old record":        {19, func(d []byte) { d[tree+3] = 1 }},
		"an old record inside of itself":  {19, func(d []byte) { put(d, tree, 0) }},
		"an old record with parent of -2": {19, func(d []byte) { put(d, tree, 0xfffe) }},
	} {
		d := fakeProgram(fakeSpec{c.minor, "amd64", false})
		if c.minor == 19 {
			if p, err := Parse(d); err != nil || p.InlineUnknown() != 0 {
				t.Fatal(err)
			}
		}
		c.change(d)
		p, err := Parse(d)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if f := p.Funcs()[1]; f.InlineErr == nil || f.Inline != nil || p.InlineUnknown() != 1 {
			t.Errorf("%s: inline %+v, error %v", name, f.Inline, f.InlineErr)
		}
	}
}

// Mentions says that a function was inlined somewhere. "No" is taken as a fact, so nothing that was read may be left out.
func TestMentionsOfInlinedFunctions(t *testing.T) {
	const tree = dataOff + gofuncAt
	pctab := dataOff + pclnAt + headerSize + 0x80 + 0x20

	d := fakeProgram(fakeSpec{19, "amd64", false})
	d[pctab+7] = 2                                            // call 0, then call 1
	put(d, tree, 0xffff, 0, 3, 1, 1<<20, 0xffff, 0, 3, 41, 4) // call 0 is outside of the function, call 1 is fine
	p, err := Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	if p.InlineUnknown() != 1 || !p.Mentions("main.inlined") {
		t.Errorf("tree that is not usable: %d unknown, mentioned: %v", p.InlineUnknown(), p.Mentions("main.inlined"))
	}

	// Before Go 1.20 a record names its parent. The pc table of this program names the inner call and not the outer one.
	d = fakeProgram(fakeSpec{19, "amd64", false})
	d[pctab+9] = 4
	put(d, tree+20, 0, 0, 3, 1, 8) // runtime.systemstack, inside of call 0
	if p, err = Parse(d); err != nil {
		t.Fatal(err)
	}
	f := p.Funcs()[1]
	if len(f.Inline) != 1 || len(f.Inline[0].Stack) != 2 || f.Inline[0].Stack[1].Name != "main.inlined" {
		t.Fatalf("inline %+v, error %v", f.Inline, f.InlineErr)
	}
	if !p.Mentions("main.inlined") {
		t.Error("the outer call is not mentioned")
	}
}

func TestInitOrderThatDoesNotFit(t *testing.T) {
	for name, change := range map[string]func(d []byte){
		"points at nothing":        func(d []byte) { put64(d, dataOff+tasksAt, 8) },
		"points behind the start":  func(d []byte) { put64(d, dataOff+tasksAt, fakeData+tasksAt+9) },
		"points at something else": func(d []byte) { put64(d, dataOff+tasksAt, fakeData+tasksAt+16) },
		"a list of 7 bytes":        func(d []byte) { put64(d, symbolAt(d, "go:main.inittasks")+16, 7) },
		"a list that is not there": func(d []byte) { put64(d, symbolAt(d, "go:main.inittasks")+8, 1<<40) },
	} {
		d := fakeProgram(fakeSpec{27, "amd64", false})
		change(d)
		p, err := Parse(d)
		if err != nil {
			t.Fatal(err)
		}
		if order, err := p.InitOrder(); err == nil {
			t.Errorf("%s: %v", name, order)
		}
	}
}

func TestDataSymbolAtItsEdges(t *testing.T) {
	p, err := Parse(fakeProgram(fakeSpec{27, "amd64", false}))
	if err != nil {
		t.Fatal(err)
	}
	const table = fakeData + tasksAt + 16
	for addr, want := range map[uint64]string{table: "main.table", table + 31: "main.table", table + 32: "main.around", table + 39: "main.around", table + 48: ""} {
		if name, _, _, ok := p.DataSymbol(addr); name != want || ok != (want != "") {
			t.Errorf("%#x: %q, want %q", addr, name, want)
		}
	}
	// A symbol that starts later but ends earlier hides the ones around it only where it is.
	tab := symtab{data: []symbol{{"outer", 0, 100}, {"inner", 10, 5}}, maxEnd: []uint64{100, 100}}
	for addr, want := range map[uint64]string{9: "outer", 10: "inner", 14: "inner", 15: "outer", 99: "outer", 100: ""} {
		if s, _ := tab.at(addr); s.name != want {
			t.Errorf("%d: %q, want %q", addr, s.name, want)
		}
	}
}
