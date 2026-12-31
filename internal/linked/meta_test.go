package linked

import (
	"errors"
	"reflect"
	"testing"
)

func TestMetaOfFake(t *testing.T) {
	for _, s := range fakeSpecs() {
		p, err := Parse(fakeProgram(s))
		if err != nil {
			t.Fatal(err)
		}
		main := p.Funcs()[1]
		m, err := p.Meta(main)
		if err != nil || len(m.PCData) != 3 || len(m.FuncData) != 4 ||
			!reflect.DeepEqual(m.FuncData, []uint64{0, 0, 0, fakeData + gofuncAt}) {
			t.Errorf("%v: %+v %v", s, m, err)
		}
		if b, ok := p.PCTable(m.PCSP, 3); !ok || b[len(b)-1] != 0 {
			t.Errorf("%v: frame sizes % x %v", s, b, ok)
		}
		if m, err := p.Meta(p.Funcs()[0]); err != nil || m.PCData != nil || m.FuncData != nil {
			t.Errorf("%v: without tables: %+v %v", s, m, err)
		}
	}
}

func TestMetaRefuses(t *testing.T) {
	p, err := Parse(fakeProgram(fakeSpec{26, "amd64", false}))
	if err != nil {
		t.Fatal(err)
	}
	main := p.Funcs()[1]
	if _, ok := p.PCTable(0, 1); ok {
		t.Error("a table at 0, which means there is none")
	}
	if _, ok := p.PCTable(1, -1); ok {
		t.Error("a negative length")
	}
	if _, ok := p.PCTable(1, 1<<30); ok {
		t.Error("a table larger than the program")
	}
	p.gofuncErr = errors.New("not certain")
	if _, err := p.Meta(main); err == nil {
		t.Error("function data without a certain base")
	}
	p.gofuncErr = nil
	p.mod.gofunc = 0
	if _, err := p.Meta(main); err == nil {
		t.Error("function data at address 0")
	}
	main.raw.pcdata = make([]byte, 4*maxTables+4)
	if _, err := p.Meta(main); err == nil {
		t.Error("a record with too many tables")
	}
}

// A range that is empty or turned around says nothing. Then the types are not known, and that is a doubt later.
func TestTypesOutOfOrder(t *testing.T) {
	for _, end := range []uint64{0, fakeData + typesAt, 8} {
		data := fakeProgram(fakeSpec{26, "amd64", false})
		put64(data, dataOff+moduleOff+38*8, end)
		if p, err := Parse(data); err != nil || p.Types() != 0 {
			t.Errorf("end %#x: %v", end, err)
		}
	}
}
