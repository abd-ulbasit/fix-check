package linked

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func fakeSpecs() []fakeSpec {
	var out []fakeSpec
	for _, minor := range []int{18, 19, 20, 25, 26, 27} {
		for _, arch := range arches {
			out = append(out, fakeSpec{minor, arch, false}, fakeSpec{minor, arch, true})
		}
	}
	return out
}

func TestFakeLayouts(t *testing.T) {
	for _, s := range fakeSpecs() {
		t.Run(fmt.Sprint(s), func(t *testing.T) {
			data := fakeProgram(s)
			p, err := Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range p.Funcs() {
				got = append(got, fmt.Sprintf("%s %q %q %#x %d %v %d", f.Name, f.FullName, f.ABI, f.Entry, f.End-f.Entry, f.Wrapper, f.StartLine))
			}
			start := 7
			if s.minor < 20 {
				start = -1
			}
			want := []string{
				fmt.Sprintf(`runtime.systemstack "runtime.systemstack" "ABI0" 0x401000 16 false %d`, start),
				fmt.Sprintf(`main.main "main.main" "" 0x401010 16 false %d`, start),
				fmt.Sprintf(`main.wrap "" "" 0x401020 16 true %d`, start),
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("funcs:\n%q\nwant\n%q", got, want)
			}
			main := p.Funcs()[1]
			inlStart := int32(3)
			if s.minor < 20 {
				inlStart = -1
			}
			wantInl := []InlRange{{8, 16, []InlFrame{{"main.inlined", 4, inlStart}}}}
			if main.InlineErr != nil || !reflect.DeepEqual(main.Inline, wantInl) || !p.Mentions("main.inlined") {
				t.Fatalf("inline %+v %v", main.Inline, main.InlineErr)
			}
			lines, err := p.Lines(main)
			if err != nil || !reflect.DeepEqual(lines, []Line{{0, "main.go", 10}}) {
				t.Fatalf("lines %v %v", lines, err)
			}
			order, err := p.InitOrder()
			if err != nil || !reflect.DeepEqual(order, []string{"main"}) {
				t.Fatalf("init order %v %v", order, err)
			}
			if name, _, _, ok := p.DataSymbol(fakeData + tasksAt + 20); !ok || name != "main.table" {
				t.Errorf("data symbol %q %v", name, ok)
			}
			if name, _, _, ok := p.DataSymbol(fakeData + tasksAt + 52); !ok || name != "main.around" {
				t.Errorf("outer data symbol %q %v", name, ok)
			}
			if name, _, _, ok := p.DataSymbol(fakeData + tasksAt + 60); ok {
				t.Errorf("one of two equal symbols was chosen: %q", name)
			}
			if _, _, _, ok := p.DataSymbol(fakeData + 8); ok {
				t.Error("a carrier symbol was given as the data symbol")
			}
			if !p.InBSS(fakeData+dataSize) || p.InBSS(fakeData) || p.InBSS(fakeText+80) {
				t.Error("InBSS")
			}
			if p.Types() != fakeData+typesAt || p.Text() != fakeText || p.ROData() != fakeData+rodataAt {
				t.Errorf("types %#x, text %#x, read-only data %#x", p.Types(), p.Text(), p.ROData())
			}
			if w, _ := p.Bytes(fakeData+tasksAt, 8); le.Uint64(w) != fakeData+tasksAt+8 {
				t.Errorf("pointer not relocated: %x", w)
			}
		})
	}
}

// parseAll calls everything, so that hostile input reaches every reader.
func parseAll(data []byte) (*Program, error) {
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	for i, f := range p.Funcs() {
		if i < 100 {
			p.Lines(f)
			p.Bytes(f.Entry, int(f.End-f.Entry))
			p.DataSymbol(f.Entry)
		}
		p.FuncAt(f.Entry)
	}
	p.InitOrder()
	return p, nil
}

// allocated measures the bytes asked for while reading data.
func allocated(data []byte) uint64 {
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	parseAll(data)
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// Every cut and every changed byte of the hand-made program must end in an
// answer or an error, and may not ask for much more memory than the input.
func TestDamagedPrograms(t *testing.T) {
	for _, s := range []fakeSpec{{18, "amd64", true}, {27, "arm64", false}} {
		data := fakeProgram(s)
		limit := uint64(64*len(data) + 4<<20)
		worst := uint64(0)
		check := func(d []byte, what string, i int) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%v %s %d: panic %v", s, what, i, r)
				}
			}()
			if i%97 == 0 {
				worst = max(worst, allocated(d))
			} else {
				parseAll(d)
			}
		}
		for i := range data {
			check(data[:i], "cut at", i)
			for _, x := range []byte{0xff, 0x01, 0x80} {
				d := bytes.Clone(data)
				d[i] ^= x
				check(d, "changed", i)
			}
			if i+8 <= len(data) && i%8 == 0 {
				for _, v := range []uint64{^uint64(0), 1 << 62, 1 << 32, uint64(len(data))} {
					d := bytes.Clone(data)
					put64(d, i, v)
					check(d, "word", i)
				}
			}
		}
		if worst > limit {
			t.Errorf("%v: %d bytes allocated for %d bytes of input", s, worst, len(data))
		}
	}
}

func TestRefusals(t *testing.T) {
	good := fakeSpec{26, "amd64", false}
	gofunc := dataOff + moduleOff + 40*8
	for name, c := range map[string]struct {
		change func(d []byte)
		want   string
	}{
		"not ELF":                  {func(d []byte) { d[0] = 0 }, "not a 64-bit"},
		"machine":                  {func(d []byte) { d[18] = 3 }, "machine 3"},
		"object file":              {func(d []byte) { d[16] = 1 }, "not a program"},
		"no build info":            {func(d []byte) { d[dataOff] = 0 }, "build info"},
		"new Go":                   {func(d []byte) { copy(d[dataOff+33:], "go1.99.1") }, "unsupported Go version"},
		"magic of another release": {func(d []byte) { put(d, dataOff+pclnAt, magic118) }, "no pclntab"},
		"no moduledata":            {func(d []byte) { put64(d, dataOff+moduleOff+22*8, fakeText+1) }, "found 0"},
		"two moduledata":           {func(d []byte) { copy(d[dataOff+0xa00:], d[dataOff+moduleOff:dataOff+moduleOff+0x160]) }, "found 2"},
		"no wrapper id":            {func(d []byte) { d[dataOff+pclnAt+headerSize+1] = 'x' }, "which functions are wrappers"},
	} {
		d := fakeProgram(good)
		c.change(d)
		if _, err := Parse(d); err == nil || !bytes.Contains([]byte(err.Error()), []byte(c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// These leave the functions readable but the inline trees unknown.
	for name, change := range map[string]func(d []byte){
		"gofunc word":    func(d []byte) { put64(d, gofunc, fakeData+gofuncAt+16) },
		"record padding": func(d []byte) { d[dataOff+gofuncAt+1] = 1 },
		"record name":    func(d []byte) { put(d, dataOff+gofuncAt+4, 42) },
		"record call":    func(d []byte) { put(d, dataOff+gofuncAt+8, 16) },
		"record loop":    func(d []byte) { put(d, dataOff+gofuncAt+8, 12) },
		"text symbol":    func(d []byte) { put64(d, symbolAt(d, "runtime.text")+8, fakeText+1) },
		"go:func symbol": func(d []byte) {
			i := bytes.Index(d, []byte("main..inittask"))
			copy(d[i:], "go:func.*\x00")
		},
	} {
		d := fakeProgram(good)
		change(d)
		p, err := Parse(d)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		f := p.Funcs()[1]
		if f.InlineErr == nil || f.Inline != nil || p.InlineUnknown() != 1 {
			t.Errorf("%s: inline %+v, error %v", name, f.Inline, f.InlineErr)
		}
	}
	// Before 1.20 the record also states its parent, which must agree.
	d := fakeProgram(fakeSpec{19, "amd64", false})
	put(d, dataOff+gofuncAt, 5)
	if p, err := Parse(d); err != nil || p.InlineUnknown() != 1 {
		t.Errorf("wrong parent accepted: %v", err)
	}
	// If it is a possible one, it counts, and not the pc table: this call says that it is made at offset 12, which is inside
	// of itself, and that nothing is around it.
	d = fakeProgram(fakeSpec{19, "amd64", false})
	put(d, dataOff+gofuncAt+16, 12)
	p, err := Parse(d)
	if err != nil || p.InlineUnknown() != 0 || !p.Mentions("main.inlined") {
		t.Fatalf("a compiler bug makes the names unknown: %v", err)
	}
	if f := p.Funcs()[1]; f.InlineErr != nil || len(f.Inline) != 1 || len(f.Inline[0].Stack) != 1 || f.Inline[0].Stack[0].ParentPC != 12 {
		t.Errorf("inline %+v, error %v", f.Inline, f.InlineErr)
	}
	put(d, dataOff+gofuncAt+16, 1<<20)
	if p, err := Parse(d); err != nil || p.InlineUnknown() != 1 {
		t.Errorf("a call outside of the function was accepted: %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(filepath.Join(testDir, "nothing")); err == nil {
		t.Error("missing file opened")
	}
	p := filepath.Join(testDir, "text")
	os.WriteFile(p, []byte("hello"), 0o644)
	if _, err := Open(p); err == nil {
		t.Error("text file opened")
	}
}
