package gofp

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fixcheck/internal/objfile"
)

// Each type, and whether its name can be read from a program.
var namedTypes = []struct {
	text string
	ok   bool
}{
	{"int", true}, {"error", true}, {"any", true}, {"unsafe.Pointer", true}, {"[]byte", true}, {"[3]int", true}, {"chan int", true},
	{"io.Writer", true}, {"io.Reader", true}, {"*os.File", true}, {"**os.File", true}, {"time.Duration", true}, {"sync.Mutex", true},
	{"http.Header", true}, {"textproto.MIMEHeader", true}, {"net.IP", true}, {"net.IPMask", true}, {"http.HandlerFunc", true},
	{"[]io.Writer", true}, {"[4]time.Duration", true}, {"[5]time.Duration", true}, {"map[string]net.IP", true}, {"map[string]net.IPMask", true},
	{"func()", true}, {"func(io.Writer, ...string) (int, error)", true}, {"func(io.Writer, []string) (int, error)", true},
	{"func(io.Reader) error", true}, {"yaml.Node", true}, {"other.Node", true}, {"*yaml.Array", true}, {"yaml.Chan", true}, {"yaml.Map", true},
	{"yaml.List[int]", false}, {"yaml.List[string]", false}, {"struct{ A io.Writer }", false}, {"interface{ Do(io.Writer) }", false},
	{"chan io.Writer", false},
}

// Every type is held against every name. The right name must never be Different, a wrong one never Same.
func TestTypeNames(t *testing.T) {
	src := "package main\n\nimport (\n\t\"io\"\n\t\"net\"\n\t\"net/http\"\n\t\"net/textproto\"\n\t\"os\"\n\t\"sync\"\n\t\"time\"\n\t\"unsafe\"\n" +
		"\tother \"main/other/yaml.v3\"\n\t\"main/yaml.v3\"\n)\n\nvar (\n\t_ io.Writer\n\t_ net.IP\n\t_ http.Header\n\t_ textproto.MIMEHeader\n" +
		"\t_ os.File\n\t_ sync.Mutex\n\t_ time.Duration\n\t_ unsafe.Pointer\n\t_ other.Node\n\t_ yaml.Node\n)\n\ntype box struct{ v any }\n\n" +
		"func main() {\n\tn := len(os.Args)\n"
	funcs := ""
	for i, x := range namedTypes {
		src += fmt.Sprintf("\tprintln(f%d(n) == nil)\n", i)
		funcs += fmt.Sprintf("//go:noinline\nfunc f%d(n int) any { return new([2]%s) }\n\n", i, x.text)
	}
	lib := "type Node struct{ A int }\n\ntype List[T any] struct{ A T }\n\ntype Array [2]int\n\ntype Chan chan int\n\ntype Map map[string]int\n"
	files := map[string]string{"main.go": src + "}\n\n" + funcs, "yaml.v3/a.go": "package yaml\n\n" + lib, "other/yaml.v3/a.go": "package yaml\n\n" + lib}
	for _, tc := range lcToolchains(t) {
		for _, o := range modes() {
			t.Run(tc.name+"/"+o.String(), func(t *testing.T) { typeNames(t, tc.build(t, o, files)) })
		}
	}
}

func typeNames(t *testing.T, b built) {
	type found struct {
		name string
		addr uint64
	}
	var all []found
	for i := range namedTypes {
		s := b.pkgs["main"].Named(fmt.Sprintf("main.f%d", i))[0]
		c := &linkCmp{p: b.p, f: b.p.Named(s.Key.Name)[0], s: s, seen: map[seenKey]bool{}}
		c.run()
		// new([2]T) needs the pointer type; two steps lead from it to T.
		at := uint64(0)
		name := ""
		for _, it := range c.queue {
			if rest, ok := cutType(it.t.Name); ok && strings.HasPrefix(rest, "*[2]") && at == 0 {
				name = rest[len("*[2]"):]
				at = elem(t, b.p, elem(t, b.p, it.addr))
			}
		}
		if at == 0 {
			t.Fatalf("no type found in f%d: %v", i, c.queue)
		}
		all = append(all, found{name, at})
	}
	for i, x := range all {
		got, ok := b.p.typeName(x.addr)
		if ok != namedTypes[i].ok || ok && got != x.name {
			t.Errorf("%s: the program says %q %v, the compiler %q", namedTypes[i].text, got, ok, x.name)
		}
		for k, y := range all {
			c := &linkCmp{p: b.p, seen: map[seenKey]bool{}}
			c.typeData(dataItem{t: objfile.Target{Name: "type:" + y.name, Known: true}, addr: x.addr})
			r := c.result()
			if i == k && r.Answer == Different || i != k && r.Answer == Same {
				t.Errorf("type %s against the name %s: %v %v", x.name, y.name, r.Answer, r.Why)
			}
			if namedTypes[i].ok && namedTypes[k].ok && r.Answer == Unknown {
				t.Errorf("type %s against the name %s: %v", x.name, y.name, r.Why)
			}
		}
	}
}

// elem follows a pointer or array type to its element, which is at byte 48 of both.
func elem(t *testing.T, p *Program, addr uint64) uint64 {
	t.Helper()
	b, ok := p.lp.Bytes(addr+48, 8)
	if !ok {
		t.Fatalf("no type at %#x", addr)
	}
	return le.Uint64(b)
}

// A damaged file must not lead to a crash or an endless walk.
func TestTypeNameOfNothing(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": plainSrc})
	for _, f := range b.p.Funcs() {
		for at := range uint64(16) {
			b.p.typeName(f.lf.Entry + at)
		}
	}
	if s, ok := b.p.typeName(0); ok {
		t.Errorf("a type at address 0: %q", s)
	}
}

// In a crafted file a type can hold itself, twice or 64 times. The walk must end soon.
func TestTypeNameInCircles(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": `package main

var room = [3][80]uint64{{1}, {1}, {1}}

func main() { println(room[len(room)-1][3]) }
`})
	f, err := elf.Open(b.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(syms, func(s elf.Symbol) bool { return s.Name == "main.room" })
	if i < 0 {
		t.Fatal("no main.room")
	}
	room, sec := syms[i].Value, f.Sections[syms[i].Section]
	file, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	// Word 2 holds the kind in its last byte. A map has its key at word 6 and its element at word 7, a pointer its element
	// at word 6, and a function 64 parameters from word 7 on.
	for k, words := range []map[int]uint64{{6: 0, 7: 0}, {6: 0}, {6: 64}} {
		at := room + uint64(k)*640
		set := func(word int, v uint64) { le.PutUint64(file[at-sec.Addr+sec.Offset+uint64(word)*8:], v) }
		set(2, []uint64{kindMap, kindPointer, kindFunc}[k]<<56)
		for w, v := range words {
			if v == 0 {
				v = at
			}
			set(w, v)
		}
		for w := 7; k == 2 && w < 7+64; w++ {
			set(w, at)
		}
	}
	crafted := filepath.Join(t.TempDir(), "crafted")
	if err := os.WriteFile(crafted, file, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := OpenProgram(crafted)
	if err != nil {
		t.Fatal(err)
	}
	for k := range uint64(3) {
		if head, ok := p.lp.Bytes(room+k*640, 24); !ok || head[23] == 0 {
			t.Fatalf("type %d was not written: %v %v", k, head, ok)
		}
		start := time.Now()
		if name, ok := p.typeName(room + k*640); ok {
			t.Errorf("type %d has the name %.80q", k, name)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("type %d: %v", k, d)
		}
	}
}
