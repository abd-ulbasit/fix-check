package gofp

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// Damaged programs: each five bytes of the input put one byte somewhere into a small program. Nothing may panic or
// run for ever.
func FuzzDamagedProgram(f *testing.F) {
	tc := lcLocal(f)
	o := opts{arch: "amd64"}
	dir := lcModule(f, map[string]string{"main.go": plainSrc})
	_, path := tc.link(f, o, dir)
	good, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	pkg := tc.compiled(f, o, dir)["main"]
	syms := pkg.Named("main.main")
	for _, name := range []string{"main.scale", "main.call", "main.text", "main.ratio"} {
		syms = append(syms, pkg.Named(name)...)
	}
	// Seeds that damage the pc table and the module record, where the addresses of everything come from.
	for i := range 40 {
		var seed []byte
		for j := range 8 {
			seed = binary.LittleEndian.AppendUint32(seed, uint32(len(good)/41*i+j*97))
			seed = append(seed, byte(i*31+j))
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, edits []byte) {
		data := append([]byte(nil), good...)
		for ; len(edits) >= 5; edits = edits[5:] {
			data[int(binary.LittleEndian.Uint32(edits))%len(data)] = edits[4]
		}
		bin := filepath.Join(t.TempDir(), "damaged")
		if err := os.WriteFile(bin, data, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := OpenProgram(bin)
		if err != nil {
			return
		}
		names := p.NewNames()
		for _, s := range syms {
			for _, fn := range p.Named(s.Key.Name) {
				CompareLinkedNames(p, fn, s, names)
				_ = names.Learn(fn, s)
				p.Describe(fn)
			}
		}
	})
}

// Damaged archives: the parser refuses most of them. What it lets through goes into every question about a package.
func FuzzDamagedArchive(f *testing.F) {
	tc := lcLocal(f)
	dir := lcModule(f, map[string]string{"main.go": plainSrc + "\nvar list = [][]byte{[]byte(\"a\"), []byte(\"b\")}\n\nfunc init() { println(list) }\n"})
	good := tc.compiled(f, opts{arch: "amd64"}, dir)["main"].data
	for i := range 40 {
		var seed []byte
		for j := range 3 {
			seed = binary.LittleEndian.AppendUint32(seed, uint32(len(good)/41*i+j*97))
			seed = append(seed, byte(i*31+j))
		}
		f.Add(seed)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, edits []byte) {
		data := append([]byte(nil), good...)
		for ; len(edits) >= 5; edits = edits[5:] {
			data[int(binary.LittleEndian.Uint32(edits))%len(data)] = edits[4]
		}
		a, err := ParseArchive(data, nil)
		if err != nil {
			return
		}
		a.SharedAnon()
		for _, s := range a.Syms {
			a.Unmistakable(s.Key.Name)
			a.Users(s.Key.Name)
			s.MethodWrapper()
		}
	})
}
