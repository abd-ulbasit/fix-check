package gofp

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"
)

// plain is an archive without what is not stored, for comparing.
func plain(a *Archive) *Archive {
	c := *a
	c.src, c.data, c.names, c.short, c.deps, c.referrers = nil, nil, nil, nil, nil, nil
	strip := func(list []*Sym) []*Sym {
		var res []*Sym
		for _, s := range list {
			x := *s
			x.def, x.from = nil, nil
			if len(x.Refs) == 0 {
				x.Refs = nil
			}
			res = append(res, &x)
		}
		return res
	}
	c.Syms, c.anon = strip(a.Syms), strip(a.anon)
	return &c
}

func encoded(t testing.TB, a *Archive) []byte {
	t.Helper()
	var w bytes.Buffer
	if err := a.Encode(&w); err != nil {
		t.Fatal(err)
	}
	return w.Bytes()
}

// Planted: anything taken from the order of a map gives another result on some read.
func TestSameEveryTime(t *testing.T) {
	data := compileBytes(t, "m", map[string]string{"p.go": unnamed})
	first := archParse(t, data)
	stored := encoded(t, first)
	for range 20 {
		a := archParse(t, data)
		if !reflect.DeepEqual(plain(a), plain(first)) || !bytes.Equal(encoded(t, a), stored) {
			t.Fatal("two reads of one archive differ")
		}
		if reachOf(t, "p.F", a).Digest != reachOf(t, "p.F", first).Digest {
			t.Fatal("two walks differ")
		}
	}
}

// Planted: a field that Encode or Decode leaves out.
func TestRoundTrip(t *testing.T) {
	for _, src := range []string{unnamed, swapSrc, twins} {
		a := compile(t, src)
		a.Foreign = []Record{{Name: "x.syso", Hash: Digest{3}}}
		b, err := DecodeArchive(bytes.NewReader(encoded(t, a)))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(plain(a), plain(b)) {
			t.Fatal("the stored form loses something")
		}
		for _, s := range append(append([]*Sym(nil), b.Syms...), b.anon...) {
			if s.def != nil || s.from != nil {
				t.Fatal("a decoded Sym points into an archive file")
			}
		}
		if len(b.Named(a.Syms[0].Key.Name)) == 0 {
			t.Fatal("no index after decoding")
		}
		b.SetPath("other") // no effect, and no crash
		if err := b.Resolve(func(string) *Archive { return nil }); err == nil {
			t.Fatal("Resolve on a decoded archive says nothing")
		}
	}
}

func TestDamagedStoredForm(t *testing.T) {
	stored := encoded(t, compile(t, swapSrc))
	for i := range stored {
		bad := bytes.Clone(stored)
		bad[i] ^= 0x40
		if _, err := DecodeArchive(bytes.NewReader(bad)); err == nil {
			t.Fatalf("byte %d of %d flipped and no error", i, len(stored))
		}
	}
	for _, n := range []int{0, 3, len(encodeMagic), 40, len(stored) - 1} {
		if _, err := DecodeArchive(bytes.NewReader(stored[:n])); err == nil {
			t.Fatalf("cut at %d and no error", n)
		}
	}
	// With a matching checksum the fields themselves have to hold.
	for _, body := range []string{encodeMagic + "\x02", encodeMagic + "\x01\x05", encodeMagic + "\x01",
		string(stored[:len(stored)-32]) + "x"} {
		if _, err := DecodeArchive(bytes.NewReader(sealed([]byte(body)))); err == nil {
			t.Fatalf("%q: no error", body[:min(len(body), 20)])
		}
	}
	// A reference to an unnamed object that is not there.
	a := &Archive{Syms: []*Sym{{Refs: []Ref{{Anon: 4}}}}}
	if _, err := DecodeArchive(bytes.NewReader(encoded(t, a))); err == nil {
		t.Fatal("a number of an object that is not there is accepted")
	}
}

func sealed(b []byte) []byte {
	h := sha256.Sum256(b)
	return append(b, h[:]...)
}

// FuzzDecodeArchive also seals the input with a checksum, so that the fields get fuzzed too.
func FuzzDecodeArchive(f *testing.F) {
	a := &Archive{GoVersion: "go1.26", Syms: []*Sym{{Key: Key{Name: "a"}, Kind: Func, Refs: []Ref{{Anon: 1}},
		Unknown: []Doubt{{Content, Reason{Code: "c"}}}}}, anon: []*Sym{{}}, equal: []bool{false},
		Other: []Record{{Name: "o"}}}
	var w bytes.Buffer
	if err := a.Encode(&w); err != nil {
		f.Fatal(err)
	}
	f.Add(w.Bytes()[:w.Len()-32])
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, in := range [][]byte{data, sealed(bytes.Clone(data))} {
			a, err := DecodeArchive(bytes.NewReader(in))
			if err != nil {
				continue
			}
			a.SharedAnon()
			NewSet(a).Reach(Key{Name: "a"})
			Changes(a, a)
		}
	})
}

// Every byte of a small archive is flipped. Each flip must give an error or a change.
func TestFlippedByte(t *testing.T) {
	src := "package p\nvar A = \"first\"\n//go:noinline\nfunc F() string { return A }\n"
	data := compileBytes(t, "m", map[string]string{"p.go": src})
	old := archParse(t, data)
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	if len(Changes(old, archParse(t, data))) != 0 {
		t.Fatal("changes without a flip")
	}
	errs, explained, unexplained := 0, 0, 0
	regions := map[string]int{}
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		a, err := ParseArchive(bad, b)
		if err != nil {
			errs++
			continue
		}
		switch c := Changes(old, a); {
		case len(c) == 0:
			t.Errorf("byte %d flipped and nothing is seen", i)
		case c[len(c)-1].Kind == Unexplained:
			unexplained++
			regions[region(data, i)]++
		default:
			explained++
		}
	}
	t.Logf("%d bytes: %d errors, %d with a record that changed, %d only unexplained, by region %v",
		len(data), errs, explained, unexplained, regions)
}

// region names the part of the archive that byte i is in.
func region(data []byte, i int) string {
	s := string(data[:i+1])
	switch at := strings.LastIndex(s, "`\n"); {
	case strings.LastIndex(s, "\x00go120ld") >= 0:
		return "object"
	case at >= 0 && i-at < 60:
		return "member start"
	case strings.Contains(s, "__.PKGDEF"):
		return "before the object"
	}
	return "archive header"
}
