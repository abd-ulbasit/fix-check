package gofp

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const rangesSrc = `package p
var A = "first"
//go:noinline
func F(x any) string {
	if s, ok := x.(interface{ S() string }); ok {
		return s.S() + A
	}
	return A
}
`

func compileID(t testing.TB, id, src string) []byte {
	t.Helper()
	dir := t.TempDir()
	archWrite(t, dir, map[string]string{"p.go": src})
	archRun(t, dir, "tool", "compile", "-p", "p", "-pack", "-buildid", id, "-trimpath", dir+"=>m", "-o", "out.a", "./p.go")
	data, err := os.ReadFile(filepath.Join(dir, "out.a"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// recordNames lists the records that differ, without the build id.
func recordNames(c []Change) (names []string) {
	for _, x := range c {
		if x.Record && x.Key.Name != buildIDRecord {
			name := x.Key.Name
			if x.Repeats {
				name += " (repeats)"
			}
			names = append(names, name)
		}
	}
	return names
}

// Planted: every byte of a small archive is flipped while the build id differs too, as in a real rebuild.
// GOFP_ALLBYTES=1 flips every byte, which takes minutes. Without it every 13th is flipped.
func TestFlippedByteWithNewBuildID(t *testing.T) {
	const newID = "bbbbbbbbbbbbbbbbbbbb/bbbbbbbbbbbbbbbbbbbb"
	old := archParse(t, compileID(t, "aaaaaaaaaaaaaaaaaaaa/aaaaaaaaaaaaaaaaaaaa", rangesSrc))
	data := compileID(t, newID, rangesSrc)
	got := Changes(old, archParse(t, data))
	if len(got) != 1 || got[0].Key.Name != buildIDRecord || !got[0].Repeats {
		t.Fatalf("a new build id alone: %+v", got)
	}
	for _, r := range old.Other {
		if strings.HasPrefix(r.Name, "uncovered") || strings.Contains(r.Name, "nobody") {
			t.Errorf("a range without a better name: %s", r.Name)
		}
	}
	inID := map[int]bool{}
	for at := 0; ; {
		i := bytes.Index(data[at:], []byte(newID))
		if i < 0 {
			break
		}
		for k := range newID {
			inID[at+i+k] = true
		}
		at += i + len(newID)
	}
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	errs, seen, unexplained := 0, 0, 0
	stride := 13
	if os.Getenv("GOFP_ALLBYTES") != "" {
		stride = 1
	}
	for i := 0; i < len(data); i += stride {
		if inID[i] {
			continue // that is the build id
		}
		bad := bytes.Clone(data)
		bad[i] ^= 1
		a, err := ParseArchive(bad, b)
		if err != nil {
			errs++
			continue
		}
		c := Changes(old, a)
		if !slices.ContainsFunc(c, func(x Change) bool { return !x.Record || x.Key.Name != buildIDRecord }) {
			t.Errorf("byte %d flipped: only the build id, %+v", i, c)
		}
		seen++
		if slices.ContainsFunc(c, func(x Change) bool { return x.Kind == Unexplained }) {
			unexplained++
		}
	}
	t.Logf("%d bytes, %d of the build id: %d errors, %d reported (%d of them unexplained)",
		len(data), len(inID), errs, seen, unexplained)
}

// Planted: the change in an uncovered place must be reported although something else explains the difference.
func TestRangesBesideAnotherChange(t *testing.T) {
	a := compile(t, rangesSrc)
	b := compile(t, replace(rangesSrc, `"first"`, `"other"`))
	for _, change := range []struct {
		name string
		b    *Archive
	}{{"comment", compile(t, replace(rangesSrc, "package p\n", "package p\n// c\n"))},
		{"value", b}, {"body", compile(t, replace(rangesSrc, "return A\n}", "return A + A\n}"))}} {
		t.Logf("%s changes records: %q", change.name, recordNames(Changes(a, change.b)))
	}
	c := *b
	c.Other = slices.Clone(b.Other)
	i := slices.IndexFunc(c.Other, func(r Record) bool { return r.Name == "_go_.o:hash list" })
	if i < 0 {
		t.Fatalf("records: %+v", c.Other)
	}
	c.Other[i].Hash[0]++
	if !slices.Contains(recordNames(Changes(a, &c)), "_go_.o:hash list (repeats)") {
		t.Errorf("not reported: %v", recordNames(Changes(a, &c)))
	}
	// A repeating record on its own explains nothing.
	d := *a
	d.Other = slices.Clone(a.Other)
	d.Other[i].Hash[0]++
	d.rest[0]++
	got := Changes(a, &d)
	if !slices.ContainsFunc(got, func(x Change) bool { return x.Kind == Unexplained }) {
		t.Errorf("a repeating record explains: %+v", got)
	}
}

// Planted: a load and a store of one variable. On arm64 only the bytes inside the relocation field differ.
func TestBytesInsideRelocations(t *testing.T) {
	t.Setenv("GOARCH", "arm64")
	build := func(move string) *Sym {
		return body(t, buildModule(t, map[string]string{"p.go": "package p\nvar V int\nfunc F()\n",
			"a.s": "#include \"textflag.h\"\nTEXT ·F(SB),NOSPLIT,$0-0\n\t" + move + "\n\tRET\n"}), "p.F")
	}
	want(t, "load against store", CompareSym(build("MOVD ·V(SB), R0"), build("MOVD R0, ·V(SB)"), Content), Different)
}
