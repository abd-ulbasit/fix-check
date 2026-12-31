package objfile

import (
	"bytes"
	"os"
	"runtime"
	"testing"

	"fixcheck/internal/objfile/goobj"
)

func seeds(f *testing.F) {
	for _, src := range []map[string]string{
		{"a.go": "package tm\n\nfunc F(s []int, i int) int { return s[i] }\n"},
		{"a.go": "package tm\n\nvar M = map[string]int{\"a\": 1}\n\nfunc G(x float64) func() float64 { return func() float64 { return x * 1.5 } }\n"},
		asmFiles("amd64"),
	} {
		raw, err := os.ReadFile(export(f, local(), "amd64", src))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
		// The same without export data: more of the fuzzing lands in the objects.
		if i := bytes.Index(raw, []byte("_go_.o ")); i > 0 {
			f.Add(append([]byte("!<arch>\n"), raw[i:]...))
		}
	}
}

func FuzzParse(f *testing.F) {
	seeds(f)
	// Small objects made by hand, where a changed byte matters more often.
	f.Add(archive(fn(funcInfo(true, []uint32{0}, goobj.InlNode{Parent: -1, Func: self(0)}))))
	f.Add(archive(tobj{pkgs: []string{"", "q"}, defs: []tsym{{name: "p.V", kind: 3, relocs: []goobj.Ref{{Pkg: 1}, byName(0)}}},
		refs: []tsym{{name: "q.W"}}, refNames: map[goobj.Ref]string{{Pkg: 1}: "q.X"}}))
	b := builtins(f, local())
	f.Fuzz(func(t *testing.T, data []byte) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		a, err := Parse(data, b)
		runtime.ReadMemStats(&after)
		// Records are bigger than their bytes in the file, so allow a factor.
		if used := after.TotalAlloc - before.TotalAlloc; used > uint64(len(data))*100+1<<20 {
			t.Fatalf("%d bytes allocated for %d bytes of input", used, len(data))
		}
		if (a == nil) == (err == nil) {
			t.Fatalf("archive %v and error %v", a != nil, err)
		}
		if a != nil {
			a.Expand("some/pkg.v1")
			// The archive as its own dependency: errors are fine, panics are not.
			_ = a.Resolve(func(string) *Archive { return a })
		}
	})
}
