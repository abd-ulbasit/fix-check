package linked

import (
	"runtime/metrics"
	"testing"
)

func allocCount() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

func FuzzParse(f *testing.F) {
	for _, s := range fakeSpecs() {
		f.Add(fakeProgram(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		before := allocCount()
		p, err := parseAll(data)
		if used := allocCount() - before; used > uint64(256*len(data))+16<<20 {
			t.Fatalf("%d bytes allocated for %d bytes of input", used, len(data))
		}
		if (p == nil) == (err == nil) {
			t.Fatal("no answer and no error")
		}
		if p != nil && len(p.Funcs()) > len(data)/8 {
			t.Fatalf("%d functions from %d bytes", len(p.Funcs()), len(data))
		}
	})
}
