package gofp

import (
	"runtime"
	"strings"
	"testing"

	"fixcheck/internal/linked"
)

// One long name, inlined at thousands of places: the memory must not grow with name times places. Found in review.
func TestLongInlinedName(t *testing.T) {
	b := lcLocal(t).build(t, opts{arch: "amd64"}, map[string]string{"main.go": inlineSrc})
	f, s := *b.p.Named("main.main")[0], b.pkgs["main"].Named("main.main")[0]
	lf := *f.lf
	long := strings.Repeat("x", 1<<20) + "[int]"
	lf.Inline = nil
	for i := range uint64(2000) {
		lf.Inline = append(lf.Inline, linked.InlRange{Start: 2 * i, End: 2*i + 1, Stack: []linked.InlFrame{{Name: long, ParentPC: 1}}})
	}
	f.lf = &lf
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := CompareLinked(b.p, &f, s)
	runtime.ReadMemStats(&after)
	if r.Answer != Different || !strings.Contains(codes(r), "inline") {
		t.Errorf("%v %.200v", r.Answer, r.Why)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 50 {
		t.Errorf("one name of 1 MB at 2000 places took %d MB", used)
	}
}
