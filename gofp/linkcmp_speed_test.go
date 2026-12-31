package gofp

import (
	"testing"
	"time"
)

const httpSrc = `package main

import "net/http"

func main() {
	http.Handle("/", http.FileServer(http.Dir(".")))
	resp, err := http.Get("http://localhost")
	println(resp, err, http.ListenAndServe(":0", nil))
}
`

// TestSpeedNetHTTP compares every function of net/http in one program.
func TestSpeedNetHTTP(t *testing.T) {
	if !slow() {
		t.Skip("set FIXCHECK_SLOW to measure the speed")
	}
	tc := lcLocal(t)
	for _, strip := range []bool{false, true} {
		o := opts{arch: "amd64", strip: strip}
		dir := lcModule(t, map[string]string{"main.go": httpSrc})
		_, path := tc.link(t, o, dir)
		pkg := tc.compiled(t, o, dir)["net/http"]
		start := time.Now()
		p, err := OpenProgram(path)
		if err != nil {
			t.Fatal(err)
		}
		open := time.Since(start)
		counts := map[Answer]int{}
		start = time.Now()
		syms := funcSyms(pkg)
		for _, f := range p.Funcs() {
			if s := candidates(syms, f); len(s) > 0 {
				r := best(p, nil, f, s)
				counts[r.Answer]++
				if r.Answer == Different {
					t.Errorf("%s: %s: %v", o, f.Name, r.Why)
				}
			}
		}
		t.Logf("%s: open %v, compare %v: same %d, unknown %d, different %d", o, open.Round(time.Millisecond),
			time.Since(start).Round(time.Millisecond), counts[Same], counts[Unknown], counts[Different])
	}
}
