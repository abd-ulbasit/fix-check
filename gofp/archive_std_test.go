package gofp

import (
	"bytes"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"fixcheck/internal/objfile"
)

// stdArchives builds std for linux and GOFP_STD (amd64 or arm64) and returns import path -> archive file.
func stdArchives(t *testing.T) map[string]string {
	arch := os.Getenv("GOFP_STD")
	if arch == "" {
		t.Skip("set GOFP_STD=amd64 or arm64 to compile and read all of std")
	}
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", arch)
	t.Setenv("CGO_ENABLED", "0")
	out := archRun(t, t.TempDir(), "list", "-p", "2", "-export", "-f", "{{if .Export}}{{.ImportPath}} {{.Export}}{{end}}", "std")
	res := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, file, _ := strings.Cut(line, " ")
		res[path] = file
	}
	return res
}

func TestStd(t *testing.T) {
	files := stdArchives(t)
	b, err := archBuiltins()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]*Archive{}
	start := time.Now()
	for path, file := range files {
		a, err := ReadArchive(file, b)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		all[path] = a
	}
	t.Logf("read %d packages in %v", len(all), time.Since(start))
	stdDoubts(t, all)
	stdSpeed(t, files, b)
	stdSelf(t, all)
	stdRanges(t, all)
	stdInlineNames(t, all)
}

func stdDoubts(t *testing.T, all map[string]*Archive) {
	funcs, doubtful, syms, symDoubtful := 0, 0, 0, 0
	codes, examples := map[string]int{}, map[string]string{}
	for path, a := range all {
		if a.path != path {
			t.Errorf("path of %s read as %q", path, a.path)
		}
		for _, s := range a.Syms {
			syms++
			if len(s.Unknown) > 0 {
				symDoubtful++
			}
			if s.Kind != Func {
				continue
			}
			funcs++
			if len(s.Unknown) == 0 {
				continue
			}
			doubtful++
			seen := map[string]bool{}
			for _, d := range s.Unknown {
				c := d.Reason.Code + " (" + d.Reason.Detail + ")"
				if !seen[c] {
					seen[c] = true
					codes[c]++
					examples[c] = s.Key.Name
				}
			}
		}
	}
	t.Logf("functions with a doubt: %d of %d (%.3f%%)", doubtful, funcs, 100*float64(doubtful)/float64(funcs))
	t.Logf("definitions with a doubt: %d of %d", symDoubtful, syms)
	for c, n := range codes {
		t.Logf("  %d %s e.g. %s", n, c, examples[c])
	}
	if doubtful*100 >= funcs {
		t.Error("1% or more of the functions have a doubt")
	}
}

// stdSpeed times runtime, net/http and the 200 largest packages, and the stored form of the same.
func stdSpeed(t *testing.T, files map[string]string, b *Builtins) {
	size := func(p string) int64 {
		i, err := os.Stat(files[p])
		if err != nil {
			t.Fatal(err)
		}
		return i.Size()
	}
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool { return size(paths[i]) > size(paths[j]) })
	paths = append(paths[:200:200], "runtime", "net/http")
	slices.Sort(paths)
	paths = slices.Compact(paths)
	var stored [][]byte
	var read, enc, dec time.Duration
	var in, out int64
	cpu := cpuTime()
	for _, p := range paths {
		start := time.Now()
		a, err := ReadArchive(files[p], b)
		if err != nil {
			t.Fatal(err)
		}
		read += time.Since(start)
		var w bytes.Buffer
		start = time.Now()
		if err := a.Encode(&w); err != nil {
			t.Fatal(err)
		}
		enc += time.Since(start)
		stored = append(stored, w.Bytes())
		in, out = in+size(p), out+int64(w.Len())
	}
	t.Logf("cpu time of reading and encoding them: %v", cpuTime()-cpu)
	for _, data := range stored {
		start := time.Now()
		if _, err := DecodeArchive(bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		dec += time.Since(start)
	}
	t.Logf("%d packages: read %v, encode %v, decode %v; %d MB of archives, %d MB stored",
		len(paths), read, enc, dec, in>>20, out>>20)
}

// stdSelf reads nothing new: it compares every archive with itself and checks the round trip of the stored form.
func stdSelf(t *testing.T, all map[string]*Archive) {
	for path, a := range all {
		var w bytes.Buffer
		if err := a.Encode(&w); err != nil {
			t.Fatal(err)
		}
		d, err := DecodeArchive(bytes.NewReader(w.Bytes()))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, c := range Changes(a, d) {
			if c.Kind != Doubtful {
				t.Fatalf("%s against its stored form: %+v", path, c)
			}
		}
	}
}

// stdInlineNames holds the names taken from the debug record against the definitions that Resolve finds.
func stdInlineNames(t *testing.T, all map[string]*Archive) {
	type row struct {
		f    *objfile.FuncInfo
		i    int
		name string
	}
	checked, wrong, without := 0, 0, 0
	for path, a := range all {
		b := &builder{a: a}
		b.learnInlined()
		var rows []row
		for _, s := range a.src.Syms {
			if s.Func == nil {
				continue
			}
			for i, c := range s.Func.Inl {
				if !c.Func.Known {
					name, why := b.inlinedName(c.Func)
					if why != "" {
						without++
						continue
					}
					rows = append(rows, row{s.Func, i, name})
				}
			}
		}
		err := a.src.Resolve(func(p string) *objfile.Archive {
			if d := all[p]; d != nil {
				return d.src
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, r := range rows {
			// Functions can share one table, and Resolve fills it once.
			if c := r.f.Inl[r.i]; c.Func.Known {
				checked++
				if c.Func.Name != r.name {
					wrong++
					if wrong < 10 {
						t.Errorf("%s: inlined %q read as %q", path, c.Func.Name, r.name)
					}
				}
			}
		}
	}
	t.Logf("inline names: %d checked against Resolve, %d wrong, %d rows left unnamed", checked, wrong, without)
}

// stdRanges looks for bytes of std that have no better name than their offset, or that nobody points at.
func stdRanges(t *testing.T, all map[string]*Archive) {
	kinds := map[string]int{}
	for _, a := range all {
		for _, r := range a.Other {
			_, what, _ := strings.Cut(r.Name, ":")
			if strings.HasPrefix(r.Name, "uncovered") {
				what = "uncovered"
			}
			kinds[what]++
		}
	}
	t.Logf("records by kind, in packages: %v", kinds)
}

// cpuTime is what this process has used, which says more than the wall clock on a busy machine.
func cpuTime() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
