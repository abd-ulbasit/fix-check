// Command planted measures how often the library sees a small change in a stripped program (docs/DESIGN.md, stop rule 2).
//
//	planted GOROOT COUNT SEED OUT.tsv
//
// It builds one program with the Go of GOROOT, without symbol table. Then it takes COUNT random places in the source of the
// standard library packages of that program, makes one small change at each, and compiles the changed package. The program
// never has the change. So each function whose compiled code the change touches must be "different". "Unknown" means that
// the library would miss it, and "same" is a mistake of the library. Nothing that is built here is run.
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"fixcheck/gofp"
)

func main() {
	if len(os.Args) != 5 {
		fail(fmt.Errorf("usage: planted GOROOT COUNT SEED OUT.tsv"))
	}
	count, err := strconv.Atoi(os.Args[2])
	fail(err)
	seed, err := strconv.ParseInt(os.Args[3], 10, 64)
	fail(err)
	l := newLab(os.Args[1])
	defer os.RemoveAll(l.dir)
	sites := l.sites()
	r := rand.New(rand.NewSource(seed))
	r.Shuffle(len(sites), func(i, j int) { sites[i], sites[j] = sites[j], sites[i] })
	out, err := os.Create(os.Args[4])
	fail(err)
	total := map[string]int{}
	for _, s := range sites[:min(count, len(sites))] {
		answer, detail := l.try(s)
		total[answer]++
		_, err := fmt.Fprintf(out, "%s\t%s\t%s:%d\t%s\t%s\n", answer, s.pkg, filepath.Base(s.file), s.line, s.what, detail)
		fail(err)
	}
	fail(out.Close())
	fmt.Printf("%s, %d places, %d tried with seed %d: %v\n", filepath.Base(l.goroot), len(sites), min(count, len(sites)), seed, total)
	seen, missed := total["different"], total["unknown"]
	fmt.Printf("unknown instead of different: %d of %d\n", missed, seen+missed)
	if total["SAME"] > 0 || total["CONTROL"] > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "planted:", err)
		os.Exit(1)
	}
}

type lab struct {
	goroot, dir string
	p           *gofp.Program
	builtins    *gofp.Builtins
	files       map[string][]string // import path -> Go files
	export      map[string]string   // import path -> archive
	before      map[string]*gofp.Archive
}

func newLab(goroot string) *lab {
	dir, err := os.MkdirTemp("", "planted-")
	fail(err)
	src, err := os.ReadFile("lab/eksd/selfcheck/main.go.txt")
	fail(err)
	fail(os.WriteFile(filepath.Join(dir, "main.go"), src, 0o644))
	fail(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module planted\n\ngo 1.18\n"), 0o644))
	l := &lab{goroot: goroot, dir: dir, files: map[string][]string{}, export: map[string]string{}, before: map[string]*gofp.Archive{}}
	_, err = l.run("build", "-trimpath", "-ldflags=-s -w", "-o", "prog", ".")
	fail(err)
	l.p, err = gofp.OpenProgram(filepath.Join(dir, "prog"))
	fail(err)
	l.builtins, err = gofp.LoadBuiltins(goroot)
	fail(err)
	list, err := l.run("list", "-trimpath", "-export", "-deps", "-f", `{{.ImportPath}}|{{.Export}}|{{.Dir}}|{{join .GoFiles " "}}`, ".")
	fail(err)
	for _, line := range strings.Split(strings.TrimSpace(list), "\n") {
		part := strings.Split(line, "|")
		if len(part) != 4 || part[1] == "" {
			continue // unsafe has no archive
		}
		l.export[part[0]] = part[1]
		for _, f := range strings.Fields(part[3]) {
			l.files[part[0]] = append(l.files[part[0]], filepath.Join(part[2], f))
		}
	}
	return l
}

func (l *lab) run(args ...string) (string, error) {
	c := exec.Command(filepath.Join(l.goroot, "bin", "go"), args...)
	c.Dir = l.dir
	c.Env = append(os.Environ(), "GOROOT="+l.goroot, "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "CGO_ENABLED=0",
		"GOTOOLCHAIN=local", "GOFLAGS=-p=2", "GOPROXY=off", "GOWORK=off")
	var errs strings.Builder
	c.Stderr = &errs
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("go %v: %w: %s", args, err, errs.String())
	}
	return string(out), nil
}

// sites lists every place that can be changed, in the packages of the standard library.
func (l *lab) sites() []site {
	var pkgs []string
	for pkg := range l.files {
		if pkg != "planted" {
			pkgs = append(pkgs, pkg)
		}
	}
	slices.Sort(pkgs)
	var res []site
	for _, pkg := range pkgs {
		for _, f := range l.files[pkg] {
			s, err := sitesOf(pkg, f)
			fail(err)
			res = append(res, s...)
		}
	}
	return res
}

// archive reads one compiled package with the names of what it refers to.
func (l *lab) archive(pkg, file string) *gofp.Archive {
	a := l.load(pkg, file)
	fail(a.Resolve(func(path string) *gofp.Archive {
		if path == pkg || l.export[path] == "" {
			return nil
		}
		if l.before[path] == nil {
			l.before[path] = l.load(path, l.export[path])
		}
		return l.before[path]
	}))
	return a
}

func (l *lab) load(pkg, file string) *gofp.Archive {
	a, err := gofp.ReadArchive(file, l.builtins)
	fail(err)
	a.SetPath(pkg)
	return a
}

// try makes one change and says what the library sees of it.
func (l *lab) try(s site) (answer, detail string) {
	text, err := os.ReadFile(s.file)
	fail(err)
	changed, overlay := filepath.Join(l.dir, "changed.go"), filepath.Join(l.dir, "overlay.json")
	fail(os.WriteFile(changed, slices.Concat(text[:s.from], []byte(s.text), text[s.to:]), 0o644))
	data, err := json.Marshal(map[string]map[string]string{"Replace": {s.file: changed}})
	fail(err)
	fail(os.WriteFile(overlay, data, 0o644))
	out, err := l.run("list", "-trimpath", "-export", "-overlay", overlay, "-f", "{{.Export}}", s.pkg)
	if err != nil {
		return "does not compile", ""
	}
	return l.compare(l.archive(s.pkg, l.export[s.pkg]), l.archive(s.pkg, strings.TrimSpace(out)))
}

// compare holds each function that the change touches against the program. One "different" is enough to see the change.
// One "same" is a mistake.
func (l *lab) compare(before, after *gofp.Archive) (answer, detail string) {
	touched, res := 0, map[gofp.Answer][]string{}
	for _, b := range before.Syms {
		if b.Kind != gofp.Func || len(before.Named(b.Key.Name)) != 1 {
			continue
		}
		as, fs := after.Named(b.Key.Name), l.p.Named(b.Key.Name)
		if len(as) != 1 || gofp.CompareSym(b, as[0], gofp.Content|gofp.Inline).Answer != gofp.Different {
			continue
		}
		touched++
		for _, f := range fs {
			if r := gofp.CompareLinked(l.p, f, b); r.Answer == gofp.Different {
				return "CONTROL", fmt.Sprintf("%s without the change: %v", f.Name, r.Why[0])
			}
			r := gofp.CompareLinked(l.p, f, as[0])
			why := f.Name
			if len(r.Why) > 0 {
				why += ": " + r.Why[0].String()
			}
			res[r.Answer] = append(res[r.Answer], why)
		}
	}
	switch {
	case len(res[gofp.Same]) > 0:
		return "SAME", strings.Join(res[gofp.Same], "; ")
	case len(res[gofp.Different]) > 0:
		return "different", res[gofp.Different][0]
	case len(res[gofp.Unknown]) > 0:
		return "unknown", strings.Join(res[gofp.Unknown], "; ")
	case touched > 0:
		return "not in the program", ""
	}
	return "no function changes", ""
}
