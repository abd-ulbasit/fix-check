package verdict

import (
	"fmt"
	"regexp"
	"strings"

	"fixcheck/gofp"
)

func (j *job) anyPresent() bool { return len(j.present) > 0 || len(j.judged) > 0 || len(j.outside) > 0 }

// present returns the packages of which the program has at least one function, alone or inlined.
func present(p *gofp.Program, pkgs []string) []string {
	var found []string
	for _, k := range pkgs {
		if hasPackage(p, k) {
			found = append(found, k)
		}
	}
	return found
}

func hasPackage(p *gofp.Program, pkg string) bool {
	one := []string{pkg}
	for _, f := range p.Funcs() {
		if own(f.Name, one) {
			return true
		}
		for _, n := range f.Inlined {
			if own(n, one) {
				return true
			}
		}
	}
	return false
}

// lookalikes returns packages that look like a copy of a changed package under another path, as in a fork: the same last
// name, a function with the name of a changed one, and more than half of its functions have a namesake in the changed
// package. No database lists such copies.
func (j *job) lookalikes() []string {
	names := map[string]map[string]bool{} // package -> its functions without the package
	see := func(name string) {
		if pkg, rest := split(name); pkg != "" {
			if names[pkg] == nil {
				names[pkg] = map[string]bool{}
			}
			names[pkg][rest] = true
		}
	}
	for _, f := range j.p.Funcs() {
		see(f.Name)
		for _, n := range f.Inlined {
			see(n)
		}
	}
	known := map[string]bool{}
	for _, k := range append(j.fix.Packages[:len(j.fix.Packages):len(j.fix.Packages)], j.fix.OtherCopies...) {
		known[symbolPath(k)] = true
	}
	found := map[string]bool{}
	for pkg, funcs := range names {
		if known[pkg] {
			continue
		}
		for _, k := range j.fix.Packages {
			if last(symbolPath(k)) == last(pkg) && j.resembles(symbolPath(k), funcs) {
				found[strings.ReplaceAll(pkg, "%2e", ".")] = true
			}
		}
	}
	return sorted(found)
}

func (j *job) resembles(pkg string, funcs map[string]bool) bool {
	shared, changed := 0, false
	for f := range funcs {
		if j.defined[pkg+"."+f] {
			shared++
		}
		changed = changed || j.changed[pkg+"."+f]
	}
	return changed && shared*2 > len(funcs)
}

// split cuts a function name into the path of the package and the rest.
func split(name string) (pkg, rest string) {
	name = short(name)
	end := strings.IndexAny(name, "([")
	if end < 0 {
		end = len(name)
	}
	slash := strings.LastIndexByte(name[:end], '/')
	dot := strings.IndexByte(name[slash+1:], '.')
	if dot < 0 || strings.HasPrefix(name, "type:") || strings.HasPrefix(name, "go:") {
		return "", ""
	}
	return name[:slash+1+dot], name[slash+dot+2:]
}

func last(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }

// settingName is what a GODEBUG setting looks like. "#" marks one that is left out of the documentation.
var settingName = regexp.MustCompile(`^go[:.]string\."(#?[a-z][a-z0-9]{3,})"$`)

// switchedOff says why a GODEBUG setting may bring the old behaviour back while the fixed code is there. The names of the
// settings that a package reads are texts in the compiled package. A setting that comes from the environment, or that is
// read by a package outside of the fix, cannot be seen.
func switchedOff(p *gofp.Program, fix Fix) string {
	b := p.Build()
	if b == nil {
		return "the settings of the program cannot be read"
	}
	set := map[string]string{}
	for _, s := range b.Settings {
		if s.Key == "DefaultGODEBUG" {
			for _, kv := range strings.Split(s.Value, ",") {
				key, _, _ := strings.Cut(kv, "=")
				set[key] = kv
			}
		}
	}
	changes := p.Mentions("os.Setenv") || p.Mentions("syscall.Setenv")
	for name := range settingNames(fix) {
		if kv, ok := set[strings.TrimPrefix(name, "#")]; ok {
			return "the program sets " + kv + ", which the fixed package reads"
		}
		for d := '0'; changes && d <= '9'; d++ {
			if text := fmt.Sprintf("%s=%c", strings.TrimPrefix(name, "#"), d); p.Holds(text) && !holds(fix, text) {
				return "the program can change its environment and holds the text " + text + ", a setting that the fixed package may read"
			}
		}
	}
	return ""
}

func settingNames(fix Fix) map[string]bool {
	names := map[string]bool{}
	eachText(fix, func(name string) {
		if m := settingName.FindStringSubmatch(name); m != nil {
			names[m[1]] = true
		}
	})
	return names
}

// holds says whether a judged package itself has the text, for example to look for it.
func holds(fix Fix, text string) (found bool) {
	eachText(fix, func(name string) { found = found || strings.Contains(name, text) })
	return found
}

func eachText(fix Fix, do func(name string)) {
	for _, c := range fix.Contexts {
		for _, a := range c.After {
			for _, s := range a.Syms {
				if strings.HasPrefix(s.Key.Name, `go:string."`) || strings.HasPrefix(s.Key.Name, `go.string."`) {
					do(s.Key.Name)
				}
			}
		}
	}
}
