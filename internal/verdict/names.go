package verdict

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"fixcheck/gofp"
)

// Sizes in bytes of machine code. Too large only costs answers ("cannot tell"), too small can cost a wrong one.
const (
	// A function that gives back a constant, or whose result is computed while compiling, disappears when it is inlined:
	// no instruction is left that belongs to it. Its own code is tiny.
	tinySize = 80
	// The compiler inlines up to a cost of 80 steps. The code of such functions is well below this.
	inlineSize = 1024
)

// closure matches what the compiler puts behind the name of the function that holds a closure or a wrapped call.
var closure = regexp.MustCompile(`^(.+?)(\.func\d+|\.gowrap\d+|\.deferwrap\d+|-range\d+)`)

// leavesNoTrace says why the code behind a changed name can be in a program that does not show the name. Only names that
// other packages can use matter: inside the package, whatever takes such code in is changed itself.
func (j *job) leavesNoTrace(name string, before, after map[string][]*gofp.Sym) string {
	size := func(n string) (most int64) {
		for _, s := range append(append([]*gofp.Sym(nil), before[n]...), after[n]...) {
			most = max(most, s.Size)
		}
		return most
	}
	m := closure.FindStringSubmatch(name)
	switch {
	case m != nil && strings.HasSuffix(m[1], ".glob."): // a closure in the start value of a variable stays where it is
	case m != nil:
		// pkg.G.f.func1 is the closure of f after f was inlined into G: the function around it is G then.
		o := m[1]
		for size(o) == 0 && strings.LastIndexByte(o, '.') > strings.LastIndexByte(o, '/') {
			o = o[:strings.LastIndexByte(o, '.')]
		}
		j.outer[name] = o
		if size(o) == 0 || exported(o) && size(o) <= j.inlining {
			return "a closure in a function that can be inlined gets another name"
		}
	case exported(name) && size(name) <= tinySize:
		return "a function this small can disappear when it is inlined"
	}
	return ""
}

// exported says whether other packages can use the name: pkg.Name, pkg.Type.Name or pkg.(*Type).Name.
func exported(name string) bool {
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i] + name[strings.LastIndexByte(name, ']')+1:]
	}
	last := name[strings.LastIndexByte(name, '.')+1:]
	r, _ := utf8.DecodeRuneInString(last)
	return unicode.IsUpper(r)
}

// short writes all instances of a generic function as F[...], as a program does.
func short(name string) string {
	i, j := strings.IndexByte(name, '['), strings.LastIndexByte(name, ']')
	if i < 0 || j < i {
		return name
	}
	return name[:i] + "[...]" + name[j+1:]
}

// definitions returns all definitions of a name, for a generic function all its instances.
func definitions(a *gofp.Archive, name string) []*gofp.Sym {
	if !strings.Contains(name, "[") {
		return a.Named(name)
	}
	var res []*gofp.Sym
	for _, s := range a.Syms {
		if short(s.Key.Name) == name {
			res = append(res, s)
		}
	}
	return res
}

func own(name string, pkgs []string) bool {
	for _, p := range pkgs {
		if strings.HasPrefix(name, symbolPath(p)+".") {
			return true
		}
	}
	return false
}

// symbolPath writes an import path as the compiler does in names (cmd/internal/objabi.PathToPrefix): a dot in the last
// part, as in gopkg.in/yaml.v3, is %2e there.
func symbolPath(path string) string {
	slash := strings.LastIndexByte(path, '/')
	var b strings.Builder
	for i := range len(path) {
		if c := path[i]; c <= ' ' || c == '.' && i > slash || c == '%' || c == '"' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
