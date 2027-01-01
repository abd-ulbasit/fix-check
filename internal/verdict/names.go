package verdict

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"fixcheck/gofp"
)

// inlineSize is a size in bytes of machine code. The compiler inlines functions up to a cost of 80 steps, and the code of
// nearly all such functions is below this. An inlined function can disappear: if its result is computed while compiling, no
// instruction is left that belongs to it. Too large only costs answers ("cannot tell"), too small can cost a wrong one.
// It is too small for a few: TestLimitLargeFunctionThatFoldsAway has one. That was found after the count, and the number
// stayed as it was, so that the code is the one that was measured.
const inlineSize = 1024

// closure matches what the compiler puts behind the name of the function that holds a closure or a wrapped call.
var closure = regexp.MustCompile(`^(.+?)(\.func\d+|\.gowrap\d+|\.deferwrap\d+|-range\d+)`)

// leavesNoTrace says why the code behind a changed name can be in a program that does not show the name. Only names that
// other packages can use matter: inside the package, whatever takes such code in is compared itself.
func (j *job) leavesNoTrace(name string, before, after map[string][]*gofp.Sym) string {
	// Either version may be the one that was inlined, so the smaller one counts. 0: neither side has it.
	size := func(n string) (least int64) {
		for _, s := range slices.Concat(before[n], after[n]) {
			if least == 0 || s.Size < least {
				least = s.Size
			}
		}
		return least
	}
	m := closure.FindStringSubmatch(name)
	switch {
	case !slices.ContainsFunc(slices.Concat(before[name], after[name]), func(s *gofp.Sym) bool { return !s.MethodWrapper() }):
		// Callers go to the method behind the wrapper, and that one is judged.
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
	case (exported(name) || j.pushed[name]) && size(name) <= j.inlining:
		return "a function this small can disappear when it is inlined"
	}
	return ""
}

// method says whether name is a method: pkg.Type.Name or pkg.(*Type).Name.
func method(name string, pkgs []string) bool {
	if closure.MatchString(name) || strings.HasSuffix(name, "-fm") {
		return false
	}
	for _, p := range pkgs {
		if rest, ok := strings.CutPrefix(name, symbolPath(p)+"."); ok {
			return strings.HasPrefix(rest, "(") || strings.Contains(rest, ".") && !startUp(name, p) && !strings.HasPrefix(rest, "map.init.") &&
				!strings.HasPrefix(rest, "init.")
		}
	}
	return false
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
