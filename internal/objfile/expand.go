package objfile

import (
	"fmt"
	"strconv"
	"strings"
)

// Expand puts the package path into names that hold `"".`, as the linker of
// Go 1.18 and 1.19 does. Targets that were unknown only for that reason become
// known. It does nothing for later versions.
func (a *Archive) Expand(pkgPath string) {
	if !a.Unexpanded {
		return
	}
	prefix := pathToPrefix(pkgPath) + "."
	seen := map[string]string{}
	name := func(n *string) {
		if !strings.Contains(*n, placeholder) {
			return
		}
		v, ok := seen[*n]
		if !ok {
			v = strings.ReplaceAll(*n, placeholder, prefix)
			seen[*n] = v
		}
		*n = v
	}
	target := func(t *Target) {
		name(&t.Name)
		if t.Why == whyExpand {
			t.Known, t.Why = true, ""
		}
	}
	for _, s := range a.Syms {
		name(&s.Name)
		for i := range s.Relocs {
			target(&s.Relocs[i].Target)
		}
		for i := range s.Aux {
			target(&s.Aux[i].Target)
		}
		if f := s.Func; f != nil {
			for i := range f.FuncData {
				target(&f.FuncData[i])
			}
			// Functions can share one inline table. A second pass finds
			// nothing left to replace.
			for i := range f.Inl {
				target(&f.Inl[i].Func)
			}
		}
	}
	a.Unexpanded = false
}

// pathToPrefix writes an import path the way it starts a symbol name
// (cmd/internal/objabi.PathToPrefix).
func pathToPrefix(s string) string {
	slash := strings.LastIndex(s, "/")
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == '.' && i > slash || c == '%' || c == '"' || c >= 0x7F {
			fmt.Fprintf(&b, "%%%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// PlainPath undoes pathToPrefix: example.com/yaml%2ev2 becomes example.com/yaml.v2. The package table of an object holds
// the escaped form and its import list the plain one, and callers know only the plain one.
func PlainPath(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
