package gofp

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"fixcheck/internal/objfile"
)

// Some names hold a counter that runs over the whole package, so an unrelated edit renames them. A reference to one
// of these counts with the content of the target, never with its name. The list, with the compiler source:
//
//	pkg..stmp_N           static temporaries: cmd/compile/internal/staticinit/sched.go, StaticName
//	pkg..gobytes.N        backing bytes of a []byte: staticdata/data.go, slicedata
//	pkg..typeAssert.N     cache of one type assertion: walk/expr.go, makeTypeAssertDescriptor
//	pkg..interfaceSwitch.N  cache of one type switch: walk/switch.go
//	type:.namedata.pkg..N   names of unexported fields: reflectdata/reflect.go, dname (content addressed)
//	F.jumpN               jump table of a switch in F: ssa/rewrite.go, makeJumpTableSym (N is of a block inside F)
//
// Unnamed symbols count with their content too.
//
// Kept as names, although they hold a counter, because a changed number can only make a false "different":
// closures F.funcN, F.gowrapN, F.deferwrapN, F-rangeN (ir/func.go, closureName), init.N (noder/noder.go),
// map.init.N (staticinit/sched.go) and local types T·N (types/fmt.go).
var positional = regexp.MustCompile(`\.\.(stmp_|gobytes\.|typeAssert\.|interfaceSwitch\.)\d+$`)

var numberedName = regexp.MustCompile(`^type:\.namedata\..*\.\d+(\.embedded)?$`)

// isUnnamed says whether a definition counts by its content and not by its name.
func isUnnamed(s *objfile.Sym) bool {
	return isPositional(s.Name, s.ContentAddressed) || isJumpTable(s)
}

// isJumpTable says whether s is a jump table. Every entry of a table leads into its own function, so the table is a
// part of that function. A method can be called jump5 too, and a variable, but those are code or lead elsewhere.
func isJumpTable(s *objfile.Sym) bool {
	i := strings.LastIndex(s.Name, ".jump")
	if i < 0 || s.Kind.IsText() || len(s.Relocs) == 0 {
		return false
	}
	if number := s.Name[i+len(".jump"):]; number == "" || strings.Trim(number, "0123456789") != "" {
		return false
	}
	return !slices.ContainsFunc(s.Relocs, func(r objfile.Reloc) bool { return r.Target.Name != s.Name[:i] })
}

func isPositional(name string, contentAddressed bool) bool {
	if name == "" {
		return true
	}
	if strings.Contains(name, "..") && positional.MatchString(name) {
		return true
	}
	return contentAddressed && strings.HasPrefix(name, "type:.namedata.") && numberedName.MatchString(name)
}

// kindOf sorts a definition. Embed is only the table of an embed.FS and large embedded files: a small embedded
// string or []byte is compiled exactly like a literal, so it is Data (its content still counts).
func kindOf(s *objfile.Sym, oldNames bool) Kind {
	switch {
	case s.Kind.IsText():
		return Func
	case strings.HasSuffix(s.Name, "..inittask"):
		return InitTask
	case strings.HasPrefix(s.Name, "type:") || oldNames && strings.HasPrefix(s.Name, "type."):
		return Type
	case strings.HasSuffix(s.Name, ".files") && len(s.Relocs) > 0:
		return Embed
	case strings.HasPrefix(s.Name, "go:string..gostring.") && !s.ContentAddressed:
		return Embed
	}
	return Data
}

// abiOf turns the number of the object file into an ABI. File-local symbols have a marker instead of a number; only
// the assembler and static data use it, and both are ABI0.
func abiOf(abi uint16) ABI {
	if abi == 1 {
		return ABIInternal
	}
	return ABI0
}

func compareKeys(x, y Key) int {
	return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.ABI, y.ABI), cmp.Compare(x.Pkg, y.Pkg))
}
