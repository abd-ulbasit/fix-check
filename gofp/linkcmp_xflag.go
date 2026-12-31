package gofp

import (
	"runtime/debug"
	"strings"

	"fixcheck/internal/objfile"
)

// The linker flag -X gives a string variable another start value (cmd/link/internal/ld/data.go, addstrdata). That is no
// difference of the source. What the program records about its build says whether that may have happened.

// settable says whether the variable of it can have been set. The go command gives the runtime its GODEBUG settings,
// from go.mod and from //go:debug lines, in the same way (go/internal/load, defaultGODEBUG). It does not show that flag
// among the settings.
func (c *linkCmp) settable(it dataItem, def *objfile.Sym) bool {
	return stringVariable(it.t, def) && (it.t.Name == "runtime.godebugDefault" || maySet(c.p.Build(), it.t.Name))
}

// stringVariable says whether def is what -X can set: a variable of type string and no other. If the type is not known,
// its shape has to do.
func stringVariable(t objfile.Target, def *objfile.Sym) bool {
	if !writable(def) || !isVariable(t) {
		return false
	}
	for _, x := range def.Aux {
		if x.Type == auxGotype && x.Target.Known && x.Target.Name != "" {
			name, _ := cutType(x.Target.Name)
			return name == "string"
		}
	}
	return def.Size == 16 && (len(def.Relocs) == 0 || len(def.Relocs) == 1 && def.Relocs[0].Off == 0)
}

// maySet says whether the build set, or may have set, the string variable with this name.
func maySet(info *debug.BuildInfo, name string) bool {
	flags := strings.TrimSpace(setting(info, "-ldflags"))
	if flags == "" {
		// The go command always records the compiler, so without it another tool called the linker. It leaves -ldflags out
		// with -trimpath, which Go 1.18 does not even mention.
		return setting(info, "-compiler") == "" || setting(info, "-trimpath") == "true" || minorOf(info.GoVersion) <= 18
	}
	if !strings.HasPrefix(flags, "-") {
		pattern, rest, _ := strings.Cut(flags, "=")
		if strings.TrimSpace(pattern) != "all" {
			return true // it may not cover the main package. Then an earlier -ldflags counts, and that is not recorded
		}
		flags = rest
	}
	return setsVariable(strings.Fields(flags), objfile.PlainPath(name))
}

// setsVariable looks for -X name=value among the words. Quotes are not followed: a word inside a quoted value may look
// like a flag, which costs an answer and never makes a wrong one.
func setsVariable(words []string, name string) bool {
	for i, w := range words {
		w = strings.Trim(w, `"'`)
		if strings.HasPrefix(w, "@") {
			return true // the linker reads more flags from a file
		}
		flag, rest, given := strings.Cut(w, "=")
		if flag != "-X" && flag != "--X" {
			continue
		}
		if !given && i+1 < len(words) {
			rest = words[i+1]
		}
		if strings.HasPrefix(strings.Trim(rest, `"'`), name+"=") {
			return true
		}
	}
	return false
}
