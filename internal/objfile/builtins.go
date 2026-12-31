package objfile

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Builtins holds the names of the runtime functions that the compiler refers to
// by number. The numbers change between Go versions, so the list is only used
// for archives of the same version.
type Builtins struct {
	GoVersion string
	list      []builtin
}

type builtin struct {
	name string
	abi  uint16
}

var builtinLine = regexp.MustCompile(`(?m)^\t\{"([^"]+)", (\d+)\},$`)

// LoadBuiltins reads the list from the sources of a Go installation.
func LoadBuiltins(goroot string) (*Builtins, error) {
	version, err := os.ReadFile(filepath.Join(goroot, "VERSION"))
	if err != nil {
		return nil, fmt.Errorf("reading the Go version of %s: %w", goroot, err)
	}
	path := filepath.Join(goroot, "src", "cmd", "internal", "goobj", "builtinlist.go")
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the builtin list: %w", err)
	}
	first, _, _ := strings.Cut(string(version), "\n")
	b := &Builtins{GoVersion: strings.TrimSpace(first)}
	for _, m := range builtinLine.FindAllStringSubmatch(string(src), -1) {
		abi, err := strconv.ParseUint(m[2], 10, 16)
		if err != nil {
			return nil, fmt.Errorf("builtin %s in %s: %w", m[1], path, err)
		}
		b.list = append(b.list, builtin{m[1], uint16(abi)})
	}
	// A line that the pattern misses would shift every later number.
	if n := strings.Count(string(src), "\n\t{"); len(b.list) == 0 || n != len(b.list) {
		return nil, fmt.Errorf("builtin list %s: understood %d of %d entries", path, len(b.list), n)
	}
	return b, nil
}
