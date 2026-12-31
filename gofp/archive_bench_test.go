package gofp

import (
	"strings"
	"testing"
)

func benchFile(b *testing.B, pkg string) string {
	out := archRun(b, b.TempDir(), "list", "-export", "-f", "{{.Export}}", pkg)
	return strings.TrimSpace(string(out))
}

// BenchmarkRead measures one large package.
func BenchmarkRead(b *testing.B) {
	for _, pkg := range []string{"runtime", "net/http"} {
		file := benchFile(b, pkg)
		builtins, err := archBuiltins()
		if err != nil {
			b.Fatal(err)
		}
		b.Run(strings.ReplaceAll(pkg, "/", "-"), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ReadArchive(file, builtins); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
