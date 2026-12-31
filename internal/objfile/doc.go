// Package objfile reads a compiled Go package archive (the .a file from
// "go list -export" or "go tool compile") into neutral records: every symbol
// with its bytes, and every relocation with the name of its target.
//
// It exists because a compiled package is the one place where every address
// still has a name. Everything that compares functions is built on it, so if it
// is wrong, two different functions can look equal. For that reason it never
// guesses: an object format or symbol kind that is not in the table of
// versions.go is an error, and a reference without a name is marked unknown
// with a reason.
//
// The meaning of the fields follows the Go linker (cmd/link/internal/loader
// and ld/pcln.go). The byte layout is read by the subpackage goobj.
//
// Records keep the raw relocation types, function ids and flags. Their numbers
// differ between Go versions.
package objfile
