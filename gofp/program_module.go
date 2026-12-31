package gofp

import "fixcheck/internal/linked"

// bases returns the start of the types and of the text. Type descriptors point at their names and methods by offsets
// from these two, which only runtime.moduledata holds. A base of 0 is not known, and every use of it is a doubt.
//
// They come from the record that internal/linked found by its content. Section headers are not asked: a program runs
// without them, so they can say anything, and reading what they name took gigabytes for a file of 2 MB.
func bases(lp *linked.Program) (types, text uint64) { return lp.Types(), lp.Text() }
