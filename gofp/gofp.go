// Package gofp compares compiled Go functions by meaning instead of by address.
//
// The linker replaces names by addresses, so the same function has other bytes in every program. This package reads a
// compiled package or a finished program and describes each function with those addresses replaced by what they point
// to: its code, the functions it calls and the data it uses, each with its name.
//
// It exists because two tools need the same answer: test-reach asks "did this function change between two builds?", and
// fix-check asks "is this function the fixed one?". If it is wrong in the direction of "same", a failing test is skipped
// or a vulnerable program is called fixed. So there are three answers, and "unknown" is the one it falls back to. The
// zero value of every answer is Unknown, and two unknown things are never equal.
package gofp

import (
	"fmt"
	"strings"

	"fixcheck/internal/objfile"
)

// Answer is the result of a comparison.
type Answer int

// The answers. Unknown is the zero value on purpose.
const (
	Unknown Answer = iota
	Same
	Different
)

func (a Answer) String() string {
	switch a {
	case Same:
		return "same"
	case Different:
		return "different"
	}
	return "unknown"
}

// Reason says why an answer is Different or Unknown.
type Reason struct {
	Code   string // a short fixed word, for machines: "code", "call", "data-name", "data-content", "inline", "count", ...
	Off    int32  // offset in the function, -1 if it does not apply
	Detail string // for people
	Name   string // the variable, for a data-name that another function could settle: see Names. Else empty
}

// NameOnly says whether this is a doubt about which one of several things is meant, while all bytes and all other
// references fit. A stripped program does not hold the names of variables and types, the instances of a generic function
// share one name, and an assembly function shares its name with its wrapper. For an instance ("generic") this is said
// about the function that calls it, not about the body that it calls: compare that one on its own.
func (r Reason) NameOnly() bool {
	switch r.Code {
	case "data-name", "type", "generic", "abi", "local":
		return true
	}
	return false
}

func (r Reason) String() string {
	if r.Off < 0 {
		return r.Code + ": " + r.Detail
	}
	return fmt.Sprintf("%s at %#x: %s", r.Code, r.Off, r.Detail)
}

// Result is an answer with its reasons. Same has none. Different has at least the first difference that is certain.
// Unknown lists everything that could not be settled.
type Result struct {
	Answer Answer
	Why    []Reason
}

// ABI is a calling convention. One name can have a body and a wrapper with different ABIs.
type ABI uint8

// The ABIs. ABIUnknown is the zero value: a stripped program does not say.
const (
	ABIUnknown ABI = iota
	ABI0
	ABIInternal
)

// Key names a definition. Pkg is set only for names that are local to one file or package, which can repeat.
type Key struct {
	Name string
	ABI  ABI
	Pkg  string
}

// Kind is what a definition is. Each kind needs its own rule in a tool that selects tests.
type Kind uint8

// The kinds.
const (
	Data     Kind = iota // variables and constants
	Func                 // machine code
	Type                 // type descriptors
	InitTask             // the start-up record of a package: which init functions run
	Embed                // the content of an embedded file
)

// Digest is a sha256 sum.
type Digest [32]byte

// Parts selects what a comparison looks at.
type Parts uint8

// The parts. Content is what a function does. Inline changes what runtime.Callers sees. Lines changes with every edit
// above a function.
const (
	Content        Parts = 1 << iota // bytes, size, alignment, flags, references with names
	Meta                             // stack maps, frame size, pc tables without lines and inlining
	Inline                           // which functions were inlined where
	Lines                            // line table with file paths
	LinesNoVersion                   // the same with "@v1.2.3" cut out of the paths
)

// RefKind is how a reference is used.
type RefKind uint8

// The kinds of reference.
const (
	RefData       RefKind = iota // the address of data
	RefCall                      // a direct call or jump to the start of a function
	RefFuncAddr                  // the address of a function, for example in a table
	RefFuncMiddle                // a place inside a function, for example runtime.duffzero+0x20
)

// Ref is one address field of a definition.
type Ref struct {
	Off    int32
	Kind   RefKind
	Target Key
	Add    int64
	Anon   int  // not 0: the number of an unnamed object of this archive. The same number is the same object
	Weak   bool // the linker may drop the target
	Known  bool // false: Target could not be found. Such a Ref equals nothing
}

// Sym is one definition: a function or a piece of data.
type Sym struct {
	Key            Key
	Kind           Kind
	Size           int64
	Wrapper        bool // made by the compiler to switch the calling convention
	Content        Digest
	Meta           Digest
	Inline         Digest
	Lines          Digest
	LinesNoVersion Digest
	Refs           []Ref
	// Unknown is not empty if something could not be named. The digests can then prove Different, never Same. Each
	// reason belongs to one part.
	Unknown []Doubt

	// The bytes and relocations behind the digests, for CompareLinked. Both are nil in an Archive that was read back
	// with DecodeArchive.
	def  *objfile.Sym
	from *Archive
}

// MethodWrapper says whether the compiler made this function for a method that a type has from one of its fields, or for
// the pointer to a type. It is made after inlining, so no other function ever takes it in. An Archive that was read back
// with DecodeArchive does not know this and says no.
func (s *Sym) MethodWrapper() bool {
	return s.Kind == Func && s.def != nil && s.def.Dup && !s.Wrapper && !strings.Contains(s.Key.Name, "[")
}

// Doubt is something unknown in one or more parts of a Sym.
type Doubt struct {
	Parts  Parts
	Reason Reason
}

// Record is a piece of a file that is not a definition, with a hash of its bytes.
type Record struct {
	Name string
	Hash Digest
	// Repeats is true for a piece that, in a file the compiler wrote, only says again what definitions and other
	// records say: tables, indexes, the string table. See gofp/archive_ranges.go.
	Repeats bool
}
