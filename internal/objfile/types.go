package objfile

// Archive is everything that was read from one package archive.
type Archive struct {
	GoVersion, GOOS, GOARCH string
	Hash                    [32]byte // of the whole input
	Syms                    []*Sym   // every defined symbol in file order, duplicates kept
	Foreign                 []Blob   // members that are not Go objects
	Other                   []Blob   // export data, header lines, object flags, file table and the like
	// Unexpanded is true when some names still hold `"".`, which stands for
	// the package path (Go 1.18 and 1.19). The path is not in the archive.
	// See Expand.
	Unexpanded bool

	// Fingerprint identifies the export data of this package, and Imports
	// those of the packages it was compiled against.
	Fingerprint [8]byte
	Imports     []Import
}

// Import is one entry of the list of packages that must be linked.
type Import struct {
	Path        string
	Fingerprint [8]byte
}

// Blob is a piece of the file that is not a symbol: a name and a hash of its bytes.
type Blob struct {
	Name string
	Hash [32]byte
	Size int
}

// Kind is what a symbol holds, the same for every Go version.
type Kind uint8

// The kinds. The numbers in the file differ between versions, see versions.go.
const (
	KindNone Kind = iota // a definition without a type
	KindText
	KindTextFIPS
	KindROData
	KindRODataFIPS
	KindNoPtrData
	KindNoPtrDataFIPS
	KindData
	KindDataFIPS
	KindBSS
	KindNoPtrBSS
	KindTLSBSS
	KindDWARF
	KindLibfuzzerCounter
	KindCoverageCounter
	KindCoverageAux
	KindSEHUnwind
)

// IsText reports whether the symbol is machine code.
func (k Kind) IsText() bool { return k == KindText || k == KindTextFIPS }

// StaticABI is the ABI number that the file uses for file-local symbols.
const StaticABI uint16 = 0xffff

// Sym is one definition.
type Sym struct {
	Name             string
	ABI              uint16 // 0 is ABI0 (and all data), 1 is ABIInternal, StaticABI for file-local
	Static           bool   // file-local
	Kind             Kind
	RawType          uint8 // the number in the file
	Dup              bool  // duplicates are allowed: the linker keeps one
	Flag, Flag2      uint8 // raw
	ContentAddressed bool
	Hash             []byte // content hash, only when ContentAddressed
	Anon             int    // 0: has a name. Else a number that is unique in this archive
	Size             int64
	Align            uint32
	Data             []byte // a view into the input, may be shorter than Size
	Relocs           []Reloc
	Aux              []Aux     // every auxiliary reference, in file order
	Func             *FuncInfo // nil for data
	Object           int       // which Go object member of the archive, from 0
	// Index is the number by which other packages refer to this definition,
	// -1 if they cannot.
	Index int
}

// Reloc is one address field that the linker fills in.
type Reloc struct {
	Off    int32
	Size   uint8
	Type   uint16 // raw, the numbering differs between Go versions
	Add    int64
	Target Target
}

// Aux is an auxiliary reference of a symbol (type, function info, DWARF, pc tables).
type Aux struct {
	Type   uint8
	Target Target
}

// Target is what a reference points at.
type Target struct {
	Name     string
	ABI      uint16
	ABIKnown bool // false for a reference by number into another package: the file does not say
	Static   bool
	// Pkg and Index are set for a reference by number into another package:
	// its import path (plain, not as it is written in names) and the
	// number of the definition there. The archive
	// holds a name for most of these but not all (inlined functions, some
	// debug data), and never the ABI. See Archive.Resolve.
	Pkg     string
	Index   uint32
	Dep     *Sym // the definition in the other package, set by Resolve. With Local too: Local only declares the name
	Local   *Sym // the definition, nil if it is not in this archive (or see Several)
	Several bool // named reference and more than one definition here: see Archive.Syms
	Anon    int  // Local.Anon
	Nil     bool // the reference points at nothing (for example a call through a register)
	Builtin bool // a numbered runtime function
	Known   bool
	Why     string // set when !Known
}

// FuncInfo is what the compiler or assembler recorded about a function.
type FuncInfo struct {
	Args, Locals  uint32
	FuncID, Flags uint8 // raw, the numbering differs between Go versions
	// Wrapper marks an ABI wrapper. It is only meaningful if WrapperKnown
	// (the object format carries the mark from Go 1.23).
	Wrapper, WrapperKnown bool
	StartLine             int32
	HasStartLine          bool // false before Go 1.20
	Files                 []string
	Inl                   []InlCall
	PCSP, PCFile          []byte
	PCLine, PCInline      []byte
	PCData                [][]byte
	FuncData              []Target // the content is Local.Data
}

// InlCall is one call that was inlined.
type InlCall struct {
	Parent   int32 // index in Inl, -1 for the outer function
	File     string
	Line     int32
	Func     Target
	ParentPC int32
}
