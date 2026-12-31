// Package decode finds the fields of one compiled Go function that hold an
// address outside the function, using nothing but the machine code.
//
// It exists because a finished program has no relocation list, and two copies
// of one function differ exactly in those addresses. They must be blanked
// before the copies are compared. If this package misses a field, equal
// functions look different. If it blanks bytes that are not an address,
// different functions look equal, which is worse. So anything it cannot read
// for certain makes the whole function unknown.
package decode

import "fmt"

// Kind says what an address field is used for.
type Kind int

const (
	Call Kind = iota // call or jump to code outside the function
	Data             // address of memory
	TLS              // thread-local offset
)

// Field is the bytes of one address. Off and Size give the bytes and Mask the
// bits inside them (little endian; all ones on amd64). On arm64 an ADRP pair is
// one Field: the second instruction is at Off2 with bits Mask2. Off2 is 0 when
// there is no second part.
type Field struct {
	Off    int32
	Size   uint8
	Kind   Kind
	Target uint64
	Off2   int32
	Mask   uint32
	Mask2  uint32
}

// Inst is one instruction. Vec marks a VEX or EVEX encoding.
type Inst struct {
	Off int32
	Len uint8
	Vec bool
}

// Listing is all that was read from one function: every instruction and every
// position-dependent field, including those that point inside the function.
type Listing struct {
	Insts []Inst
	Refs  []Field
}

// Unreadable says that the function as a whole is unknown, and where reading
// stopped.
type Unreadable struct {
	Off   int
	Bytes []byte
}

func (u *Unreadable) Error() string {
	return fmt.Sprintf("cannot read this function: offset %#x, bytes % x", u.Off, u.Bytes)
}

func unreadable(code []byte, off int) error {
	end := min(off+15, len(code))
	return &Unreadable{Off: off, Bytes: append([]byte(nil), code[off:end]...)}
}

// Scan reads the machine code of one function that starts at address start.
// arch is "amd64" or "arm64".
func Scan(arch string, code []byte, start uint64) (Listing, error) {
	switch arch {
	case "amd64":
		return scanAMD64(code, start)
	case "arm64":
		return scanARM64(code, start)
	}
	return Listing{}, fmt.Errorf("decoding a function: unknown architecture %q", arch)
}

// Fields returns every field that holds an address outside the function. The
// error is an *Unreadable, except for an unknown architecture.
func Fields(arch string, code []byte, start uint64) ([]Field, error) {
	l, err := Scan(arch, code, start)
	if err != nil {
		return nil, err
	}
	var out []Field
	for _, f := range l.Refs {
		// Unsigned subtraction: a target below start wraps to a huge number.
		if f.Kind == TLS || f.Target-start >= uint64(len(code)) {
			out = append(out, f)
		}
	}
	return out, nil
}
