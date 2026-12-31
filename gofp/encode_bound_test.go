package gofp

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"runtime"
	"testing"
	"time"

	"fixcheck/internal/objfile"
)

// hostileRecord is a stored record of about size bytes with a correct checksum. The list called name says that it has
// n elements, and all of its bytes are zero.
func hostileRecord(name string, n, size int) []byte {
	e := &encoder{b: []byte(encodeMagic), strings: map[string]int{}}
	e.num(encodeVersion)
	for _, s := range []string{"go1.26.2", "linux", "amd64", "p"} {
		e.str(s)
	}
	e.b = append(e.b, make([]byte, 64)...) // the two digests
	before := map[string]int{"records": 0, "definitions": 2, "objects": 3, "references": 2, "doubts": 2}[name]
	e.b = append(e.b, make([]byte, before)...) // the lists in front of it are empty
	if name == "references" || name == "doubts" {
		e.num(1)
		e.sym(&Sym{})
		e.b = e.b[:len(e.b)-2] // its two empty lists
		if name == "doubts" {
			e.num(0)
		}
	}
	e.num(uint64(n))
	e.b = append(e.b, make([]byte, size)...)
	h := sha256.Sum256(e.b)
	return append(e.b, h[:]...)
}

// A small file must not ask for much memory. Found in review: 4 MB asked for 297 MB, because every element of a list
// was taken for one byte long.
func TestDecodeIsBounded(t *testing.T) {
	const size = 2 << 20
	for name, least := range map[string]int{"records": 34, "definitions": 41, "objects": 42, "references": 9, "doubts": 4} {
		for _, n := range []int{size, size / least} {
			data := hostileRecord(name, n, size)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := DecodeArchive(bytes.NewReader(data))
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Errorf("%s: %d elements in %d bytes: no error", name, n, size)
			}
			if times := (after.TotalAlloc - before.TotalAlloc) / size; times > 32 {
				t.Errorf("%s: %d elements in %d bytes: allocates %d times the size", name, n, size, times)
			}
		}
	}
}

// Many functions can use one large object without a name. Found in review: it was hashed again for each of them, and
// 2000 users of 2 MB took seconds.
func TestObjectIsHashedOnce(t *testing.T) {
	const users = 3000
	big := &objfile.Sym{Name: "p..stmp_1", Kind: objfile.KindROData, Size: 4 << 20, Data: make([]byte, 4<<20)}
	b := &builder{a: &Archive{}, used: map[*objfile.Sym]bool{}}
	start, seen := time.Now(), map[Digest]bool{}
	for i := range users {
		s := &objfile.Sym{Name: fmt.Sprint("p.f", i), Kind: objfile.KindROData, Size: int64(i),
			Relocs: []objfile.Reloc{{Target: objfile.Target{Name: big.Name, Known: true, Local: big}}}}
		seen[b.content(s, &Sym{}, Content)] = true
		if time.Since(start) > 5*time.Second { // once takes some milliseconds, 3000 times take 12 GB of hashing
			t.Fatalf("%d of %d users took %v", i, users, time.Since(start))
		}
	}
	if len(seen) != users {
		t.Errorf("%d digests for %d users", len(seen), users)
	}
}
