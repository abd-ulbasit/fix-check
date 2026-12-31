package objfile

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Read reads the archive at path. b may be nil; numbered runtime calls are then
// unknown.
func Read(path string, b *Builtins) (*Archive, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading archive: %w", err)
	}
	a, err := Parse(data, b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// Parse reads an archive that is in memory. The result points into data.
func Parse(data []byte, b *Builtins) (*Archive, error) {
	members, err := split(data)
	if err != nil {
		return nil, err
	}
	r := &reader{a: &Archive{Hash: sha256.Sum256(data)}, b: b, byName: map[nameKey][]*Sym{}}
	for _, m := range members {
		switch {
		case m.name == "__.PKGDEF":
			r.a.Other = append(r.a.Other, blob(m.name, m.body))
		case bytes.HasPrefix(m.body, []byte("go object ")):
			if err := r.object(m); err != nil {
				return nil, fmt.Errorf("member %q: %w", m.name, err)
			}
		default:
			r.a.Foreign = append(r.a.Foreign, blob(m.name, m.body))
		}
	}
	if len(r.objects) == 0 {
		return nil, fmt.Errorf("no Go object in the archive")
	}
	// References by name can only be followed once every object is known.
	for _, o := range r.objects {
		if err := r.references(o); err != nil {
			return nil, fmt.Errorf("member %q: %w", o.member, err)
		}
	}
	return r.a, nil
}

func blob(name string, b []byte) Blob { return Blob{Name: name, Hash: sha256.Sum256(b), Size: len(b)} }

type member struct {
	name string
	body []byte
}

const (
	arMagic  = "!<arch>\n"
	arHeader = 60
)

func split(data []byte) ([]member, error) {
	if !bytes.HasPrefix(data, []byte(arMagic)) {
		return nil, fmt.Errorf("not an archive: it does not start with %q", arMagic)
	}
	var res []member
	for p := len(arMagic); p < len(data); {
		if len(data)-p < arHeader || string(data[p+58:p+60]) != "`\n" {
			return nil, fmt.Errorf("broken member header at byte %d", p)
		}
		h := data[p : p+arHeader]
		p += arHeader
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || size < 0 || size > len(data)-p {
			return nil, fmt.Errorf("member at byte %d: bad size %q", p-arHeader, h[48:58])
		}
		res = append(res, member{strings.TrimRight(string(h[:16]), " "), data[p : p+size : p+size]})
		p += size + size&1
	}
	return res, nil
}
