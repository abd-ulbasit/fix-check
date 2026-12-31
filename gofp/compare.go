package gofp

import "bytes"

var allParts = []Parts{Content, Meta, Inline, Lines, LinesNoVersion}

const everyPart = Content | Meta | Inline | Lines | LinesNoVersion

func (s *Sym) digest(p Parts) Digest {
	switch p {
	case Content:
		return s.Content
	case Meta:
		return s.Meta
	case Inline:
		return s.Inline
	case Lines:
		return s.Lines
	}
	return s.LinesNoVersion
}

func (s *Sym) doubts(p Parts) []Reason {
	var res []Reason
	for _, d := range s.Unknown {
		if d.Parts&p != 0 {
			res = append(res, d.Reason)
		}
	}
	return res
}

// CompareSym compares the chosen parts of two definitions. Their names are not compared. A certain difference wins
// over a doubt, and a doubt wins over equal digests.
func CompareSym(a, b *Sym, parts Parts) Result {
	if a == nil || b == nil || parts&everyPart == 0 {
		return Result{Why: []Reason{{Code: "none", Off: -1, Detail: "there is nothing to compare"}}}
	}
	res := Result{Answer: Same}
	var unknown []Reason
	for _, p := range allParts {
		if parts&p == 0 {
			continue
		}
		if why, differs := difference(a, b, p); differs {
			res.Answer, res.Why = Different, append(res.Why, why)
		} else {
			unknown = append(unknown, append(a.doubts(p), b.doubts(p)...)...)
		}
	}
	if res.Answer == Same && len(unknown) > 0 {
		return Result{Answer: Unknown, Why: unknown}
	}
	return res
}

// difference reports a difference of one part that is certain.
func difference(a, b *Sym, p Parts) (Reason, bool) {
	x, y := a.digest(p), b.digest(p)
	doubtful := len(a.doubts(p))+len(b.doubts(p)) > 0
	shape := !bytes.Equal(x[:16], y[:16])
	if p != Content {
		code := map[Parts]string{Meta: "meta", Inline: "inline", Lines: "lines", LinesNoVersion: "lines-no-version"}[p]
		return Reason{Code: code, Off: -1, Detail: code + " differs"}, shape || !doubtful && x != y
	}
	switch {
	case a.Kind != b.Kind:
		return Reason{Code: "kind", Off: -1, Detail: "one definition is of another kind"}, true
	case a.Size != b.Size || shape:
		code := "code"
		if a.Kind != Func {
			code = "data-content"
		}
		return Reason{Code: code, Off: -1, Detail: "size, flags, bytes or relocations differ"}, true
	}
	if why, ok := refDifference(a.Refs, b.Refs); ok {
		return why, true
	}
	return Reason{Code: "data-content", Off: -1, Detail: "the content behind a reference or the type differs"},
		!doubtful && x != y
}

// refDifference finds a reference that both sides can name, and name differently. It is also where a changed ABI of a
// reference by number shows, when both archives were resolved.
func refDifference(a, b []Ref) (Reason, bool) {
	if len(a) != len(b) {
		return Reason{Code: "data-name", Off: -1, Detail: "the number of references differs"}, true
	}
	for i, x := range a {
		y := b[i]
		if !x.Known || !y.Known || x.Anon != 0 && y.Anon != 0 {
			continue // unnamed objects count by content, which is in the digest
		}
		p, q := x.Target, y.Target
		abi := p.ABI != q.ABI && p.ABI != ABIUnknown && q.ABI != ABIUnknown
		if p.Name == q.Name && p.Pkg == q.Pkg && !abi && (x.Anon == 0) == (y.Anon == 0) {
			continue
		}
		code := "data-name"
		if x.Kind == RefCall {
			code = "call"
		}
		return Reason{Code: code, Off: x.Off, Detail: refName(x) + " became " + refName(y)}, true
	}
	return Reason{}, false
}

func refName(r Ref) string {
	switch {
	case r.Anon != 0:
		return "unnamed data"
	case r.Target.ABI == ABI0:
		return r.Target.Name + " (ABI0)"
	case r.Target.ABI == ABIInternal:
		return r.Target.Name + " (ABIInternal)"
	}
	return r.Target.Name
}
