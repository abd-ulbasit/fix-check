package gofp

import (
	"fmt"
	"slices"
	"strings"
)

// span is a part of a function with the same stack of inlined calls, written as one string.
type span struct {
	start, end uint64
	stack      string
}

func addSpan(list []span, s span) []span {
	if n := len(list); n > 0 && list[n-1].end == s.start && list[n-1].stack == s.stack {
		list[n-1].end = s.end
		return list
	}
	return append(list, s)
}

// inline compares which functions were inlined at which offsets, and where each was called.
func (c *linkCmp) inline() {
	if err := c.f.lf.InlineErr; err != nil {
		c.doubt("inline", -1, "the inline table of the program cannot be read: %v", err)
		return
	}
	want, ok := c.compiledSpans()
	if !ok {
		return
	}
	var got []span
	for _, r := range c.f.lf.Inline {
		var b strings.Builder
		for _, fr := range r.Stack {
			fmt.Fprintf(&b, "%s@%#x;", shorten(fr.Name), fr.ParentPC)
		}
		got = addSpan(got, span{r.Start, r.End, b.String()})
	}
	if slices.Equal(got, want) {
		return
	}
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	at := c.s.Size
	for _, list := range [][]span{got, want} {
		if i < len(list) {
			at = min(at, int64(list[i].start))
		}
	}
	c.differ("inline", int32(at), "other functions are inlined here")
}

// compiledSpans reads the inline table of the compiled function.
func (c *linkCmp) compiledSpans() ([]span, bool) {
	info := c.s.def.Func
	ranges, ok := pcValues(info.PCInline)
	if !ok {
		c.doubt("inline", -1, "the compiled inline table cannot be read")
		return nil, false
	}
	quantum := uint64(1)
	if c.p.lp.Arch() == "arm64" {
		quantum = 4
	}
	debug := debugNames(c.s.def)
	var res []span
	start := uint64(0)
	for _, r := range ranges {
		var b strings.Builder
		for i, depth := int(r.val), 0; i >= 0; depth++ {
			if i >= len(info.Inl) || depth > len(info.Inl) {
				c.doubt("inline", -1, "the compiled inline table is broken")
				return nil, false
			}
			call := info.Inl[i]
			name := call.Func.Name
			if !call.Func.Known {
				if name, ok = debug[i]; !ok {
					c.doubt("inline", call.ParentPC, "an inlined function has no name: %s", call.Func.Why)
					return nil, false
				}
			}
			fmt.Fprintf(&b, "%s@%#x;", shorten(name), call.ParentPC)
			i = int(call.Parent)
		}
		end := r.end * quantum
		if b.Len() > 0 {
			res = addSpan(res, span{start, end, b.String()})
		}
		start = end
	}
	return res, true
}
