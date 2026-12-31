package gofp

import "slices"

// span is a part of a function with the same stack of inlined calls.
type span struct {
	start, end uint64
	stack      []inlined
}

// inlined is one call that is gone: the function, and where in its caller it was called.
type inlined struct {
	name string
	at   int32
}

func (s span) equal(t span) bool {
	return s.start == t.start && s.end == t.end && slices.Equal(s.stack, t.stack)
}

// shortNames shortens each name once. A hostile file can have a very long name that was inlined at thousands of places.
type shortNames map[string]string

func (n shortNames) of(name string) string {
	s, ok := n[name]
	if !ok {
		s = shorten(name)
		n[name] = s
	}
	return s
}

func addSpan(list []span, s span) []span {
	if n := len(list); n > 0 && list[n-1].end == s.start && slices.Equal(list[n-1].stack, s.stack) {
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
	names := shortNames{}
	want, ok := c.compiledSpans(names)
	if !ok {
		return
	}
	var got []span
	for _, r := range c.f.lf.Inline {
		stack := make([]inlined, len(r.Stack))
		for i, fr := range r.Stack {
			stack[i] = inlined{names.of(fr.Name), fr.ParentPC}
		}
		got = addSpan(got, span{r.Start, r.End, stack})
	}
	if slices.EqualFunc(got, want, span.equal) {
		return
	}
	i := 0
	for i < len(got) && i < len(want) && got[i].equal(want[i]) {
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
func (c *linkCmp) compiledSpans(names shortNames) ([]span, bool) {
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
		var stack []inlined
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
			stack = append(stack, inlined{names.of(name), call.ParentPC})
			i = int(call.Parent)
		}
		end := r.end * quantum
		if len(stack) > 0 {
			res = addSpan(res, span{start, end, stack})
		}
		start = end
	}
	return res, true
}
