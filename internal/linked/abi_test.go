package linked

import "testing"

// checkABIsWithoutSymbols takes the calling conventions away, as in a stripped program, and holds what is found without
// the symbol table against it.
func checkABIsWithoutSymbols(t *testing.T, p *Program) {
	t.Helper()
	found := 0
	for name, same := range p.named {
		body, wrapper, ok := bodyAndWrapper(name, same)
		if !ok || !p.writtenInGo(body) {
			continue
		}
		found++
		if body.ABI != "ABIInternal" || wrapper.ABI != "ABI0" {
			t.Errorf("%s: the body is %q and the wrapper %q", name, body.ABI, wrapper.ABI)
		}
	}
	if found < 10 {
		t.Errorf("only %d functions with a body in Go and a wrapper", found)
	}
}

func TestABIsWithoutSymbols(t *testing.T) {
	for _, arch := range arches {
		checkABIsWithoutSymbols(t, open(t, testProg(t, arch, "sym")))
		p := open(t, testProg(t, arch, "stripped"))
		for _, f := range p.Named("runtime.newproc") {
			if f.ABI == "" || (f.ABI == "ABI0") != f.Wrapper {
				t.Errorf("%s: runtime.newproc is %q, wrapper: %v", arch, f.ABI, f.Wrapper)
			}
		}
		for _, f := range p.Named("prog/asm.Add") { // the body is assembly
			if f.ABI != "" {
				t.Errorf("%s: %s is %q", arch, f.Name, f.ABI)
			}
		}
	}
	// Names that two functions share for another reason.
	for name, same := range map[string][]*Func{
		"one":      {{}},
		"three":    {{}, {Wrapper: true}, {}},
		"bodies":   {{}, {}},
		"T[...].M": {{}, {Wrapper: true}},
	} {
		if _, _, ok := bodyAndWrapper(name, same); ok {
			t.Errorf("%s: taken for a body and its wrapper", name)
		}
	}
}
