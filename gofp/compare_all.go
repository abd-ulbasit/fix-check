package gofp

import "fmt"

// CompareAll compares all definitions of one name against all of another build. Order does not matter, but each
// definition needs exactly one partner of the same ABI.
func CompareAll(a, b []*Sym, parts Parts) Result {
	if len(a) != len(b) {
		why := Reason{Code: "count", Off: -1, Detail: fmt.Sprintf("%d definitions against %d", len(a), len(b))}
		return Result{Answer: Different, Why: []Reason{why}}
	}
	if len(a) == 0 {
		return Result{Why: []Reason{{Code: "none", Off: -1, Detail: "there is no definition on either side"}}}
	}
	pairs := make([][]Result, len(a))
	for i, x := range a {
		for _, y := range b {
			r := CompareSym(x, y, parts)
			if x.Key.ABI != y.Key.ABI && x.Key.ABI != ABIUnknown && y.Key.ABI != ABIUnknown {
				r = Result{Answer: Different, Why: []Reason{{Code: "abi", Off: -1, Detail: "the ABI differs"}}}
			}
			pairs[i] = append(pairs[i], r)
		}
	}
	if allMatched(pairs, func(r Result) bool { return r.Answer == Same }) {
		return Result{Answer: Same}
	}
	res := Result{Answer: Unknown}
	wanted := Unknown
	if !allMatched(pairs, func(r Result) bool { return r.Answer != Different }) {
		res.Answer, wanted = Different, Different
	}
	for _, row := range pairs {
		for _, r := range row {
			if r.Answer == wanted {
				res.Why = append(res.Why, r.Why...)
			}
		}
	}
	return res
}

// allMatched reports whether every row can get its own column among the pairs that ok accepts (augmenting paths).
func allMatched(pairs [][]Result, ok func(Result) bool) bool {
	owner := make([]int, len(pairs)) // column -> row plus 1
	var place func(row int, seen []bool) bool
	place = func(row int, seen []bool) bool {
		for col, r := range pairs[row] {
			if seen[col] || !ok(r) {
				continue
			}
			seen[col] = true
			if owner[col] == 0 || place(owner[col]-1, seen) {
				owner[col] = row + 1
				return true
			}
		}
		return false
	}
	for row := range pairs {
		if !place(row, make([]bool, len(pairs))) {
			return false
		}
	}
	return true
}
