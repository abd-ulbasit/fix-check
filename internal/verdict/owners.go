package verdict

import (
	"slices"

	"fixcheck/gofp"
)

// A stripped program does not name the variables of other packages either: io.EOF, bufio.ErrBufferFull. But the functions
// of io and bufio are in the program with their names, and the compiled packages say which variable each of them uses. A
// function that is the compiled one shows where its variables are. Packages outside of the fix are taken as they are, and
// so is what they say here.

// lesson is a function of the program and the definition that it equals.
type lesson struct {
	f *gofp.LinkedFunc
	s *gofp.Sym
}

// lessons is enough for one variable. More would only cost time.
const lessons = 2

// owners returns functions of the package that has the variable, which show where it is. Empty if there are none.
func (j *job) owners(variable string, s *side) []lesson {
	if l, ok := j.taught[variable]; ok {
		return l
	}
	var res []lesson
	if a := s.owner(variable); a != nil && !slices.Contains(j.fix.Packages, a.Path()) {
		for _, u := range a.Users(variable) {
			if u.Kind != gofp.Func || len(res) == lessons {
				continue
			}
			for _, f := range j.p.Named(u.Key.Name) {
				if j.p.NewNames().Learn(f, u) == nil {
					res = append(res, lesson{f, u})
					break
				}
			}
		}
	}
	j.taught[variable] = res
	return res
}

// owner finds the package of a variable among the ones that the compared packages refer to.
func (s *side) owner(variable string) *gofp.Archive {
	for _, a := range s.as {
		for _, d := range a.Deps() {
			if own(variable, []string{d.Path()}) {
				return d
			}
		}
	}
	return nil
}
