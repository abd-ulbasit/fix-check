// Command why lists the functions and variables that differ, or may differ, between two compiled versions of a package.
//
//	why GOROOT PKG BEFORE.a AFTER.a
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"fixcheck/gofp"
)

func main() {
	b, err := gofp.LoadBuiltins(os.Args[1])
	check(err)
	var as [2]*gofp.Archive
	names := map[string]bool{}
	for i := range as {
		as[i], err = gofp.ReadArchive(os.Args[3+i], b)
		check(err)
		as[i].SetPath(os.Args[2])
		for _, s := range as[i].Syms {
			if strings.HasPrefix(s.Key.Name, os.Args[2]+".") {
				names[s.Key.Name] = true
			}
		}
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	for _, n := range list {
		x, y := as[0].Named(n), as[1].Named(n)
		r := gofp.CompareAll(x, y, gofp.Content)
		if r.Answer == gofp.Same {
			continue
		}
		kind := "gone"
		if len(x) > 0 {
			kind = fmt.Sprint(x[0].Kind)
		}
		fmt.Printf("%v\t%s\t%s\t%v\n", r.Answer, kind, n, r.Why)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
