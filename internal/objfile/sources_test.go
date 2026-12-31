package objfile

import "strings"

// The sources that most tests compile. They use runtime, embed and generics.

const goSrc = `package tm

import (
	"embed"
	"fmt"
	"runtime"
)

//go:embed hello.txt
var files embed.FS

type number interface{ ~int | ~float64 }

func max2[T number](a, b T) T {
	if a > b {
		return a
	}
	return b
}

type list[T any] struct{ items []T }

func (l *list[T]) push(v T) { l.items = append(l.items, v) }

var table = map[string]int{"one": 1, "two": 2, "three": 3}

var started = fmt.Sprint("started")

const greeting = "a string constant that is easy to find"

func Greeting() string { return greeting }

func Scale(x float64) float64 { return x*1.5 + 2.25 }

type big struct{ a, b, c, d, e, f int }

func Big() big { return big{11, 22, 33, 44, 55, 66} }

func Words() []string {
	w := []string{"alpha", "beta", "gamma", "delta", "epsilon"}
	return w
}

func Counter() func() int {
	n := 0
	return func() int { n++; return n }
}

func Use(m map[string]int) (int, float64) {
	l := &list[string]{}
	l.push("x")
	for k := range m {
		l.push(k)
	}
	data, err := files.ReadFile("hello.txt")
	if err != nil {
		panic(err)
	}
	var v any = len(data)
	fmt.Println(v, table, started, l.items)
	return max2(1, 2), max2(1.5, 2.5)
}

func alpha(pc []uintptr) int { return runtime.Callers(1, pc) }

func bravo(pc []uintptr) int { return runtime.Callers(1, pc) }

func inlined(pc []uintptr) int { return alpha(pc) }

func other(pc []uintptr) int { return bravo(pc) }

var Keep = []any{inlined, other}
`

// asmDecl and asmSrc give two assembly files that both have a file-local
// function "loc", and functions that need an ABI wrapper.
const asmDecl = `package tm

func Add(a, b int) int

func Add2(a, b int) int

var F, G = Add, Add2
`

const asmSrc = `#include "textflag.h"
TEXT ·NAME(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), AX
	ADDQ b+8(FP), AX
	CALL loc<>(SB)
	MOVQ AX, ret+16(FP)
	RET
TEXT loc<>(SB),NOSPLIT,$0-0
	RET
`

const asmArm = `#include "textflag.h"
TEXT ·NAME(SB),NOSPLIT,$0-24
	MOVD a+0(FP), R0
	MOVD b+8(FP), R1
	ADD R1, R0
	CALL loc<>(SB)
	MOVD R0, ret+16(FP)
	RET
TEXT loc<>(SB),NOSPLIT,$0-0
	RET
`

func asmFiles(arch string) map[string]string {
	src := asmSrc
	if arch == "arm64" {
		src = asmArm
	}
	return map[string]string{
		"decl.go":          asmDecl,
		"x_" + arch + ".s": replaceName(src, "Add"),
		"y_" + arch + ".s": replaceName(src, "Add2"),
	}
}

func allFiles(arch string) map[string]string {
	m := asmFiles(arch)
	m["a.go"] = goSrc
	m["hello.txt"] = "hello from the embedded file\n"
	return m
}

func replaceName(src, name string) string { return strings.ReplaceAll(src, "NAME", name) }
