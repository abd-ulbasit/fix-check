package gofp

const fieldSrc = `package main

var mode uint8
var arr [8]int
var last int

//go:noinline
func strict() bool { return mode == 1 }

//go:noinline
func third() int { return arr[2] }

//go:noinline
func keep(x, y int) { last = x }

func main() {
	keep(1, 2)
	println(strict(), third(), last)
}
`

// fieldTraps change what stands right beside an address, or how far the address reaches into its variable. The
// comparison takes addresses out of the code, and these show that it takes out nothing more. Found in review: three
// mistakes were planted there and no test failed.
func fieldTraps() []trap {
	third := edit("place in a variable", fieldSrc, "arr[2]", "arr[3]", "main.third")
	third.unknown = true // without names, it can be another variable as well as another place
	return []trap{
		// amd64: CMPB mode(SB), $1. The constant follows the four bytes of the address.
		edit("constant after an address", fieldSrc, "mode == 1", "mode == 2", "main.strict"),
		// arm64: STR R0, [R27, #last]. The register is in the word that also holds a part of the address.
		edit("register beside an address", fieldSrc, "last = x", "last = y", "main.keep"),
		third,
	}
}
