// Package limit is the example of the README. The two versions differ in one number.
package limit

import "fmt"

var greeting = "hello"

//go:noinline
func Allowed(n int) bool { return n < 100 }

//go:noinline
func Greet() { fmt.Println(greeting) }

//go:noinline
func Sum(numbers []int) (total int) {
	for _, n := range numbers {
		total += n
	}
	return total
}

func Unused(n int) int { return n * n }
