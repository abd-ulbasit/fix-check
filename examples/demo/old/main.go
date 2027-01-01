// Command demo is the program of the README.
package main

import (
	"fmt"
	"os"

	"demo/limit"
)

func main() {
	limit.Greet()
	fmt.Println(limit.Allowed(len(os.Args)), limit.Sum([]int{1, 2, len(os.Args)}))
}
