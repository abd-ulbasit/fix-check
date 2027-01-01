# fix-check

**A Go library that says whether a function in a finished Go program is the one you have as source.** The linker gives every program different addresses, so the same function has different bytes in each. The library looks at what the addresses point to. The answer is *same*, *different* or *unknown*, with the reason. It works without a symbol table too.

It was built for one question. A vendor says "this CVE is fixed in our build", but the version number in the program is still the old one. Is the fix really in there? We measured how often that can be answered, and [one page](REPORT.md) has the result: **never wrong in two sets of real programs, but no answer for more than half of the fixes.** So there is no command that takes a CVE number. There is the library, and an example that compares a program with source code.

`fix-check` is a working name. The code is written by Claude, an AI model, under the direction of the owner of this repository. Reviews are done by other sessions of the same model. No person has reviewed it.

## Try it

You need Go 1.26 or newer and `git`. It was tried on Linux and macOS.

```sh
git clone https://github.com/abd-ulbasit/fix-check
cd fix-check
```

The folder `examples/demo` has two versions of a small program. They differ in one number: `Allowed` checks `n < 100` in the old one and `n < 10` in the fixed one. Build the fixed one for Linux, without a symbol table:

```sh
(cd examples/demo/fixed && GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o ../program .)
```

Is the old version of the package `demo/limit` in that program?

```sh
go run ./examples/compare examples/demo/old demo/limit examples/demo/program
```

```text
absent     demo/limit.init
different  demo/limit.Allowed: code at 0x3: byte 0x0a, compiled 0x64
unknown    demo/limit.Greet: data-name at 0x17: the program does not say that this is demo/limit.greeting
same       demo/limit.Sum
absent     demo/limit.Unused
```

And the fixed one?

```sh
go run ./examples/compare examples/demo/fixed demo/limit examples/demo/program
```

```text
absent     demo/limit.init
same       demo/limit.Allowed
unknown    demo/limit.Greet: data-name at 0x17: the program does not say that this is demo/limit.greeting
same       demo/limit.Sum
absent     demo/limit.Unused
```

`Allowed` gives it away. What the words mean:

| Word | Meaning |
|---|---|
| `same` | The code and everything it refers to are equal |
| `different` | At least one thing is not, and the reason names it |
| `unknown` | Nothing speaks against it, but something cannot be checked. Here the program does not say which variable `Greet` prints. Built without `-ldflags="-s -w"` it does, and the answer is `same` |
| `inlined` | It is there only as a part of the function that calls it, and the line names one. **This is no answer about the function.** Ask about the caller |
| `absent` | The program shows no trace of it. Mostly nobody calls it, and the linker dropped it. **But a small function can leave no trace although it is used:** the compiler can work out its result and keep only that. Then ask about the functions that call it in the source |

If a caller is `different`, either the small function has changed or the caller itself. The tool cannot say which.

## Your own program

Build it for Linux (`GOOS=linux`), and stay in the folder `fix-check`:

```sh
go run ./examples/compare DIR PACKAGE PROGRAM [FUNCTION]
```

- `DIR`: a folder of the Go module that you think the program was built from.
- `PACKAGE`: any package that it uses, as in an `import` line: `example.com/shop/price` or `net/http`. For the main package, `DIR` is its folder and `PACKAGE` is a dot.
- `FUNCTION`: only this one, for example `Get` or `"(*Client).Do"`. The full name, `net/http.Get`, works too. Without it you get every function of the package. If the program has nothing of the package, you get one line that says so.

The go command must have the version that built the program (`go version PROGRAM` shows it). If yours is another one, set `GO=/path/to/that/go`.

## Use it in your own code

The module is called `fixcheck` and has no release. Make a folder next to `fix-check` and point to it. `build.go` from the example compiles a package in the way in which the program was built, and can be copied as it is:

```sh
mkdir ../mytool && cd ../mytool
go mod init mytool
go mod edit -require=fixcheck@v0.0.0 -replace=fixcheck=../fix-check
cp ../fix-check/examples/compare/build.go .
cat > main.go <<'EOF'
package main

import (
	"fmt"
	"log"
	"os"

	"fixcheck/gofp"
)

func main() {
	program, dir, pkg, function := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	p, err := gofp.OpenProgram(program)
	if err != nil {
		log.Fatal(err)
	}
	b, err := newBuild(dir, p)
	if err != nil {
		log.Fatal(err)
	}
	source, err := b.compile(pkg)
	if err != nil {
		log.Fatal(err)
	}
	if len(p.Named(function)) == 0 {
		fmt.Println(function, "is not there on its own. It is a part of", len(p.HostsOf(function)), "other functions")
	}
	for _, f := range p.Named(function) {
		for _, s := range source.Named(function) {
			r := gofp.CompareLinked(p, f, s)
			fmt.Println(f.Name, "is", r.Answer, r.Why)
		}
	}
}
EOF
go run . ../fix-check/examples/demo/program ../fix-check/examples/demo/old demo/limit demo/limit.Allowed
```

```text
demo/limit.Allowed is different [code at 0x3: byte 0x0a, compiled 0x64]
```

The library knows functions by their full name, as here. In the main package it starts with `main.`. Two compiled packages can be compared with each other too: `Changes`, `CompareSym`. `go doc fixcheck/gofp` lists everything.

## What it cannot do

- **It is no scanner.** It does not know CVEs, does not say whether a fix is good, and not whether an attacker can reach the code.
- **Without a symbol table about half of the functions are `unknown` on their own,** because the names of variables are gone ([raw numbers](lab/gofp/raw/old-go-versions.txt)). Functions that are already known can settle some of these (`Names`).
- **You need the source, the same Go version and the same settings.** Another compiler makes other code, and then nearly everything is `different`.
- **Only Linux programs, amd64 and arm64, built with Go 1.18 to 1.27.** Not tried: 1.23 to 1.25 and 1.27, programs built with the race detector or with profile data, an external linker, C code, shared libraries.
- **Not compared:** the size of a variable, and the table of files and lines.
- **A changed constant** of another package shows as a `different` function. The reason does not name the constant.
- **The rule that turns comparisons into "fixed" or "vulnerable" (`internal/verdict`) is wrong for four kinds of programs,** built on purpose. See [REPORT.md](REPORT.md#known-wrong-answers).
- Names and functions of the library can still change.

## What is inside

- `gofp`: the library. `internal/objfile`, `internal/linked` and `internal/decode` read compiled packages, finished programs, and the places in machine code that hold an address.
- `internal/verdict`: the rule of the measurement. Given builds of the official source with and without a fix, is a program *fixed*, *vulnerable*, *not in this program*, or can it *not be told*?
- [REPORT.md](REPORT.md): the result on one page. [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md): the details, and how to repeat it. [docs/EKSD-PLAN.md](docs/EKSD-PLAN.md): the question, the right answers and the rule for stopping, written before the result.
- [docs/DESIGN.md](docs/DESIGN.md): how it works and how each part is tested. [docs/review](docs/review): what the reviews found. [docs/HISTORY.md](docs/HISTORY.md): what was taken out of the history before it was published.

## Earlier work

[govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), [Trivy](https://github.com/aquasecurity/trivy) and [Grype](https://github.com/anchore/grype) match versions and names. [ixdiff](https://github.com/loov/ixdiff) compares two Go builds function by function. [fnprint](https://github.com/1rhino2/fnprint) asks whether a stripped C function is closer to the vulnerable or the patched build. [FIBER](https://github.com/fiberx/fiber), [PDiff](https://github.com/seclab-fudan/PDiff) and [PS3](https://github.com/Qi-Zhan/ps3) are research on the same question for C. More in [docs/RIVALS.md](docs/RIVALS.md).

## Licence

[Apache-2.0](LICENSE). The vendor's patches in `lab/eksd/vendor` are copies with their own notes, see [there](lab/eksd/vendor/README.md).
