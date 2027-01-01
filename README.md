# fix-check

**A Go library that says whether a function in a finished Go program is the one you have as source.** It compares meaning, not bytes: the linker gives every program other addresses, so equal functions rarely have equal bytes. The answer is *same*, *different* or *unknown*, with the reason. It works without a symbol table too.

It was built for one question: a vendor says "this CVE is fixed in our build", but the version number in the program is still the old one. Is the fix really in there? We measured how often that can be answered. The result is on [one page](REPORT.md): **never wrong in two sets of real programs, but silent for more than half of the fixes. So there is no command for that question, only the library.**

`fix-check` is a working name. The code is written by Claude, an AI model, under the direction of the owner of this repository. Reviews are done by other sessions of the same model. No person has reviewed it.

## Try it

You need Go 1.26 or newer and `git`. This was tried on Linux and macOS. The programs that are read are always Linux ones.

```sh
git clone https://github.com/abd-ulbasit/fix-check
cd fix-check
```

The folder `examples/demo` has two versions of a small program. They differ in one number: `Allowed` checks `n < 100` in the old one and `n < 10` in the fixed one. Build the fixed one for Linux, without a symbol table:

```sh
(cd examples/demo/fixed && GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o ../program .)
```

Now ask which version is in the program. This is the package `demo/limit` from the old source:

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

And from the fixed source:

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
| `same` | The code, everything it refers to and what the runtime is told about it are equal |
| `different` | At least one thing is not, and the reason names it |
| `unknown` | Nothing contradicts it, but something cannot be checked. Here the program does not say which variable `Greet` prints. Built without `-ldflags="-s -w"`, it does, and the answer is `same` |
| `absent` | The program does not have the function. The linker drops what nobody calls |
| `inlined` | It is there only inside of other functions |

**Your own program:** `go run ./examples/compare DIR PACKAGE PROGRAM`. `DIR` is a folder of the Go module that you think it was built from, `PACKAGE` any package that it uses, such as `net/http`. The go command has to be the version that built the program (`go version PROGRAM` shows it). If yours is another one, set `GO=/path/to/that/go`.

## Use it in your own code

The module is called `fixcheck` and has no release. Use it from the folder next to yours:

```sh
mkdir ../mytool && cd ../mytool
go mod init mytool
go mod edit -require=fixcheck@v0.0.0 -replace=fixcheck=../fix-check
cat > main.go <<'EOF'
package main

import (
	"fmt"
	"log"
	"os"

	"fixcheck/gofp"
)

func main() {
	p, err := gofp.OpenProgram(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(p.Build().GoVersion, "symbol table:", p.HasSymbols())
	for _, f := range p.Named("main.main") {
		fmt.Println(f.Name, f.Size, "bytes, inlined into it:", f.Inlined)
	}
}
EOF
go run . ../fix-check/examples/demo/program
```

To compare, copy from [examples/compare/main.go](examples/compare/main.go): `OpenProgram` reads the program, `ReadArchive` and `Resolve` read the compiled packages that `go list -export` names, `CompareLinked` compares one function. `go doc fixcheck/gofp` lists the rest. Two compiled packages can be compared with each other too (`Changes`, `CompareSym`).

## What it cannot do

- **It is no scanner.** It does not know CVEs, does not say whether a fix is good, and not whether an attacker can reach the code.
- **Without a symbol table about half of the functions are `unknown` on their own,** because the names of variables are gone ([raw numbers](lab/gofp/raw/old-go-versions.txt)). `Names` can settle some of them from other functions.
- **You need the source and the same Go version and settings.** Another compiler makes other code, and then nearly everything is `different`.
- **Only Linux programs, amd64 and arm64, built with Go 1.18 to 1.27.** Not tried: 1.23 to 1.25 and 1.27, programs built with the race detector or with profile data, an external linker, C code, shared libraries.
- **Not compared:** the size of a variable, and the table of files and lines.
- **A changed constant that another package uses** leaves no name there. The library shows that the other function differs, not why.
- **The answer rule for fixes (`internal/verdict`) is known to be wrong for four kinds of programs,** built on purpose. See [REPORT.md](REPORT.md#known-wrong-answers).
- Names and functions of the library can still change.

## What is inside

- `gofp`: the library.
- `internal/objfile`, `internal/linked`, `internal/decode`: read compiled packages, finished programs, and the places in machine code that hold an address.
- `internal/verdict`: the answer rule of the measurement. Given builds of the official source with and without a fix, is a program *fixed*, *vulnerable*, *not in this program*, or can it *not be told*?
- [docs/DESIGN.md](docs/DESIGN.md): how it works and how each part is tested. [docs/review](docs/review): what the reviews found.

## The measurement

[EKS Distro](https://github.com/aws/eks-distro) is a public build of Kubernetes. Amazon built parts of its 1.27 channel with old Go versions plus backported security fixes. The patch files are public and the programs still record the plain old Go version, so the truth does not rest on the answers of the tool. It rests on dates: a program is taken to hold the patches that were current when it was made.

- [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md): the result, why the tool could not tell, and what the numbers do not show.
- [docs/EKSD-PLAN.md](docs/EKSD-PLAN.md): the question, the truth and the stop rule, and every later change to them with its reason.
- `lab/eksd/claims.tsv` and `claims2.tsv`: the rows with their right answers. The second set was fixed later, and nothing was compared with it before the count.
- `lab/eksd/raw/`: raw output, also of an early run with a throwaway tool that fails the stop rule.

While the library was being built it was run on the first set and changed afterwards, so the first set is not a blind test of it. That is why there is a second set. The raw output of that run is in `lab/eksd/raw/development/`. It has no rows for the two kubelet programs.

To repeat it on linux/amd64 (needs Go 1.26, `git`, `jq`, `curl`, `python3` and a logged-in `gh`):

```sh
lab/toolchains.sh
for part in patches osv kubernetes programs; do lab/eksd/setup.sh $part; done
go build -o .lab/bin/judge ./lab/eksd/judge
python3 lab/eksd/run.py .lab/bin/judge first.tsv cni-4 coredns-2      # some program groups, or none for all
python3 lab/eksd/score.py first.tsv
CLAIMS=claims2.tsv python3 lab/eksd/run.py .lab/bin/judge second.tsv  # the second set
```

[.github/workflows/eksd.yml](.github/workflows/eksd.yml) does the same in parts. The programs are downloaded from Amazon, checked against `lab/eksd/programs.tsv`, and only read, never run.

## About the history of this repository

The history was cleaned once before it was published: paths of the computer it was written on, two compiled Python files and a draft of a letter to another project were taken out. The commit "Draft of the Trivy report" now holds only the raw output that the draft was about and the script that made it. The order, messages and dates of the commits were kept, because they show that claims, truth table and stop rule were written before any comparison. Nobody outside can check those local dates. The dates of the pushes are GitHub's.

## Earlier work

[govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), [Trivy](https://github.com/aquasecurity/trivy) and [Grype](https://github.com/anchore/grype) match versions and names. [ixdiff](https://github.com/loov/ixdiff) compares two Go builds function by function. [fnprint](https://github.com/1rhino2/fnprint) asks whether a stripped C function is closer to the vulnerable or the patched build. [FIBER](https://github.com/fiberx/fiber), [PDiff](https://github.com/seclab-fudan/PDiff) and [PS3](https://github.com/Qi-Zhan/ps3) are research on the same question for C. More in [docs/RIVALS.md](docs/RIVALS.md).

## Licence

[Apache-2.0](LICENSE). The vendor's patches in `lab/eksd/vendor` are copies with their own notes, see [there](lab/eksd/vendor/README.md).
