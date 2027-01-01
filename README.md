# fix-check

A vendor says "this CVE is fixed in our build", but the version number in the program is still the old one. Is the fix really in the compiled Go program?

This repository holds a Go library that compares compiled Go functions by meaning instead of by address, and a measurement that decided whether a command built on it would be worth having. `fix-check` is a working name.

**Status: the library works, the command is not built.** A [stop rule](docs/EKSD-PLAN.md#the-stop-rule) written down before any result asked for zero wrong answers and at least half of a vendor's fixes confirmed. The result, on [one page](REPORT.md) and [in full](docs/EKSD-RESULT.md): 0 wrong answers, but 15 of 32 fixes confirmed in one set of programs and 17 of 47 in a second one. For the rest the honest answer is "cannot tell".

The code is written by Claude, an AI model, under the direction of the owner of this repository. Reviews are done by other sessions of the same model. Where a review is missing, the list below says so.

## What works

- `gofp` reads the compiled packages (`go list -export`) of one build of Go code and turns every function and variable into a record: its code with the addresses taken out, and next to it the name and content of everything it refers to. Two records compare as *same*, *different* or *unknown*, with a reason. Unknown is never equal to anything, not even to the same unknown.
- `gofp` also opens a finished program and compares its functions with those compiled packages, through every pointer it can follow.
- `internal/objfile`, `internal/linked` and `internal/decode` read compiled packages, finished programs with or without a symbol table, and the places in machine code that hold an address.
- `internal/verdict` holds the answer rule: given builds of the official source with and without a fix, is a program *fixed*, *vulnerable*, *not in this program*, or can it *not be told*?

linux/amd64 and linux/arm64, programs built with Go 1.18 to 1.27, of which 1.23 to 1.25 and 1.27 were not tried. See [docs/DESIGN.md](docs/DESIGN.md).

## What does not work, or was not tested

- The comparison of a finished program with compiled packages is new. It was [reviewed once](docs/review/library.md) by a second agent, which found 13 mistakes. They are fixed, each with a test. Not compared: the size of a variable, and the table of files and lines.
- In a program without a symbol table the names of variables are gone, so about half of the functions compare as *unknown* on their own ([raw numbers](lab/gofp/raw/same-source-1.26.2.txt)). The answer rule can use some of them, see the design.
- **Four kinds of programs are known that the answer rule wrongly calls "fixed".** They were built on purpose. See [REPORT.md](REPORT.md#known-wrong-answers).
- Programs linked by an external linker, with C code, or built as shared libraries.
- Programs for macOS and Windows, C code inside a Go program, and other languages.
- A changed constant that another package uses leaves no name in that package. The tool cannot see that such code is there.
- Compiled packages were tested in depth with Go 1.26.2. Older versions were tested less.
- It does not say whether a fix is good, or whether an attacker can reach the code. It never runs exploit code.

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
