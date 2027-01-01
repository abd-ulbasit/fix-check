# Report

1 January 2027. One page. Everything here has a raw file in this repository.

## The question

A vendor says "this CVE is fixed in our build". The program still records the old version number, so a scanner calls it vulnerable. Can a tool confirm the fix from the compiled Go program alone, with nothing but public upstream source next to it?

## The answer

**Sometimes, and not often enough. The command is not built.** The rule was written down before any result: no wrong answer, and at least half of the vendor's fixes confirmed.

| | First set | Second set, untouched before | Needed |
|---|---|---|---|
| Wrong answers | 0 | 0 | 0 |
| Claimed fixes confirmed | 15 of 32 | 17 of 47 | half |
| CVEs confirmed | 7 of 17 | 8 of 19 | half |

Vendor: Amazon's EKS Distro, which builds Kubernetes parts with old Go versions plus backported fixes. Its patch files are public, so the truth is known without the tool and without version numbers.

**A mistake in the truth table does not change this.** The table had one CVE wrong (CVE-2023-45288). It was corrected in a commit of its own, and both scores are kept: with the mistake left in, 8 and 2 answers would count as wrong. The rule says no either way.

**What would have helped, seen only afterwards:** the vendor left one fix (CVE-2023-24538) out of Go 1.18, so no series of fixes that the tool built matched. With that one series added, both sets would pass. This does not count, because it was chosen after seeing the answers. A fair second try needs programs that nobody has looked at.

The rest of the answers is "cannot tell". The largest causes: the upstream fix does not apply to the old Go version, so there is nothing to compare with; or the program holds a mix of changes that the tool never built. Details, controls and limits: [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md).

## What there is

- **`gofp`**, a Go library. It reads compiled Go packages and finished programs (linux, amd64 and arm64, with or without symbol table) and says for each function *same*, *different* or *unknown*, with the reason.
  - Test programs held against compiled packages of the same source, 7 Go versions, 1,438 to 2,058 functions each: none "different". With a symbol table at most 10 are "unknown". Without one it is about half, because the names of variables are gone ([raw](lab/gofp/raw/old-go-versions.txt)).
  - 1,200 small planted changes, of which 832 reached a stripped program: all 832 "different" ([raw](lab/gofp/raw/planted)).
  - Six fuzz tests for the file readers, 15 minutes each ([raw](lab/gofp/raw/fuzz.txt)). No crash and no endless loop. One found that a small damaged file makes Go's own `debug/buildinfo` set 20 MB aside. That is the most it can be.
- **The answer rule** (`internal/verdict`), tested with programs built from planted source. Built from official source without and with a fix: 64 of 64 right ([raw](lab/eksd/raw/self-check-3)). Of 604 one-line changes planted in the rule, 111 are noticed by no test. They were read: two would make the rule bolder, in corners that are written down ([list](docs/review/mutation.md)).
- Design, library, answer rule and result were each attacked by a second session of the same AI model. It found real mistakes every time ([docs/review](docs/review)). All were fixed.

## What was not tested

- Any other vendor, Go 1.23 to 1.25 and 1.27, programs built with the race detector or with profile data, external linking, C code, macOS and Windows.
- The size of a variable and the table of files and lines are not compared.
- Whether an attacker can reach the code, and whether a fix is good.
- A comparison with Trivy, Grype and govulncheck was planned for the command. Without the command it was not made.
- No person has reviewed the code.

## How to repeat it

On GitHub: run the workflow `eksd` with the set `self-check`, `first` or `second`. On a linux/amd64 machine: the steps are in the [README](README.md#the-measurement). To score the saved answers again:

```sh
python3 lab/eksd/score.py lab/eksd/raw/count-first/*.tsv
CLAIMS=claims2.tsv python3 lab/eksd/score.py lab/eksd/raw/count-second/*.tsv
```
