# Report

1 January 2027. The numbers come from raw files in this repository. A second agent checked this page against them ([review](docs/review/result.md)).

## The question

A vendor says "this CVE is fixed in our build". The program still records the old version number, so a scanner calls it vulnerable. Can a tool confirm the fix from the compiled Go program alone, with nothing but public upstream source next to it?

## The answer

**Sometimes, and not often enough. The command is not built.** The rule was written down before any result: no wrong answer, and at least half of the vendor's fixes confirmed.

| | First set | Second set, untouched before | Needed |
|---|---|---|---|
| Wrong answers | 0 | 0 | 0 |
| Claimed fixes confirmed | 15 of 32 | 17 of 47 | half |
| CVEs confirmed | 7 of 17 | 8 of 19 | half |

**What a team sees today:** `govulncheck`, the scanner of the Go team, goes by the recorded version. It reports every one of the 78 claimed Go fixes in the two sets as an open flaw.

| Right answers, same programs | First set | Second set |
|---|---|---|
| Claimed fixes: this tool | 15 of 32, no answer for 17 | 17 of 47, no answer for 30 |
| Claimed fixes: govulncheck | 1 of 32, and 31 wrong | 0 of 47, and 47 wrong |
| Programs with the flaw: this tool | 59 of 101, no answer for 42 | 34 of 76, no answer for 42 |
| Programs with the flaw: govulncheck | 100 of 101, and 1 wrong | 76 of 76 |

The 1 right and the 1 wrong are two Kubernetes programs that record no version. govulncheck is silent about both, and one of them has the flaw. (v1.11.0, database of 16 December 2026, [raw](lab/eksd/raw/govulncheck). The expectation was in the plan before the run.)

**Where the truth comes from.** The vendor is Amazon's EKS Distro, which builds Kubernetes parts with old Go versions plus backported fixes. Its patch files are public. A program is taken to hold the patches that were current when it was made. For one program in the first set that date is thin. Without its two claims the first set is 13 of 30.

**A mistake in the truth table does not change this.** The table was corrected several times, each time with a note in the [plan](docs/EKSD-PLAN.md). One correction (CVE-2023-45288) came after an answer of the tool pointed to it: the tool was right and the table was wrong. With that mistake left in, 8 and 2 right answers of the tool would count as wrong. The rule says no either way.

**"0 wrong" is about 125 definite answers:** 15 "fixed" and 59 "vulnerable" in the first set, 17 and 34 in the second. Few of them are hard. Where the program has the flaw and the vendor had changed the same files for another reason, the tool gave an answer for 3 of 11 and 5 of 18.

**The first set is not blind.** An earlier rule had passed the bar on it (18 of 31 claims, 10 of 16 CVEs, 0 wrong). Then a review built 27 programs that this rule answered wrongly, and it was made stricter. In the second set, three releases of one program give 28 of the 47 claims.

**What would have helped, seen only afterwards:** the vendor left one fix (CVE-2023-24538) out of Go 1.18, so no series of fixes that the tool built matched. With a series that leaves it out, both shares would be above half in both sets. Whether there would still be no wrong answer was not checked. This came after the answers were known and does not count, like everything in `lab/eksd/after`. There is no second try.

**Why "cannot tell":**

| Cause | Claims, first and second set | Can it be closed? |
|---|---|---|
| No public patch fits the old Go version, for the fix or for one before it | 9 and 15 | No |
| The names of variables are gone, or a small function was inlined | 4 and 2 | No |
| A mix of fixes that the tool never built | 4 and 10 | 3 and 9 of them yes, as above |
| A second copy of the code, which is not judged | 0 and 3 | Perhaps, not tried |

Details, controls and limits: [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md).

## What there is

- **`gofp`**, a Go library. It reads compiled Go packages and finished programs (linux, amd64 and arm64, with or without symbol table) and says for each function *same*, *different* or *unknown*, with the reason.
  - Test programs held against compiled packages of the same source, 7 Go versions, 1,438 to 2,058 functions each: none "different". With a symbol table at most 10 are "unknown". Without one it is about half, because the names of variables are gone ([raw](lab/gofp/raw/old-go-versions.txt)).
  - 1,200 small planted changes: 832 reached a stripped program, and all 832 are "different" ([raw](lab/gofp/raw/planted)). 253 were not in the program and 80 do not compile. For 35 the library saw no change in the compiled package either, and nobody checked those another way.
  - Six fuzz tests for the file readers, 15 minutes each: no crash and no endless loop. An earlier run failed on a memory limit in the test, which was then raised, with the reason in the [raw file](lab/gofp/raw/fuzz.txt).
- **The answer rule** (`internal/verdict`), tested with programs built from planted source. On programs built from official source without and with a fix, 64 of 64 answers are right ([raw](lab/eksd/raw/self-check-3)). The tool was improved with these same programs, fixes that do not apply are left out, and two of the 64 are about a flaw that counts only on Windows.
- **Planted changes in our own code** ([list](docs/review/mutation.md)). Of 623 in the answer rule, 105 are noticed by no test. All were read ([one line each](lab/mutation/verdict-left.tsv)): none is known to lead to a wrong "fixed", 33 give "cannot tell" more often, 69 change nothing or only the text, 3 crash or never end. In the reader of finished programs about 1,130 were tried and 221 are left. 30 of these are caught by a test of `gofp`, and most of the others were not read. `gofp` itself was not tried this way.
- **Reviews.** Design, library, answer rule and result were each attacked by a second session of the same AI model ([docs/review](docs/review)). It found real mistakes every time. Most are fixed.

## Known wrong answers

Programs built on purpose, where the tool says "fixed" and the truth is "vulnerable" (`internal/verdict/limits_test.go`):

- a setting that another package reads switches the fix off,
- two fields of a struct are swapped and half of the fix is missing,
- a helper in a package outside of the fix was changed,
- a function of more than 1024 bytes is inlined and computed away. Found after the count. The rule was not changed, so that it is the one that was measured. (The reader got one stricter check after the count, for programs of Go 1.18 and 1.19.)

A setting that comes from outside (the `GODEBUG` variable) cannot be seen either. There is no test program for that.

## What was not tested

- Any other vendor, Go 1.23 to 1.25 and 1.27, programs built with the race detector or with profile data, external linking, C code, macOS and Windows.
- The size of a variable and the table of files and lines are not compared.
- Whether an attacker can reach the code, and whether a fix is good.
- Trivy and Grype on these programs. They go by the recorded version too ([list](docs/RIVALS.md)).
- No person has reviewed the code.

## How to repeat it

On GitHub: run the workflow `eksd` with the set `self-check`, `first` or `second`. On a linux/amd64 machine: the steps are in [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md#how-to-repeat-it). To score the saved answers again:

```sh
python3 lab/eksd/score.py lab/eksd/raw/count-first/*.tsv
CLAIMS=claims2.tsv python3 lab/eksd/score.py lab/eksd/raw/count-second/*.tsv
python3 lab/eksd/govulncheck.py score lab/eksd/raw/govulncheck/first.jsonl
CLAIMS=claims2.tsv python3 lab/eksd/govulncheck.py score lab/eksd/raw/govulncheck/second.jsonl
```
