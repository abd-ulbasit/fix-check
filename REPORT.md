# Report

1 January 2027. The numbers come from raw files in this repository. Agents that had not seen how they came about checked this page against them, and what they found is corrected ([reviews](docs/review/result.md)).

## The question

A vendor says "this CVE is fixed in our build". The program still records the old version number, so a scanner calls it vulnerable. Can a tool confirm the fix from the compiled Go program alone, with nothing but public upstream source next to it?

## The answer

**Sometimes, and not often enough. The command is not built.** The rule was written down before any result: no wrong answer, and at least half of the vendor's fixes confirmed. The plan was on GitHub before both counts. For the early runs on the first set, which are older than the repository on GitHub, the order rests on local commit dates, and nobody outside can check those ([history](docs/HISTORY.md)).

| | First set | Second set, untouched before | Needed |
|---|---|---|---|
| Wrong answers | 0 | 0 | 0 |
| Claimed fixes confirmed | 15 of 32 | 17 of 47 | half |
| CVEs confirmed | 7 of 17 | 8 of 19 | half |

**Two of the 47 rows with claims are wrong in our table.** A review found this after the count, and it is confirmed: the vendor lists a fix, and the program does not have it. The tool had said "cannot tell" for both rows. The plan does not allow to change a row by hand, so the tables here keep them. Without them the second set is 17 of 45 claims and 8 of 18 CVEs. The answer stays no. The vendor was told on 1 January 2027. Which rows they are, and why, is added here after its answer.

**What a team sees today:** `govulncheck`, the scanner of the Go team, goes by the recorded version. It reports every one of the 78 claimed Go fixes in the two sets as an open flaw. For 76 of them that is wrong, as far as the vendor's list is right: this tool confirmed 31 of these fixes, and for the other 45 we go by the list, which was wrong for two rows.

A claim is one CVE that the vendor says is fixed in one group of programs. A control is one CVE that a group of programs has.

| Right answers, same programs | First set | Second set |
|---|---|---|
| Claims: this tool | 15 of 32, no answer for 17 | 17 of 47, no answer for 30 |
| Claims: govulncheck | 1 of 32, and 31 wrong | 0 of 47 |
| Controls: this tool | 59 of 101, no answer for 42 | 34 of 76, no answer for 42 |
| Controls: govulncheck | 100 of 101, and 1 wrong | 76 of 76 |

The 1 right and the 1 wrong are two Kubernetes programs that record no version. govulncheck is silent about both, and one of them has the flaw. ([Raw](lab/eksd/raw/govulncheck), v1.11.0, database of 16 December 2026. The expectation was in the plan before the run.)

**Where the truth comes from.** The vendor is Amazon's EKS Distro, which builds Kubernetes parts with old Go versions plus backported fixes. Its patch files are public. A program is taken to hold the patches that were current when it was made. For two rows that was wrong, see above. For one program in the first set that date is thin. Without its two claims the first set is 13 of 30.

**An earlier mistake in the table does not change the answer either.** One correction (CVE-2023-45288) came after an answer of the tool pointed to it: the tool was right and the table was wrong. With that mistake left in, 8 and 2 right answers of the tool would count as wrong. Every correction has a note in the [plan](docs/EKSD-PLAN.md).

**"0 wrong" is about 125 definite answers,** 74 in the first set and 51 in the second. Few are hard: where a program has the flaw and the vendor had changed the same files for another reason, the tool gave an answer for 3 of 11 and 5 of 18.

**The first set is not blind.** An earlier rule had passed the bar on it (18 of 31 claims, 10 of 16 CVEs, 0 wrong). Then a review built 27 programs that it answered wrongly, and it was made stricter. In the second set, three releases of one program give 28 of the 47 claims.

**What would have helped, seen only afterwards:** the vendor left one fix (CVE-2023-24538) out of Go 1.18, so no series of fixes that the tool built matched. With a series that leaves it out, both shares would be above half in both sets. Whether there would still be no wrong answer was not checked. This came after the answers were known and does not count, like everything in `lab/eksd/after`. There is no second try.

**Why "cannot tell":**

| Cause | Claims, first and second set | Can it be closed? |
|---|---|---|
| No upstream patch, as it stands, applies and compiles on the old Go version, for the fix or for one before it | 9 and 15 | No: the idea is to use nothing but upstream source |
| The names of variables are gone, or a small function was inlined | 4 and 2 | Not with this tool, and not tried further |
| A mix of fixes that the tool never built | 4 and 10 | 3 and 9 of them yes, as above |
| A second copy of the code, which is not judged | 0 and 3 | Perhaps, not tried |

Details, controls and limits: [docs/EKSD-RESULT.md](docs/EKSD-RESULT.md).

## What there is

- **`gofp`**, a Go library. It reads compiled Go packages and finished programs (linux, amd64 and arm64, with or without symbol table) and says for each function *same*, *different* or *unknown*, with the reason.
  - Test programs held against compiled packages of the same source, 7 Go versions, 1,438 to 2,058 functions each: none "different". With a symbol table at most 10 are "unknown". Without one it is about half, because the names of variables are gone ([raw](lab/gofp/raw/old-go-versions.txt), from before the last small changes to the reader).
  - 1,200 small planted changes: 832 reached a stripped program, and all 832 are "different" ([raw](lab/gofp/raw/planted)). 333 were not in the program or do not compile. For 35 the library saw no change, and nobody checked those another way.
  - Six fuzz tests for the file readers, 15 minutes each: no crash and no endless loop. An earlier run failed on a memory limit in the test, which was then raised, with the reason in the [raw file](lab/gofp/raw/fuzz.txt).
- **The answer rule** (`internal/verdict`), tested with programs built from planted source. On programs built from official source without and with a fix, 64 of 64 answers are right ([raw](lab/eksd/raw/self-check-3)). The tool was improved with these same programs, fixes that do not apply are left out, and two of the 64 are about a flaw that counts only on Windows.
- **Planted changes in our own code** ([list](docs/review/mutation.md)). Of 623 in the answer rule, 105 are noticed by no test. All were read ([one line each](lab/mutation/verdict-left.tsv)): none is known to lead to a wrong "fixed". 35 give "cannot tell" more often, 59 change nothing or only the text, 8 could give an answer more often, 3 crash or never end. In the reader of finished programs 221 of about 1,130 are left. A test of `gofp` catches 30 of these, and most of the others were not read. `gofp` itself was not tried this way.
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
