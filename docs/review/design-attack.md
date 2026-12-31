# Review of the design, 31 December 2026

A second agent of the strongest model tried to break the design, the EKS-D plan and the promise to `reach`. It read the files and ran small tests. This is a short form of its report, with what was done.

| # | Finding | Proved | What was done |
|---|---|---|---|
| 1 | "Fixed" while a second, unfixed copy of the code (`golang.org/x/net`) is in the program: coredns release 2, CVE-2022-41723 | yes, vendor's program | Truth table and rule changed |
| 2 | Group `cni-5` is Go 1.20.4, not 1.18.10 | yes | Now `cni-4`; the script checks the version |
| 3 | "Fixed" while a GODEBUG setting in the program switches the fix off | yes, built program | Rule changed, planted test |
| 4 | "Fixed" when the vendor left out the data half of a fix | half | Changed variables count, undecided blocks "fixed", planted test |
| 5 | "Not in this program" when a changed constant, tiny function or generic lives on in another package | yes | Only said if the whole package is absent, planted test |
| 6 | "Vulnerable" when the vendor fixed it in another way | likely | The reason says what the answer means |
| 7 | Generic instances share one name in Go 1.18 to 1.20 | linker behaviour | Such a call target is unknown unless one body fits |
| 8 | Most controls cannot produce a wrong "fixed"; corrections of the truth were one-sided | counted | Second source for all rows, hard controls reported apart, built controls |
| 9 | A flaw that counts only on Windows was called "fixed" | yes | System is checked first |
| 10 | Stop rule 2 can hardly fire | measured | Same limit for stripped programs |
| 11 | "Unexplained" difference is hidden by a new build id, so the promise to `reach` does not hold | yes | Uncovered bytes become records of their own |

It could not break: stacked patches and reverts, changed compilers or flags, comment edits. It did not check `CompareLinked` and `internal/verdict` (not written yet), arm64 programs and position-independent programs.
