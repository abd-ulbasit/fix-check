# Reviews of the result, 1 January 2027

Three agents that had not seen how the numbers came about checked the documents against the raw files. All are sessions of the AI model that wrote the code.

**The first** read `docs/EKSD-RESULT.md`. All headline numbers, the freeze, the split of the controls and the counts of the reasons were right. Seven sentences were wrong or too kind. They are corrected in commit `f8f6fa0`, and its text was not kept here.

**The second** read `REPORT.md` and `docs/review/mutation.md` at commit `faac1c4`. Its text is below, without paths. What was done:

| Finding | Done |
|---|---|
| 1. A fourth kind of program that is wrongly called "fixed" | Repeated here, and it is true. It is a test now (`internal/verdict/limits_test.go`) and stands in `docs/DESIGN.md`, "What this rule cannot see". The rule itself was **not** changed: it is the one that was measured, and the command is not built. Whoever builds on it has to raise `inlineSize` or read from the compiled package which functions can be inlined |
| 2. What was wrong in the truth table | The report says it right now. One correction shares a commit with other changes, against the rule of this repository. That stays, because the history is public |
| 3, 5, 6, 8, 9. Too kind, or left out | Corrected or added in `REPORT.md` |
| 4. Two more planted changes that make the rule bolder | Both are caught by new tests, and so are the two at exactly 1024 bytes and the two that the document had named |
| 7. Fuzz tests without a file | `lab/gofp/raw/fuzz.txt` is new and has the three runs of 15 minutes on GitHub |
| 10. Small ones | Corrected |

The same agent then read the corrected text at commit `f3a91a2`. The numbers were right. It found four more sentences that were wrong or too kind, and they are corrected too.

**The third** read `REPORT.md` at commit `d0f6c94`, after govulncheck, the causes and the sorted survivors had been added. It counted everything again with its own scripts, and the numbers were right. What it found:

| Finding | Done |
|---|---|
| 1. Two rows of the second set are wrong in the truth table: the vendor lists a fix, and the program does not have it | Checked again for both rows: true. Reported next to the result, the table is not changed. The vendor was told on 1 January 2027. Which rows they are, and why, is added here after its answer |
| 2. Rows were called "programs" | Corrected |
| 3, 4. "No public patch fits" was false, and "cannot be closed" too strong for two causes | Corrected |
| 5. Two survivors stood in the wrong group | Corrected, 35 and not 33 give "cannot tell" more often |
| 6. Eight survivors could give an answer more often | The report says it |
| 7. The page said that it was checked, and parts were newer than the check | This entry |

---

The result table is right, and the answer "no" stands. I found one new wrong "fixed" in the shipped rule, and two sentences that are plainly false. Several more are too kind or have no file behind them. The original repository is unchanged.

## Findings, most serious first

**1. REPORT.md:34, "All were fixed." Wrong.**

- **Three known cases are still wrong.**
  - `internal/verdict/limits_test.go` holds three kinds of program where the truth is "vulnerable" and the tool says "fixed". I ran `go test ./internal/verdict -run TestLimit`. It passes, so the wrong answers are still there.
  - Two of them are findings of the rule review: C2 (a setting read elsewhere, or `os.Setenv`) and C5 (swapped struct fields). The third is a changed helper in another package.
  - DESIGN.md lists them under "What this rule cannot see". The report does not mention them.
- **I found a fourth case that is written down nowhere.**
  - `names.go:14-17` says inlined functions are "well below" 1024 bytes. That is false.
  - This function has inline cost 65 and compiles to 1044 bytes (Go 1.26.2, linux/amd64). Called with `false` it disappears without a trace: `func Max(n int, debug bool) int { if debug { println(n, ... 60 times) }; return 100 }`
  - I built a program with the fixed `Check` and the old `Max`. The unchanged rule says: `fixed: all 1 functions of the changed packages in the program are those of context 0 with the fix`. It does so with symbols and stripped.
  - This is review finding A2 again, with a larger function.
  - My test is `TestZZLargeFolds` in my copy (now `TestLimitLargeFunctionThatFoldsAway` in `internal/verdict/limits_test.go`). In a full run of that package it is the only test that fails.
- **The link does not cover the result.** `docs/review` has no file about the review of the result. The only trace is one sentence in `docs/EKSD-RESULT.md` and commit f8f6fa0.
- **Corrected:** "It found real mistakes every time. Most were fixed. Known cases where the tool still says 'fixed' for a vulnerable program: a setting read by another package, swapped struct fields, a changed helper in another package, and an inlined function above 1024 bytes that folds away."

**2. REPORT.md:21, "The table had one CVE wrong (CVE-2023-45288). It was corrected in a commit of its own." Both halves are wrong.**

- **More was wrong.** I compared the claim tables commit by commit:

| Commit | Change |
|---|---|
| 585350d | CVE-2023-45284 counts only on Windows, 8 rows (before any run) |
| 98942d7 | CVE-2023-45288, 14 rows |
| a89319c | Group `cni-5` replaced by `cni-4`, 32 rows. CVE-2022-41723 (coredns-2) and CVE-2023-39325 (etcd-17) changed from "fixed" to "partly". Claims went from 34 to 32 |
| f5f8539 | CVE-2023-29409, 7 rows in both sets |

- **Not a commit of its own.** 98942d7 also adds the two kubelet rows (one of them a claim), the raw early run, and changes to `reference.py` and `truth.py`.
- **The result still holds.** I scored again with CVE-2023-45288, CVE-2023-29409 and the second-copy rows all left in:
  - First set: 15 of 34 claims, 6 of 17 CVEs, 8 wrong.
  - Second set: 17 of 48 claims, 8 of 19 CVEs, 2 wrong.
- **Corrected:** "The table was corrected several times, each time with a note in the plan. One correction (CVE-2023-45288) came after the tool's answer pointed to it. With that mistake left in, 8 and 2 answers would count as wrong. The rule says no either way."

**3. REPORT.md:23, "With that one series added, both sets would pass." Not backed.**

- **Passing needs zero wrong answers, and nobody checked that.** `other-series.tsv` has 15 rows: 3 CVEs for 5 programs. EKSD-RESULT.md says itself that this "was not checked".
- **The series was not added.** `other_series.py` replaces `reference.security` with a filtered list, so the original full series is gone in that run.
- The shares do follow from the file: 18 of 32 and 10 of 17, then 26 of 47 and 11 of 19.
- **Corrected:** "With a series that leaves this fix out, the two shares would be above half in both sets. Whether there would still be no wrong answer was not checked."

**4. mutation.md:19 and REPORT.md:33, "two would make the rule bolder". Wrong. I found two more and built a program for each.**

- **`names.go:45`, `j.outer[name] = o` left out.** A private function with a changed closure reaches `main` through an exported function of 1029 bytes that is still inlined. The unchanged rule says "cannot tell". With the change it says "fixed" for a half-fixed program, with symbols and stripped. The existing closure and host tests still pass with the change.
- **`copies.go:158`, condition always true.** `holds` then also searches type names. A struct tag `"httpold=1"` in the fixed package hides the GODEBUG doubt. "Cannot tell" becomes "fixed" in both builds.
- **By reading only:** `names.go:46` and `names.go:49`, `<=` to `<`, drop the doubt for a function of exactly 1024 bytes. The document's example for "a limit moved by one" is 1025, which is the careful direction. I searched for a function of exactly 1024 bytes and did not find one.
- **Corrected:** "Bolder: at least four, and two more at exactly 1024 bytes."

**5. REPORT.md:19, "so the truth is known without the tool and without version numbers." Too kind.**

- EKSD-PLAN.md says of the CVE-2023-45288 correction: "The tool's answer 'vulnerable' led me to look, so this correction is not blind."
- That correction, and the rows of kind "own", use the version ranges of the Go vulnerability database.
- Which patches a program holds is inferred from dates, not read from the program.
- For coredns release 12 the gap is two days by build date. Without its two claims the first set is 13 of 30 (I recomputed this). The report does not say so.
- **Corrected:** "The patch files are public, so the truth does not rest on the tool's answers. It rests on dates: a program is taken to hold the patches that were current when it was made. One correction was prompted by an answer of the tool."

**6. Important facts that are missing from REPORT.md.**

- **An earlier rule passed the bar on the first set.** `lab/eksd/raw/development/first-set.score.txt` says 18 of 31 claims, 10 of 16 CVEs, 0 wrong. The rule was then made stricter, because a review built 27 programs that it answered wrongly. The heading "untouched before" only hints that the first set is not blind.
- **How thin "0 wrong" is.** The plan says the controls are reported next to the result.
  - I get 59 of 101 and 34 of 76 called "vulnerable".
  - For the hard controls the raw files say 3 of 11 and 5 of 18.
- **The claims are not independent.** Three coredns releases give 28 of the 47 claims in the second set.
- **`internal/linked` is weaker tested than the rule.** 221 planted changes survive there, and most were not read. `gofp` was not tried at all. The report gives only the numbers of the rule.

**7. REPORT.md:32, the fuzz line. Partly not backed, as the file is now.**

- `fuzz.txt` shows six runs of 15 minutes, all PASS. It says nothing about 20 MB. That finding is only in commit b2e2751 and the saved input.
- I measured the saved input: 11,890 bytes, and `buildinfo.Read` asks for 21.2 million bytes. Go's source reads in steps of 10 MiB for two texts. So "the most" holds for a small file, not for every file.
- Commit 4eafd0a says `FuzzParse` of `internal/linked` spent most of its 15 minutes making inputs smaller. So "15 minutes each" is kind for that one.
- REPORT.md:3, "Everything here has a raw file", is therefore not true for this line, nor for the review of the result.

**8. REPORT.md:31, "1,200 small planted changes, of which 832 reached a stripped program". Right, with a gap that is not named.**

- The other 368 are 80 that do not compile, 253 not in the program, and 35 with "no function changes".
- Those 35 are judged by the library itself (`CompareSym` in `lab/gofp/planted/main.go`). A change that the library misses in both comparisons would land there.
- **Corrected:** add "35 more were left out because the library saw no change in the compiled package. Nobody checked those another way."

**9. REPORT.md:33, "64 of 64 right". Right, but kind.**

- These programs were used to improve the tool. `self-check-1` had 54 of the same 64 as "cannot tell".
- 73 pairs of CVE and version are left out because the fix does not apply or compile.
- Two of the 64 are a Windows-only flaw, answered from the database.

**10. Small ones.**

- REPORT.md:33, "Of 604": the 111 survivors come from 623 changes, because round 2 added 19 that round 1 had lost. 28 of the 623 do not compile.
- mutation.md:31, "what was not caught": 252 were not caught in round 2, but round 3 has 279. The other 27 are 9 changes on rewritten lines and 18 that the script cannot tell apart from survivors.

## The survivors that I read

I read all 111. Here are 20, and whether the change can turn "cannot tell" into a wrong "fixed" or "vulnerable":

| Survivor | Can it? |
|---|---|
| `names.go:45` left out | **Yes, shown** |
| `copies.go:158` always true | **Yes, shown** |
| `names.go:46` 0 to 1 | Yes, as the document says |
| `copies.go:129` `<=` to `<` | Yes, as the document says |
| `names.go:46`, `names.go:49` `<=` to `<` | Yes, at exactly 1024 bytes, by reading |
| `names.go:17` 1025 | No, more doubt |
| `names.go:38` | No, more doubt |
| `changes.go:34` `&&` to `\|\|` | No, more doubt |
| `changes.go:54` always false | No, more doubt |
| `changes.go:109` | No, more doubt |
| `changes.go:124` | No, more doubt |
| `changes.go:138` 0 to 1 | No, asks for more |
| `copies.go:84`, both | No, more lookalikes |
| `copies.go:150`, both | No, more doubt |
| `fit.go:102` | No, cannot be reached |
| `fit.go:145` always false | No, the second comparison finds the same conflict |
| `fit.go:161` always false | No, loses certainty |
| `job.go:90`, both | No, more functions are judged |
| `job.go:140` always false | No, more doubt |
| `owners.go:35` always true | No, `Learn` refuses again later |

## Confirmed, and how

- **Result table:** 15 of 32, 17 of 47, 7 of 17, 8 of 19, 0 wrong, and 8 and 2 with the mistake left in. I used my own script on the raw files and tables. No answer is missing or doubled.
- **Largest causes:** 19 claims have no reference that could be built, and 19 have no version that explains the program. I counted from the raw reasons.
- **The stop rule came first.**
  - Plan 17:42:10, claim table 18:04:53, scorer 18:10:37 on 31 December. The first answer file on this disk is from 18:12:06. The first committed answers are in 98942d7, 18:25:52.
  - The stop rule text is the same in all 13 commits of the plan.
  - Applying it to both sets was added at 18:56, after the early run on the first set and before any committed answer on the second.
  - Dates are local, and the history was cleaned once. The README says so; the report does not.
- **The tool did not change between the freeze (4822b47) and the result (ef7d9f5).** Only the two scripts in `lab/eksd/after/` were added. One reader fix in `inline.go` came later, in db95e22.
- **CVE-2023-24538** is not among the vendor's Go 1.18 patches.
- **Library table:** 7 versions, 1,438 to 2,058 functions, none "different", at most 10 "unknown" with symbols, 43 to 49% without.
- **Planted changes:** 420 and 412 "different", none "unknown", none "same".
- **Mutation tables:** every count matches the files. 111 and 221 survivors, 42 trampoline changes of which 30 are caught.
- **`TestMentionsOfInlinedFunctions`** fails when either of the two holes is planted.
- **Both commands under "How to repeat it"** run with exit code 0 and give the numbers of the report.
- **Planted mistakes in copies:**
  - One claim changed to FIXED gives 16 of 32.
  - One control changed to FIXED gives 1 wrong answer.
  - One line removed gives an error and exit code 1.
  - One flipped truth gives 14 of 31 and 1 wrong answer.
  - The wrong table gives 1,288 error lines and exit code 1.

## Not checked

- I did not run the measurement, the self-check, the fuzz tests, the planted changes or the mutation runs again. I relied on their raw files.
- I did not run `hard_controls.py` or `other_series.py`. I read their code and output.
- I did not open GitHub, so run numbers and push dates are not checked. That the second set was never compared before the count rests on the history and on the files on this disk.
- I did not check the vendor's patches against the CVEs one by one.
- I did not read the 221 survivors of `internal/linked`.
- My two probe programs for finding 4 and the one for finding 1 ran on Go 1.26.2 for linux/amd64 only.
