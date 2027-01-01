# EKS-D measurement: the result

**The command is not built. Correcting the row CVE-2023-45288 in the truth table does not change that: the measurement fails the stop rule with the correction and without it.**

1 January 2027. The question, the truth and the rule were written down before ([EKSD-PLAN.md](EKSD-PLAN.md)). The library and the answer rule were frozen before the count (commit `4822b47`). Both sets ran once, on GitHub's machines. The plan and the freeze were on GitHub before that. The early runs on the first set are older than the repository on GitHub. That the plan was there before those runs rests on local commit dates, and nobody outside can check those ([HISTORY.md](HISTORY.md)).

## Numbers

| | First set | Second set | Needed |
|---|---|---|---|
| Wrong answers | **0** | **0** | 0 |
| Claims of the vendor confirmed | **15 of 32** (47%) | **17 of 47** (36%) | half |
| CVEs confirmed | **7 of 17** (41%) | **8 of 19** (42%) | half |

Zero wrong answers is met. The other two conditions are not, in either set. The first set misses by one claim and two CVEs, the second by seven claims and two CVEs.

**Two of the 47 rows with claims in the second set are wrong in the truth table.** The vendor lists a fix, and the program does not have it. A reviewer found this after the count, and it was confirmed for both rows. The tool had said "cannot tell" for both, so there is still no wrong answer. The plan says that a wrong row is not changed by hand and is reported next to the result:

| Second set | As counted | Without the two rows as claims, and with them as controls |
|---|---|---|
| Claims confirmed | 17 of 47 (36%) | 17 of 45 (38%) |
| CVEs confirmed | 8 of 19 (42%) | 8 of 18 (44%) |
| Controls called "vulnerable" | 34 of 76 | 34 of 78 |
| Of these, the hard ones | 5 of 18 | 5 of 20 |
| govulncheck, claims and controls | 0 of 47, 76 of 76 | 0 of 45, 78 of 78 |

The verdict is the same. All other tables on this page are as counted. The vendor was told on 1 January 2027. Which rows they are, and why, is added here after its answer.

**Two of the 15 confirmed claims in the first set stand on a thin date.** The program of coredns release 12 was built on 9 September 2023, two days after the patched Go came out on the 7th. The plan does not count a claim if there are fewer than three days between the patched Go and the program. For the first set it took the date of publication, 14 September, so these two count. By the date of the build, which the second set uses, they would not, and the first set would be 13 of 30 claims (43%), still 7 of 17 CVEs.

**The table had a mistake, and it was found because of the tool.** It called CVE-2023-45288 already fixed in four Go versions. They have the flaw, and the tool said so. With the mistake left in, these right answers of the tool count as wrong ones:

| | First set | Second set |
|---|---|---|
| Wrong answers | 8 | 2 |
| Claims confirmed | 15 of 32 | 17 of 47 |
| CVEs confirmed | 7 of 17 | 8 of 19 |

## Controls: programs that have the flaw

| "Vulnerable" said, and right | First set | Second set |
|---|---|---|
| All controls | 59 of 101 | 34 of 76 |
| Of these, the vendor had changed the same files for another reason | 3 of 11 | 5 of 18 |

Claims and controls together, the tool gave a definite answer for 74 of 133 rows in the first set (15 "fixed", 59 "vulnerable") and for 51 of 123 in the second (17 and 34). "0 wrong" is about these 125.

The rest is "cannot tell". The second line matters more: there a tool that only notices "this is not the official code" would be wrong. The tool stayed silent for most of them. So "0 wrong" rests on few answers in hard places: 8 right ones, 21 without an answer. The 8 are two CVEs (CVE-2023-29409 and CVE-2023-24538) in four programs each, all Go 1.18. The plan expected most controls of the second set to be hard. It is 18 of 76.

The split into easy and hard was made after the count, by [`lab/eksd/after/hard_controls.py`](../lab/eksd/after/hard_controls.py). It changes no number above. The one Kubernetes control is not in the second line.

## Why the tool could not tell

| Reason | First set | Second set |
|---|---|---|
| **No reference.** The upstream fix does not apply to the old Go version, or does not compile there. The vendor adapted it by hand | 7 | 12 |
| **No known version explains the program.** The changed packages hold code that is in none of the builds of official source plus fixes | 6 | 13 |
| **Too little can be seen.** The names of variables are gone, or a small function may have been inlined | 4 | 2 |
| **A second copy** of the code, from `golang.org/x/net`, is in the program and is not judged | 0 | 3 |
| Claims without an answer | 17 | 30 |

The first reason belongs to the idea and not to the code. The tool may only use public upstream source. If an old version needs another patch, then either somebody writes that patch, or the vendor's own patch is the reference, and then the tool proves nothing about the vendor.

The second reason has three causes:

- **CVE-2023-24539, -24540 and -29400 on Go 1.18** (3 claims in the first set, 9 in the second). The reference adds the security fixes one after another in order of date. The vendor left one out in the middle: Go 1.18 never got the fix for CVE-2023-24538. So the combination that is in the program was never built.
- **CVE-2023-24534 on Go 1.18** (2 and 3). The program also holds the fix for CVE-2022-41725 in the same package, and upstream's version of that one does not apply to Go 1.18.
- **CVE-2023-45289 on Go 1.20** (1 and 1). Two things at once. The vendor also took an older change to the same function, from December 2022, that official Go 1.20 does not have. And the fix for CVE-2023-45290 is in `net/textproto`, but a part of it is inlined into `net/http`. The reference adds only commits that touch the same package, so it misses that.

Which of these could be closed:

| Cause | Claims, first and second set | Can it be closed? |
|---|---|---|
| The fix for CVE-2023-24538 was left out in the middle | 3 and 9 | Yes, with more series of fixes. See the next section |
| A second copy of the code | 0 and 3 | Perhaps, by judging the copy too. Not tried |
| Two things at once (CVE-2023-45289) | 1 and 1 | Perhaps, with commits of neighbouring packages. Not tried |
| No upstream patch, as it stands, applies and compiles on the old version, for the fix itself (7 and 12) or for one before it (2 and 3) | 9 and 15 | No, not with upstream source alone |
| Too little can be seen | 4 and 2 | Not with this tool. Not tried further |

So 9 of the 32 claims and 15 of the 47 are out of reach for this idea, however good the code is.

## What a second try would need

It is decided: there is no second try. This section says what one would need.

The first cause can be closed. With a series that leaves out CVE-2023-24538, all 12 claims come out as "fixed", and the one program that does not have these fixes comes out as "vulnerable" for all three ([raw](../lab/eksd/raw/after/other-series.tsv), [script](../lab/eksd/after/other_series.py)). The numbers would then be 18 of 32 claims and 10 of 17 CVEs in the first set, 26 of 47 and 11 of 19 in the second. That is above the bar for the two shares. Whether there would still be no wrong answer was not checked: only these three CVEs were asked again, for five programs.

**It does not count, and nothing in `lab/eksd/after` does.** All of it was made after the count. The series was chosen after the answers were known, and by reading the vendor's list of patches. The plan does not allow that. A general version ("also try every series with one fix left out") would be a fair rule. But both sets have been seen now. So a second try needs that rule written down beforehand, and a new set of programs that nobody has looked at. Whether such a set exists was not checked.

## What govulncheck says about the same programs

`govulncheck` is the scanner of the Go team. It was run on all 83 programs (70 and 13) after the count, with the [expectation written down before](EKSD-PLAN.md#a-comparison-with-govulncheck-added-on-1-january-2027-after-the-count). Version v1.11.0, database of 16 December 2026, run [53077189374](https://github.com/abd-ulbasit/fix-check/actions/runs/53077189374), [raw](../lab/eksd/raw/govulncheck). Right means: nothing reported for a claimed fix, and the CVE reported for a control.

| | First set | Second set |
|---|---|---|
| Claims in Go: right | 0 of 31 | 0 of 47 |
| Controls in Go: right | 100 of 100 | 76 of 76 |
| The claim in Kubernetes: right | 1 of 1 | none |
| The control in Kubernetes: right | 0 of 1 | none |
| Fixes that Go itself has (not counted above): right | 4 of 4 | 3 of 3 |

- **It came out as expected for Go.** govulncheck goes by the Go version that the program records, and the vendor does not change it. So every backported fix is reported as a flaw. This is how the tool is meant to work, and not a mistake in it. For the two claims that are wrong in our table, it is right. That it is wrong for the other 76 holds as far as the vendor's list is right: the tool of this repository confirmed 31 of them, and for the other 45 we go by the list, which was wrong for two rows.
- **It is silent about both kubelets,** the fixed one and the one with the flaw. Both record the version of Kubernetes as `(devel)`, so there is no version to go by. The one right answer for a claim is right by accident.
- It lists functions for every CVE it reports. That does not mean that it has seen them: its [source](RIVALS.md) says that for a program without package symbols it goes by the version.

So a team that scans these programs today gets every one of the 78 claimed Go fixes as an open flaw. The tool of this repository would take 14 of 31 and 17 of 47 of them off the list (the 15th in the first set is the one in Kubernetes), and it has no answer for the others.

## What these numbers do not show

- One vendor, old Go versions (1.18 to 1.20, plus one Kubernetes fix), linux/amd64, stripped programs.
- The claims are not independent. In the second set three releases of coredns give 28 of the 47 claims, and they give the same answers for the same CVEs. The CVE count is the fairer number.
- The first set is not blind. An earlier version of the rule had been run on it before. That version confirmed 18 of 31 claims and 10 of 16 CVEs with no wrong answer there (`lab/eksd/raw/development`, without the Kubernetes program). A review then showed 27 programs, built from planted source, that this rule answered wrongly. The stricter tool confirms 14 of the same 31 claims. The second set was not touched before this count.
- The upstream fix is the reference, and the vendor's patch is mostly a copy of it. A fix that upstream got wrong would be "fixed" for both.
- "0 wrong" is about these programs. Four kinds of planted programs are known that the rule wrongly calls "fixed" ([DESIGN.md](DESIGN.md), "What this rule cannot see"). One of them was found after the count.
- The truth table was corrected several times, each time with a note in the plan. For CVE-2023-45288 an answer of the tool led to the mistake, so that correction is not blind.
- For flaws that count only on Windows, the truth and the tool both use the Go vulnerability database.
- All code, and all reviews, are by one AI model. This document was checked against the raw files by other sessions of it, twice. They found sentences that were wrong or too kind, and the two wrong rows. What they found is in [review/result.md](review/result.md).

## Where the raw output is

- `lab/eksd/raw/count-first/`, `lab/eksd/raw/count-second/`: every answer with its reason, and the score. Runs [53053292172](https://github.com/abd-ulbasit/fix-check/actions/runs/53053292172) and [53054358837](https://github.com/abd-ulbasit/fix-check/actions/runs/53054358837). The path of GitHub's work folder was cut out. `score.txt` has the score twice: with the right table, and below it with the mistake left in. `jobs.txt` is what GitHub says about each job.
- `lab/eksd/raw/govulncheck/`: what govulncheck reports for each program, and the score.
- `lab/eksd/after/`, `lab/eksd/raw/after/`: made after the count. Nothing there counts.
- `lab/eksd/raw/self-check-3/`: the last test before the count, on programs built here from official source without and with a fix: 64 of 64 right, for 32 pairs of a CVE and a Go version. Fixes that do not apply to the version, or do not compile there, are left out.
- `lab/eksd/raw/early-old-tool/`: the early run with a throwaway tool: 22 of 32 claims, 12 of 17 CVEs, 14 wrong answers.
- To score the files again: `python3 lab/eksd/score.py lab/eksd/raw/count-first/*.tsv`, and with `CLAIMS=claims2.tsv` for the second set.

## How to repeat it

On linux/amd64 (needs Go 1.26, `git`, `jq`, `curl`, `python3` and a logged-in `gh`):

```sh
lab/toolchains.sh
for part in patches osv kubernetes programs; do lab/eksd/setup.sh $part; done
go build -o .lab/bin/judge ./lab/eksd/judge
python3 lab/eksd/run.py .lab/bin/judge first.tsv cni-4 coredns-2      # some program groups, or none for all
python3 lab/eksd/score.py first.tsv
CLAIMS=claims2.tsv python3 lab/eksd/run.py .lab/bin/judge second.tsv  # the second set
```

[.github/workflows/eksd.yml](../.github/workflows/eksd.yml) does the same in parts. The programs are downloaded from Amazon, checked against `lab/eksd/programs.tsv`, and only read, never run.
