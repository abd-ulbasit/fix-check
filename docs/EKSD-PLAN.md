# EKS-D measurement: the plan, fixed before any result

31 December 2026. Committed before a single EKS-D program was compared with anything. What was known when this was written: the vendor's patch lists, release dates and Go versions. No program had been downloaded in full.

## Question

When the vendor says "this CVE is fixed", can the tool confirm "fixed" from the program alone, plus public upstream source?

## Where the claims come from

- **EKS Go**: Amazon's own build of Go. It kept old Go lines alive with backported fixes. The patch files are public: `aws/eks-distro-build-tooling`, `projects/golang/go/<line>/patches`, in the commit before `83ff5eb`. The number of patches at each release is in `lab/eksd/raw/eks-go-releases.txt`.
- **EKS-D Kubernetes 1.27**: patch files in `aws/eks-distro`, `projects/kubernetes/kubernetes/1-27/patches`, tag `v1-27-eks-40`.

A program built with EKS Go records only the plain version, for example `go1.19.13`. A scanner cannot see the fix. That is why this vendor was chosen.

**Counted (class A):** a CVE that a vendor patch file fixes by changing source code. One claim = one CVE in one program group.
**Listed, not counted (class B):** a CVE that the vendor fixes by moving to a newer module version. The version already answers it.

## Which programs

Rule: for each component of the 1.27 channel and each patched Go line (1.18, 1.19, 1.20), take the **last** 1.27 release whose program records that Go line. linux/amd64 only.

| Group | Expected release | Published | EKS Go that was current | Patches |
|---|---|---|---|---|
| coredns, Go 1.18 | 2 | 2023-04-26 | 1.18.10-4 (2023-04-14) | 0001-0009 |
| CNI plugins, Go 1.18 | 4 or 5 | 2023-05-23, 2023-06-08 | 1.18.10-5 (2023-05-04) | 0001-0012 |
| coredns, Go 1.19 | 12 | 2023-09-14 | 1.19.12-10 (2023-09-07) | 0001-0002 |
| etcd, Go 1.19 | 17 | 2023-11-28 | 1.19.13-13 (2023-11-10) | 0001-0005 |
| snapshot-controller, Go 1.19 | 17 | 2023-11-28 | 1.19.13-13 | 0001-0005 |
| aws-iam-authenticator, Go 1.19 | 18 | 2023-12-08 | 1.19.13-13 | 0001-0005 |
| metrics-server, Go 1.19 | 21 or 22 | 2024-01-19, 2024-02-01 | 1.19.13-14 (2023-12-11) | 0001-0008 |
| etcd, Go 1.20 | 29 or 30 | 2024-05-11, 2024-05-28 | 1.20.14-16 (2024-03-07) | 0001-0006 |
| CNI plugins, Go 1.20 | 40 | 2024-09-26 | 1.20.14-16 | 0001-0006 |
| kubelet | 40 | 2024-09-26 | (Kubernetes patch 0013) | CVE-2024-10220 |

If a patched Go was released fewer than 3 days before the program, the claim is "timing unclear": reported, not counted. The CNI plugins are many programs with one source. They are one group. A group is confirmed for a CVE only if every program in it that contains the code is confirmed.

## Controls, where the right answer is "vulnerable"

1. **Same component before the patch existed.** etcd, metrics-server and coredns at release 11 (2023-09-01, EKS Go 1.19.12-9, no patches; coredns only if its release differs from 12). etcd and CNI plugins at release 24 (2024-02-29, EKS Go 1.20.14-15, no patches). kubelet at release 33 (2024-06-21, before Kubernetes patch 0013).
2. **CVEs the vendor never patched** in that Go line, on the programs above: every CVE fix on the upstream branches 1.19, 1.20 and 1.21 that is newer than the program's Go version and is not in the vendor's patch list at that date.

## How the truth is known, without the tool and without version labels

1. **Fixed or not:** the vendor's patch files and their dates. For controls: the fix is absent from the official source of that Go version (checked by applying the upstream patch forwards: it must apply, or its added lines must be absent) and from the vendor's patches.
2. **Is the code in the program:** a separate script (`lab/eksd/truth.py`) that shares no code with the tool. It compares the Go source before and after the *vendor's* patch, function by function, and looks for the names of the changed functions as plain text in the program's function name table. That table also holds the names of inlined functions.
3. **Other systems:** the Go vulnerability database says for which operating systems a CVE counts, in its `goos` list or with "on Windows" in its summary. A patch that only touches `cmd/` is not part of any of these programs.

A claim is **applicable** if the CVE counts for linux, the patch touches code outside `cmd/`, and at least one changed function is in the program by that script. Claims that are not applicable are expected to give "not in this program" or "cannot tell".

If the tool contradicts the truth, it counts as **wrong**, unless evidence that does not use the tool shows that the vendor's claim is false. Such a case is written up in full.

## How the tool gets its reference

Only public upstream source: the official Go source of the version that the program records, and the upstream fix commit from the oldest upstream release branch that has it. The vendor's own patches are never the reference. Contexts, as described in `DESIGN.md`: every upstream commit on that branch which touches the same files, security or not, newer than the program's version.

## The answers and how they count

| Tool says | Truth: fixed | Truth: vulnerable | Truth: code not in the program |
|---|---|---|---|
| fixed | **confirmed** | wrong | wrong |
| vulnerable | wrong | right | wrong |
| not in this program | wrong | wrong | right |
| cannot tell | not confirmed | no answer | no answer |

## The stop rule

The command is built only if **all three** hold:

1. zero wrong answers, over claims and controls;
2. at least half of the applicable claims are confirmed, counted per CVE and program group;
3. at least half of the applicable CVEs are confirmed, where a CVE counts as confirmed if more than half of its applicable groups are.

Also reported, without a bar: how many controls get "vulnerable". If that is near zero, the tool only ever says "fixed", and this is said next to the result.

## Changing the tool after seeing results

Allowed only for a mistake that can be shown on a program built here. The first complete run is kept in `lab/eksd/raw/`, and both numbers are reported. The list, the programs and the rules above do not change. A run with the earlier throwaway tool comes first, to learn early. The result that counts is from the library.

## Changes to this plan

- 31 December 2026, before any comparison was run: "on Windows" in the summary counts as well as the `goos` list. CVE-2023-45284 has no list, but its entry (GO-2023-2186) says "Incorrect detection of reserved device names on Windows". This takes 4 claims and 4 controls out of the applicable ones.
- 31 December 2026, **after** the first results of the early run (Go 1.20 and part of 1.19, old tool): the truth script followed half of its own rule. The plan says a fix is absent if "it must apply, or its added lines must be absent". The script tested the second half, line by line, and lines such as `return nil, http2ConnectionError(...)` exist elsewhere in the same file. So it said that CVE-2023-45288 was already fixed in Go 1.18.10, 1.19.12, 1.19.13 and 1.20.14. It is not: `readMetaFrame` in the official 1.20.14 source has neither of the two checks, and the Go vulnerability database (GO-2024-2687) gives 1.21.9 as the first fixed version. The tool's answer "vulnerable" led me to look, so this correction is not blind. It changes 14 rows of kind "never" from not applicable to applicable controls. It changes no claim. All rows with the same reason were checked by hand: CVE-2023-29409 on 1.19.12 stays (it was fixed in that release), CVE-2023-24532 on 1.18.10 stays (the files do not exist there). Scores with the table before this correction are kept next to the new ones.
- 31 December 2026, after the early run and after a review by a second agent (`docs/review/design-attack.md`). None of this is blind any more, so the counting run has a second, untouched set of programs next to it (see "Second set").
  1. **Wrong program group.** The CNI programs of release 5 were built with Go 1.20.4. The rule "last release whose program records that Go line" gives release 4. `cni-5` is replaced by `cni-4`. The truth script now stops if a program records another Go version than the table.
  2. **Two copies.** Some flaws are in Go and also in the module `golang.org/x/net`. A program can hold both. The first truth table asked only whether the vendor patched Go. For coredns release 2 (CVE-2022-41723) and etcd release 17 (CVE-2023-39325) the module copy is an old one without the fix, so "fixed" would be wrong for the program. These two are now "partly" and no longer count as claims. A tool answer "fixed" for a "partly" row counts as wrong. The early run said "fixed" for the first: with the corrected table it has **2 wrong answers** (this one and CVE-2022-41722, a flaw that counts only on Windows).
  3. **Second source for every row.** `lab/eksd/crosscheck.py` compares each row with the version ranges of the Go vulnerability database. Every applicable row agrees.
  4. **Controls that can fail.** In most controls the vendor changed nothing near the fix, so "vulnerable" is easy. The rows where the vendor did change the same files are reported on their own. Programs built here cover the cases that no vendor program covers (see `internal/verdict`): half of a fix, a fix switched off by a setting, a second old copy, a changed constant used in another package, a flaw of another system.
  5. **The rule of the tool** is stricter, see `DESIGN.md`, "From functions to an answer". Each change closes a mistake that can be shown on a program built here.
- 31 December 2026, before the counting run, with the library working and no vendor program compared with it: programs with planted cases (`internal/verdict`, tests) gave seven wrong answers of the kinds "fixed" and "not in this program". The rule was made stricter for all seven. One change goes the other way: a function that the fix changes only in some contexts no longer blocks an answer if it equals a context where the fix leaves it alone. This was found on a program built here (Go 1.19.13, CVE-2023-39318), not on a vendor program. `lab/eksd/selfcheck` runs the judge on programs built here from official source, without and with each fix.
- 31 December 2026, before the counting run: **one row was wrong in the table itself.** The review of the rule (`docs/review/answer-rule.md`) asked why CVE-2023-29409 on Go 1.19.12 is "vulnerable, not applicable" when Go 1.19.12 is the release that fixed it. The entry above looked at this row and left it, because it is not counted. But a tool that rightly says "fixed" there would be called wrong. Such rows are now of the kind "own": Go itself has the fix. For them "vulnerable" is wrong, and so is "not in this program" if the code is there. Both sources must agree for this: the added lines are in the official source, and the Go vulnerability database gives this version as not affected. It changes 7 rows, 4 in the first set and 3 in the second. None of them is a claim or a control, so no count moves. The other row with the same reason, CVE-2023-24532 on Go 1.18.10, is still "vulnerable, not applicable": the database says affected, and the files do not exist there.
  The creation dates of the second set are now read from the committed list `lab/eksd/raw/second-set-list.tsv`. The same programs are kept, and the table is otherwise the same line by line.
- 31 December 2026, before the counting run: **the score is stricter.** The review found that `score.py` could make a result look better than it is. It now stops with an error if an answer is missing, there twice, unknown, or a crash, and if an answer belongs to a program or CVE that is not in the tables. "Not in this program" is now wrong for a "partly" row too if the code is there. The score with the mistake in the first truth table left in (CVE-2023-45288) is printed below the real one each time. `lab/eksd/test_score.py` plants each of these mistakes and shows that it is found.
- 31 December 2026, before the counting run: **the rule of the tool is new**, because the review showed 27 programs built from planted source that the old rule answered wrongly. It is described in `DESIGN.md`, "From functions to an answer". The programs of the review are tests now (`internal/verdict/review_*_test.go`). No vendor program was used to make or to tune the new rule. A development run of the *old* rule on the first set had been looked at before (`lab/eksd/raw/development`), so for the first set this is not blind. The second set is still untouched.
- 31 December 2026, before the counting run: **more contexts.** The plan said: every upstream commit on the branch that touches the same *files*. The new rule needs every function of a *package* explained, so it is now every commit that touches the same *packages*. New is a series of the security fixes for these packages in order of date, taken from upstream release branches. The vendor's patch list is not read for this. More contexts can only turn "cannot tell" into an answer, and an answer still needs every context that explains the program to agree.
- 31 December 2026, before the counting run: **refinements of the new rule**, all found with programs built here (`lab/eksd/selfcheck` and planted source), none with a vendor program.
  - **Stricter: a changed function that fits both versions is an open question.** If a fix makes a function use another variable, a stripped program can fit the version without and with the fix. The rule counted that as "fits both, says nothing". So a program with half of a fix was called "fixed" (`internal/verdict/both_test.go`, 4 of 12 planted cases). Found by reading the rule next to the planted changes that no test had noticed. Those changes that would have made the rule bolder have tests now (`internal/verdict/survivors_test.go`).
  - **Stricter: data is never inside a function**, so a pointer that should lead to data and leads into code is a difference.
  - **Fewer needless doubts.** The first self-check of the new rule had no wrong answer, but gave "cannot tell" for 54 of 64 answers (`lab/eksd/raw/self-check-1`). Things that a stripped program does say, and that the tool now reads: the name of a type of another package, a variable by a start value that nothing else in the package resembles, a variable of another package through the functions of that package, which of two functions with one name is the body and which the wrapper, and inline records of Go 1.18 and 1.19 that the compiler wrote with a known mistake. A method that only one version has no longer counts if nobody can ask for it: its name starts with a small letter and no interface in the source of the package has it, or its type is itself an interface.
  - **The library is stricter in twelve more ways**, found by a review of the library alone (`docs/review/library.md`): among them two equal objects in place of one shared object, tables about the stack that the runtime reads, and jump tables. This came with new needless doubts, and those that were not real are gone too. An instance of a generic function whose body is exactly the wanted one does the same, whichever it is. A function that is in doubt about names alone still says where its variables are. Empty memory in another package is a definition there, not a declaration.
- 1 January 2027, before the counting run: **the tool is frozen.** The code of `gofp/`, `internal/` and `lab/eksd/` at the commit that adds this line is the code that is counted, for both sets. After it, commits may add tests, documents and raw output until both sets are done. The self-check is run once more on this commit, because one thing changed after the last one (64 of 64 right): inline records are compared as lists and no longer as one text, which could use gigabytes for long names.
- **What this measurement cannot show.** Two things are not independent of the tool, and the numbers have to be read with that in mind. (1) Rows that count only on Windows: the truth and the tool both take the operating system from the Go vulnerability database. They show that the tool handles the entry, not that the entry is right. (2) The upstream fix is the reference, and the vendor's patch is mostly a copy of it. A fix that upstream got wrong would be "fixed" for both. The limits listed in `DESIGN.md`, "What this rule cannot see", are not covered by any vendor program.

## Second set, fixed on 31 December 2026 before any of its programs was compared

Why: the rule of the tool and the truth table changed after the early run on the first set. So the first set alone is no longer a fair test.

A first version of this section took other components of channel 1.25 (kube-apiserver and so on). It was replaced before any comparison, after looking only at the Go version and the creation date that each file records: those programs hold Go 1.20.10 or 1.21.8, not a patched Go. In EKS-D the first set already has every component with a patched Go. What it does not have are the **other patch levels**.

- **Programs:** EKS-D channel 1.25, linux/amd64: coredns, etcd, snapshot-controller, aws-iam-authenticator, metrics-server, go-runner and the CNI plugins (only `dhcp`, the one with the most code).
- **Releases:** for each Go build of the vendor that holds patches (1.18.10-4 to -8, 1.19.12-10, 1.19.13-12, -13, -14, 1.20.14-16), the first release of the channel that is at least 7 days younger.
- **Kept:** programs that record Go 1.18.10, 1.19.12, 1.19.13 or 1.20.14 and whose file differs from every program of the first set and from the earlier ones here.
- **Patch level:** from the creation date that the image (or the file in the archive) records, not from the release date. The program has the newest Go build of its line that was published at least 3 days before. If a newer one was published in the 3 days before, the timing is unclear and the program is dropped.
- **Claims, truth, second copies, scoring:** as above, by the same script. No row is changed by hand. A row that turns out to be wrong is reported as such, next to the result.
- **What is new here:** the same component exists with some of the vendor's patches and without others, often in the same files. So most "vulnerable" rows are hard controls.
- **When:** run once, with the finished library, after the counting run on the first set. No change to the tool in between.
- **How it counts:** the stop rule holds for both sets. A single wrong answer in the second set also means "do not build the command".

For the first set, the same creation dates were read afterwards (`lab/eksd/raw/build-dates-first-set.tsv`). Every "fixed" program was built after the patched Go it is said to hold: 2 days for coredns release 12, 3 days for coredns release 2, a week or more for the others.

## A comparison with govulncheck, added on 1 January 2027 after the count

This part changes no rule and no number above. The stop rule has been applied already, and nothing here can change its answer. It is written before govulncheck was run on any of these programs.

- **Why:** the result says what the idea can confirm. It does not say what a team sees today. `govulncheck` is the tool of the Go team and can read a finished program.
- **What:** `govulncheck -mode binary`, version v1.11.0, on every program of both sets, with the Go vulnerability database of that day. The version and the date of the database are in the raw output.
- **How it counts:** the rows and the truth are the same as above, and only rows that are applicable count. If govulncheck reports the CVE for a program, it says "vulnerable". If it does not, that counts as "nothing to do". A claim is right if govulncheck reports nothing for any program of the group that has the code. A control is right if it reports the CVE for all of them. There is no "cannot tell".
- **What I expect:** govulncheck goes by the Go version that the program records, and the vendor does not change that version. So I expect that it calls every claimed fix in the Go standard library "vulnerable": 0 of 31 claims right in the first set and 0 of 47 in the second. For the same reason I expect that it is right for every control there. For the one claim and the one control about Kubernetes itself (CVE-2024-10220) I do not know.
- **What would make me doubt the comparison:** a row where Go itself has the fix (kind "own") and govulncheck still reports it, or a run without a single silent row. Then the script may be wrong, and not govulncheck.
