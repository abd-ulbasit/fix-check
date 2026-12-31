# Review of the answer rule (`internal/verdict`) and the measurement, 31 December 2026

Written by a second AI agent that did not see the explanation of the builder. It ran the code and planted mistakes. The text is as it came, without paths and without notes about folders on the test machine. The reviewed state is commit `4b00d43`.

## Findings about the rule
Evidence is in `.lab/review-b-findings/`. To repeat, copy `attack_*_test.go` into `internal/verdict` and run `go test -tags attack -p 1 -v -run TestA1 ./internal/verdict`. `all.txt` has the full output. Except for B4, every wrong answer came both with symbols and stripped.

**1. "Not in this program" for ordinary old programs (11 cases).** No vendor mistake is needed. The rule treats "no changed name found" as "flaw not there".

| Test | What the fix changes | Where |
|---|---|---|
| A1 | The old function is tiny, the new one large (`return true` becomes a real check). The size test takes the larger size | `names.go:30`, `:47` |
| A2 | A function over 80 bytes, called with a constant, folds away | `names.go:47` |
| A3 | The fix only adds an `init` function | `evidence.go:54`, `verdict.go:130` |
| A5 | A struct tag (`json:"password"` to `json:"-"`) | `evidence.go:126` |
| A6 | A variable reached through unnamed data (`[]*rule{&ruleA}`) or an exported pointer | `evidence.go:58`, `:94` |
| B1 | A function that `go:linkname` gives another package's name | `evidence.go:126` |
| B9 | A generic function that folds away in `main` | `evidence.go`, `strangers` |
| B10 | An exported constant, plus a function that is not linked (your documented hole) | `verdict.go:130` |
| B11 | Only a fork under another path is in the program | `verdict.go:95` |

- **Proof the flaw is there:** for A1 and A2 I disassembled the program. `main.main` compares with `0x3e8` (1000) and `0x186a0` (100000), and the name `m/lib.Limit` is nowhere in the file.
- **Likelihood:** low for this CVE list, real in general. I scanned 32 pairs of CVE and Go version. Only CVE-2024-24790 has the A1 shape (`netip.Addr.IsLoopback` 57 to 135 bytes, `IsMulticast` 55 to 133). My real Go 1.20.14 program for it got "cannot tell", so it held.
- **Fix:**
  - Say "not in this program" only if the whole package is absent and its exported constants and types are unchanged. Otherwise "cannot tell".
  - Use the smallest size. I tried this: A1 is closed and your tests still pass.

**2. "Fixed" although the program is vulnerable (13 cases).**
- **B2, most realistic:** the fix needs an earlier upstream commit that added a helper. The vendor writes its own, wrong helper. The fixed function matches and the helper is never compared.
- **B3:** an unchanged function of the package was altered so that it bypasses the check.
- **A4, A5, A6, B1, B9:** half a fix, where the missing half is one of the shapes in finding 1.
- **C2:** the GODEBUG setting is read by a helper package, or `main` calls `os.Setenv` (`verdict.go:179-185`).
- **B4, stripped only:** the new code asks the wrong variable, and both variables start equal. "data-name" counts as harmless (`evidence.go:336`).
- **B6:** each function matches a different context, but no single context explains the program.
- **C5:** swapped struct fields (contrived).
- **Fix:** require every function of the changed packages to match some known version, best within one context. That covers B2 and B3. It is cheap: for 8 of 9 saved FIXED answers I checked, nothing was unexplained. The ninth, cni-4 `dhcp` CVE-2023-24539, has three unexplained functions: `htmlNospaceEscaper`, `nextJSCtx` and `html/template.init`.

**3. "Vulnerable" although the part that matters is fixed (2 cases).**
- **B5:** the real fix is "undecided" and a harmless part is old (`verdict.go:122` comes before `:124`).
- **C7:** "neutral" hides an "after" (`evidence.go:280`).
- **Fix:** let "undecided" block "vulnerable". This would cost 3 of the 94 saved VULNERABLE rows.

**4. Smaller.**
- **D7:** if the fix only removes an `init`, a fixed program gets "not in this program". Your table counts that as wrong.
- **B7:** assembly functions with a wrapper always end as "cannot tell".
- **C8:** a changed exported table can never become "fixed".

**Held:** `-X`, `-N -l`, PIE, special characters in paths, wrong type, wrong generic instance, embedded files, before equal to after, and a second package that is not linked.

## Planted mistakes
Your tests caught 7 of 19. I restored the code after each one and compared it with the original.

- **Not caught, and shown to give a wrong "fixed" with my new D tests:**
  - a weak match counts as "after"
  - the `#` form of a setting is forgotten
  - an inlined second copy is ignored
  - inlined generic functions are ignored
  - only direct users of a variable are followed
  - settings are read from the first package only
- **Not caught, effect not shown:**
  - "x-flag" is called harmless
  - "unknown" counts as solid
  - of several copies, the last one wins
  - of two hosts that disagree, the last one wins
  - a PGO profile is not noticed
  - missing build information counts as "no setting"
- **Caught:**
  - "after" is asked before "undecided"
  - "call" is called harmless
  - "neutral" wins over "before"
  - `tinySize` is set to 8
  - the closure rule is loosened
  - other copies no longer block "fixed"
  - an unknown host is skipped

## Findings about the measurement
1. **Missing rows vanish** (`score.py:17`). This already happened: the saved score says "18 of 31", but the table has 32 applicable claims. Both kubelet rows are missing without a message. An empty run prints "wrong answers: 0".
2. **A half-finished run looks clean.** An unknown Go version stops `run.py` with a `KeyError` and leaves a partial file, which `score.py` accepts. A group without files is skipped silently.
3. **A second result file overwrites the first** (`score.py:14`). A wrong FIXED followed by CANNOT-TELL scores 0 wrong.
4. **"Partly" rows only count "fixed" as wrong** (`score.py:21-23`). "Not in this program" passes although the code is there.
5. **CRASH and misspelled answers become "cannot tell"**, with no count of their own.
6. **`crosscheck.py` cannot see a wrong truth.** With every "fixed" and "vulnerable" swapped it still prints "220 rows checked, 14 disagree". It only checks that official Go is affected.
7. **Shared blind spot.** `truth.py` also looks for function names, so it would mark most of finding 1 as "not applicable". Zero wrong answers there proves nothing about that class.
8. **CVE-2023-29409 on Go 1.19.12** is listed as "vulnerable" although that Go has the fix. A correct "fixed" would score as wrong.
9. **Windows:** `reference.py:46` and `truth.py:63` use the same database and the same pattern, so these rows can never be wrong. The plan does not say so. They are not counted as applicable, so the score is not inflated.
10. **Leaks:** I found no way for the tool to learn the truth. The version number picks the reference, but does not decide "fixed" or "vulnerable".

**Suggested fix:** `score.py` should stop on any missing, duplicate or unknown row and print the number of crashes.

## Not checked
- Fixes that do not apply to the plain source of a version (left out of my scan)
- My attack cases on Go 1.18 to 1.22; I used the local 1.26.2
- A program and reference from different patch versions
- PGO builds, GOAMD64 levels, build tags, arm64, cgo and garble

My copy `review-b` still holds the extra test files. `gocache-ref` grew from 2.5 to 2.9 GB, and 14 GB of disk is free.
