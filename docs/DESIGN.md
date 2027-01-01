# Design

31 December 2026. Written before the code, changed after a review the same day (`docs/review/design-attack.md`). Choices marked (choice) were made by the session that owns this project, not by the owner.

## Goal

1. **Library `gofp`.** Read compiled Go code, from a finished program or from a compiled package, and answer "is this the same function?" with *same*, *different* or *unknown*, plus the reason.
2. **One measured question.** When a vendor says "we put the fix for CVE X into our old Go", can this be confirmed from the program alone? Measured on the EKS-D builds of the Kubernetes 1.27 channel. The plan, the list and the rule are in [EKSD-PLAN.md](EKSD-PLAN.md), fixed before any result was seen.
3. **A small command**, only if that measurement passes. It did not, see [EKSD-RESULT.md](EKSD-RESULT.md).

**Not in scope:** running exploits; saying that a fix is good; C, Rust or Java; Windows and macOS programs (macOS can come later if `reach` needs it); whether an attacker can reach the code.

## What makes this hard

The linker replaces names by addresses. The same function has other bytes in every program. Ways to get a wrong "same". The upper five were seen in earlier work, the others were found in [the review](review/library.md):

| Trap | What the library does |
|---|---|
| Two variables swap their values | A reference counts with its **name** and its **content**. If the name is gone, the reference is *unknown*, unless something else settles it |
| Several symbols share one name | Every definition is kept. A lookup returns a list. A comparison of lists needs the same number of each |
| Assembly body and its wrapper share a name | ABI and the "wrapper" mark are part of the key. If a program hides which one is called, *unknown* |
| Inlined functions differ but the code is the same | The inline table is a part of its own in the fingerprint |
| Two unresolved names compare equal | Results have three values. There is no text such as "?" that could compare equal |
| Two equal objects become one shared object | A writable object without a name counts by its address too. One object in place of two, or two in place of one, is *different*. This is seen inside one function, and between functions if `Names` is used |
| The code is the same, but the runtime is told something else about the stack | Size of the arguments, flags, frame sizes, pc tables and function data are compared with the compiled ones. The reason is `meta` |
| The value of a variable is in another package | Without its definition the answer is *unknown* (`data-content`). `Archive.Resolve` brings the definitions |
| Every instance of a generic function has one name (stripped, Go 1.18 to 1.20) | The body in the program is held against every instance. If it does not fit, or if the body is in doubt, the caller is *unknown* (`generic`). It is *different* if the wanted instance is elsewhere in the program and the call leads to another one |
| The jump table of a `switch` changes | It is a part of its function and counts by content |
| The build sets a variable (`-X`, GODEBUG settings of `go.mod`) | That is no change of the source, but the program does something else. So it is *unknown* (`x-flag`) |

Not compared: the file and line table of a program, and the size of a function's local variables, which a program does not hold.

## Three ways to build it

| Way | Good | Bad |
|---|---|---|
| A. Take apart the finished program and find addresses in the machine code | Needs only the program | Lengths of texts and names of data are lost, some instructions cannot be read |
| B. Read only compiled packages (`.a` files) | Every address still has a name | Says nothing about a program someone else built |
| C. Read both, and let the compiled package say where the addresses are in the program | Exact. No need to read machine code to compare the two | Needs a rebuild with the same compiler |

**Chosen: C for comparing a program with a rebuild, B for `reach`, and a small A for a fingerprint of a program on its own (choice).** All three fill the same `Func` record, so there is one comparison and one set of traps. A is the weakest and says *unknown* most often. It is built last.

## Parts

| Package | Job | How it is tested | How the test could pass while it is wrong |
|---|---|---|---|
| `internal/objfile` | Compiled package to symbols, with every relocation | Names and sizes against `go tool nm`; relocations against `go tool objdump`; 20 repeats; fuzz | Both tools share one reader in Go. So a second check compiles two sources with one known difference and demands exactly that difference |
| `internal/linked` | Program to functions, inline tables, bytes at an address | Against `go tool nm` with symbols, then the same program stripped must give the same list; Go 1.18 to 1.27; PIE; fuzz | A wrong text start shifts every function by the same amount. So bytes of each function are compared with the compiled package |
| `internal/decode` | Where are the address fields in this machine code | The compiler's own relocation list is the judge, over the whole standard library | A field without relocation would be missed on both sides. Counted and listed |
| `gofp` | Names, fingerprints, comparison | Planted traps built from real Go source, one per row above and per item in the needs of `reach`; 1,200 planted changes in the standard library | The traps are the ones we know. So a second agent has to find a new one |
| `internal/verdict` | Before, after and program to one of four answers | Programs built here, with and without a planted fix, stripped and not | Same compiler on both sides hides compiler differences. The EKS-D programs were built elsewhere |

## From functions to an answer

A fix is a public upstream patch plus its entry in the Go vulnerability database. The reference is built from source with the Go version and settings that the program itself records.

The earlier rule looked only at the functions that the fix changes. A second agent built 27 programs that it answered wrongly (`docs/review/answer-rule.md`). The new rule asks another question: **which known version of the whole package is this?**

1. **System.** If the database says that the flaw counts only on other systems: **not in this program**.
2. **Contexts.** Vendors stack patches. So a package is built many times: plain source, plus other upstream changes to the same packages, one at a time and in order of date, plus the security fixes for these packages in order of date. Each of these exists **without** and **with** the fix.
3. **A context explains the program** if every function of the changed packages in the program is one of its versions, all without or with the fix. One function that matches neither is enough to drop the context. Functions of other packages that took in changed code are held to the same. Start-up functions (`init`) that are missing count too: the linker never drops one. Functions must also agree with each other: in a stripped program the names of variables are gone, but two functions cannot disagree about where a variable is. A variable counts as known if the program names it, if this function alone uses it, if nothing else in the package has a start value like it, or if another function that was compared uses it at the same place.
4. **Open questions.** Anything that the fix changes and that the program may hold without showing it: a small function that was inlined away, a variable that other packages use directly, a constant, a struct tag, a generic function made elsewhere, a method that code can look for at run time, a record that cannot be read. A function that the fix changes and that fits both versions is an open question too: the fix may only have taken another variable. `internal/source` finds the ones that leave no trace by comparing the source files.
5. **Fixed**: at least one context explains the program, all that do say "with the fix", there is no open question, no second copy of the code was left unjudged (a module next to the standard library, a fork under another path), and no setting in the program switches the fix off.
6. **Vulnerable**: the same with "without the fix". It means "the upstream fix is not in this program". A vendor who solved it in another way gives a function that matches nothing, so the answer is "cannot tell".
7. **Not in this program**: no function of the changed packages is there, not even inlined, and there is no open question. A changed constant or a small function is an open question, unless the package has a start-up function: then it would show.
8. **Cannot tell**: everything else, with the reason.

### What this rule cannot see

`internal/verdict/limits_test.go` has a program for each of these where the answer is "fixed" and the truth is "vulnerable". If one of them changes, the test fails.

- **Packages outside of the fix are taken as they are.** A vendor who changes a helper in another package so that the fix has no effect is not found out.
- **Settings.** The program can be told to use the old behaviour from outside (the `GODEBUG` variable), or by a setting that a package outside of the fix reads.
- **Swapped fields.** If a vendor swaps two fields of a struct and takes half of the fix, the machine code is that of the full fix.
- **A large function that folds away.** The rule doubts if a changed function of at most 1024 bytes is not in the program, because it may have been inlined and then computed away. A few functions are larger and are inlined all the same, for example one with a `println` of 60 values that is switched off. Found after the count (`docs/review/result.md`).

## Stop rules

1. EKS-D: fewer than half confirmed, or one wrong answer, and the command is not built. **Result, 1 January 2027: not met.** 0 wrong answers, but 15 of 32 and 17 of 47 claims confirmed. The command is not built ([EKSD-RESULT.md](EKSD-RESULT.md)).
2. If the library cannot tell the planted traps apart without marking more than 1 in 5 functions of the standard library *unknown* in compiled packages, `reach` is told to keep its own code. The review showed that this limit is easy to meet there. So the same limit also holds for a **stripped program**: of small planted changes in the standard library, at most 1 in 5 may end as *unknown* instead of *different*. **Result, 1 January 2027: met.** In the compiled standard library of Go 1.26.2, 13 of 39,631 functions have something unknown (`lab/gofp/raw/std-amd64.txt`). Of 1,200 planted changes, 832 reached a stripped program (Go 1.18.10 and 1.20.14). All 832 were *different*, none *unknown*, none *same* (`lab/gofp/raw/planted`). This holds for one function that changed. That about half of all unchanged functions are *unknown* in a stripped program is another number, see the README.
3. If a free tool that does the same is found, say so and stop. Last checked: see `docs/RIVALS.md`.

## Order

EKS-D is the riskiest part, so it runs at once with the earlier throwaway tool, while the library is built. The result that counts is the one from the library. Both are kept.
