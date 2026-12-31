# Design

31 December 2026. Written before the code, changed after a review the same day (`docs/review/design-attack.md`). Choices marked (choice) were made by the session that owns this project, not by the owner.

## Goal

1. **Library `gofp`.** Read compiled Go code, from a finished program or from a compiled package, and answer "is this the same function?" with *same*, *different* or *unknown*, plus the reason.
2. **One measured question.** When a vendor says "we put the fix for CVE X into our old Go", can this be confirmed from the program alone? Measured on the EKS-D builds of the Kubernetes 1.27 channel. The plan, the list and the rule are in [EKSD-PLAN.md](EKSD-PLAN.md), fixed before any result was seen.
3. **A small command**, only if that measurement passes.

**Not in scope:** running exploits; saying that a fix is good; C, Rust or Java; Windows and macOS programs (macOS can come later if `reach` needs it); whether an attacker can reach the code.

## What makes this hard

The linker replaces names by addresses. The same function has other bytes in every program. Five ways to get a wrong "same", all seen in earlier work:

| Trap | What the library does |
|---|---|
| Two variables swap their values | A reference counts with its **name** and its **content**. If the name is gone, the reference is *unknown*, unless something else settles it |
| Several symbols share one name | Every definition is kept. A lookup returns a list. A comparison of lists needs the same number of each |
| Assembly body and its wrapper share a name | ABI and the "wrapper" mark are part of the key. If a program hides which one is called, *unknown* |
| Inlined functions differ but the code is the same | The inline table is a part of its own in the fingerprint |
| Two unresolved names compare equal | Results have three values. There is no text such as "?" that could compare equal |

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
| `gofp` | Names, fingerprints, comparison | Planted traps built from real Go source, one per row above and per item in the needs of `reach`; mutation tests | The traps are the ones we know. So a second agent has to find a new one |
| `internal/verdict` | Before, after and program to one of four answers | Programs built here, with and without a planted fix, stripped and not | Same compiler on both sides hides compiler differences. The EKS-D programs were built elsewhere |

## From functions to an answer

A fix is a public upstream patch plus its entry in the Go vulnerability database. The reference is built from source with the Go version and settings that the program itself records.

1. **System.** If the database says that the flaw counts only on other systems: **not in this program**.
2. **Contexts.** Vendors stack patches. So a package is built many times: plain source, plus each upstream change to the same files, one at a time and in order of date. Each of these exists **without** and **with** the fix.
3. **What changed**, for each context on its own. Functions of the fixed packages whose code differs between without and with. Also functions that use a variable whose start value differs, and such a variable itself if other packages can use it. Shared generated helpers do not count: one of them once gave a wrong "fixed".
4. **Sides.** If the program's copy equals versions **with** the fix only, it says "after". **Without** only: "before". Both: "undecided". None: "neither". If it equals a version in a context where the fix leaves this function alone: "neutral", it says nothing. A name that a stripped program does not hold is no contradiction, but the other side has to be contradicted for certain.
5. **Fixed** needs all of this: at least one "after"; no "before", "neither" or "undecided"; every place where a changed function was inlined is itself decided; no second copy of the flawed code (a module next to the standard library) that was not judged; no setting in the program that switches the fix off (a GODEBUG name that the fixed code reads).
6. **Vulnerable**: at least one "before", no "after", no "neither". It means "the upstream fix is not in this program". A vendor who solved it in another way, or in another place, cannot be seen. The reason says so.
7. **Not in this program**: none of the changed functions is there, not even inlined. Some code can be there without its name, and then the answer is "cannot tell", also in place of "fixed": a function of at most 80 bytes that other packages can call (it can shrink to a constant), a closure in a function that can be inlined (it gets another name), a generic function compiled in another package, a changed variable that other packages can use. Planted programs showed a wrong answer for each of these. **One hole stays:** a changed constant that only another package uses. If the fix changes functions too, nothing shows it.
8. **Cannot tell**: everything else, with the reason.

## Stop rules

1. EKS-D: fewer than half confirmed, or one wrong answer, and the command is not built.
2. If the library cannot tell the planted traps apart without marking more than 1 in 5 functions of the standard library *unknown* in compiled packages, `reach` is told to keep its own code. The review showed that this limit is easy to meet there. So the same limit also holds for a **stripped program**: of small planted changes in the standard library, at most 1 in 5 may end as *unknown* instead of *different*.
3. If a free tool that does the same is found, say so and stop. Last checked: see `docs/RIVALS.md`.

## Order

EKS-D is the riskiest part, so it runs at once with the earlier throwaway tool, while the library is built. The result that counts is the one from the library. Both are kept.
