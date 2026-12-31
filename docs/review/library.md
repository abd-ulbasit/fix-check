# Review of the library (`gofp`), 31 December 2026

Written by a second AI agent that did not see the explanation of the builder. It ran the code and planted mistakes. The text is as it came, without paths and without notes about folders on the test machine. The reviewed state is commit `4b00d43`.

I found three ways to get a wrong "Same" in a finished program with normal use, two of them even with a symbol table. I also found several narrower mistakes. Three of the five mistakes I planted passed your default tests.

The sources are in `.lab/review-a-findings/<folder>`. The harness is `harness/main.go.txt` there, and it is still in my copy as `lab/rv`. To repeat: `go build -o rv ./lab/rv`, then `rv -ref <compiled source> -prog <program source> -f <regexp>`. Options:
- `-s` strip
- `-arch`
- `-go <GOROOT>`
- `-resolve=false`
- `-names` (runs `Learn` on every function first)
- `-pair` (package against package)

I did not spend more time on trampolines or `errNilAssign`. For the second, a minimal program is in `2-linkname-var`; I saw it on Go 1.18, 1.20, 1.22 and 1.26.

## Findings, most serious first

**1. Wrong "Same": stack maps are never compared**
- **What happens:** the program keeps a pointer as `uintptr` across a garbage collection. The code bytes are equal and only the liveness map differs. `main.run` is "same" with no reasons.
- **Proof:** the two programs print 42 and -1 (use after free).
- **Seen on:** 1.18.10 and 1.26 amd64, 1.20.14 stripped, 1.22.5 arm64, 1.26 arm64 stripped.
- **Second case:** a removed `runtime.KeepAlive` is also "same" on 1.26 (amd64, and arm64 stripped). There the file is closed during the call. Go 1.18 to 1.22 say "different" for it.
- **Repeat:** `rv -ref a -prog b -f 'main\.run'` in `1-stackmap`; `-f 'main\.\('` in `1-keepalive`.
- **Where:** `gofp/linkcmp.go:71` (`run`) and `:109` (`funcMarks`). The README does not list this limit.
- **Fix:** compare pcdata, funcdata, args and frame tables from pclntab with the compiled ones. Until then, add a doubt "meta not compared" or state the limit.

**2. Wrong "Same": two equal objects became one shared object**
- **What happens:** `var admins = &limits{max: 10}` against `var admins = users`. Every function of the program is "same", also with a symbol table.
- **Proof:** the outputs are `10 10` and `1000 2000`.
- **Seen on:** 1.18.10, 1.22.5 and 1.26, amd64 and arm64.
- **Repeat:** `rv -ref a -prog b -f '^main\.'` in `10-shared-object`.
- **Where:** `gofp/linkcmp_data.go:76-80`. Writable unnamed data (`..stmp_N`) is judged by content alone, with no doubt. `Changes` does catch it, through `SharedAnon`.
- **Fix:** put writable unnamed objects into `pairs` too, keyed by definition. One address for two objects, or two addresses for one, is then a difference.

**3. Wrong "Same": the content of another package's variable is skipped silently**
- **What happens:** `Limit` is 0 in the reference and 10 in the program. `main.over`, which reads it, is "same" with no reasons if the variable's definition is not at hand and the program has symbols.
- **How it happens:**
  - `Resolve` was not called, or
  - `Resolve` was called, but the path has a dot in its last part. It then asks `dep` for `example.com/app/yaml%2ev2`, gets nil and says nothing. It asks for the import list with the plain path, so one caller sees two spellings.
- **Repeat:** `rv -ref a -prog b -f '^main\.over'` in `6-variable-of-other-package`. It is wrong with and without `-resolve=false`.
- **Where:** `gofp/linkcmp_data.go:114-132`, `internal/objfile/resolve.go:56-63`. The comment at `internal/objfile/types.go:110` ("its import path") is wrong.
- **Fix:** add a `data-content` doubt when a variable has no definition at hand. Unescape the path before calling `dep`.

**4. Wrong "Same" and wrong "Different": `Learn` proves a swap to be right**
- **What happens:** `allowed` and `denied` are swapped in one function of a stripped program. `Learn` accepts that function. `main.count` (swapped) is then "same", and the unchanged `main.report` is "different".
- **Repeat:** `rv -ref a -prog b -f '^main\.' -s -names` in `7-learn-swap`.
- **Where:** `gofp/linkcmp_names.go:59`, `:73`.
- **Fix:** remember which function taught each address, and never settle a function's doubts with its own lesson. Require a second function that agrees, or refuse functions with interchangeable variables.
- `internal/verdict` does not use `Learn` today.

**5. Wrong "Same" in deep generic chains (stripped, Go 1.18 and 1.20)**
- **What happens:** `f0` calls `f1`, and so on down to `f5`, whose instances differ (`int8` against `uint8`). `main.f0[...]` is "same" with no reasons. At depth 4 the inner answer is "unknown", which counts as "fits", and the doubt is dropped.
- `f1` to `f5` are reported "different".
- **Repeat:** `rv -go <1.20.14> -ref a -prog b -s` in `3-generic-depth`.
- **Where:** `gofp/linkcmp_func.go:101`, `:116`.
- **Fix:** pass doubts of the inner comparison up as a `generic` doubt.

**6. Wrong "Same" in package against package: jump tables, Go 1.19 to 1.21**
- **What happens:** two case labels are swapped. `CompareSym(Content)` of `main.check` is "same", but the programs print `allowed` and `denied`. In these versions `F.jumpN` counts by name only. Go 1.22 and 1.26 are right. `Changes` reports the table as its own line.
- **Repeat:** `rv -go <1.20.14> -ref a -prog b -pair -f 'check$'` in `9-jump-table`.
- **Where:** `gofp/sym_name.go:24` (the comment "can only make a false different" is wrong) and `gofp/sym_content.go:162`.
- **Fix:** treat `.jumpN` as part of the function and hash its content.

**7. Wrong "Different": forms of `-X` that are not understood**
- **What happens:** same source, but `ver.Get` is "different" for all of these:
  - `all=-X pkg.V=x`. From memory, Kubernetes writes its flags this way; I did not check that.
  - `example.com/...=-X ...`
  - `--X=pkg.V=x`
  - a program linked by hand, with no build settings recorded
- **Repeat:** `rv -ref . -prog . -f 'ver\.Get' -ld "all=-X example.com/app/ver.Commit=abc"` in `5-x-flags`.
- **Where:** `gofp/linkcmp_content.go:137-158`.
- **Fix:** strip a `pattern=` prefix, accept `--X=`, and give a doubt when no settings are recorded.

**8. Wrong "Different": another package's copy of a generic (stripped, Go 1.18 and 1.20)**
- **What happens:** same source and same flags on both sides (`-gcflags=-N -l`, which reaches only the main package). `user.Total` is "different", because the linker kept main's copy.
- **Repeat:** `rv -go <1.20.14> -ref . -prog . -s -pf "-gcflags=-N -l" -cf "-gcflags=-N -l" -f 'main\.|example'` in `8-generic-copy-other-flags`.
- **Where:** `gofp/linkcmp_func.go:106-135`.
- **Fix:** if no instance fits, answer with a `generic` doubt, not a difference.

**9. Practically endless: `OpenProgram` on a hostile file**
- **What happens:** a 1.5 MB file with 20 extra section headers on one zlib bomb took 6.0 s and allocated 26 GB in total. That is 0.3 s per header, so by calculation 65,000 headers take over 5 hours.
- **Repeat:** `bomb.py` and the test in `12-hostile-elf`.
- **Where:** `gofp/program_module.go:19-33`. It uses `debug/elf`, which `internal/linked/elf.go` avoids for this very reason.
- **Fix:** read the two fields in `internal/linked`, where the record is already found.

**10. Run time explodes in the instance search (honest input; stripped programs whose names say `[...]`, run on 1.20.14)**
- **What happens:** five generic levels with 3 calls each took 2 s with 4 instances and 59 s with 8.
- **Repeat:** `sh gen.sh 8 > main.go` in `4-instance-time`, then `rv -go <1.20.14> -ref . -prog . -s -f 'main\.f0'`.
- **Where:** `gofp/linkcmp_func.go:106`.
- **Fix:** remember the result per (function, definition).

**11. Memory and time on crafted input, lower risk**
- A 4 MB stored record makes `DecodeArchive` allocate 297 MB (`gofp/encode_read.go:93`, `:177`). A reference takes at least 9 bytes, so divide the bound by that.
- 2,000 variables that point at one 2 MB object take 2.7 s, and time grows with users times size (`gofp/sym_content.go:61`). Hash each unnamed object once.
- Long names inlined many times: memory is name length times calls (`gofp/linkcmp_inline.go:24`). I measured 7 MB for 200 calls and 31 MB for 800.

**12. Silent gap: default GODEBUG**
- **What happens:** `//go:debug panicnil=1` changes what the program prints, but `runtime.gopanic`, `runtime.parsegodebug` and `main.main` are all "same" (`11-godebug`).
- **Where:** `gofp/linkcmp_data.go:47`.
- **Fix:** give a doubt when `runtime.godebugDefault` differs. `internal/verdict` checks this setting itself.

**13. Needless "Unknown"**
- "cannot read 0 bytes of ..." causes 42 of the 44 unknowns in the 1.26 web program with symbols. An empty object needs no bytes (`gofp/linkcmp_content.go:49`).

## Rules (a) to (h)

| Rule | Safe? | Why |
|---|---|---|
| (a) generic instance | **No** | Wrong in both directions: findings 5 and 8 |
| (b) `Learn` | **No** | Finding 4 |
| (c) read-only data by content | Yes for read-only data | By reading. The same rule is also applied to writable unnamed data, which is not safe: finding 2 |
| (d) ptrToThis | Yes | By reading: the value must lead to a pointer type whose element is this very descriptor |
| (e) weak references to nothing | Yes for files the linker wrote | By reading. A tampered file could hide a zeroed method offset |
| (f) linker rewrites | Yes | By reading: registers and opcodes are checked, unclear forms give a doubt. The register check has no test (below) |
| (g) other patch version | Yes for "Same" | By reading. A "Different" can come from a compiler patch, and the reason does not say that the versions differ |
| (h) `x-flag` | Yes, but too wide | Any writable 16-byte variable counts, also `error` or `[2]int`. With `-trimpath`, real differences there become doubts. Use the variable's type symbol |

**Relocations, kinds and attributes:** the tables agree with the sources of 1.18 to 1.22 and 1.26 that I compared. Unknown relocation types become a doubt, unknown symbol kinds an error. What falls through silently in the program comparison is all function metadata (finding 1) and line tables.

## Planted mistakes

Each ran against the default `./gofp` tests, then was restored.

| Mistake | Caught? |
|---|---|
| `pcRel` covers 5 bytes instead of 4, which hides the constant in `mode == 1` | **No** |
| arm64 mask `lo12Bits` also hides the register (`last = x` against `last = y`) | **No** |
| Offset inside a named variable not checked (`arr[2]` against `arr[3]`) | **No** |
| Content of file-local data left out of the digest | Yes, `TestFileLocalDuplicates` |
| Only the number of inlined parts compared | Yes, `TestTraps/only_inlining` |

I built the first three into the harness as well. Each gives a wrong "same" on `14-planted-mistakes`, while the real code says "different". Those programs would make good tests.

## What held

A web program (`net/http`, `os/user`, embed, generics) was compared with its own source. Apart from `errNilAssign`, no function came out "different" in any of these:
- amd64 with symbols: 1.18.10, 1.19.13, 1.20.14, 1.21.9, 1.22.5, 1.26.2
- arm64 stripped: 1.18.10, 1.22.5
- arm64 PIE, stripped, `-trimpath`: 1.26.2
- 1.26.2 with `-cover`, `-randlayout`, `-R`, `-funcalign`, and `-T` on amd64

A PIE program on amd64 needs a reference that is also built as PIE. Otherwise many functions are "different", and the reason does not mention it.

## Not checked

- Race and PGO builds, external linking, Go 1.23 to 1.25 and 1.27.
- No fuzzing and no slow tests. The hostile files were few and made by hand.
- `Describe` and `internal/decode`: read, not attacked. `internal/verdict`: read only to see how it calls the library.
- Assembly body against wrapper, interface tables, float constants and method values: I relied on your tests and wrote no new programs.

## What was done about it

Added later by the agent that fixed the findings. The numbers of `TestSameSource` before and after are in [the raw file](../../lab/gofp/raw/same-source-review-findings.txt). For each finding a test was seen failing before the fix. Tests of single rules were checked by planting a mistake. All tests are in `gofp` if nothing else is said.

| Finding | What was done | Test |
|---|---|---|
| 1. Stack maps | Size of arguments, flags, frame sizes, pc tables and function data are compared. New reason `meta` | `TestTraps` (the traps of `linkcmp_meta_test.go`), `TestStackMapIsMeta`, `TestAssemblyMeta`, `TestAssemblyWithoutDeclaration` |
| 2. Shared object | Writable unnamed objects count by address too, keyed by definition | `TestSharedObject`, `TestUnnamedOfTwoBuilds` |
| 3. Variable of another package | A `data-content` doubt without a definition. `Resolve` asks for the plain import path, and follows references by name | `TestVariableOfAnotherPackage`, `TestResolveAsksForPlainPaths`, `TestResolveFollowsNames`, `TestResolveAgain` in `internal/objfile` |
| 4. `Learn` | Was fixed before this work | `TestOwnLessonProvesNothing`, `TestLearnRefusesDoubt` |
| 5. Deep generic chains | Inner doubts go up as a `generic` doubt | `TestDeepGenericChain`, `TestGenericCircle`, `TestEqualInstances` |
| 6. Jump tables | Part of the function, by content. The stored form has a new number | `TestJumpTable`, `TestIsJumpTable` |
| 7. Forms of `-X`, and rule (h) | Patterns, `--X`, and builds without settings are known. The type of the variable counts where the archive has it | `TestMayBeSet`, `TestFormsOfX`, `TestLinkedByHand`, `TestOnlyStringsAreSet`, `TestStringVariable` |
| 8. Copy of another package | No instance fits: a `generic` doubt. A difference needs the wanted instance elsewhere in the program | `TestGenericCopyWithOtherFlags`, `TestInstanceByBody` |
| 9. Hostile file | `debug/elf` is gone. `internal/linked` gives both fields, for Go 1.27 too | `TestHostileSections`, `TestFakeLayouts` in `internal/linked` |
| 10. Time of the instance search | One result per function and definition | `TestManyInstances` |
| 11. Memory and time | Tighter bounds in `DecodeArchive`. Each unnamed object is hashed once. Inline tables are compared as lists (added later, by the owner of the library) | `TestDecodeIsBounded`, `TestObjectIsHashedOnce`, `TestLongInlinedName` |
| 12. Default GODEBUG | An `x-flag` doubt in the functions that read `runtime.godebugDefault`. `main.main` and `runtime.gopanic` do not read it and stay "same" | `TestDefaultGODEBUG` |
| 13. Empty objects | Nothing is read | `TestEmptyObject` |
| Planted mistakes | Three traps, each seen failing with its mistake planted | `TestTraps/constant_after_an_address`, `/register_beside_an_address`, `/place_in_a_variable` |
