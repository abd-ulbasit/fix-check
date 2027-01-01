# Planted changes in our own code, 1 January 2027

`lab/mutate.py` changes one line of a package at a time and runs its tests: a condition becomes always true or always false, `<` becomes `<=`, a number goes up by one, a statement is left out. A change that no test notices is a survivor. A survivor is either harmless, or a hole in the tests. Somebody has to read it to know.

## `internal/verdict`, the answer rule

| Round | Tried | Caught | Survived | Does not compile | Ran out of time or memory | Raw file |
|---|---|---|---|---|---|---|
| 1 | 604 | 443 | 131 | 27 | 3 | `verdict-1.tsv` |
| 2: all that was not caught, plus 19 that round 1 had lost | 153 | 23 | 125 | 1 | 4 | `verdict-2.tsv` |
| 3: part of the survivors against the newest four tests | 55 | 14 | 41 | 0 | 0 | `verdict-3.tsv` |

So 111 survivors are left. All were read by the AI that wrote the code, not by a second one. They are of these kinds:

- **No difference.** A map is filled with `false`, and only its keys are used. A stored result is computed again. A guard for a case that an earlier check has refused.
- **More careful.** With the change, the rule asks for more or doubts more, so it says "cannot tell" more often.
- **Only the text or the order of the reasons.**
- **A limit moved by one,** such as 1025 bytes in place of 1024 for a function that can be inlined.
- **Bolder, and left as it is: two.** `names.go:46`: if the function around a changed closure is unknown, the rule doubts, and no test shows that this doubt is needed. `copies.go:129`: the digit 9 as the value of a GODEBUG setting is not tried by a test.

What reading them brought: tests for holes that could have let a wrong answer through later (`both_test.go`, `survivors_test.go`, `users_test.go`), and one real mistake in the rule, described in `docs/EKSD-PLAN.md` under "a changed function that fits both versions is an open question". It was fixed before the count.

A lesson: the tests of the reviews accept "cannot tell" next to the right answer. They find wrong answers, and they do not notice when a right answer is lost.

## `internal/linked`, the reader of finished programs

| Round | Tried | Caught | Survived | Does not compile | Ran out of time | Raw file |
|---|---|---|---|---|---|---|
| 1 | 1,131 | 782 | 334 | 11 | 4 | `linked-1.tsv` |
| 2: what was not caught, more tests | 338 | 86 | 248 | 0 | 4 | `linked-2.tsv` |
| 3: what was not caught, more tests | 279 | 53 | 221 | 1 | 4 | `linked-3.tsv` |

42 of the 221 are in the code for jump helpers ("trampolines"). Its test is in the package `gofp`. Against that test 30 of the 42 are caught (`trampolines-from-gofp.tsv`).

**Not finished:** of the other survivors, only those that switch off a check or leave out a statement were read. Two of them were holes, in the list of names that were inlined somewhere. They have a test now (`TestMentionsOfInlinedFunctions`), written after round 3. One found while reading: a record of Go 1.18 or 1.19 that names call -2 as its parent was read as if it named none. It is refused now.

## Not done

`gofp`, `internal/decode` and `internal/objfile` were not tried with this script. For them there are other planted changes: 1,200 in the standard library (`lab/gofp/raw/planted`), every byte of an archive, and the traps of the reviews.
