# Planted changes in our own code, 1 January 2027

`lab/mutate.py` changes one line of a package at a time and runs its tests: a condition becomes always true or always false, `<` becomes `<=`, a number goes up by one, a statement is left out. A change that no test notices is a survivor. A survivor is either harmless, or a hole in the tests. Somebody has to read it to know.

## `internal/verdict`, the answer rule

| Round | Tried | Caught | Survived | Does not compile | Ran out of time or memory | Raw file |
|---|---|---|---|---|---|---|
| 1 | 604 | 443 | 131 | 27 | 3 | `verdict-1.tsv` |
| 2: all that was not caught, plus 19 that round 1 had lost | 153 | 23 | 125 | 1 | 4 | `verdict-2.tsv` |
| 3: 55 of the survivors, against the four newest tests | 55 | 14 | 41 | 0 | 0 | `verdict-3.tsv` |
| 4: 28 of the survivors, against three more tests | 28 | 13 | 15 | 0 | 0 | `verdict-4.tsv` |

Rounds 1 and 2 ran on GitHub with all tests of the package, rounds 3 and 4 on one computer with the new tests alone. The line numbers are those of the code of each round. Seven changes that round 4 caught had been caught in round 3 too.

So 105 survivors are left of 623 different changes. All were read by the AI that wrote the code, twice, and once by a second agent ([result.md](result.md)). [`verdict-left.tsv`](../../lab/mutation/verdict-left.tsv) has one line for each, with what it does:

| What the change can do | Survivors |
|---|---|
| Lead to a wrong "fixed" | none known |
| "Cannot tell" more often: the rule asks for more, or doubts more | 35 |
| Nothing (49), or another wording, order or count in the reasons (10) | 59 |
| Give an answer more often: more functions say where a variable is | 8 |
| Stop the tool without an answer: two would run forever if variables point to each other, one would crash | 3 |

This comes from reading and not from a test. In the file the 8 are in the group "no difference", because each of these functions is checked like the others first. A third agent checked the list and ran some of the changes: two of them stood in the wrong group, and that is corrected. It had a doubt about `job.go:121`, which could let a changed variable count as compared. It could not build a wrong answer from it.

The writer had overlooked two that make the rule bolder. The second agent found them and built a program for each: `names.go:45`, where a closure comes into the program inside of a large function, and `copies.go:158`, where a text in a type name hides a doubt. Both have a test now, and so have four more that do harm at the edge (`names.go:46` twice, `names.go:49`, `copies.go:129`).

What reading them brought: tests for holes that could have let a wrong answer through later (`both_test.go`, `survivors_test.go`, `users_test.go`), and one real mistake in the rule, described in `docs/EKSD-PLAN.md` under "a changed function that fits both versions is an open question". It was fixed before the count.

A lesson: the tests of the reviews accept "cannot tell" next to the right answer. They find wrong answers, and they do not notice when a right answer is lost.

## `internal/linked`, the reader of finished programs

| Round | Tried | Caught | Survived | Does not compile | Ran out of time | Raw file |
|---|---|---|---|---|---|---|
| 1 | 1,131 | 782 | 334 | 11 | 4 | `linked-1.tsv` |
| 2: what was not caught, more tests | 338 | 86 | 248 | 0 | 4 | `linked-2.tsv` |
| 3: what was not caught, and 27 that the script could not tell apart from those | 279 | 53 | 221 | 1 | 4 | `linked-3.tsv` |

42 of the 221 are in the code for jump helpers ("trampolines"). Its test is in the package `gofp`. Against that test 30 of the 42 are caught (`trampolines-from-gofp.tsv`).

**Not finished:** of the other survivors, only those that switch off a check or leave out a statement were read. Two of them were holes, in the list of names that were inlined somewhere. They have a test now (`TestMentionsOfInlinedFunctions`), written after round 3. One found while reading: a record of Go 1.18 or 1.19 that names call -2 as its parent was read as if it named none. It is refused now.

## Not done

`gofp`, `internal/decode` and `internal/objfile` were not tried with this script. For them there are other planted changes: 1,200 in the standard library (`lab/gofp/raw/planted`), every byte of an archive, and the traps of the reviews.
