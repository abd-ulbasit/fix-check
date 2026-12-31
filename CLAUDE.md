# Working in this repository

`fix-check` is a working name. It holds two things:

1. `gofp`, a Go library that reads compiled Go code and compares functions by meaning, not by address. `test-reach` uses it too.
2. The question "is this CVE fix really in my program?", and a small command if [docs/EKSD-PLAN.md](docs/EKSD-PLAN.md) says it may be built.

Read [docs/DESIGN.md](docs/DESIGN.md) first.

## Rules

- **Never guess.** An answer that is not sure is "unknown" with a reason. Two unknowns are never equal.
- **Keep the judge apart.** `docs/EKSD-PLAN.md`, `lab/eksd/claims.tsv` and the truth scripts are the judge. A change to them is a commit of its own that says why. Making them weaker needs the owner's yes.
- **A check counts only after it has failed.** For every new check, show it catching a mistake planted on purpose.
- **Never run exploit code.** The command only reads files and compiles public source.
- A number without a saved raw file does not count. Raw output goes to `lab/<name>/raw/`.
- `.lab/` holds downloads and toolchains. It is not committed. Keep it under 12 GB.

## Tests

- At least 85% of the statements in every package except `main`.
- Code that decides a verdict also gets mutation tests: change one line, a test must fail.
- Code that reads files gets a fuzz test. It must never panic, loop or allocate without a limit.
- A test that sometimes fails is a bug. Find the cause. Never retry until it is green.

## Code

- Plain Go, standard library first. Each new dependency needs its reason in the commit message.
- One job per package. A function fits on a screen. A file over about 300 lines needs splitting.
- No reflection, no code generation, no generics or interfaces with one user.
- Every package opens with a comment: what it does, why it exists, what goes wrong if it is wrong.
- Comments explain why. Names explain what. Errors say what was being done and with which input. No silent fallbacks.

## Words

Short sentences, everyday words, no em dashes. Credit earlier work by name. Never write "first" or "only". No personal details or home paths in files that are committed.
