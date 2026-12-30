# Golden answers

The Python engine, version 0.18.0, is the reference for the Rust program. These files keep what it answered, so the
comparison needs no Python. From the repository root, `cargo test --manifest-path rust/Cargo.toml --locked golden`
builds every repository, asks the program and compares.

| Path | Content |
|---|---|
| `cases/rules.txt` | One small case for every rule name. Start here. |
| `cases/*.txt` | Repositories from the tests of the Python engine, sorted by topic |
| `sources/*.txt` | Source texts and what `goodfence facts` reads from them, one file for each language |
| `sources/*-imports.txt` | The same with a layer rule for every file, so the answer shows how each import is resolved |
| `shared.txt` | Policy texts that many cases use |
| `list.txt` | How many cases and which labels each file has. Only the test writes it. |

The policies are version 2. An answer that differs from v0.18.0 names the decision below its label. The old form stays
where it is the question: a policy that `migrate` or a refusal has to read. What v0.18.0 prints byte for byte needs its
own policies, so those cases stand in `rust/tests/proof/bytes-cases.txt`.

## A case

```text
== test-skip-added                          the title
source: v0.18.0                             the program that gave the answers
-- commit 1: main                           a commit and its branches; "after 1" names another parent
+ .goodfence/config.toml [shared policy]    adds or replaces a file, here with a text of shared.txt
+ tests/test_a.py
| def test_a():                             the content, one line after each |
|     assert 1 + 1 == 2
-- commit 2: topic
- old.py                                    removes a file
-- HEAD topic
-- worktree                                 changes without a commit; also "worktree, all staged" and "index"
-- run check --ci --target main --json --as-of 2026-12-23
label same
exit 1
HARD FAIL goodfence-test-skip-added tests/test_a.py:3 test_a
```

The answer is the exit code and the sorted findings: severity, rule, file, line, symbol. Lines with `# ` are remarks.

- `exit 2 (<cause>)` names why the program refuses to decide, and the cause is compared. `CAUSES` in
  `rust/tests/golden/repo.rs` finds it in the message; a program with another wording needs a line there. A message
  that does not say why has `no known cause` and never equals a recorded answer. The remark above it has the message
  of Python.
- With `--output`, the answer is the file: `report written` and its findings, or `no report`.
- `NOTICE * <file> <symbol>` leaves open which rule gives the notice, and at which line.
- `-- outside` has files next to the repository, `-- inside .git` files in the Git folder. `{T}` is the folder that
  holds both, `{commit-1}` the ID of a commit.
- `accepted.toml` outside is a policy that a person accepts at a terminal before the first question. Only Linux has the
  programs for that, so other systems leave these questions out, but not the ones with `--ci`.
- `*20 2` repeats the next 2 lines 20 times. `~ ["a", "b", 300, "c"]` is a line with 300 times `b`.
- `[exec]`, `[link]`, `[submodule <id>]`, `[copy of <path>]` and `[no-newline]` mean what they say. `[escaped]` has
  JSON escapes, `[hex]` has bytes.
- `exit 2 (not supported)` is the answer of a program that says it lacks the command or the option. It never equals
  `exit 2`, because such a program has not decided the case.

A finding of version 2 names a file and a language, not where an import leads. A case about imports therefore has a
second run, `facts --jsonl`: its lines `edge` name the target of each import, or `unresolved`. Without it, a program
that finds no target at all would give the same findings.

## Labels

| Label | Meaning | The test fails if |
|---|---|---|
| `same` | Rust gives the recorded answer | the answer differs |
| `hole: <what gets through>` | Rust passes a change that has to be blocked | the answer is equal now |
| `todo: <area>` | not equal yet | the answer is equal now, or Rust passes where the recorded answer blocks |
| `dropped: <decision>` | the feature does not come to Rust | the answer is equal |

The output begins with the holes. Never turn a `hole` into a `todo`.

A `todo` names the area that is open: `cpp`, `csharp`, `unity`, `shaders` (HLSL and Godot), `wgsl`, `typescript`,
`python-layers`, `cargo`, `cargo-lock`, `scanners` (reading source texts), `git`, `target` (which branch counts as
the target), `renames`, `storage` (policy files), `local-mode`, `lease`, `options`, `output` (SARIF and files),
`report`, `folders` (which folders are left out), `removed-tests`, `compression` (until then `check` says that it is
not checked), `decide` (nobody has decided whether Rust gets it).

## Answers that v0.18.0 got wrong

The line `decided: <reason>` below the label says that the answer comes from a decision and not from
v0.18.0. Remarks `# v0.18.0: ...` keep the lines that v0.18.0 gave instead. Such an answer has a label like every
other, and the test holds it as soon as Rust gives it. Without a decision, a recorded answer does not change.

- A folder is left out if Git ignores it or the policy names it, not because it is called `build` or `vendor`. Only
  names that nobody gives by hand stay on the default list: `node_modules`, `__pycache__`, `.venv`, `.git`.
- A removed test is listed and does not block. Skips, emptied tests and lost asserts still block.

A decision may also take the finding out, so that the answer is `exit 0`, with warnings or without. Then the case still
has to be one that a program can get wrong: the change differs from the target in a file that is judged, and the settings
judge the file that v0.18.0 named. The few cases that ask about a fault of the target stand in a list in the test.
`golden_silent_answers_can_fail` holds this. A case that cannot fail any more gets a change that has to be judged, or goes
if another one asks its question.

## Bring labels and list up to date

    GOLDEN_UPDATE=1 cargo test --manifest-path rust/Cargo.toml --locked golden

This gives the label `same` to every solved answer and writes `list.txt`. Commit both; the diff shows what is solved.
The command refuses if anything else changed: a case that is gone, new, renamed or edited, or a weaker label. After a
merge conflict in `list.txt`, take either side and run it again.

If the recorded cases have to change, edit them and run
`GOLDEN_UPDATE=edited cargo test --manifest-path rust/Cargo.toml --locked golden`. It accepts every change,
so a reviewer has to read the diff of the cases and of the list.

## Variables

| Variable | Effect |
|---|---|
| `GOLDEN_ONLY=<text>` | only cases whose file, title or answer has this text |
| `GOLDEN_SHOW=1` | also prints the differences of `todo` and `dropped` |
| `GOLDEN_DUMP=<folder>` | writes every answer as JSON lines |
| `GOLDEN_ENGINE=<command>` | asks another program, for example `python3 -P -m goodfence` of v0.18.0. Solved answers do not fail then. |
| `GOLDEN_UPDATE=1` or `edited` | see above |

`cargo test --manifest-path rust/Cargo.toml --locked golden -- --nocapture` prints the numbers for each label.

`rule_off.py` shows that the cases in `rules.txt` notice a program that lost a rule. It asks a copy of the program for
every rule, and fails if more cases are open than `list.txt` says.

Not recorded, because a text file cannot hold them: file permissions, names that are not UTF-8, changes during a run,
state in the home folder of the user, shallow clones, and receipts that contain commit IDs.
