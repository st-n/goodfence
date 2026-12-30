# Fuzzing the readers

Goodfence reads files that strangers wrote. Each target here feeds one reader with broken and
hostile bytes. You need Linux, Git, Python 3.11, `cargo install cargo-fuzz` and a nightly
toolchain (`rustup toolchain install nightly`); your default toolchain stays as it is.

```bash gf:norun=needs-build-tools
./campaign.sh -t 60 python yaml     # two targets, one minute each
./campaign.sh                       # all targets, one hour each, 4 at a time
```

The last line begins with `FUZZ CAMPAIGN:` and says `PASS` (exit 0), `FAIL` (1), or
`INCOMPLETE` or `NOT RUN` (2). Everything is written below `target/campaign`, or below `-o DIR`;
a second run goes on with the corpus of the first and repeats its findings. `-r DIR` adds short files of a local
repository to the corpus. Do not commit a corpus: other people's files have other licences.

## What must hold

| For | Rule |
|---|---|
| every reader | No panic, no stack overflow with 2 MiB, no input that takes 60 seconds. |
| every reader | The same bytes give the same answer twice. |
| text | Twice the input takes at most 2.5 times the steps. A step is one comparison in compiled code (`src/steps.rs`), so the load of the machine does not matter. |
| code, scripts, settings | Windows line ends change no count. |
| `formatting` | Valid programs with other space, line breaks and comments give the same counts, and the last function is found unless the reader reports that it stopped. |
| `git_pack` | Objects come back as a second, separate reading of the delta format says. |
| `json` | A hook that was added is found, is not added twice, and is gone after removal. |
| `layers_*` | The files of a tree in another order give the same answer. |
| `rules` | A policy that was read can be written, says the same then, and is not looser than itself. |
| `migrate` | Showing writes nothing. What is written is read as version 2, and a second run changes nothing. |
| `known` | Texts that were slow once keep to the 2.5 times. Its corpus is one byte for each of them. |

An input of `layers_*`, `unity_change`, `unity_import` and `cpp_import` has several files with a NUL between them. The first line of each
is its path. In `unity_change` the files of the second state begin with `>`.

## When a target fails

The input is in `artifacts/TARGET/`. Repeat it, make it smaller, and turn it into a small test
under `cargo test` together with the repair:

```bash gf:norun=maintainer-only
target/campaign/build/*/release/TARGET FILE
GOODFENCE_FUZZ_ALL=1 target/campaign/build/*/release/TARGET -minimize_crash=1 -runs=20000 FILE
```

Some rules are checked for a part of the inputs only, chosen by their bytes.
`GOODFENCE_FUZZ_ALL=1` checks all of them, which shrinking needs, and prints each text before it is repeated: a
finding by time or memory comes from the last one.

## A new reader

Add a function to `surface.rs`, which is part of the engine only with the feature `fuzzing`, an arm to
`run` in `src/lib.rs`, and a `[[bin]]` with its name to `Cargo.toml`. `seeds.py` takes the start
corpus from the tests and the dictionary from the words in the reader's source.
