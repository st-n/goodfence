# Review evidence packs

`goodfence review pack` collects the committed changes of a branch into one folder that you can give to a reviewer: a person, a script or a model that you run yourself. It reads Git, checks the content for secrets and writes files. It makes no network calls and sends nothing.

Check the pack first. This writes nothing:

```text
goodfence review pack --root . --target origin/main --dry-run
```

Then write it to a new folder outside the repository:

```text
goodfence review pack --root . --target origin/main --out /tmp/review-pack
```

Without `--out`, the command prints the summary and writes nothing. Add `--include-context` to include unchanged files that use a name that a changed file already defined before the change.

## What is in a pack

| File | Content |
|---|---|
| `MANIFEST.json` | Base and head commit, every entry with its status, and the sizes |
| `patch` | The diff of the text files from the merge base to `HEAD`. Absent if it does not fit into the pack, if no text file changed, or if a path changed from a file to a folder or back |
| `b/0001.base`, `b/0001.head`, … | Each changed text file before and after the change (only `.head` when `same_blob` is true, such as a mode-only change). A binary file has none |

- **For scripts.** Also with exit code `0`, a script must check whether there is a patch (`patch` in `MANIFEST.json` is `null` if not) and read `non_text`, the list of changed files without a body.
- **Committed changes only.** The pack covers the merge base with `--target` up to `HEAD`. Uncommitted edits are not in it.
- **Same input, same pack.** The command prints `pack_sha256`. The same commits and options give the same digest.
- **Not shown.** Pictures, other files that are not text, and submodules are only named, in the manifest and in the summary (`not shown`). A program that is not readable text stops the pack with exit code `3`.
- **Text in UTF-16.** A file with the mark of UTF-16 at its start (`FF FE` or `FE FF`) stops the pack with exit code `3`. Without that mark, a file with a zero byte near its start, as every ASCII letter in UTF-16 has one, looks like a picture: it is only named as `not shown`, nobody searches it for keys, and the exit code stays `0`. It stops the pack all the same if its name or its rights say that it is a program, or if the file is text in UTF-8 on the other side of the change. A file without a zero byte, for example only Chinese text, is judged by its bytes: if they are no UTF-8, it stops the pack, and else they are shown as they are. Look at the files under `not shown` yourself, or save them as UTF-8.
- **Limits.** At most `2 MiB` and `400` files per pack. At most `8 MiB` are checked for secrets. <!-- gf:limit -->
- **The output folder** must be outside every Git worktree and Git folder of the repository and must belong to you. Existing pack files are never overwritten, so use a new folder each time. The folder is created with mode `0700`, the files with `0400`. If writing fails, the files already written are removed. `MANIFEST.json` is written last: a folder without it is not a complete pack.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The pack is complete and no secret was found, or nothing changed (the `--out` folder is then not created) |
| `2` | Wrong usage, a Git error or an output folder that is not allowed |
| `3` | Refused: a secret was found, the value of an environment variable that is a login by its name (such as `GITHUB_TOKEN`) stands in the pack, a changed path is on the list of sensitive paths, or a changed file could not be included. Nothing is written |

## Which keys are found

This finds known kinds of keys left in by accident, in the forms listed here. It does not find keys that were disguised or cut up in unusual ways, or unknown kinds. No finding does not prove there is no key. If one got out, replace it at once.

1. As it is, or in quotes.
2. In strings of JSON and of programs, with the usual escapes (`\n`, `\"`, `\/`, `\u0041`, `\x41`).
3. In YAML and `.env`, also indented, with a remark behind it, or in the line below `name: |`.
4. As a key block over several lines (`BEGIN … PRIVATE KEY`, PuTTY).
5. In a string that a backslash continues on the next line. Line ends of Unix, Windows and old Macs count alike.
6. In base64: a whole value or file, on one line or in lines of equal length.
7. In hex: on one line, or in equal lines of whole bytes.
8. In a web address, also with `%` signs.
9. In a diff, in quoted mail or in comments (`#`, `//`).
10. In wrapped UTF-16 (such as base64 or hex, as PowerShell writes it). A whole file in UTF-16 is not searched: see [Text in UTF-16](#what-is-in-a-pack).
11. In the name of a file, as it is. Files such as `.env`, `*.pem` and `id_rsa` are refused by their name.

These forms are also found inside each other, in any order, up to 6 deep at one place. A text that is wrapped deeper is refused. <!-- gf:limit -->

**Not covered:** hex with a line break in the middle of a byte, base64 or hex in lines of unequal length, the web form of base64 (with `-` and `_`), an encoded key inside the name of a file, compressed or encrypted files, keys that a program puts together from parts, and keys of a kind that goodfence does not know and that no name such as `password` or `token` announces. Look at the pack before you pass it on.

A message never repeats a name or a text from the change. It has the rule, file number, side, line and a keyed digest: `aws in E0002:head:7 (sha256=...)` is line 7 of the second changed file after the change (`base`: before it; `path:E0001:1`: in the file name). `git diff --name-only --no-renames TARGET...HEAD` lists the files in this order.

If the secret check stops on a test fixture that is not a real secret, pipe the exact bytes into `goodfence allowlist-hash`. Add the line it prints to `~/.config/goodfence/review-allowlist.txt` (mode `0600` or `0400`).

## Moving from v0.17.0

Up to v0.17.0, `goodfence review --with NAME` sent the pack to model providers. That part is removed, and there is no setting that brings it back.

| v0.17.0 | v0.19.0 |
|---|---|
| `goodfence review --dry-run` | `goodfence review pack --dry-run`. The old form still works in this release. The pack digest is the same |
| `goodfence review --with a,b` | `goodfence review pack --out DIR`, then start your own reviewer on `DIR` |
| `--arbitrate`, `--allow-self-arbitration`, `--timeout` | Removed, no replacement |
| `review-receipt.json` and the provider reports | No longer written |
| Exit code `1` (a reviewer had findings) | `review` no longer returns `1` |
| `~/.config/goodfence/providers.toml`, `/etc/goodfence/review-policy.toml` | No longer read. You can delete them |
| `~/.config/goodfence/review-allowlist.txt`, `goodfence allowlist-hash` | Unchanged |

The removed options and a plain `goodfence review` stop with exit code `2`. Search your CI files and scripts for `goodfence review` before you update.

The check for secrets still protects the pack, but goodfence no longer controls where it goes. What your reviewer sends, and to whom, is up to you.

See the [threat model](THREAT_MODEL.md#4-goodfence-review-pack) for the controls and their limits.
