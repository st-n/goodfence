# Review evidence packs

`goodfence review pack` collects the committed changes of a branch into one folder that you can give to a reviewer: a person, a script or a model that you run yourself. It reads Git, checks the content for secrets and writes files. It makes no network calls and sends nothing. It needs the Python CLI.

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
| `patch` | The diff of the text files from the merge base to `HEAD`. There is none if it does not fit into the pack, or if a path changed from a file to a folder or back |
| `b/0001.base`, `b/0001.head`, … | Each changed text file before and after the change. A binary file has none |

- **For scripts.** Also with exit code `0`, a script must check whether there is a patch (`patch` in `MANIFEST.json` is `null` if not) and read `non_text`, the list of changed files without a body.
- **Committed changes only.** The pack covers the merge base with `--target` up to `HEAD`. Uncommitted edits are not in it.
- **Same input, same pack.** The command prints `pack_sha256`. The same commits and options give the same digest.
- **Limits.** At most `2 MiB` and `400` files per pack. At most `8 MiB` are checked for secrets. <!-- gf:limit -->
- **The output folder** must be outside every Git worktree and Git folder of the repository and must belong to you. Existing pack files are never overwritten, so use a new folder each time. The folder is created with mode `0700`, the files with `0400`. If writing fails, the files already written are removed.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The pack is complete and no secret was found, or there is nothing to review (the `--out` folder is then not created) |
| `2` | Wrong usage, a Git error or an output folder that is not allowed |
| `3` | Refused: a secret was found, a changed path is on the list of sensitive paths, or a changed file could not be included. Nothing is written |

If the secret check stops on a test fixture that is not a real secret, pipe the exact bytes into `goodfence allowlist-hash`. Add the line it prints to `~/.config/goodfence/review-allowlist.txt` (mode `0600` or `0400`).

## Moving from v0.17.0

Up to v0.17.0, `goodfence review --with NAME` sent the pack to model providers. That part is removed, and there is no setting that brings it back.

| v0.17.0 | v0.18.0 |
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
