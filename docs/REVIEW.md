# Review Evidence Packs

`goodfence review pack` builds a deterministic, blob-sourced code-review evidence pack (`goodfence-pack/2`) from `merge-base..HEAD`, screens every byte for secrets (`secrets/4`), checks the size and file-count budgets, and optionally writes the cleared pack into a private directory outside the repository. It is strictly offline and makes zero network calls.

```text
goodfence review pack --root . --target origin/main --dry-run
goodfence review pack --root . --target origin/main --out /tmp/review-pack
goodfence review pack --root . --target origin/main --include-context --out /tmp/review-pack
```

`goodfence review --dry-run` remains as a compatibility alias for `goodfence review pack --dry-run` for one release. The previous networked provider runner (`--with`, `--arbitrate`, `providers.toml`, `/etc/goodfence/review-policy.toml`) has been removed; goodfence ships no network transport code.

## Pack layout and budgets

- **Deterministic inputs:** Reads committed Git blobs directly from `merge-base..HEAD` (never the mutable working tree) and seals `MANIFEST.json`, `patch`, and `b/####.{base,head}` members.
- **Hard caps:** At most `2 MiB` and `400` sealed files per pack; every inspected byte passes `secrets/4` (capped at `8 MiB`, no global override).
- **Safe publication:** When `--out DIR` is passed without `--dry-run`, `DIR` must lie strictly outside all Git worktrees and Git admin directories, must not traverse untrusted/world-writable ancestors or a leaf symlink, must be owned by the current user, and must not overwrite existing pack files. Files are written `0400` inside a `0700` directory with rollback on error or signal.
- **Fixture allowlist:** To allowlist a known synthetic test fixture matched by `secrets/4`, pipe the exact fixture bytes into `goodfence allowlist-hash` and store the printed `rule:<sha256>` entries in `~/.config/goodfence/review-allowlist.txt` (mode `0600` or `0400`).

## Exit codes

- `0`: Pack sealed and secret-screened (or zero required entries to review).
- `2`: Usage, configuration, Git, or `--out` storage confinement error.
- `3`: Refused because `secrets/4` matched a secret, a changed path matched the sensitive-path denylist, or a required file body was omitted (budget or uninspectable encoding).

See the [threat model](THREAT_MODEL.md#4-goodfence-review-pack) for code-anchored controls and non-goals.
