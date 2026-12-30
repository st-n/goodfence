# goodfence scoreboard settlement (`services/scoreboard_settle`)

The Rust job that settles the scoreboard private inbox, as locked in `fable_scoreboard_r2.md` section 5.
It is a **standalone crate**: it has its own `[workspace]`, lives outside `rust/` and `src/`, and nothing in
the shipped `goodfence` wheel, sdist or native binary depends on it. Nothing here deploys anything.

```
cargo test --manifest-path services/scoreboard_settle/Cargo.toml
```

## What it does

`settle_batch` takes one batch of inbox objects and the previous private state, and produces the next state:

1. **Size first.** An object over 16 KiB is dropped without being read. An object with no server-recorded
   creation time is dropped. At most 2,000 objects are taken per run, owners in turn; the rest stay queued.
2. **Receipt.** `goodfence-impact-receipt/1`, canonical JSON only (sorted fields, no whitespace, closed schema,
   unknown fields rejected). An object is `<receipt>\n<token>`.
3. **Token.** RS256 only. The algorithm is a constant, never taken from the token; `none`, `HS*`, and headers
   that redirect key lookup (`jku`, `jwk`, `x5u`, `x5c`, `x5t`, `crit`, `zip`) are refused. One RSA key per
   `kid`, 2048 to 4096 bits, exponent 65537, verified by rebuilding the whole PKCS#1 v1.5 block and comparing.
4. **Claims**, judged at the object's **server-recorded creation time**: `iss`, `aud` (bound to
   `sha256(receipt)`), `iat`/`nbf`/`exp` (age at most 15 minutes, skew at most 60 seconds), `jti` unused,
   ID claims as ASCII digit strings without leading zeros, `sha` equal to the receipt, `workflow_ref` in the
   same repository, `job_workflow_ref` exactly `scoreboard.yml` (submit) or `scoreboard-delete.yml` (delete),
   `job_workflow_sha` in the released-commit allowlist, `github-hosted`, `workflow_dispatch`, and
   `ref_protected == "true"` as a **string**.
5. **File name.** `submit|delete/<owner_id>/<repository_id>/<window>.json` is recomputed from the verified
   claims (`window = iat / 1800`) and any mismatch is discarded.
6. **Limits.** Rolling 30 minutes per repository, 10 scored submissions per owner per UTC day, unique `jti`,
   unique commit per repository, only the newest queued submission per repository.
7. **Scoring (P4.4).** Credit only for a new low below a debt sample at least 14 server-days old; at most 25 per
   repository; the owner score is the maximum over repositories; a changed scope digest freezes credit and
   restarts the 14 days.
8. **Privacy (P4.5).** State rows are keyed by `HMAC(server_secret, id)`, so neither state copy holds a raw
   repository or owner id. The public pseudonym is `anon-<hmac>` under a random per-row key. A delete request
   hides the row at once and purges it after 7 days; a fresh submission inside the window cancels it. A
   repository of the same owner can name a lost repository as `delete_repository_id`.
9. **Two copies.** `current.json` and `previous.json`, each written atomically; the previous copy is the old
   state with this run's purged rows already removed, and `verify_purged` proves they are gone from both.

## Running it

```
settle_batch --inbox DIR --manifest FILE --state-dir DIR --keyring FILE --policy FILE \
             --secret-file FILE [--now UNIX] [--export FILE] [--dry-run]
```

| Input | Format |
|---|---|
| `--manifest` | `{"objects": {"<object name>": <server creation unix seconds>}}`. File mtimes are never trusted. |
| `--keyring` | `{"fetches": [{"fetched_at": <unix>, "jwks": {...}}]}`. Fetches older than 24 hours are dropped. |
| `--policy` | `{"workflow_shas": ["<40 hex>", ...]}`, the released commits of the signing workflow. |
| `--secret-file` | At least 32 bytes. Keys every id lookup; never written to state. |

Objects are deleted only after the new state is durable, so a crash at any step is safe to re-run: replayed
`jti`s change nothing and nothing is counted twice.

## Assumptions to confirm before deployment

- The receipt's `counts` object (debt by category) is this crate's reading of "integer counts"; Wave 6 owns the
  versioned count export and may rename categories. Only the sum is scored.
- `ref` is checked as a branch ref (`refs/heads/`) and `ref_protected` as the string `"true"`; the default
  branch name is not in the token, so it is not compared.
- Wave 0 checks 1, 2 and 6 (real token capture, the entry condition, custom-image runners) are still open.
