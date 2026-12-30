# CI Scoreboard

An opt-in, public board for repositories that want to show structural debt retired since they enrolled. **In this release, nothing is submitted:** both scoreboard workflows ship in `.github/workflows/`, but they stay disabled and inert until the backend settings they carry (`WIF_PROVIDER` and `INBOX_BUCKET`) are populated; until then they send nothing and say so, and no backend is deployed. This page describes the design the code implements so you can judge it before anything is switched on.

## What a repository does

1. Commit `.goodfence/scoreboard.toml` to the default branch with `submit = true`, `link = "none"` or `"owner"`, and `repository_id = "<your repository's numeric ID>"`.
2. Dispatch the scoreboard workflow by hand (`workflow_dispatch`).

Both are always required. The `repository_id` must equal the repository running the workflow, so a file inherited by a fork does nothing. Dispatch shows intent by someone with write access; it is not proof that a person clicked.

## What is sent, shown and kept

```text
Each run you start sends debt counts and GitHub's signed identity token (repository, owner, actor, commit) for verification; never code or file paths.
The board shows a pseudonym (anon-<id>) and score band. link = "owner" shows your GitHub owner name, public repositories only; get permission for work repositories.
Submissions are deleted after processing (1-day backup expiry). To remove your entry, run scoreboard-delete: hidden at the next update, erased in about 7 days.
```

- **Pseudonymous, not anonymous.** The token carries the repository, owner, actor and commit to a private inbox, and the operator could re-identify a row. Publicly the board shows only `anon-<hmac>` and a band (enrolled, 1-4, 5-14, 15-25) with a month, never a commit, scope digest or finer time.
- **The commit SHA is sent** inside the receipt and the token, to verify them, and is not shown.
- **`link = "owner"`** publishes the GitHub owner name only when the token says `repository_visibility` is exactly `"public"`. A private, internal, missing or unknown value publishes `anon-<hmac>` instead and the run says so; the submission still counts. A public repository can still name an employer, so get permission for work repositories. If a linked repository later goes private, its name stays until its next submission or a deletion.
- **What the counts are today.** The receipt carries the integer `hard_fail`, `warn` and `waived` counts derived from `goodfence check --ci --format json` against the first parent (counting entries in the JSON `waived` array). These are ratchet-violation totals, not a count of all existing debt; a versioned absolute-debt export is still to come. The board shows debt retired since enrollment, up to 25 units, and is not a quality rating.

## Deletion

- **Inbox files** are deleted after settlement, with a one-day expiry rule as backup.
- **Board rows** are hidden at the first settlement after a delete request and erased within 7 days plus two settlement runs. A new submission inside that window cancels the deletion.
- **Removing the workflow or the consent file stops future submissions but deletes nothing.** Dispatch a workflow of your own that calls `scoreboard-delete.yml` to remove an entry.
- A repository of the same owner can name a lost repository's ID as `delete_repository_id` in its consent file. Otherwise rows expire after 12 months.
- Platform logs the cloud provider keeps, and copies other people have made, cannot be recalled.

Local impact counts are a different thing: see [Impact](IMPACT.md). Setting one up does not set up the other.
