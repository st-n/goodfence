# Review

`goodfence review` seals a code-review evidence pack, checks it for secrets, and sends it to the providers you name in `~/.config/goodfence/providers.toml` (mode `0600`). Each provider reviews blind and writes its own report. `--dry-run` seals and scans the pack and sends nothing. Providers are the only network calls the command makes, and only when you ask for them.

```text
goodfence review --root . --target origin/main --with alpha,bravo
goodfence review --root . --target origin/main --with alpha,bravo,charlie --arbitrate judge
```

Exit codes: `0` clean, `1` findings, `2` could not decide, `3` refused to send or a reviewer or adjudicator failed.

## Round 2: `--arbitrate PROVIDER`

Advisory. A single adjudicator reads every verified Round-1 finding once and rules on each. It cannot lower the Round-1 exit code and it cannot hide a Round-1 report; those are written whatever happens in Round 2.

- **Needs** at least two distinct `--with` providers and an adjudicator of type `openai-compat` with a usable key that your egress policy authorizes. All of this is checked before any Round-1 request goes out. A new `round2-dossier.txt` and `round2-report.txt` join the output no-overwrite check.
- **Self-arbitration** (the adjudicator is also a reviewer, by name or by the same origin and model) is refused unless you pass `--allow-self-arbitration`; the receipt records it.
- **Dossier.** Candidates are labelled in a random order and scrubbed of provider names, models and client names (whole words of three or more letters become `[ID]`). Every untrusted line is prefixed `| `, and the frame uses a fresh nonce that must not occur in the findings or the pack, so a finding cannot forge a header. At most 60 candidates; more stops the run before anything is sent.
- **Contract `goodfence-arbitration/1`.** For each candidate the adjudicator answers `ADOPTED`, `MODIFIED` or `REJECTED`, with one to three `EVIDENCE` lines that must quote real pack text (a line in range, at least 12 non-space characters). A vote appeal ("the other reviewers disagree") voids that row and is recorded with a `void_reason`; any other grammar error fails the whole report.
- **Exit rule.** Round 2 failed or skipped: `3`. Otherwise `3` if Round 1 was `3`, else `1` if Round 1 was `1` or a surviving row is `MUST_CHANGE`, else `0`. A voided row keeps its Round-1 severity.
- **Summary.** Rejected and voided findings are printed with their original title and body next to the adjudicator's reason, so a ruling never silently deletes a finding.

## Receipt

Without `--arbitrate` the receipt is `goodfence-review-receipt/2`, byte-identical to earlier releases. With it, the receipt is `goodfence-review-receipt/3` and gains an `arbitration` object: `status`, `advisory`, `round1_exit_code`, `arbitrated_exit_code`, the adjudicator (name, kind, client, model, origin, isolation, status), `self_arbitration`, the dossier, prompt and report digests, per-candidate rulings, `warnings` and `violations`. The top-level `exit_code` is the arbitrated exit code.

The adjudicator is another model reading the same code you chose to send. Treat its ruling as a second opinion, not as proof; the [threat model](THREAT_MODEL.md) lists what review does and does not protect.
