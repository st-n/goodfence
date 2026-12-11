# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.6.x` | Yes |
| `0.5.x` | Yes |
| `0.4.x` | Yes |
| `0.3.x` | Security fixes only |

## Protected CI

Run `goodfence check --ci` with an explicit protected target. The bundled workflow uses policy-configured languages and the default evaluation date. Goodfence freezes the target tip `T` and candidate HEAD as commit IDs. It evaluates the prospective merge tree `P` from Git objects using the policy at `T`. Computing `P` can add Git objects, so use a disposable checkout when retaining the original object store matters.

An initial policy on a target without `.goodfence/` must pass bootstrap checks and receive owner review. Policy-only changes that loosen recognized rules require owner review. Combining a recognized loosening with code changes produces a hard failure. Case-folded aliases and non-regular policy files also fail.

The PR workflow uses the protected base ref for the checker, export verifier and inventory. Push checks use the checked-out revision's tools and evaluate against a prior commit. Configure required checks, CODEOWNERS review and branch protection on the hosting service. Review workflow, source, build metadata, verifier and inventory changes as protected changes. A packaged-file inventory change requires an owner-approved update on the protected base before the PR gate can accept it.

## Git and local hooks

Use runner-created Git metadata in protected jobs. Place externally supplied Git metadata in an isolated worker without network access or credentials. Goodfence pins a trusted Git executable, scrubs inherited Git overrides, disables hooks, external diffs, text conversions, replacement objects and transports, and neutralizes configured filter and merge helpers. A restricted config lookup retains workstation trust rules, global ignores and custom hooks paths. Object reads have time, entry and byte limits.

Effective local mode uses per-worktree pins over policy paths, SHA-256 hashes and file modes. Submodules and separate gitdirs can use private external state for pins. A check reads a pin without creating state. The Stop hook checks attachment before reading bounded input, uses one deadline, blocks at most three identical findings sets or six total times per turn, and records one infrastructure block per turn when state is available. Pre-push checks the current worktree with a 120-second deadline. These guardrails assume the workstation operator controls writes under their UID.

Attachment installs an opt-in pre-push hook with an absolute, persistent Python interpreter and `-E -P`. A missing interpreter blocks the push with instructions to re-run attachment. Linked worktrees can write validated per-worktree state. Submodules and separate gitdirs use external state and skip gitdir attachment writes. Hook and skill installation preserve unrelated hooks, links and configuration. File updates use held directory descriptors, reject unsafe leaf types and keep private state and locks owner-only. When a check emits a fatal diagnostic, `--output` publishes it atomically in the selected text, JSON or SARIF format.

## Review and provider boundaries

Since v0.5.2, the review pipeline uses `goodfence-pack/2` and `secrets/4`. The pack treats changed policy files as evidence alongside other changed files. Unchanged context requires `--include-context`. Dry runs make no provider requests and report the sealed inventory, omissions and digest. The allowlist uses rule-qualified hashes for exemptible fixture spans. Feed fixture bytes to `goodfence allowlist-hash` on stdin and keep its output in an owner-only allowlist file.

Live review uses the operator's private provider configuration. When the optional administrator policy at `/etc/goodfence/review-policy.toml` is present, Goodfence enforces it fail-closed. It enforces `openai-compat` origins at the socket and validates CLI origins declared through `require_env`. It scans outbound content and provider reports, checks reports for leaked credential environment values and uses verified TLS for HTTPS. Treat client isolation labels as statements about the execution controls in use. Client options alone do not restrict arbitrary same-UID filesystem access.

Validated provider reports publish as `*.report.txt` alongside `review-receipt.json` outside Git worktree and admin roots. Exit `0` indicates a clean review, `1` indicates validated must-fix findings, `2` signals a configuration or setup error, and `3` signals a security refusal or provider failure. Publication can include validated reports from successful providers when a sibling fails.

## Export verification

The standalone verifier runs with `python3 -I -S` and is at most 360 lines. It binds artifact names, internal roots, `entry_points.txt`, sdist `pyproject.toml`, and release metadata, requires a gzip-compressed sdist, and checks the exact owner-approved inventory and denylist. It requires a valid SHA-256 digest in `RECORD` for every other wheel file and checks SHA-256 parity for shared package files and the license across the wheel and sdist. The shared 32 MiB budget charges reads across archive layers. CI pins Action revisions and uv and checks the full artifact directory before upload and after download.

## Reporting a Vulnerability

Report security issues privately through [GitHub Security Advisories](https://github.com/st-n/goodfence/security/advisories). Include the affected version, reproduction steps and the expected and actual results.
