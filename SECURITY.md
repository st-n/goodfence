# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.11.x` | Yes |
| `0.10.x` | Yes |
| `0.9.x` | Yes |
| `0.8.x` | Security fixes only |
| `< 0.8` | No |

The [threat model](docs/THREAT_MODEL.md) describes each execution surface, its attacker model, mitigations and non-goals.

## Protected CI

Run `goodfence check --ci` with an explicit protected target. The bundled workflow uses policy-configured languages and the default evaluation date. Goodfence freezes the target tip `T` and candidate HEAD as commit IDs. It evaluates the prospective merge tree `P` from Git objects using the policy at `T`. Computing `P` can add Git objects, so use a disposable checkout when retaining the original object store matters.

An initial policy on a target without `.goodfence/` must pass bootstrap checks and receive owner review. Policy-only changes that loosen recognized rules require owner review. Combining a recognized loosening with code changes produces a hard failure. Case-folded aliases and non-regular policy files also fail.

The PR workflow uses the protected base ref for the checker, export verifier and inventory. Push checks use the checked-out revision's tools and evaluate against a prior commit. Configure required checks, CODEOWNERS review and branch protection on the hosting service. Review workflow, source, build metadata, verifier and inventory changes as protected changes. A packaged-file inventory change requires an owner-approved update on the protected base before the PR gate can accept it.

## Task-scope leases and Cargo lockfile governance

Task-scope leases (`goodfence lease-check --lease PATH` and `goodfence check --lease PATH`) assume trusted out-of-tree issuance by the workstation operator or orchestrator outside the checked repository, its Git administration directories, and all sibling worktrees. Goodfence enforces no-follow ancestor custody, owner/mode checks, single-link leaf validation, leased output custody prior to atomic publication, isolated Git evidence collection, and final lease/index verification. As with local pins and hooks, leases are a same-UID guardrail rather than an OS sandbox: a process sharing the operator's UID can still modify external lease files or the working tree outside a check, so protected CI (`check --ci`) remains the hard merge boundary.

`[lockfiles.cargo]` provides an opt-in, bounded ratchet over committed `Cargo.lock` v4 files at explicitly configured paths. It governs package additions, version changes (both upgrades and downgrades), source changes, checksum changes, dependency edge additions, and unused patches under Policy Authority v2, and marks all 13 lease and Cargo rules non-waivable. Its scope is strictly the monitored lockfile v4 graph: it does not execute `cargo`, audit vulnerability advisories, inspect `Cargo.toml` feature resolution, or validate crate source code or build scripts.

## Git and local hooks

Use runner-created Git metadata in protected jobs. Place externally supplied Git metadata in an isolated worker without network access or credentials. Goodfence pins a trusted Git executable, scrubs inherited Git overrides, disables hooks, external diffs, text conversions, replacement objects and transports, and neutralizes configured filter and merge helpers. A restricted config lookup retains workstation trust rules, global ignores and custom hooks paths. Object reads have time, entry and byte limits.

Effective local mode uses per-worktree pins over policy paths, SHA-256 hashes and file modes. Submodules and separate gitdirs can use private external state for pins. A check reads a pin without creating state. The Stop hook checks attachment before reading bounded input, uses one deadline, blocks at most three identical findings sets or six total times per turn, and records one infrastructure block per turn when state is available. Pre-push checks the current worktree with a 120-second deadline. These guardrails assume the workstation operator controls writes under their UID.

Attachment installs an opt-in pre-push hook with an absolute, persistent Python interpreter and `-E -P`. A missing interpreter blocks the push with instructions to re-run attachment. Linked worktrees can write validated per-worktree state. Submodules and separate gitdirs use external state and skip gitdir attachment writes. Hook and skill installation preserve unrelated hooks, links and configuration. File updates use held directory descriptors, reject unsafe leaf types and keep private state and locks owner-only. When a check emits a fatal diagnostic, `--output` publishes it atomically in the selected text, JSON or SARIF format.

## Review and provider boundaries

Since v0.5.2, the review pipeline uses `goodfence-pack/2` and `secrets/4`. The pack treats changed policy files as evidence alongside other changed files. Unchanged context requires `--include-context`. Dry runs make no provider requests and report the sealed inventory, omissions and digest. The allowlist uses rule-qualified hashes for exemptible fixture spans. Feed fixture bytes to `goodfence allowlist-hash` on stdin and keep its output in an owner-only allowlist file.

Live review uses the operator's private provider configuration. When the optional administrator policy at `/etc/goodfence/review-policy.toml` is present, Goodfence enforces it fail-closed. It enforces HTTP provider origins at the socket and validates CLI origins declared through `require_env`. It scans outbound content and provider reports, checks reports for leaked credential environment values and uses verified TLS for HTTPS. Treat client isolation labels as statements about the execution controls in use. Client options alone do not restrict arbitrary same-UID filesystem access.

Validated provider reports publish as `*.report.txt` alongside `review-receipt.json` outside Git worktree and admin roots. Exit `0` indicates a clean review, `1` indicates validated must-fix findings, `2` signals a configuration or setup error, and `3` signals a security refusal or provider failure. Publication can include validated reports from successful providers when a sibling fails.

## Export verification

The standalone verifier runs with `python3 -I -S` and is at most 360 lines. It binds artifact names, internal roots, `entry_points.txt`, sdist `pyproject.toml`, and release metadata, requires a gzip-compressed sdist, and checks the exact owner-approved inventory and denylist. It requires a valid SHA-256 digest in `RECORD` for every other wheel file and checks SHA-256 parity for shared package files and the license across the wheel and sdist. The shared 32 MiB budget charges reads across archive layers. CI pins Action revisions and uv and checks the full artifact directory before upload and after download.

## Verifying releases

Each release from v0.8.0 on publishes a wheel, an sdist, a CycloneDX SBOM (`goodfence-<V>.cdx.json`) and `SHA256SUMS.txt`. The release workflow attests build provenance and the SBOM for the wheel and sdist. Verify with GitHub CLI 2.49 or later:

```sh
sha256sum -c --strict SHA256SUMS.txt
gh attestation verify goodfence-<V>-py3-none-any.whl --repo st-n/goodfence \
  --signer-workflow st-n/goodfence/.github/workflows/release.yml
gh attestation verify goodfence-<V>-py3-none-any.whl --repo st-n/goodfence \
  --signer-workflow st-n/goodfence/.github/workflows/release.yml \
  --predicate-type https://cyclonedx.org/bom
```

Repeat for the sdist. See [Release supply chain](docs/THREAT_MODEL.md#release-supply-chain) for the pipeline and the repository-level controls it relies on.

## Release tags

Release tags are signed, annotated tags (`git tag -s vX.Y.Z`) on `main`. A published tag is never force-updated or deleted. A fix ships as a new patch version.

## Reporting a Vulnerability

Report security issues privately through [GitHub Security Advisories](https://github.com/st-n/goodfence/security/advisories). Include the affected version, reproduction steps and the expected and actual results.
