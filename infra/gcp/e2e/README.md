# Ephemeral GCP Spot E2E Harness (`infra/gcp/e2e/`)

This directory defines an **isolated, opt-in** GCP project for clean-OS Tier B qualification (`linux-x64`, `linux-arm64`, `windows-2025`). Nothing in this directory is applied or launched automatically by CI or tests; **never launch paid VMs without explicit owner approval.**

## Topology & Cost Estimates
All VMs use `--provisioning-model=SPOT`, `--instance-termination-action=DELETE`, `--boot-disk-auto-delete`, and `--max-run-duration=20m` (hard auto-deletion ceiling per run).

| Target `--os` | Machine Type | Image Family | Boot Disk | Max 20 min Spot Estimate (`us-central1`) |
|---|---|---|---|---|
| `linux-x64` | `e2-standard-4` | `debian-12` | 30 GB | `~$0.02` |
| `linux-arm64` | `t2a-standard-4` | `debian-12-arm64` | 30 GB | `~$0.02` |
| `windows-2025` | `e2-standard-4` | `windows-2025` | 50 GB | `~$0.06` (includes Windows license fee) |

A `USD 10/month` billing budget alert (`50%`, `90%`, `100%`) is declared in `main.tf`. Budget alerts notify only and are not hard spending caps.

## Security Isolation
- **Separate project:** Terraform rejects any `e2e_project_id` containing `scoreboard`, keeping IAM, WIF pools, billing alerts, and compute quotas completely disjoint from `infra/gcp/main.tf`.
- **Minimal IAM:** `goodfence-e2e-runner` holds only `roles/compute.instanceAdmin.v1` and `roles/iam.serviceAccountUser` on the unprivileged `goodfence-e2e-vm` account. VMs launched via `run_gcp_spot_e2e.sh` pass `--no-service-account --no-scopes --shielded-secure-boot --metadata=block-project-ssh-keys=true`.
- **Manual dispatch WIF:** Federated GitHub Actions access requires `assertion.event_name == 'workflow_dispatch'`, `assertion.runner_environment == 'github-hosted'`, and exact repository match.

## Preemption Retry Policy
Spot VMs may be reclaimed by Compute Engine before completion:
1. Wait for VM exit/deletion; confirm no orphaned instance or boot disk remains.
2. Retry at most **2 times** with a fresh timestamped instance name (`gf-e2e-<os>-<utc>`) in a fallback zone inside the same region if preemption occurs.
3. Treat any test assertion failure (non-preemption exit) as fatal immediately — do not retry real failures.

## Dry-Run Validation (Zero Cloud Calls)
```bash gf:norun=maintainer-only
bash -n infra/gcp/e2e/run_gcp_spot_e2e.sh
bash infra/gcp/e2e/run_gcp_spot_e2e.sh --os linux-x64 --dry-run
bash infra/gcp/e2e/run_gcp_spot_e2e.sh --os linux-arm64 --dry-run
bash infra/gcp/e2e/run_gcp_spot_e2e.sh --os windows-2025 --dry-run
```
