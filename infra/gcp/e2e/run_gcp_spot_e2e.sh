#!/usr/bin/env bash
# Opt-in launcher for ephemeral Goodfence Tier B GCP Spot E2E VMs.
# Defaults to safe inspection when `--dry-run` is passed; NEVER run live without owner approval.
set -euo pipefail

OS_TARGET="linux-x64"
WHEEL=""
PROJECT=""
ZONE="us-central1-a"
NAME=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: run_gcp_spot_e2e.sh [options]
  --os linux-x64|linux-arm64|windows-2025  Target clean OS image (default: linux-x64)
  --wheel PATH                             Built goodfence .whl to test (optional in --dry-run)
  --project ID                             Dedicated E2E GCP project ID (never Scoreboard)
  --zone ZONE                              GCP zone (default: us-central1-a)
  --name NAME                              Explicit VM instance name
  --dry-run                                Print exact gcloud command and exit 0 without cloud calls
  -h, --help                               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --os) OS_TARGET="$2"; shift 2 ;;
    --wheel) WHEEL="$2"; shift 2 ;;
    --project) PROJECT="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$OS_TARGET" in
  linux-x64)
    MACHINE_TYPE="e2-standard-4"
    IMAGE_FAMILY="debian-12"
    IMAGE_PROJECT="debian-cloud"
    DISK_SIZE="30GB"
    ;;
  linux-arm64)
    MACHINE_TYPE="t2a-standard-4"
    IMAGE_FAMILY="debian-12-arm64"
    IMAGE_PROJECT="debian-cloud"
    DISK_SIZE="30GB"
    ;;
  windows-2025)
    MACHINE_TYPE="e2-standard-4"
    IMAGE_FAMILY="windows-2025"
    IMAGE_PROJECT="windows-cloud"
    DISK_SIZE="50GB"
    ;;
  *)
    echo "error: unsupported --os '$OS_TARGET' (expected linux-x64, linux-arm64, or windows-2025)" >&2
    exit 2
    ;;
esac

if [[ -z "$PROJECT" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    PROJECT="goodfence-e2e-dryrun"
  else
    echo "error: --project is required for live Spot VM creation" >&2
    exit 2
  fi
fi
if [[ "${PROJECT,,}" == *scoreboard* ]]; then
  echo "error: refusing to launch E2E VM inside Scoreboard project '$PROJECT'" >&2
  exit 2
fi
if [[ -z "$NAME" ]]; then
  NAME="gf-e2e-${OS_TARGET}-$(date -u +%Y%m%d%H%M%S)"
fi

if [[ -n "$WHEEL" && "$DRY_RUN" -eq 0 && ! -f "$WHEEL" ]]; then
  echo "error: wheel not found: '$WHEEL'" >&2
  exit 2
fi

GCLOUD_CMD=(
  gcloud compute instances create "$NAME"
  --project="$PROJECT"
  --zone="$ZONE"
  --machine-type="$MACHINE_TYPE"
  --image-family="$IMAGE_FAMILY"
  --image-project="$IMAGE_PROJECT"
  --boot-disk-size="$DISK_SIZE"
  --boot-disk-auto-delete
  --provisioning-model=SPOT
  --instance-termination-action=DELETE
  --max-run-duration=20m
  --no-service-account
  --no-scopes
  --shielded-secure-boot
  --metadata=block-project-ssh-keys=true,goodfence-e2e-os="$OS_TARGET"${WHEEL:+,goodfence-e2e-wheel="$(basename "$WHEEL")"}
  --labels=purpose=goodfence-e2e,ephemeral=true,os="$OS_TARGET"
)

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf 'DRY-RUN (no cloud calls):\n'
  printf '  %q' "${GCLOUD_CMD[@]}"
  printf '\n'
  exit 0
fi

if ! command -v gcloud >/dev/null 2>&1; then
  echo "error: 'gcloud' CLI not found on PATH" >&2
  exit 2
fi

echo "Launching ephemeral Spot VM '$NAME' ($OS_TARGET, max 20m, auto-delete)..." >&2
"${GCLOUD_CMD[@]}"
