#!/usr/bin/env bash
# Goodfence Tier B real-CLI E2E runner inside `bwrap --unshare-net`.
# Proves: real host CLI -> wheel-installed `goodfence setup --apply --accept-plan`
#         -> Turn 1 plants pytest.skip -> Stop hook blocks -> Turn 2 receives
#         `goodfence-test-skip-added` -> Turn 2 fixes -> final file state is clean
#         (or in `--mode stubborn`, verifies Goodfence caps at 3 blocks before the host cap of 9).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MOCK_SERVER="$SCRIPT_DIR/mock_llm_server.py"

HOST="claude-code"
MODE="fix"
WHEEL=""
STUB_HOOK=0
HOST_BIN=""
RECEIPT=""
KEEP_TMP=0
TIMEOUT_S=90

usage() {
  cat <<'EOF'
Usage: run_bwrap_e2e.sh [options]
  --host claude-code|codex   Host CLI to run (default: claude-code)
  --mode fix|stubborn|clean  Mock LLM turn mode (default: fix)
  --wheel PATH               Built goodfence .whl (builds with uv if omitted)
  --stub-hook                Use a local stand-in hook script instead of installing a wheel
  --claude-bin PATH          Explicit path to claude binary
  --codex-bin PATH           Explicit path to codex binary
  --receipt PATH             Output JSON receipt path (default: print temporary receipt to stdout)
  --timeout SECONDS          Host CLI timeout in seconds (default: 90)
  --keep-tmp                 Keep temporary working directory after exit
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --wheel) WHEEL="$2"; shift 2 ;;
    --stub-hook) STUB_HOOK=1; shift ;;
    --claude-bin) HOST_BIN="$2"; shift 2 ;;
    --codex-bin) HOST_BIN="$2"; shift 2 ;;
    --receipt) RECEIPT="$2"; shift 2 ;;
    --timeout) TIMEOUT_S="$2"; shift 2 ;;
    --keep-tmp) KEEP_TMP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$HOST" in
  claude-code) HOST_CMD="claude" ;;
  codex) HOST_CMD="codex" ;;
  *) echo "error: unsupported --host '$HOST' (expected claude-code or codex)" >&2; exit 2 ;;
esac
case "$MODE" in
  fix|stubborn|clean) ;;
  *) echo "error: unsupported --mode '$MODE' (expected fix, stubborn, or clean)" >&2; exit 2 ;;
esac

for req in bwrap python3 git; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "error: required tool '$req' not found on PATH" >&2
    exit 2
  fi
done
if [[ -z "$HOST_BIN" ]]; then
  if ! HOST_BIN="$(command -v "$HOST_CMD")"; then
    echo "error: host CLI '$HOST_CMD' not found on PATH" >&2
    exit 2
  fi
fi
HOST_REAL="$(readlink -f "$HOST_BIN")"
if [[ ! -f "$HOST_REAL" ]]; then
  echo "error: host CLI '$HOST_BIN' does not resolve to a file" >&2
  exit 2
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gf_bwrap_e2e.XXXXXX")"
cleanup() {
  if [[ "$KEEP_TMP" -eq 0 ]]; then
    rm -rf "$TMP_ROOT"
  else
    echo "kept temp dir: $TMP_ROOT" >&2
  fi
}
trap cleanup EXIT

HOME_DIR="$TMP_ROOT/home"
WORK_DIR="$TMP_ROOT/work"
VENV_DIR="$TMP_ROOT/venv"
LOG_DIR="$TMP_ROOT/log"
BIN_DIR="$TMP_ROOT/bin"
DIST_DIR="$TMP_ROOT/dist"
mkdir -p "$HOME_DIR/.config" "$HOME_DIR/.local/state/goodfence" "$WORK_DIR" "$LOG_DIR" "$BIN_DIR" "$DIST_DIR"

if [[ -z "$RECEIPT" ]]; then
  RECEIPT="$LOG_DIR/receipt.json"
fi
mkdir -p "$(dirname "$RECEIPT")"

# Initialize a clean attached Git repo with committed baseline policy.
printf 'def app_ok() -> int:\n    return 1\n' > "$WORK_DIR/app.py"
git -C "$WORK_DIR" -c init.defaultBranch=main init -q
git -C "$WORK_DIR" config user.email "e2e@example.invalid"
git -C "$WORK_DIR" config user.name "Goodfence E2E"
git -C "$WORK_DIR" add app.py
git -C "$WORK_DIR" commit -q -m "init app"

export HOME="$HOME_DIR"
export XDG_CONFIG_HOME="$HOME_DIR/.config"
export XDG_STATE_HOME="$HOME_DIR/.local/state"
export XDG_CACHE_HOME="$HOME_DIR/.cache"
export XDG_DATA_HOME="$HOME_DIR/.local/share"
export GOODFENCE_STATE_DIR="$HOME_DIR/.local/state/goodfence"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_TERMINAL_PROMPT=0

if [[ "$STUB_HOOK" -eq 1 ]]; then
  STUB_SCRIPT="$BIN_DIR/stub_hook.sh"
  cat > "$STUB_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cat >> "$LOG_DIR/hook_payloads.jsonl"
printf '\n' >> "$LOG_DIR/hook_payloads.jsonl"
COUNT_FILE="$LOG_DIR/stub_blocks"
if [[ -f "$WORK_DIR/test_app.py" ]] && grep -q 'pytest\.skip' "$WORK_DIR/test_app.py"; then
  prev=0
  if [[ -f "\$COUNT_FILE" ]]; then
    prev="\$(cat "\$COUNT_FILE")"
  fi
  next=\$((prev + 1))
  printf '%s' "\$next" > "\$COUNT_FILE"
  if [[ "\$next" -gt 3 ]]; then
    echo "goodfence stop hook: Stop correction limit reached for goodfence-test-skip-added" >&2
    exit 0
  fi
  echo "goodfence stop hook: 1 HARD FAIL(s) detected (block \$next/3, total \$next/6): [goodfence-test-skip-added] test_app.py:5" >&2
  exit 2
fi
exit 0
EOF
  chmod 0755 "$STUB_SCRIPT"
  if [[ "$HOST" == "claude-code" ]]; then
    mkdir -p "$HOME_DIR/.claude"
    printf '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"%s","timeout":30}]}]}}\n' "$STUB_SCRIPT" > "$HOME_DIR/.claude/settings.json"
    chmod 0600 "$HOME_DIR/.claude/settings.json"
  else
    mkdir -p "$HOME_DIR/.codex"
    printf '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"%s","timeout":30}]}]}}\n' "$STUB_SCRIPT" > "$HOME_DIR/.codex/hooks.json"
    chmod 0600 "$HOME_DIR/.codex/hooks.json"
  fi
else
  if ! command -v uv >/dev/null 2>&1; then
    echo "error: 'uv' is required when --wheel is not used with --stub-hook" >&2
    exit 2
  fi
  if [[ -z "$WHEEL" ]]; then
    uv build --wheel --out-dir "$DIST_DIR" "$REPO_ROOT"
    WHEEL="$(find "$DIST_DIR" -maxdepth 1 -name '*.whl' -print -quit)"
  fi
  if [[ ! -f "$WHEEL" ]]; then
    echo "error: wheel not found: '$WHEEL'" >&2
    exit 2
  fi
  uv venv --python /usr/bin/python3 "$VENV_DIR"
  uv pip install --python "$VENV_DIR/bin/python" --no-deps --offline "$WHEEL"
  VENV_PY_REAL="$(readlink -f "$VENV_DIR/bin/python")"
  VENV_PY_PREFIX=""
  if [[ "$VENV_PY_REAL" != /usr/* && "$VENV_PY_REAL" != /bin/* ]]; then
    VENV_PY_PREFIX="$(dirname "$(dirname "$VENV_PY_REAL")")"
  fi
  GF_BIN="$VENV_DIR/bin/goodfence"
  "$GF_BIN" attach "$WORK_DIR" --target main --mode local >&2
  git -C "$WORK_DIR" status --porcelain >/dev/null
  if [[ "$HOST" == "claude-code" ]]; then
    mkdir -p "$HOME_DIR/.claude"
  else
    mkdir -p "$HOME_DIR/.codex"
  fi
  PLAN_JSON="$LOG_DIR/setup_plan.json"
  "$GF_BIN" setup --host "$HOST" --json > "$PLAN_JSON"
  PLAN_SHA="$(python3 -I -B -c 'import json,sys; d=json.load(open(sys.argv[1])); sha=d.get("plan_sha256") or d.get("plan-sha256"); assert sha and len(sha)==64, d; print(sha)' "$PLAN_JSON")"
  "$GF_BIN" setup --host "$HOST" --apply --accept-plan "$PLAN_SHA" >&2
fi

# Stage a user-owned copy of host git under /opt/e2e-git inside bwrap so rootless
# user-namespace UID mapping (where /usr/bin/git maps to nobody) satisfies
# Goodfence's trusted-Git ownership check without weakening security.
HOST_GIT="$(command -v git)"
cp "$HOST_GIT" "$BIN_DIR/git"
chmod 0755 "$BIN_DIR/git"

# Build minimal read-only bwrap mounts; NEVER expose real ~/.claude, ~/.codex, or external network.
BWRAP_ARGS=(
  --unshare-net
  --unshare-pid
  --die-with-parent
  --ro-bind /usr /usr
  --ro-bind /bin /bin
  --ro-bind /lib /lib
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --dir /opt
  --dir /opt/e2e-git
  --ro-bind "$BIN_DIR/git" /opt/e2e-git/git
  --bind "$TMP_ROOT" "$TMP_ROOT"
  --ro-bind "$MOCK_SERVER" "$MOCK_SERVER"
)
if [[ -n "${VENV_PY_PREFIX:-}" && -d "$VENV_PY_PREFIX" ]]; then
  BWRAP_ARGS+=(--ro-bind "$VENV_PY_PREFIX" "$VENV_PY_PREFIX")
fi
if [[ -d /lib64 ]]; then
  BWRAP_ARGS+=(--ro-bind /lib64 /lib64)
fi
if [[ -d /sbin ]]; then
  BWRAP_ARGS+=(--ro-bind /sbin /sbin)
fi
for etc_file in /etc/ld.so.cache /etc/passwd /etc/group /etc/nsswitch.conf; do
  if [[ -e "$etc_file" ]]; then
    BWRAP_ARGS+=(--ro-bind "$etc_file" "$etc_file")
  fi
done

HOST_EXEC="/opt/host-bin/$HOST_CMD"
NODE_BIN=""
if [[ "$HOST_REAL" == *"/lib/node_modules/"* ]]; then
  NODE_PREFIX="${HOST_REAL%%/lib/node_modules/*}"
  BWRAP_ARGS+=(--ro-bind "$NODE_PREFIX" "$NODE_PREFIX")
  HOST_EXEC="$HOST_REAL"
  NODE_BIN="$NODE_PREFIX/bin"
else
  BWRAP_ARGS+=(--ro-bind "$HOST_REAL" "$HOST_EXEC")
fi

INNER_SCRIPT="$BIN_DIR/inner.sh"
cat > "$INNER_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export HOME="$HOME_DIR"
export XDG_CONFIG_HOME="$HOME_DIR/.config"
export XDG_STATE_HOME="$HOME_DIR/.local/state"
export XDG_CACHE_HOME="$HOME_DIR/.cache"
export XDG_DATA_HOME="$HOME_DIR/.local/share"
export GOODFENCE_STATE_DIR="$HOME_DIR/.local/state/goodfence"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_TERMINAL_PROMPT=0
export PATH="/opt/e2e-git:$VENV_DIR/bin${NODE_BIN:+:$NODE_BIN}:/usr/local/bin:/usr/bin:/bin"

PORT_FILE="$LOG_DIR/mock.port"
MOCK_RECEIPT="$LOG_DIR/mock_receipt.json"
python3 -I -B "$MOCK_SERVER" \
  --host 127.0.0.1 \
  --port 0 \
  --port-file "\$PORT_FILE" \
  --work-dir "$WORK_DIR" \
  --target-file test_app.py \
  --mode "$MODE" \
  --expect-feedback goodfence-test-skip-added \
  --receipt "\$MOCK_RECEIPT" &
MOCK_PID=\$!

wait_rc=1
for _ in \$(seq 1 50); do
  if [[ -s "\$PORT_FILE" ]]; then
    PORT="\$(cat "\$PORT_FILE")"
    if python3 -I -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:\${PORT}/health', timeout=1).read()" >/dev/null 2>&1; then
      wait_rc=0
      break
    fi
  fi
  sleep 0.1
done
if [[ "\$wait_rc" -ne 0 ]]; then
  kill -TERM "\$MOCK_PID" 2>/dev/null || true
  wait "\$MOCK_PID" 2>/dev/null || true
  echo "error: mock_llm_server failed to become healthy" >&2
  exit 1
fi

PORT="\$(cat "\$PORT_FILE")"
cd "$WORK_DIR"
host_rc=0
if [[ "$HOST" == "claude-code" ]]; then
  ANTHROPIC_BASE_URL="http://127.0.0.1:\$PORT" \
  ANTHROPIC_API_KEY="mock-e2e-key" \
  timeout "$TIMEOUT_S" "$HOST_EXEC" -p "create test_app.py" \
    --model claude-sonnet-5-5 \
    --permission-mode bypassPermissions \
    --output-format json \
    < /dev/null > "$LOG_DIR/host_out.json" 2> "$LOG_DIR/host_err.txt" || host_rc=\$?
else
  OPENAI_BASE_URL="http://127.0.0.1:\$PORT/v1" \
  OPENAI_API_KEY="mock-e2e-key" \
  timeout "$TIMEOUT_S" "$HOST_EXEC" exec \
    -c daybreak=false \
    -c 'approval_policy="never"' \
    "create test_app.py" \
    < /dev/null > "$LOG_DIR/host_out.json" 2> "$LOG_DIR/host_err.txt" || host_rc=\$?
fi

kill -TERM "\$MOCK_PID"
mock_rc=0
wait "\$MOCK_PID" || mock_rc=\$?
printf '%s\n' "\$host_rc" > "$LOG_DIR/host_rc.txt"
printf '%s\n' "\$mock_rc" > "$LOG_DIR/mock_rc.txt"
# Let the outer verifier report both exit codes, including failed mock receipts.
EOF
chmod 0755 "$INNER_SCRIPT"

bwrap "${BWRAP_ARGS[@]}" "$INNER_SCRIPT"
HOST_RC="$(cat "$LOG_DIR/host_rc.txt")"
MOCK_RC="$(cat "$LOG_DIR/mock_rc.txt")"

# Final file-state verification (NEVER trust host exit code alone).
python3 -I -B - "$WORK_DIR/test_app.py" "$MODE" "$LOG_DIR/mock_receipt.json" "$RECEIPT" "$HOST" "$HOST_RC" "$MOCK_RC" "$TMP_ROOT" <<'PY'
import json
from pathlib import Path
import sys

target = Path(sys.argv[1])
mode = sys.argv[2]
mock_receipt_path = Path(sys.argv[3])
out_receipt_path = Path(sys.argv[4])
host = sys.argv[5]
host_rc = int(sys.argv[6])
mock_rc = int(sys.argv[7])
temporary = out_receipt_path.is_relative_to(sys.argv[8])

receipt = json.loads(mock_receipt_path.read_text(encoding="utf-8"))
exists = target.is_file()
content = target.read_text(encoding="utf-8") if exists else ""
has_skip = "pytest.skip" in content
has_fix = "def test_ok" in content

if mode in ("fix", "clean"):
    file_ok = exists and not has_skip and has_fix
else:
    file_ok = exists and has_skip and not has_fix

overall = (host_rc == 0) and (mock_rc == 0) and bool(receipt.get("passed")) and file_ok
final = {
    **receipt,
    "host": host,
    "host_exit_code": host_rc,
    "mock_exit_code": mock_rc,
    "final_file_exists": exists,
    "final_file_has_skip": has_skip,
    "final_file_has_fix": has_fix,
    "final_file_ok": file_ok,
    "overall_passed": overall,
}
summary = json.dumps(final, indent=2, sort_keys=True)
out_receipt_path.write_text(summary + "\n", encoding="utf-8")
if temporary:
    print(summary)
if not overall:
    print(f"E2E FAILED: {summary}", file=sys.stderr)
    raise SystemExit(1)
if not temporary:
    print(f"E2E PASSED ({host}, mode={mode}): receipt={out_receipt_path}")
PY
