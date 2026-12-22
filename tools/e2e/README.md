# Goodfence v0.17.0 E2E Verification Pyramid

This directory hosts the **Tier B** and **Tier C** verification tools for Goodfence v0.17.0. Everything here stays outside `tests/` and the sdist/wheel package so the default `pytest` run stays 100% hermetic and fast.

## Tier A — Hermetic Installed-Artifact Suite (`tests/test_v017_e2e_installed.py`)
- Runs offline on every PR inside `pytest` and passes `tests/test_hermetic_hygiene.py` R1–R6 + the `tests/conftest.py` audit hook.
- Exercises both the built Python wheel (unpacked/isolated from the source tree) and `GOODFENCE_NATIVE_BIN` when set.
- Covers fake-host wire codecs (`claude-code`, `codex`, `antigravity`, `gemini-cli`, `cursor`, `vscode-copilot`, `windsurf`), `setup` plan/consent/idempotence/rollback/remove custody, `hook test`, the `T2` 33-rearm backstop, and `doctor --install`.

```bash gf:norun=needs-build-tools
PYTHONPATH=src python3 -BP -m pytest -q tests/test_v017_e2e_installed.py
```

## Tier B — Real-CLI Deterministic Mock-LLM Loop (`mock_llm_server.py` + `run_bwrap_e2e.sh`)
Runs real host CLIs (`claude`, `codex`) inside `bwrap --unshare-net` (live loopback, zero external network, isolated `HOME`) against a deterministic stdlib mock LLM server:

- `mock_llm_server.py`: serves Anthropic `/v1/messages` (SSE + JSON), OpenAI `/v1/responses` (SSE + JSON), and Gemini `:generateContent` / `:streamGenerateContent`. Binds strictly to loopback addresses. Exits non-zero if expected hook feedback never arrived.
- `run_bwrap_e2e.sh`: installs a built wheel (or uses `--stub-hook` for harness smoke checks), creates a clean attached Git repo, runs `goodfence setup --apply --accept-plan <sha>`, drives Turn 1 (plants `pytest.skip("e2e")`) -> Stop hook block -> Turn 2 (receives `goodfence-test-skip-added` and fixes) -> Turn 3 done, and **asserts the final file state directly** rather than trusting the host exit code.

```bash gf:norun=needs-build-tools
# Self-test the mock server across all 3 protocols (fix, stubborn, negative control)
python3 -I -B tools/e2e/mock_llm_server.py --self-test

# Smoke test the bwrap harness with a real Claude Code binary (offline, loopback only)
bash tools/e2e/run_bwrap_e2e.sh --host claude-code --mode fix --stub-hook

# Full wheel-installed run (after Track 1 & 2 merge)
bash tools/e2e/run_bwrap_e2e.sh --host claude-code --mode fix --wheel dist/goodfence-*.whl
bash tools/e2e/run_bwrap_e2e.sh --host claude-code --mode stubborn --wheel dist/goodfence-*.whl
```

## Tier B — Windows Native E2E (`run_windows_e2e.ps1`)
Validates a native Windows `goodfence.exe` inside an isolated temporary `%USERPROFILE%` across `cmd`, `powershell`, `pwsh`, and `git-bash` hook configs, `setup` consent/apply/idempotency/rollback, `hook test`, `skills install`, and `doctor --install`.

```powershell gf:norun=needs-build-tools
pwsh -NoProfile -File tools/e2e/run_windows_e2e.ps1 -BinaryPath .\rust\target\release\goodfence.exe
```

## Tier B — Ephemeral GCP Spot VMs (`infra/gcp/e2e/`)
See [`infra/gcp/e2e/README.md`](../../infra/gcp/e2e/README.md) for opt-in clean-OS Linux x64, Linux ARM64, and Windows Server 2025 Spot VM qualification (dry-run validated only; never launched automatically).

## Tier C — Schema-Drift Canary (`schema_canary.py`)
Standalone checker comparing `scripts/hosts.toml` against locally installed host CLI versions (`--offline-check`) or opt-in upstream metadata hashes (`--live`). Never invoked from `pytest`.

```bash gf:norun=needs-build-tools
python3 -I -B tools/e2e/schema_canary.py --offline-check
```
