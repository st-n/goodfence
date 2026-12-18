"""Concurrent blind review runner (`goodfence-review-receipt/2`), `--dry-run`, and `--out` confinement."""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from contextvars import copy_context
import json
import math
import os
from pathlib import Path
import signal
import stat
import sys
import threading
from typing import Any

from goodfence import __version__
from goodfence.agent.safeio import _write_temp_in_dir_fd, state_dir_path
from goodfence.git_io import resolve_git_worktree_paths
from goodfence.review.contract import (
    MAX_REPORT_BYTES, SEVERITY_RANK, build_review_prompt, review_chapters, review_order_block, verify_report,
)
from goodfence.review.egress_policy import ReviewEgressPolicy, load_policy, open_storage_dir
from goodfence.review.pack import (
    EvidencePack, PackGitError, PackScopeRefusal, build_evidence_pack, compute_pack_digest, pack_inventory,
)
from goodfence.review.providers import (
    FrameNonceCollisionError,
    ProviderRunResult,
    ProviderSpec,
    ProviderSettings,
    load_providers_config,
    prepare_http_body,
    prepare_provider,
    run_provider,
    sweep_scratch,
)
from goodfence.review.secrets import (
    SCANNER_ID,
    Cleared,
    SecretRefusal,
    UserConfigError,
    check_no_env_leak,
    clear,
    load_allowlist,
    scan_run,
)
from goodfence.sarif import safe_display_text
from goodfence.terminal import print_flushed

RECEIPT_SCHEMA = "goodfence-review-receipt/2"


def _check_storage_location(path: Path, roots: Sequence[Path]) -> None:
    lexical = Path(os.path.abspath(path))
    if any(candidate.is_relative_to(root) for candidate in (lexical, path.resolve()) for root in roots):
        raise UserConfigError(f"`{path}` must lie strictly outside git repository/admin paths")


def validate_out_dir(
    out_dir: Path,
    forbidden_roots: Sequence[Path],
    *,
    expected_files: Sequence[str] = (),
    create: bool = False,
) -> int | None:
    """Validate confinement and reserve an output directory descriptor for publication."""
    _check_storage_location(out_dir, forbidden_roots)
    if not Path(os.path.abspath(out_dir)).name:
        raise UserConfigError(f"invalid --out directory: `{out_dir}`")
    try:
        with open_storage_dir(out_dir, forbidden_roots, create=create) as (dir_fd, target):
            st = os.fstat(dir_fd)
            if st.st_uid != os.geteuid():
                raise UserConfigError(f"--out directory `{target}` is not owned by current user")
            for fname in expected_files:
                try:
                    os.stat(fname, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise UserConfigError(f"refusing to overwrite existing output file `{fname}` (pass a fresh --out dir)")
            if create:
                if stat.S_IMODE(st.st_mode) != 0o700:
                    os.fchmod(dir_fd, 0o700)
                return os.dup(dir_fd)
    except FileNotFoundError:
        if create:
            raise
    return None


class _Interrupted(Exception):
    def __init__(self, signum: int) -> None:
        self.exit_code = 128 + signum


class RunSignals:
    signum = 0

    def latch(self, signum: int, _frame: object) -> None:
        if not self.signum:
            self.signum = signum

    def cancelled(self) -> bool:
        return bool(self.signum)

    def check(self) -> None:
        if self.signum:
            raise _Interrupted(self.signum)


@contextmanager
def _review_signals():
    state = RunSignals()
    previous = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGHUP):
                handler = signal.getsignal(sig)
                if handler not in (None, signal.SIG_IGN):
                    signal.signal(sig, state.latch)
                    previous[sig] = handler
        yield state
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def publish(dir_fd: int, files: Sequence[tuple[str, bytes]], signals: RunSignals) -> None:
    """Stage on the output filesystem, then link final names with the receipt last."""
    staged: dict[str, str] = {}
    linked: list[tuple[str, int]] = []
    try:
        for name, data in files:
            signals.check()
            staged[name] = _write_temp_in_dir_fd(dir_fd, name, data, 0o600)
        for name, temp in staged.items():
            signals.check()
            temp_ino = os.lstat(temp, dir_fd=dir_fd).st_ino
            linked.append((name, temp_ino))
            os.link(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        for name, temp in list(staged.items()):
            os.unlink(temp, dir_fd=dir_fd)
            del staged[name]
        os.fsync(dir_fd)
        signals.check()
    except BaseException:
        for name, temp_ino in reversed(linked):
            with suppress(FileNotFoundError):
                if os.lstat(name, dir_fd=dir_fd).st_ino == temp_ino:
                    os.unlink(name, dir_fd=dir_fd)
        raise
    finally:
        for temp in staged.values():
            with suppress(FileNotFoundError):
                os.unlink(temp, dir_fd=dir_fd)


def parse_provider_names(with_spec: str | None, *, dry_run: bool) -> list[str]:
    if not with_spec or not with_spec.strip():
        if dry_run:
            return []
        raise UserConfigError("`goodfence review` requires `--with NAME[,NAME...]` (or `--dry-run`)")
    names = [part.strip() for part in with_spec.split(",") if part.strip()]
    if not names:
        raise UserConfigError("empty `--with` provider list")
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise UserConfigError(f"duplicate provider `{name}` in `--with`")
        seen.add(name)
    return names


def print_dry_run_summary(pack: EvidencePack) -> None:
    req_n = sum(1 for e in pack.manifest["entries"] if e["required"])
    ctx_n = sum(1 for e in pack.manifest["entries"] if e["status"] == "context")
    bud = pack.manifest["budget"]
    print(
        f"goodfence review --dry-run: OK\n"
        f"  pack_sha256: {pack.digest}\n"
        f"  base:        {pack.base}\n"
        f"  head:        {pack.head}\n"
        f"  entries:     required={req_n}, context={ctx_n}, non_text={len(pack.non_text)}, omitted={len(pack.omitted)}\n"
        f"  patch:       {'included' if pack.manifest['patch'] else 'absent'}\n"
        f"  budget:      {bud['used_bytes']}/{bud['max_bytes']} bytes, {bud['used_files']}/{bud['max_files']} files"
    )


def _collect_configured_env_secrets(
    specs: Iterable[ProviderSpec], base_env: Mapping[str, str], *, selected: Collection[str],
) -> tuple[bytes, ...]:
    values: dict[bytes, None] = {}
    for spec in specs:
        variables = (spec.api_key_env,) if spec.api_key_env is not None else spec.env_pass
        for key in variables:
            if key not in base_env:
                continue
            value = os.fsencode(base_env[key])
            trimmed = os.fsencode(base_env[key].strip())
            if len(trimmed) < 8 and spec.name in selected:
                raise UserConfigError(
                    f"configured secret variable `{key}` requires at least 8 non-padding bytes. "
                    "Move non-secret flags to require_env."
                )
            values[value] = None
            values[trimmed] = None
    return tuple(values)


def screen_env(data: bytes, secrets: Sequence[bytes]) -> None:
    # The location can itself be derived from user-controlled metadata.
    try:
        check_no_env_leak(data, secrets, min_len=8)
    except SecretRefusal:
        raise SecretRefusal("configured secret value detected") from None


def prepare_outbound(
    specs: Sequence[ProviderSpec], pack: EvidencePack, prompt: Cleared,
    secrets: Sequence[bytes], allowlist: frozenset[str],
) -> dict[str, bytes]:
    if compute_pack_digest(pack.files) != pack.digest:
        raise SecretRefusal("pack digest changed before dispatch")
    for member in pack.files.values():
        screen_env(member.data, secrets)
    screen_env(prompt.data, secrets)
    bodies: dict[str, bytes] = {}
    for spec in specs:
        if spec.kind == "openai-compat":
            body = prepare_http_body(spec, pack, prompt, allowlist)
            screen_env(body, secrets)
            bodies[spec.name] = body
    return bodies


def _evaluate_provider_result(
    res: ProviderRunResult,
    pack: EvidencePack,
    allowlist: frozenset[str],
    all_secret_env_values: Sequence[bytes],
    settings: ProviderSettings,
) -> tuple[dict[str, Any], Cleared | None, bool]:
    """Clears and contract-verifies one provider's raw report; returns `(receipt_entry, cleared_or_None, has_must)`."""
    spec = res.spec
    status = res.status
    report_sha256: str | None = None
    findings_out: list[dict[str, Any]] = []
    violations_out: list[str] = []
    cleared_rep: Cleared | None = None
    has_must = False

    if status == "ok":
        if res.raw_report is None:
            status = "error"
        else:
            try:
                cleared_cand = clear(res.raw_report, f"{spec.name}.report.txt", allowlist=allowlist)
                screen_env(cleared_cand.data, all_secret_env_values)
            except SecretRefusal:
                status = "report-refused"
            else:
                try:
                    cres = verify_report(cleared_cand.data, pack.manifest, pack.digest, pack_files=pack.files)
                except Exception as exc:
                    status = "contract-invalid"
                    violations_out = [f"contract parser error: {type(exc).__name__}"]
                else:
                    if not cres.ok:
                        status = "contract-invalid"
                        violations_out = list(cres.violations)
                    else:
                        cleared_rep = cleared_cand
                        report_sha256 = cleared_cand.sha256
                        ranks = {eid: ch.rank for ch in review_chapters(pack.manifest) for eid in ch.entry_ids}
                        # Chapter-ordered receipt; raw report bytes stay verbatim (ordering is advisory).
                        findings_out = [f.to_summary_dict() for f in sorted(cres.findings, key=lambda f: (
                            ranks.get(f.entry_id, 6), SEVERITY_RANK[f.severity], f.entry_id, f.side, f.start_line,
                            f.end_line, f.title, f.body,
                        ))]
                        has_must = any(f.severity == "MUST_CHANGE" for f in cres.findings)

    entry: dict[str, Any] = {
        "name": spec.name,
        "kind": spec.kind,
        "client": spec.client,
        "model": spec.model,
        "origin": spec.origin if spec.kind == "openai-compat" else None,
        "declared_origin": settings.declared_origin,
        "os_sandbox": False if spec.kind == "cli" else None,
        "isolation": spec.isolation,
        "status": status,
        "report_sha256": report_sha256,
        "findings": findings_out,
        "contract_violations": violations_out,
    }
    return entry, cleared_rep, has_must


def dispatch(
    specs: Sequence[ProviderSpec], pack: EvidencePack, prompt: Cleared,
    settings: Mapping[str, ProviderSettings], bodies: Mapping[str, bytes], *,
    signals: RunSignals, scratch_root: Path, roots: Sequence[Path], timeout_s: float, allowlist: frozenset[str],
    base_env: Mapping[str, str], python_exe: str | None, max_report_bytes: int = MAX_REPORT_BYTES,
) -> list[ProviderRunResult]:
    if any(setting.gateway_missing for setting in settings.values()):
        return [
            ProviderRunResult(
                spec, "gateway-env-missing" if settings[spec.name].gateway_missing else "not-dispatched", None, (),
            )
            for spec in specs
        ]

    signals.check()
    scratch_root = sweep_scratch(scratch_root, roots, signals.cancelled)
    signals.check()
    for spec in specs:
        if spec.kind == "cli":
            print(
                f"WARNING: CLI provider `{spec.name}` ({spec.client}) can read outside the pack "
                "and may access same-UID process data.",
                file=sys.stderr,
            )

    def invoke(spec: ProviderSpec) -> ProviderRunResult:
        try:
            return run_provider(
                spec, pack, prompt, timeout_s=timeout_s, allowlist=allowlist, base_env=base_env,
                python_exe=python_exe, scratch_root=scratch_root, cancelled=signals.cancelled,
                settings=settings[spec.name], http_body=bodies.get(spec.name), max_report_bytes=max_report_bytes,
            )
        except (OSError, SecretRefusal, FrameNonceCollisionError):
            raise
        except Exception:
            return ProviderRunResult(spec, "error", None, ())

    with ThreadPoolExecutor(max_workers=len(specs)) as pool:
        try:
            futures = [pool.submit(copy_context().run, invoke, spec) for spec in specs]
            pending = set(futures)
            while pending:
                _, pending = wait(pending, timeout=0.05)
        except BaseException:
            signals.latch(signal.SIGINT, None)
            raise
        return [future.result() for future in futures]


def evaluate_round1(
    results: Sequence[ProviderRunResult], pack: EvidencePack, settings: Mapping[str, ProviderSettings],
    allowlist: frozenset[str], configured_secrets: Sequence[bytes],
) -> tuple[int, list[dict[str, Any]], list[tuple[str, bytes]], tuple[bytes, ...]]:
    """Round-1 verdict: `(exit_code, receipt entries, report files, secrets that later outputs must not contain)`."""
    env_secrets = tuple(dict.fromkeys((*configured_secrets, *(v for r in results for v in r.secret_env_values))))
    entries: list[dict[str, Any]] = []
    files: list[tuple[str, bytes]] = []
    must_change = False
    for result in results:
        entry, report, has_must = _evaluate_provider_result(
            result, pack, allowlist, env_secrets, settings[result.spec.name],
        )
        entries.append(entry)
        must_change |= has_must
        if report is not None:
            files.append((f"{result.spec.name}.report.txt", report.data))
    return (3 if any(entry["status"] != "ok" for entry in entries) else int(must_change)), entries, files, env_secrets


def build_receipt(
    exit_code: int, entries: Sequence[dict[str, Any]], files: Sequence[tuple[str, bytes]], env_secrets: Sequence[bytes],
    pack: EvidencePack, prompt: Cleared, policy: ReviewEgressPolicy | None, allowlist: frozenset[str],
    extra: Mapping[str, Any] | None = None,
) -> list[tuple[str, bytes]]:
    """Returns `files` plus the cleared receipt last; `extra` keys replace or extend the receipt fields."""
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "tool_version": __version__,
        "review_policy_sha256": policy.sha256 if policy is not None else None,
        "pack_sha256": pack.digest,
        "prompt_sha256": prompt.sha256,
        "base": pack.base,
        "head": pack.head,
        "budget": dict(pack.manifest["budget"]),
        "scanner": SCANNER_ID,
        "exit_code": exit_code,
        "providers": entries,
        **(extra or {}),
    }
    receipt_bytes = (json.dumps(receipt, indent=2) + "\n").encode("utf-8")
    clear(receipt_bytes, "review-receipt.json", allowlist=allowlist)
    screen_env(receipt_bytes, env_secrets)
    return [*files, ("review-receipt.json", receipt_bytes)]


def preflight(
    repo: Path, *, with_providers: str | None, out_dir: Path | None, timeout_s: float, dry_run: bool,
    providers_path: Path | None, allowlist_path: Path | None, policy_path: Path | None, src: Mapping[str, str],
    extra: Sequence[str] = (), extra_files: Sequence[str] = (),
) -> tuple[Any, ...]:
    """Checks everything that must hold before a pack is built or a request is sent.

    `extra` names (the adjudicator) join policy authorization and the secret preflight but are not Round-1 reviewers;
    `extra_files` join the `--out` no-overwrite check.
    """
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise UserConfigError("--timeout must be a finite number > 0")
    policy = load_policy(policy_path)
    names = parse_provider_names(with_providers, dry_run=dry_run)
    allowlist = load_allowlist(allowlist_path)
    configs = load_providers_config(providers_path, allowlist=allowlist) if names else {}
    chosen = []
    for name in (*names, *extra):
        if name not in configs:
            raise UserConfigError(f"unknown provider `{name}` (not defined in providers.toml)")
        chosen.append(configs[name])
    secrets = _collect_configured_env_secrets(configs.values(), src, selected=(*names, *extra))
    roots, error = resolve_git_worktree_paths(repo.resolve())
    if error is not None:
        raise UserConfigError(error)
    settings = {s.name: prepare_provider(s, src, allowlist, policy=policy, forbidden_roots=roots) for s in chosen}
    expected = ("review-receipt.json", *(f"{n}.report.txt" for n in names), *extra_files)
    if out_dir is not None:
        validate_out_dir(out_dir, roots, expected_files=() if dry_run else expected)
    elif not dry_run:
        validate_out_dir(state_dir_path("reviews"), roots)
    scratch = state_dir_path("review-scratch")
    if not dry_run:
        _check_storage_location(scratch, roots)
    return policy, allowlist, chosen[: len(names)], chosen[len(names) :], secrets, roots, settings, scratch


def run_guarded(body: Callable[[RunSignals], int]) -> int:
    """Runs `body` under the secret scan and signal latch; refusals exit 3, I/O and usage errors exit 2."""
    with scan_run(), _review_signals() as signals:
        try:
            return body(signals)
        except _Interrupted as exc:
            return exc.exit_code
        except (SecretRefusal, PackScopeRefusal, FrameNonceCollisionError) as exc:
            print(f"REFUSED: {safe_display_text(str(exc))}", file=sys.stderr)
            return 128 + signals.signum if signals.cancelled() else 3
        except (OSError, PackGitError, ValueError, RuntimeError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 128 + signals.signum if signals.cancelled() else 2


def run_review_cli(
    repo: Path,
    *,
    with_providers: str | None = None,
    target_ref: str | None = None,
    out_dir: Path | None = None,
    timeout_s: float = 120.0,
    dry_run: bool = False,
    include_context: bool = False,
    providers_path: Path | None = None,
    allowlist_path: Path | None = None,
    policy_path: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    python_exe: str | None = None,
) -> int:
    """Authorize, seal, dispatch and publish one review."""
    src = dict(os.environ if base_env is None else base_env)

    def review(signals: RunSignals) -> int:
        policy, allowlist, specs, _, secrets, roots, settings, scratch = preflight(
            repo, with_providers=with_providers, out_dir=out_dir, timeout_s=timeout_s, dry_run=dry_run,
            providers_path=providers_path, allowlist_path=allowlist_path, policy_path=policy_path, src=src,
        )
        expected = ("review-receipt.json", *(f"{spec.name}.report.txt" for spec in specs))
        pack = build_evidence_pack(repo.resolve(), target_ref=target_ref, allowlist=allowlist, include_context=include_context)
        signals.check()
        for path, status, side, size in (pack_inventory(pack) if dry_run else ()):
            print(f"  {path} {status} {side} {size} bytes")
        if pack.omitted:
            reasons = ", ".join(sorted({item["reason"] for item in pack.omitted}))
            print(
                f"REFUSED: {len(pack.omitted)} required pack body/bodies omitted ({reasons}) "
                f"(pack={pack.digest}); nothing sent", file=sys.stderr,
            )
            return 3
        if not pack.has_required:
            print(f"goodfence review: nothing to review (0 required entries, {len(pack.non_text)} non-text) pack={pack.digest}")
            return 0

        # Equals `build_review_prompt(pack.digest, chapters)`; the order block holds only host-minted IDs.
        prompt_text = review_order_block(review_chapters(pack.manifest)) + build_review_prompt(pack.digest)
        prompt = clear(prompt_text.encode("utf-8"), "prompt", allowlist=allowlist)
        bodies = prepare_outbound(specs, pack, prompt, secrets, allowlist)
        if dry_run:
            if any(setting.gateway_missing for setting in settings.values()):
                print("REFUSED: required provider environment is missing or blank", file=sys.stderr)
                return 3
            print_dry_run_summary(pack)
            return 0

        output = out_dir if out_dir is not None else state_dir_path("reviews", pack.digest[:16])
        if out_dir is None:
            validate_out_dir(output, roots, expected_files=expected)
        results = dispatch(
            specs, pack, prompt, settings, bodies, signals=signals, scratch_root=scratch, roots=roots,
            timeout_s=timeout_s, allowlist=allowlist, base_env=src, python_exe=python_exe,
        )
        signals.check()
        exit_code, entries, files, env_secrets = evaluate_round1(results, pack, settings, allowlist, secrets)
        files = build_receipt(exit_code, entries, files, env_secrets, pack, prompt, policy, allowlist)
        signals.check()
        dir_fd = validate_out_dir(output, roots, expected_files=expected, create=True)
        assert dir_fd is not None
        try:
            publish(dir_fd, files, signals)
        finally:
            os.close(dir_fd)

        summary = ", ".join(f"{p['name']}={p['status']}({len(p['findings'])})" for p in entries)
        display_path = safe_display_text(str(output))
        print_flushed(f"goodfence review: exit={exit_code} pack={pack.digest[:16]} out={display_path} [{summary}]")
        return exit_code

    return run_guarded(review)
