"""Concurrent blind review runner (`goodfence-review-receipt/1`), `--dry-run`, and `--out` confinement."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import stat
import sys
from typing import Any

from goodfence import __version__
from goodfence.agent.safeio import UnsafePathError, ensure_state_dir, resolve_owner_safe_path, state_dir_path
from goodfence.git_io import resolve_git_worktree_paths
from goodfence.review.contract import build_review_prompt, prompt_sha256, verify_report
from goodfence.review.pack import EvidencePack, PackGitError, build_evidence_pack
from goodfence.review.providers import (
    FrameNonceCollisionError,
    ProviderRunResult,
    ProviderSpec,
    build_cli_env,
    build_http_child_env,
    frame_nonce_for_pack,
    load_providers_config,
    run_provider,
)
from goodfence.review.secrets import (
    SCANNER_ID,
    Cleared,
    SecretRefusal,
    UserConfigError,
    check_no_env_leak,
    clear,
    load_allowlist,
)

RECEIPT_SCHEMA = "goodfence-review-receipt/1"


def _is_inside_forbidden(candidate: Path, forbidden_roots: Sequence[Path]) -> Path | None:
    """Returns the matching forbidden git path if `candidate` (lexical or resolved) lies inside it."""
    abs_cand = Path(os.path.abspath(str(candidate)))
    real_cand = candidate.resolve()
    for froot in forbidden_roots:
        freal = froot.resolve()
        if real_cand.is_relative_to(freal) or abs_cand.is_relative_to(freal):
            return freal
    return None


def _validate_out_dir(
    out_dir: Path,
    forbidden_roots: Sequence[Path],
    *,
    expected_files: Sequence[str] = (),
    create: bool = False,
) -> int | None:
    """Validates `out_dir` lies strictly outside git roots and has no conflicting outputs.

    When `create=False`, performs all confinement, symlink, ownership, and existing-file checks without
    creating any directories and returns `None`. When `create=True`, creates missing `0700` directories
    and returns an open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` directory descriptor.
    """
    if os.path.lexists(out_dir) and out_dir.is_symlink():
        raise UserConfigError(f"refusing symlinked --out directory: `{out_dir}`")
    hit = _is_inside_forbidden(out_dir, forbidden_roots)
    if hit is not None:
        raise UserConfigError(f"--out `{out_dir}` must lie strictly outside git repository/admin path `{hit}`")

    out_abs = Path(os.path.abspath(str(out_dir)))
    if not out_abs.name:
        raise UserConfigError(f"invalid --out directory: `{out_dir}`")
    try:
        safe_parent = resolve_owner_safe_path(
            out_abs.parent, create_parents=create, create_leaf=create, create_mode=0o700
        )
    except UnsafePathError as exc:
        raise UserConfigError(f"unsafe --out parent directory: {exc}") from exc

    target = safe_parent / out_abs.name
    if os.path.lexists(target) and target.is_symlink():
        raise UserConfigError(f"refusing symlinked --out directory: `{out_dir}`")
    hit_resolved = _is_inside_forbidden(target, forbidden_roots)
    if hit_resolved is not None:
        raise UserConfigError(f"--out `{out_dir}` resolves inside forbidden git path `{hit_resolved}`")

    d_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(str(target), d_flags)
    except FileNotFoundError:
        if not create:
            return None
        try:
            os.mkdir(target, 0o700)
        except FileExistsError:
            pass
        try:
            dir_fd = os.open(str(target), d_flags)
        except OSError as exc:
            raise UserConfigError(f"cannot open --out directory `{target}`: {exc}") from exc
    except OSError as exc:
        raise UserConfigError(f"refusing unsafe --out directory `{target}`: {exc}") from exc

    try:
        st = os.fstat(dir_fd)
        if st.st_uid != os.geteuid():
            raise UserConfigError(f"--out directory `{target}` is not owned by current user")
        if create and (stat.S_IMODE(st.st_mode) & 0o077):
            os.fchmod(dir_fd, 0o700)
        for fname in expected_files:
            try:
                os.stat(fname, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise UserConfigError(f"refusing to overwrite existing output file `{fname}` (pass a fresh --out dir)")
    except Exception:
        os.close(dir_fd)
        raise
    if not create:
        os.close(dir_fd)
        return None
    return dir_fd


def _write_exclusive_0600(dir_fd: int, filename: str, data: bytes) -> None:
    """Writes `filename` inside `dir_fd` using `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC` (0600)."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    except FileExistsError as exc:
        raise UserConfigError(f"refusing to overwrite existing output file `{filename}` (pass a fresh --out dir)") from exc
    except OSError as exc:
        raise UserConfigError(f"cannot write output file `{filename}`: {exc}") from exc
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            os.unlink(filename, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _parse_provider_names(with_spec: str | None, *, dry_run: bool) -> list[str]:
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


def _check_http_nonce_collisions(pack: EvidencePack) -> None:
    nonce_b = frame_nonce_for_pack(pack.digest).encode("ascii")
    for rel in sorted(pack.files):
        if nonce_b in pack.files[rel].data:
            raise FrameNonceCollisionError(f"pack file `{rel}` contains HTTP framing nonce")


def _print_dry_run_summary(pack: EvidencePack) -> None:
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
    specs: Sequence[ProviderSpec],
    base_env: Mapping[str, str] | None,
) -> tuple[bytes, ...]:
    """Collects configured `env_pass` and `api_key_env` values across all selected providers before execution."""
    values: list[bytes] = []
    for spec in specs:
        if spec.kind == "cli":
            _, secrets = build_cli_env(spec, base_env=base_env)
        else:
            env_pair = build_http_child_env(spec, base_env=base_env)
            secrets = env_pair[1] if env_pair is not None else ()
        values.extend(secrets)
    return tuple(dict.fromkeys(values))


def _evaluate_provider_result(
    res: ProviderRunResult,
    pack: EvidencePack,
    allowlist: frozenset[str],
    all_secret_env_values: Sequence[bytes],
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
                cleared_cand = clear(res.raw_report, f"{spec.name}.report.md", allowlist=allowlist)
                check_no_env_leak(cleared_cand.data, all_secret_env_values, where=f"{spec.name}.report.md")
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
                        findings_out = [f.to_summary_dict() for f in cres.findings]
                        has_must = any(f.severity == "MUST_CHANGE" for f in cres.findings)

    entry: dict[str, Any] = {
        "name": spec.name,
        "kind": spec.kind,
        "client": spec.client,
        "model": spec.model,
        "origin": spec.origin,
        "isolation": spec.isolation,
        "status": status,
        "report_sha256": report_sha256,
        "findings": findings_out,
        "contract_violations": violations_out,
    }
    return entry, cleared_rep, has_must


def run_review_cli(
    repo: Path,
    *,
    with_providers: str | None = None,
    target_ref: str | None = None,
    out_dir: Path | None = None,
    timeout_s: float = 120.0,
    dry_run: bool = False,
    providers_path: Path | None = None,
    allowlist_path: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    python_exe: str | None = None,
) -> int:
    """Executes `goodfence review` with strict exit-code precedence (2, 3, 1, 0)."""
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        print("ERROR: --timeout must be a finite number > 0", file=sys.stderr)
        return 2

    try:
        selected_names = _parse_provider_names(with_providers, dry_run=dry_run)
        allowlist = load_allowlist(allowlist_path)
        selected_specs: list[ProviderSpec] = []
        if selected_names:
            prov_map = load_providers_config(providers_path, allowlist=allowlist)
            for name in selected_names:
                if name not in prov_map:
                    raise UserConfigError(f"unknown provider `{name}` (not defined in providers.toml)")
                selected_specs.append(prov_map[name])
    except UserConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    root = repo.resolve()
    forbidden_roots, git_err = resolve_git_worktree_paths(root)
    if git_err is not None:
        print(f"ERROR: {git_err}", file=sys.stderr)
        return 2

    expected_out_files = ("review-receipt.json", *(f"{s.name}.report.md" for s in selected_specs))
    try:
        if out_dir is not None:
            _validate_out_dir(out_dir, forbidden_roots, expected_files=() if dry_run else expected_out_files, create=False)
        elif not dry_run:
            _validate_out_dir(state_dir_path(), forbidden_roots, create=False)
            _validate_out_dir(state_dir_path("reviews"), forbidden_roots, create=False)
    except (UserConfigError, UnsafePathError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        pack = build_evidence_pack(root, target_ref=target_ref, allowlist=allowlist)
    except PackGitError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except SecretRefusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3

    if out_dir is None and not dry_run:
        try:
            _validate_out_dir(
                state_dir_path("reviews", pack.digest[:16]),
                forbidden_roots,
                expected_files=expected_out_files,
                create=False,
            )
        except (UserConfigError, UnsafePathError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if pack.omitted:
        print(
            f"REFUSED: {len(pack.omitted)} required pack body/bodies omitted by budget (pack={pack.digest}); nothing sent",
            file=sys.stderr,
        )
        return 3

    if not pack.has_required:
        print(
            f"goodfence review: nothing to review (0 required entries, {len(pack.non_text)} non-text) pack={pack.digest}"
        )
        return 0

    if dry_run:
        _print_dry_run_summary(pack)
        return 0

    if any(s.kind == "openai-compat" for s in selected_specs):
        try:
            _check_http_nonce_collisions(pack)
        except FrameNonceCollisionError as exc:
            print(f"REFUSED: {exc}; nothing sent", file=sys.stderr)
            return 3

    prompt_text = build_review_prompt(pack.digest)
    p_sha256 = prompt_sha256(prompt_text)
    try:
        cleared_prompt = clear(prompt_text.encode("utf-8"), "prompt", allowlist=allowlist)
    except SecretRefusal as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3

    try:
        resolved_out = out_dir if out_dir is not None else ensure_state_dir("reviews", pack.digest[:16])
        dir_fd = _validate_out_dir(resolved_out, forbidden_roots, expected_files=expected_out_files, create=True)
        if dir_fd is None:
            raise RuntimeError(f"failed to open output directory descriptor for `{resolved_out}`")
    except (UserConfigError, UnsafePathError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    pre_env_secrets = _collect_configured_env_secrets(selected_specs, base_env)

    try:
        def _invoke(spec: ProviderSpec) -> ProviderRunResult:
            try:
                return run_provider(
                    spec, pack, cleared_prompt, timeout_s=timeout_s,
                    allowlist=allowlist, base_env=base_env, python_exe=python_exe,
                )
            except (SecretRefusal, FrameNonceCollisionError):
                return ProviderRunResult(spec, "report-refused", None, ())
            except Exception:
                return ProviderRunResult(spec, "error", None, ())

        with ThreadPoolExecutor(max_workers=len(selected_specs)) as pool:
            raw_results = list(pool.map(_invoke, selected_specs))

        all_env_secrets = tuple(
            dict.fromkeys((*pre_env_secrets, *(val for r in raw_results for val in r.secret_env_values)))
        )
        provider_receipts: list[dict[str, Any]] = []
        publishable: list[tuple[str, Cleared]] = []
        any_not_ok = False
        any_must_change = False

        for r in raw_results:
            entry, cleared_rep, has_must = _evaluate_provider_result(r, pack, allowlist, all_env_secrets)
            provider_receipts.append(entry)
            if entry["status"] != "ok":
                any_not_ok = True
            else:
                if has_must:
                    any_must_change = True
                if cleared_rep is not None:
                    publishable.append((f"{r.spec.name}.report.md", cleared_rep))

        exit_code = 3 if any_not_ok else (1 if any_must_change else 0)
        receipt = {
            "schema": RECEIPT_SCHEMA,
            "tool_version": __version__,
            "pack_sha256": pack.digest,
            "prompt_sha256": p_sha256,
            "base": pack.base,
            "head": pack.head,
            "budget": pack.manifest["budget"],
            "scanner": SCANNER_ID,
            "exit_code": exit_code,
            "providers": provider_receipts,
        }
        receipt_bytes = (json.dumps(receipt, indent=2) + "\n").encode("utf-8")
        try:
            check_no_env_leak(receipt_bytes, all_env_secrets, where="review-receipt.json")
        except SecretRefusal as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 3

        for fname, cleared_rep in publishable:
            _write_exclusive_0600(dir_fd, fname, cleared_rep.data)
        _write_exclusive_0600(dir_fd, "review-receipt.json", receipt_bytes)

        summary_parts = [f"{p['name']}={p['status']}({len(p['findings'])})" for p in provider_receipts]
        print(f"goodfence review: exit={exit_code} pack={pack.digest[:16]} out={resolved_out} [{', '.join(summary_parts)}]")
        return exit_code
    except UserConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    finally:
        os.close(dir_fd)
