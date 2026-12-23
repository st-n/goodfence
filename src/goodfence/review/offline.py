"""Offline Evidence Pack v2 CLI orchestration, secret screening, and guarded execution."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager, suppress
import math
import os
from pathlib import Path
import signal
import sys
import threading

from goodfence.git_io import resolve_git_worktree_paths
from goodfence.review.contract import build_review_prompt, review_chapters, review_order_block
from goodfence.review.pack import (
    EvidencePack,
    PackGitError,
    PackScopeRefusal,
    build_evidence_pack,
    compute_pack_digest,
    pack_inventory,
)
from goodfence.review.secrets import SecretRefusal, UserConfigError, clear, load_allowlist, scan_run
from goodfence.review.storage import _DIR_FLAGS, validate_out_dir as _storage_validate_out_dir
from goodfence.terminal import safe_display_text

_PACK_EXPECTED_ENTRIES = ("MANIFEST.json", "patch", "b")
_PACK_FILE_FLAGS = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC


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


def validate_out_dir(
    out_dir: Path,
    forbidden_roots: Sequence[Path],
    *,
    expected_files: Sequence[str] = (),
    create: bool = False,
) -> int | None:
    """Validate confinement and reserve an output directory descriptor for publication."""
    return _storage_validate_out_dir(
        out_dir, forbidden_roots, expected_files=expected_files, create=create, error_cls=UserConfigError,
    )


def print_dry_run_summary(
    pack: EvidencePack,
    *,
    header: str = "goodfence review --dry-run: OK",
    out_dir: Path | None = None,
) -> None:
    req_n = sum(1 for e in pack.manifest["entries"] if e["required"])
    ctx_n = sum(1 for e in pack.manifest["entries"] if e["status"] == "context")
    bud = pack.manifest["budget"]
    out_line = f"\n  out:         {safe_display_text(str(out_dir))}" if out_dir is not None else ""
    print(
        f"{header}\n"
        f"  pack_sha256: {pack.digest}\n"
        f"  base:        {pack.base}\n"
        f"  head:        {pack.head}\n"
        f"  entries:     required={req_n}, context={ctx_n}, non_text={len(pack.non_text)}, omitted={len(pack.omitted)}\n"
        f"  patch:       {'included' if pack.manifest['patch'] else 'absent'}\n"
        f"  budget:      {bud['used_bytes']}/{bud['max_bytes']} bytes, {bud['used_files']}/{bud['max_files']} files"
        f"{out_line}"
    )


def run_guarded(
    body: Callable[[RunSignals], int],
    *,
    refusal_types: tuple[type[BaseException], ...] = (),
) -> int:
    """Runs `body` under the secret scan and signal latch; refusals exit 3, I/O and usage errors exit 2."""
    refusals = (SecretRefusal, PackScopeRefusal, *refusal_types)
    with scan_run(), _review_signals() as signals:
        try:
            return body(signals)
        except _Interrupted as exc:
            return exc.exit_code
        except refusals as exc:
            print(f"REFUSED: {safe_display_text(str(exc))}", file=sys.stderr)
            return 128 + signals.signum if signals.cancelled() else 3
        except (OSError, PackGitError, ValueError, RuntimeError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 128 + signals.signum if signals.cancelled() else 2


def _write_pack_to_dir_fd(dir_fd: int, pack: EvidencePack, signals: RunSignals) -> None:
    """Write cleared pack members into `dir_fd` using `O_NOFOLLOW | O_EXCL`, cleaning up on error."""
    created_root: list[str] = []
    created_blobs: list[str] = []
    b_fd: int | None = None
    has_blobs = any(rel.startswith("b/") for rel in pack.files)
    try:
        if has_blobs:
            signals.check()
            os.mkdir("b", 0o700, dir_fd=dir_fd)
            b_fd = os.open("b", _DIR_FLAGS, dir_fd=dir_fd)
        for rel in sorted(pack.files):
            signals.check()
            parts = rel.split("/")
            if len(parts) == 1:
                parent_fd, fname, tracker = dir_fd, parts[0], created_root
            elif len(parts) == 2 and parts[0] == "b" and b_fd is not None:
                parent_fd, fname, tracker = b_fd, parts[1], created_blobs
            else:
                raise ValueError(f"unexpected pack member path: {rel!r}")
            fd = os.open(fname, _PACK_FILE_FLAGS, 0o400, dir_fd=parent_fd)
            tracker.append(fname)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pack.files[rel].data)
                fh.flush()
                os.fsync(fh.fileno())
        if b_fd is not None:
            os.fsync(b_fd)
        os.fsync(dir_fd)
        signals.check()
    except BaseException:
        if b_fd is not None:
            for fname in reversed(created_blobs):
                with suppress(OSError):
                    os.unlink(fname, dir_fd=b_fd)
        for fname in reversed(created_root):
            with suppress(OSError):
                os.unlink(fname, dir_fd=dir_fd)
        if b_fd is not None:
            with suppress(OSError):
                os.rmdir("b", dir_fd=dir_fd)
        raise
    finally:
        if b_fd is not None:
            os.close(b_fd)


def run_offline_pack(
    repo: Path,
    *,
    target_ref: str | None = None,
    out_dir: Path | None = None,
    dry_run: bool = False,
    include_context: bool = False,
    allowlist_path: Path | None = None,
    header: str | None = None,
    timeout_s: float | None = None,
) -> int:
    """Seal an offline Evidence Pack v2, screen secrets, validate `--out`, and optionally materialize."""

    def _run(signals: RunSignals) -> int:
        if timeout_s is not None and (not math.isfinite(timeout_s) or timeout_s <= 0):
            raise UserConfigError("--timeout must be a finite number > 0")
        allowlist = load_allowlist(allowlist_path)
        roots, error = resolve_git_worktree_paths(repo.resolve())
        if error is not None:
            raise UserConfigError(error)
        if out_dir is not None:
            validate_out_dir(out_dir, roots, expected_files=() if dry_run else _PACK_EXPECTED_ENTRIES)

        pack = build_evidence_pack(
            repo.resolve(), target_ref=target_ref, allowlist=allowlist, include_context=include_context,
        )
        signals.check()
        for path, status, side, size in pack_inventory(pack):
            print(f"  {path} {status} {side} {size} bytes")
        if pack.omitted:
            reasons = ", ".join(sorted({item["reason"] for item in pack.omitted}))
            print(
                f"REFUSED: {len(pack.omitted)} required pack body/bodies omitted ({reasons}) "
                f"(pack={pack.digest}); nothing sent",
                file=sys.stderr,
            )
            return 3
        if not pack.has_required:
            print(f"goodfence review: nothing to review (0 required entries, {len(pack.non_text)} non-text) pack={pack.digest}")
            return 0

        if compute_pack_digest(pack.files) != pack.digest:
            raise SecretRefusal("pack digest changed before publication")
        prompt_text = review_order_block(review_chapters(pack.manifest)) + build_review_prompt(pack.digest)
        clear(prompt_text.encode("utf-8"), "prompt", allowlist=allowlist)

        written_out: Path | None = None
        if out_dir is not None and not dry_run:
            dir_fd = validate_out_dir(out_dir, roots, expected_files=_PACK_EXPECTED_ENTRIES, create=True)
            assert dir_fd is not None
            try:
                _write_pack_to_dir_fd(dir_fd, pack, signals)
            finally:
                os.close(dir_fd)
            written_out = out_dir

        summary_header = header or ("goodfence review pack --dry-run: OK" if dry_run else "goodfence review pack: OK")
        print_dry_run_summary(pack, header=summary_header, out_dir=written_out)
        return 0

    return run_guarded(_run)


def run_review_dry_run(
    repo: Path,
    *,
    target_ref: str | None = None,
    out_dir: Path | None = None,
    timeout_s: float = 120.0,
    dry_run: bool = True,
    include_context: bool = False,
    allowlist_path: Path | None = None,
    with_providers: str | None = None,
    providers_path: Path | None = None,
    policy_path: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    python_exe: str | None = None,
) -> int:
    """Compatibility alias for `goodfence review --dry-run` (routes to offline pack without networked imports)."""
    _ = (dry_run, with_providers, providers_path, policy_path, base_env, python_exe)
    return run_offline_pack(
        repo,
        target_ref=target_ref,
        out_dir=out_dir,
        dry_run=True,
        include_context=include_context,
        allowlist_path=allowlist_path,
        header="goodfence review --dry-run: OK",
        timeout_s=timeout_s,
    )


def build_pack_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="goodfence review pack",
        description="Build and screen a sealed offline Evidence Pack v2 (`goodfence-pack/2`)",
    )
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository path (default: .)")
    parser.add_argument("--target", "--base", dest="target", default=None, help="Protected git target ref")
    parser.add_argument("--out", type=Path, default=None, help="Output directory strictly outside git repo/admin dirs")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Seal pack, scan secrets, verify budget, print digest, write nothing",
    )
    parser.add_argument("--include-context", action="store_true", help="Include unchanged context in the evidence pack")
    return parser


def run_review_pack_cli(argv: Sequence[str]) -> int:
    args = build_pack_parser().parse_args(list(argv))
    return run_offline_pack(
        args.root.resolve(),
        target_ref=args.target,
        out_dir=args.out,
        dry_run=args.dry_run,
        include_context=args.include_context,
    )
