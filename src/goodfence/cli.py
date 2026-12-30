"""Lightweight public entrypoint and lazy compatibility exports."""

import sys

from goodfence import __version__ as __version__

_EXPORTS = frozenset("""
    DEFAULT_STOP_TIMEOUT_S build_parser cmd_init cmd_migrate cmd_check cmd_accept
    cmd_policy_accept cmd_policy_status cmd_report cmd_waive cmd_variant_add
    _prepare_baseline_cmd _resolve_active_langs _check_local_pin_before_single_file_edit
    _scan_worktree _scan_and_analyze _layer_edges _validate_layer_policy _policy_snapshot
    _verify_policy_snapshot _require_complete_layers _keep_newlines _require_interactive_tty
    _emit_check_result _emit_error _emit_report _layer_report _publish_output safe_display_text
    run_review_cli fixture_allowlist cache_state_base safe_rmw_repo_file evaluate_policy_check
    update_local_policy_pin_file _local_cache _layer_rename_pairs _partial_measurement
    _RmwAbort _update_single_local_pin
""".split())


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(name)
    from goodfence import cli_full

    return getattr(cli_full, name)


def _dispatch_hook(args):
    if args.hook_cmd == "test":
        from goodfence.agent.setup import run_hook_test
        return run_hook_test(args)
    if args.hook_cmd == "stop-config":
        from goodfence.agent.hostcfg import stop_config
        from goodfence.terminal import safe_display_text
        try:
            print(stop_config(args.host, args.shell))
            return 0
        except (OSError, ValueError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if args.hook_cmd == "stop":
        from goodfence.agent.hook import run_hook_stop, stop_transport
        if args.host:
            return stop_transport(args.host, repo=args.repo, timeout_s=args.timeout)
        return run_hook_stop(repo=args.repo, timeout_s=args.timeout)
    return 2


def _windows_guard(args) -> int:
    """The Python package needs POSIX (fcntl): answer `--version`, send everything else to the native build."""
    if args in (["--version"], ["-V"]):
        print(f"goodfence {__version__}")
        return 0
    print("goodfence: the Python package does not run on Windows; "
          "install the native build with `winget install st-n.goodfence` or use WSL.", file=sys.stderr)
    return 2


def main(argv=None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    if sys.platform == "win32":
        return _windows_guard(args)
    if args[:2] == ["hook", "pre-push"] and (
        args[2:] not in (["-h"], ["--help"])
        or (args[2:] == ["-h"] and not sys.stdin.isatty())
        or (argv is None and not sys.stdin.isatty())
    ):
        from goodfence.agent.hook import _hook_signal_handlers
        from goodfence.agent.prepush import run_hook_pre_push

        with _hook_signal_handlers():
            return run_hook_pre_push(args[2:])

    try:
        return _run(args)
    except Exception as exc:
        from goodfence.config import NewerPolicyError

        if isinstance(exc, NewerPolicyError):
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"ERROR: internal error ({type(exc).__name__})", file=sys.stderr)
        _save_crash(exc, args)
        return 2


def _save_crash(exc, args):
    """Best-effort local `goodfence-bug/1` file; vetoed by CI, `GOODFENCE_NO_LOCAL_METRICS` and the repo marker."""
    try:
        from goodfence.bug_report import capture_crash

        capture_crash(exc, args)
    except Exception:
        pass


def _run(args):
    if args[:1] == ["lease-check"]:
        from goodfence.lease_git import run_lease_check

        return run_lease_check(args[1:])

    if args[:1] == ["bug-report"]:
        from goodfence.bug_report import run_bug_report_cli

        return run_bug_report_cli(args[1:])
    if args[:1] == ["upgrade"]:
        from goodfence.upgrade import run_upgrade_cli

        return run_upgrade_cli(args[1:])

    from goodfence.cli_full import run_full_cli

    return run_full_cli(args, hook_dispatch=_dispatch_hook)


if __name__ == "__main__":
    raise SystemExit(main())
