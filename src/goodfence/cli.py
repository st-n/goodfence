"""Unified CLI for `goodfence` (`init`, `check`, `accept`, `waive`, `variant`, `policy`, `report`, `review`, `migrate`, `attach`, `doctor`, `hook`, `skills`)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import datetime
import sys
import tomllib
from pathlib import Path

from goodfence import __version__
from goodfence.agent.attach import run_attach_cli
from goodfence.agent.doctor import run_doctor_cli
from goodfence.agent.hook import DEFAULT_STOP_TIMEOUT_S, run_hook_pre_push, run_hook_stop
from goodfence.agent.safeio import UnsafePathError, safe_rmw_repo_file, safe_write_repo_file
from goodfence.agent.skills import run_skills_install_cli
from goodfence.baseline import (
    BASELINE_REL,
    DETECTOR_VERSION,
    VARIANTS_REL,
    WAIVERS_REL,
    cycle_summaries_to_dict,
    format_baseline_toml,
    format_empty_variants_toml,
    format_empty_waivers_toml,
    format_variants_toml,
    migrate_baseline_text,
    parse_baseline_toml,
    parse_variants_toml,
    tighten_baseline,
    toml_str,
    variants_detector,
    write_init_files,
)
from goodfence.clones import detect_clones, evaluate_clones, evaluate_detector_migration, migration_rows
from goodfence.config import CONFIG_REL, GATE_ALIASES, GoodfenceConfig, load_config
from goodfence.cycles import compute_all_cycles
from goodfence.git_io import (
    discover_git_toplevel,
    git_revision_snapshot,
    is_git_repo,
    resolve_commit,
    resolve_merge_base,
    resolve_target_ref,
    run_git_bytes,
    track_worktree_reads,
    verify_worktree_reads,
)
from goodfence.langs import resolve_langs, scan_repository
from goodfence.layer_config import (
    LAYER_ALL_RULE_IDS, format_layer_edges, parse_layer_edges, parse_layer_waivers,
    validate_layer_bundle,
)
from goodfence.layers import evaluate_layers
from goodfence.model import LayerKey, LayerMeasurement, ScanSnapshot
from goodfence.policy import (
    check_worktree_policy_aliases,
    evaluate_policy_check,
    load_policy_from_worktree,
    pin_file_path,
    update_local_policy_pin_file,
    verify_local_policy_pin,
    write_local_policy_pin,
)
from goodfence.policy_diff import PolicyBundle, _anchored_non_ci_target, _origin_target, diff_policies
from goodfence.ratchet import NON_WAIVABLE_RULES
from goodfence.review.runner import run_review_cli
from goodfence.review.secrets import fixture_allowlist
from goodfence.sarif import (
    _emit_check_result as _emit_check_result,
    _emit_error as _emit_error,
    _emit_report,
    _layer_report,
    _publish_output as _publish_output,
    safe_display_text,
)


def _resolve_active_langs(cli_langs: str | None, cfg: GoodfenceConfig) -> list[str]:
    if cli_langs and cli_langs != "auto":
        return resolve_langs(cli_langs)
    return resolve_langs(cfg.languages if isinstance(cfg.languages, str) else list(cfg.languages))


def _check_local_pin_before_single_file_edit(repo: Path, mode: str) -> bool:
    """In local mode, refuses mutating one policy file when any pinned file has drifted."""
    if mode != "local" or not is_git_repo(repo):
        return True
    drift = verify_local_policy_pin(repo)
    if not drift:
        return True
    print(
        f"ERROR: goodfence-policy-drift: {drift[0].file} ({drift[0].expected} -> {drift[0].actual}); "
        "run `goodfence policy accept` on an interactive TTY first",
        file=sys.stderr,
    )
    return False


def _update_single_local_pin(repo: Path, mode: str, *rel_paths: str) -> bool:
    if mode == "local" and is_git_repo(repo) and update_local_policy_pin_file(repo, *rel_paths) is None:
        print("ERROR: failed to update local policy pin", file=sys.stderr)
        return False
    return True


class _RmwAbort(Exception):
    """Sentinel raised inside `safe_rmw_repo_file` transform to abort without writing."""

    def __init__(self, message: str, exit_code: int) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


def _scan_worktree(repo: Path, langs: list[str], cfg: GoodfenceConfig) -> ScanSnapshot:
    snap = scan_repository(repo, langs, config=cfg)
    if cfg.layer_rules and snap.layers is None:
        raise ValueError("layer measurement is missing")
    return snap


def _scan_and_analyze(repo: Path, langs: list[str], cfg: GoodfenceConfig, detector: str):
    snap = _scan_worktree(repo, langs, cfg)
    return snap, detect_clones(snap.functions, detector=detector), compute_all_cycles(snap.graphs)


def _layer_edges(bundle: PolicyBundle) -> frozenset[LayerKey]:
    return parse_layer_edges((bundle.baseline_doc or {}).get("layer_edge", []))


def _validate_layer_policy(bundle: PolicyBundle, edges: frozenset[LayerKey] | None = None) -> None:
    problems = validate_layer_bundle(bundle.config.layer_rules, _layer_edges(bundle) if edges is None else edges,
                                     bundle.waivers_raw)
    if problems:
        raise ValueError(problems[0])


def _policy_snapshot(repo: Path, pins: dict | None = None, *, init: bool = False) -> PolicyBundle:
    aliases = check_worktree_policy_aliases(repo)
    if aliases:
        raise ValueError(f"{aliases[0].file}: {aliases[0].actual}")
    bundle = load_policy_from_worktree(repo, pin_snapshot=pins)
    errors = list(bundle.errors)
    if init and not bundle.config.layer_rules and bundle.variants_text is not None:
        # Legacy init can reuse a detector-tagged empty variants file while retaining the baseline's unit.
        if parse_variants_toml(bundle.variants_text) == ([], None):
            errors = [error for error in errors if error.file != VARIANTS_REL]
    if errors:
        raise ValueError(f"{errors[0].file}: {errors[0].actual}")
    _validate_layer_policy(bundle)
    return bundle


def _verify_policy_snapshot(repo: Path, pins: dict, *, check_pin: bool = False) -> None:
    current: dict = {}
    bundle = _policy_snapshot(repo, current)
    if current != pins:
        raise ValueError("policy changed during measurement; retry the command")
    if check_pin and bundle.config.mode == "local" and is_git_repo(repo):
        if drift := verify_local_policy_pin(repo, current=current):
            raise ValueError(f"{drift[0].file}: goodfence-policy-drift; run goodfence policy accept")


def _require_complete_layers(measurement: LayerMeasurement | None, *, exit_code: int = 1) -> int:
    if measurement is None or measurement.status == "complete":
        return 0
    if measurement.input_errors:
        for finding in evaluate_layers(measurement, frozenset(), include_policy_state=False):
            print(f"ERROR: {finding.rule}: {safe_display_text(finding.file)}:{finding.line}: "
                  f"{safe_display_text(finding.detail)}", file=sys.stderr)
    if measurement.omitted_rules:
        return _emit_error("layer language coverage required for: " + ", ".join(measurement.omitted_rules), exit_code=2)
    return exit_code


def _keep_newlines(updated: str, existing: str) -> str:
    if "\r\n" in existing and "\n" not in existing.replace("\r\n", ""):
        return updated.replace("\r\n", "\n").replace("\n", "\r\n")
    return updated


def _layer_rename_pairs(repo: Path, cfg: GoodfenceConfig, target: str | None) -> dict[str, str]:
    if not is_git_repo(repo):
        if target:
            raise ValueError(f"`--target {target}` specified on a non-git directory")
        return {}
    anchored = _anchored_non_ci_target(repo) if not target else None
    head, _ = resolve_commit(repo, "HEAD")
    if head is None and not target and not anchored and cfg.mode == "local":
        rc, ref, _ = run_git_bytes(repo, ["symbolic-ref", "-q", "HEAD"])
        if rc == 0 and run_git_bytes(repo, ["show-ref", "--verify", "--quiet", ref.decode().strip()])[0] == 1:
            return {}
    ref, err = resolve_target_ref(repo, cli_target=target, config_target=anchored or cfg.target)
    commit, err = resolve_commit(repo, ref) if ref else (None, err)
    if commit is None:
        raise ValueError(err or "cannot resolve layer rename target")
    if not target and (anchored or cfg.mode == "team") and commit == head:
        remote = _origin_target(repo)
        protected = resolve_commit(repo, remote)[0] if remote else None
        if (protected and protected != commit) or (not protected and ref in {"HEAD", "@", "HEAD~0", "HEAD^0"}):
            raise ValueError(f"self-referential team target `{ref}`: configure a protected branch")
    base, err = resolve_merge_base(repo, commit)
    if base is None:
        raise ValueError(err or "cannot resolve layer rename merge base")
    from goodfence.policy_rename import collect_layer_rename_pairs

    pairs, err = collect_layer_rename_pairs(repo, base, include_staged=True)
    if err:
        raise ValueError(err)
    return pairs


def _partial_measurement(verb: str, snap: ScanSnapshot) -> bool:
    """`accept` and `migrate --detector` write measured numbers: a scan this interpreter could not fully parse is no measurement."""
    skipped = sorted(rel for paths in snap.parse_skipped.values() for rel in paths)
    if skipped:
        print(
            f"ERROR: `goodfence {verb}` refuses a partial measurement: {len(skipped)} file(s) did not parse under "
            f"Python {sys.version_info.major}.{sys.version_info.minor} (first: {safe_display_text(skipped[0])}). "
            "Use the interpreter CI uses, fix the file(s), or exclude them in config.toml.",
            file=sys.stderr,
        )
    return bool(skipped)


def _prepare_baseline_cmd(
    repo: Path, *, missing: tuple[str, int] | None = None, check_pin: bool = False,
) -> tuple[GoodfenceConfig | None, int]:
    cfg, cfg_err = load_config(repo)
    if cfg_err or cfg is None:
        print(f"ERROR: {safe_display_text(str(cfg_err))}", file=sys.stderr)
        return None, 2
    if check_pin and missing is not None and not _check_local_pin_before_single_file_edit(repo, cfg.mode):
        return None, 1
    bl_path = repo / BASELINE_REL
    if missing is not None:
        if bl_path.is_symlink():
            print(f"ERROR: refusing symlinked {BASELINE_REL}", file=sys.stderr)
            return None, 2
        if not bl_path.is_file():
            print(f"ERROR: {BASELINE_REL} not found ({missing[0]})", file=sys.stderr)
            return None, missing[1]
    return cfg, 0


def cmd_init(repo: Path, cli_langs: str | None, *, force: bool = False, pin_policy: bool = True) -> int:
    cfg, err_rc = _prepare_baseline_cmd(repo)
    if cfg is None:
        return err_rc
    baseline_path = repo / BASELINE_REL
    overwrite = baseline_path.is_file()
    if overwrite:
        if not force:
            print(
                f"ERROR: {BASELINE_REL} already exists; refusing to overwrite baseline. "
                "Use `goodfence accept` to tighten monotonically, or `goodfence init --force` on an interactive TTY.",
                file=sys.stderr,
            )
            return 2
        if not _require_interactive_tty("init --force"):
            return 2
    try:
        with track_worktree_reads() as reads:
            pins: dict = {}
            kept = _policy_snapshot(repo, pins, init=True)
            cfg, detector = kept.config, kept.detector
            if kept.has_baseline != overwrite:
                raise ValueError(f"{BASELINE_REL} changed before initialization")
            snap, families, cycles = _scan_and_analyze(repo, _resolve_active_langs(cli_langs, cfg), cfg, detector)
            if rc := _require_complete_layers(snap.layers):
                return rc
            if snap.layers is None:
                verify_worktree_reads(reads)
                write_init_files(repo, families, cycles, snap.suppression_counts, warn_lines=cfg.warn_lines,
                                 hard_fail_lines=cfg.fail_lines, force=overwrite, detector=detector)
            else:
                if not overwrite and kept.waivers_raw:
                    raise ValueError("fresh layer bootstrap requires an empty waiver list")
                _validate_layer_policy(kept, snap.layers.edges)

                def _seed(existing: str) -> str:
                    if existing != (kept.baseline_text or ""):
                        raise ValueError(f"{BASELINE_REL} changed during initialization")
                    _verify_policy_snapshot(repo, pins)
                    verify_worktree_reads(reads)
                    return _keep_newlines(format_baseline_toml(
                        families, cycle_summaries_to_dict(cycles), snap.suppression_counts,
                        warn_lines=cfg.warn_lines, hard_fail_lines=cfg.fail_lines, detector=detector,
                        layer_edges=snap.layers.edges,
                    ), existing)

                safe_rmw_repo_file(repo, BASELINE_REL, _seed)
                for rel, content, kept_text in (
                    (VARIANTS_REL, format_empty_variants_toml(detector), kept.variants_text),
                    (WAIVERS_REL, format_empty_waivers_toml(), kept.waivers_text),
                ):
                    if kept_text is None:
                        try:
                            safe_write_repo_file(repo, rel, content, exclusive=True)
                        except FileExistsError:
                            pass
    except (UnsafePathError, OSError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2
    if pin_policy and cfg.mode == "local" and is_git_repo(repo):
        if write_local_policy_pin(repo) is None:
            print("ERROR: failed to write local policy pin", file=sys.stderr)
            return 2
    total_toks = sum(f.tokens for f in families)
    cyc_mods = sum(c.in_cycle for c in cycles.values())
    total_supps = sum(snap.suppression_counts.values())
    total_files = sum(len(v) for v in snap.files_by_lang.values())
    print(
        f"goodfence init: wrote {BASELINE_REL}, {VARIANTS_REL}, {WAIVERS_REL}\n"
        f"  files:        {total_files} across {len(snap.files_by_lang)} languages\n"
        f"  clones:       {len(families)} families ({total_toks} redundant tokens)\n"
        f"  cycles:       {cyc_mods} modules in cycles across {len(cycles)} packages\n"
        f"  suppressions: {total_supps} across {len(snap.suppression_counts)} packages"
    )
    if detector != DETECTOR_VERSION:
        print(f"  detector:     kept `{detector}`; re-measure with `goodfence migrate --detector {DETECTOR_VERSION}`")
    return 0


def cmd_migrate(repo: Path, cli_langs: str | None = None, *, detector: str | None = None) -> int:
    """Canonicalizes the baseline in its own unit; `--detector` re-measures baseline and variants in a new one."""
    cfg, err_rc = _prepare_baseline_cmd(repo, missing=("nothing to migrate", 2))
    if cfg is None:
        return err_rc
    if not _check_local_pin_before_single_file_edit(repo, cfg.mode):
        return 1
    with track_worktree_reads() as reads:
        pins: dict = {}
        old = _policy_snapshot(repo, pins) if cfg.layer_rules else load_policy_from_worktree(repo)
        _validate_layer_policy(old)
        if (cfg.layer_rules or old.config.layer_rules) and old.config != cfg:
            return _emit_error("layer config changed before migration", exit_code=2)
        old_tag, remeasured, new_vars = old.detector, None, old.variants
        if detector not in (None, old_tag):
            # In local mode nothing but the pin reviews a policy edit, so changing the unit is an owner act like `init --force`.
            if cfg.mode == "local" and not _require_interactive_tty("migrate --detector"):
                return 2
            if old.errors:
                print(f"ERROR: {safe_display_text(old.errors[0].file)}: {safe_display_text(old.errors[0].actual)}", file=sys.stderr)
                return 2
            snap, new_fams, _ = _scan_and_analyze(repo, _resolve_active_langs(cli_langs, cfg), cfg, detector)
            if rc := _require_complete_layers(snap.layers, exit_code=2):
                return rc
            if _partial_measurement("migrate --detector", snap):
                return 2
            verify_worktree_reads(reads)
            new_bl, new_vars = migration_rows(new_fams, old.baseline_families, old.variants)
            problems = evaluate_detector_migration(  # the check CI runs on the resulting PR
                detect_clones(snap.functions, detector=old_tag), new_fams, old.baseline_families, old.variants,
                new_bl, new_vars, old_tag=old_tag, new_tag=detector,
            )
            for f in problems:
                print(f"ERROR: {f.rule}: {safe_display_text(f.file)}: {safe_display_text(f.symbol)}: expected {f.expected}, actual {f.actual} ({f.detail})", file=sys.stderr)
            if problems:
                return 1
            remeasured = (detector, new_bl)

        def _transform(existing: str) -> str:
            if not existing:
                raise _RmwAbort(f"{BASELINE_REL} not found (nothing to migrate)", 2)
            if (remeasured or cfg.layer_rules) and existing != old.baseline_text:
                raise _RmwAbort(f"{BASELINE_REL} changed during migration", 2)
            if existing != old.baseline_text and _policy_snapshot(repo).config.layer_rules:
                raise _RmwAbort("layer policy changed during migration", 2)
            new_txt, changed, err = migrate_baseline_text(
                existing, warn_lines=cfg.warn_lines, hard_fail_lines=cfg.fail_lines, remeasured=remeasured,
            )
            if err or new_txt is None:
                raise _RmwAbort(err or f"invalid {BASELINE_REL}", 2)
            if cfg.layer_rules:
                _verify_policy_snapshot(repo, pins, check_pin=True)
                verify_worktree_reads(reads)
                if remeasured and old.variants_text is not None:
                    safe_rmw_repo_file(repo, VARIANTS_REL, _variants, default_mode=0o644)
                return _keep_newlines(new_txt, existing)
            return existing if (not changed and new_txt == existing) else new_txt

        def _variants(existing: str) -> str:
            if existing != old.variants_text:
                raise _RmwAbort(f"{VARIANTS_REL} changed during migration (nothing migrated)", 2)
            updated = format_variants_toml(new_vars, str(detector))
            if cfg.layer_rules:
                _verify_policy_snapshot(repo, pins, check_pin=True)
                verify_worktree_reads(reads)
                return _keep_newlines(updated, existing)
            return updated

        try:
            if not cfg.layer_rules and remeasured and old.variants_text is not None:
                safe_rmw_repo_file(repo, VARIANTS_REL, _variants, default_mode=0o644)
            _, wrote = safe_rmw_repo_file(repo, BASELINE_REL, _transform, default_mode=0o644)
        except _RmwAbort as abort:
            print(f"ERROR: {safe_display_text(str(abort.message))}", file=sys.stderr)
            return abort.exit_code
        except (OSError, ValueError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if not wrote:
        print(f"goodfence migrate: {BASELINE_REL} is already at `{old_tag}`")
    elif not _update_single_local_pin(repo, cfg.mode, BASELINE_REL, *((VARIANTS_REL,) if remeasured else ())):
        return 2
    elif not remeasured:
        print(f"goodfence migrate: canonicalized {BASELINE_REL} (`{old_tag}`)")
    else:
        print(f"goodfence migrate: re-measured {BASELINE_REL} and {VARIANTS_REL} in `{detector}`")
        for reason in diff_policies(old, load_policy_from_worktree(repo)).loosened:
            print(f"  - {safe_display_text(reason)}")
        if any(not str(v.get("signed", "")).strip() for v in new_vars):
            print(f"  re-sign the unsigned rows in {VARIANTS_REL}: their members or tokens changed")
    if old_tag != DETECTOR_VERSION and not remeasured:
        print(f"  re-measure in the current unit with `goodfence migrate --detector {DETECTOR_VERSION}`")
    return 0


@git_revision_snapshot()
def cmd_check(
    repo: Path,
    cli_langs: str | None,
    *,
    target_ref: str | None = None,
    ci_mode: bool = False,
    as_of: datetime.date | None = None,
    as_json: bool = False,
    fmt: str | None = None,
    output_path: Path | None = None,
) -> int:
    eff_fmt = fmt or ("json" if as_json else "text")
    if not repo.exists() or not repo.is_dir():
        return _emit_error(
            "repository root does not exist or is not a directory",
            exit_code=2,
            fmt=eff_fmt,
            output_path=output_path,
        )
    _, discovery_error = discover_git_toplevel(repo)
    if discovery_error is not None:
        return _emit_error(discovery_error, exit_code=2, fmt=eff_fmt, output_path=output_path)
    if cli_langs and cli_langs != "auto":
        cli_langs = ",".join(
            gate for item in cli_langs.split(",") for gate in GATE_ALIASES.get(item.strip().lower(), (item,))
        )
    try:
        outcome = evaluate_policy_check(repo, cli_langs, target_ref=target_ref, ci_mode=ci_mode, as_of=as_of)
    except ValueError as exc:
        return _emit_error(str(exc), exit_code=2, fmt=eff_fmt, output_path=output_path)
    if outcome.fatal_error is not None:
        return _emit_error(outcome.fatal_error, exit_code=2, fmt=eff_fmt, output_path=output_path)
    return _emit_check_result(
        outcome.findings,
        outcome.waived_notes,
        outcome.advisory_banner,
        notices=outcome.notices,
        mode=outcome.mode,
        policy_digest=outcome.policy_digest,
        meta=outcome.meta,
        fmt=eff_fmt,
        output_path=output_path,
    )


def cmd_accept(repo: Path, cli_langs: str | None, *, target_ref: str | None = None) -> int:
    cfg, err_rc = _prepare_baseline_cmd(repo, missing=("run `goodfence init` first", 1), check_pin=True)
    if cfg is None:
        return err_rc
    with track_worktree_reads() as reads:
        pins: dict = {}
        old = _policy_snapshot(repo, pins) if cfg.layer_rules else load_policy_from_worktree(repo)
        _validate_layer_policy(old)
        if (cfg.layer_rules or old.config.layer_rules) and old.config != cfg:
            return _emit_error("layer config changed before accept", exit_code=2)
        langs = _resolve_active_langs(cli_langs, cfg)
        detector = old.detector
        snap, cur_fams, cur_cycles = _scan_and_analyze(repo, langs, cfg, detector)
        if rc := _require_complete_layers(snap.layers):
            return rc
        if _partial_measurement("accept", snap):
            return 1
        if snap.layers is None:
            verify_worktree_reads(reads)
        summary_holder: list[tuple[int, int, int, int]] = []

        def _transform(existing: str) -> str:
            if not existing:
                raise _RmwAbort(f"{BASELINE_REL} not found (run `goodfence init` first)", 1)
            old_doc, old_fams, err = parse_baseline_toml(existing)
            if err or old_doc is None or old_fams is None:
                raise _RmwAbort(err or f"invalid {BASELINE_REL}", 1)
            fams = cur_fams if old_doc["detector"] == detector else detect_clones(snap.functions, detector=old_doc["detector"])
            _, shrinks = evaluate_clones(fams, old_fams, [])
            new_fams, new_cyc, new_supps = tighten_baseline(
                old_doc, old_fams, fams, shrinks, cur_cycles, snap.suppression_counts, scanned_langs=langs
            )
            summary_holder[:] = [(len(new_fams), sum(f.tokens for f in new_fams), len(new_cyc), sum(new_supps.values()))]
            limits = old_doc.get("limits") or {}
            options = dict(warn_lines=int(limits.get("warn_lines", cfg.warn_lines)),
                           hard_fail_lines=int(limits.get("hard_fail_lines", cfg.fail_lines)))
            edges: frozenset[LayerKey] = frozenset()
            if snap.layers is not None:
                if existing != old.baseline_text:
                    raise ValueError(f"{BASELINE_REL} changed during measurement")
                pairs = _layer_rename_pairs(repo, cfg, target_ref)
                edges = _layer_edges(old)
                if pairs:
                    from goodfence.policy_rename import transport_layer_policy

                    transported, _ = transport_layer_policy(old, pairs)
                    edges = transported.layer_edges
                edges &= snap.layers.edges
                _validate_layer_policy(old, edges)
            updated = format_baseline_toml(
                new_fams,
                new_cyc,
                new_supps,
                detector=old_doc["detector"],
                layer_edges=edges,
                **options,
            )
            if snap.layers is None:
                if old_doc.get("layer_edge"):
                    raise ValueError("layer baseline changed during measurement")
                return updated
            comparable, _, _ = migrate_baseline_text(existing, **options)
            _verify_policy_snapshot(repo, pins, check_pin=True)
            verify_worktree_reads(reads)
            if comparable is not None and comparable.replace("\r\n", "\n") == updated:
                return existing
            return _keep_newlines(updated, existing)

        try:
            _, wrote = safe_rmw_repo_file(repo, BASELINE_REL, _transform, default_mode=0o644)
        except _RmwAbort as abort:
            print(f"ERROR: {safe_display_text(str(abort.message))}", file=sys.stderr)
            return abort.exit_code
        except (ValueError, OSError) as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if (wrote or snap.layers is None) and not _update_single_local_pin(repo, cfg.mode, BASELINE_REL):
        return 2
    n_fams, n_toks, n_cyc, n_supps = summary_holder[0]
    print(
        f"goodfence accept: monotonically tightened {BASELINE_REL}\n"
        f"  clones:       {n_fams} families ({n_toks} tokens)\n"
        f"  packages:     {n_cyc} cycle maps, {n_supps} suppression ceiling total"
    )
    return 0


def cmd_policy_accept(repo: Path) -> int:
    """Approves and pins local `.goodfence/*.toml` files (interactive TTY required)."""
    if not _require_interactive_tty("policy accept"):
        return 2
    if not is_git_repo(repo):
        print(f"ERROR: not a git repository: {repo}", file=sys.stderr)
        return 2
    try:
        bundle = _policy_snapshot(repo)
    except ValueError as exc:
        return _emit_error(str(exc), exit_code=2)
    ppath = write_local_policy_pin(repo)
    if ppath is None:
        print("ERROR: failed to write local policy pin (unsafe git admin or state path)", file=sys.stderr)
        return 2
    print(f"goodfence policy accept: pinned local `.goodfence/` policy ({bundle.digest[:12]}) at {safe_display_text(str(ppath))}")
    return 0


def cmd_policy_status(repo: Path) -> int:
    """Reports local `.goodfence/` policy pin status."""
    ppath = pin_file_path(repo)
    cfg, _ = load_config(repo)
    if ppath is None or not ppath.is_file():
        if cfg is not None and cfg.mode == "local":
            print("goodfence policy status: DRIFT (missing local policy pin; run `goodfence policy accept` on an interactive TTY)")
            return 1
        print("goodfence policy status: no local policy pin present")
        return 0
    drift = verify_local_policy_pin(repo)
    if not drift:
        print(f"goodfence policy status: OK (pin matches at {safe_display_text(str(ppath))})")
        return 0
    print(f"goodfence policy status: DRIFT ({len(drift)} file(s) differ from pin)")
    for f in drift:
        print(f"  - {safe_display_text(f.file)}: expected {safe_display_text(f.expected)}, actual {safe_display_text(f.actual)}")
    return 1


def cmd_report(repo: Path, cli_langs: str | None, *, as_json: bool = False, layer_baseline: bool = False) -> int:
    cfg, cfg_err = load_config(repo)
    if cfg_err or cfg is None:
        return _emit_error(cfg_err or f"invalid {CONFIG_REL}", exit_code=2, as_json=as_json)
    pins: dict = {}
    if cfg.layer_rules or layer_baseline:
        bundle = _policy_snapshot(repo, pins)
        cfg = bundle.config
    else:
        bundle = load_policy_from_worktree(repo)
    langs = _resolve_active_langs(cli_langs, cfg)
    with track_worktree_reads() as reads:
        if layer_baseline:
            if not cfg.layer_rules:
                return 0
            measurement = _scan_worktree(repo, langs, cfg).layers
            if rc := _require_complete_layers(measurement):
                return rc
            verify_worktree_reads(reads)
            _verify_policy_snapshot(repo, pins)
            if measurement is not None:
                waived, _ = parse_layer_waivers(cfg.layer_rules, _layer_edges(bundle), bundle.waivers_raw)
                sys.stdout.write(format_layer_edges(measurement.edges - waived.keys()))
            return 0
        snap, families, cycles = _scan_and_analyze(repo, langs, cfg, bundle.detector)
        verify_worktree_reads(reads)
        layers = None
        if snap.layers is not None:
            _verify_policy_snapshot(repo, pins)
            edges = _layer_edges(bundle)
            waived, _ = parse_layer_waivers(cfg.layer_rules, edges, bundle.waivers_raw)
            active = {key for key, (_, expiry, _) in waived.items() if expiry >= datetime.date.today()}
            layers = _layer_report(snap.layers, edges, active)
    return _emit_report(snap, families, cycles, bundle.detector, as_json=as_json, layers=layers)


def _require_interactive_tty(verb: str) -> bool:
    """Widening verbs (`waive`, `variant add`, `policy accept`, `init --force`) require an interactive TTY."""
    if not sys.stdin.isatty():
        print(
            f"ERROR: `goodfence {verb}` requires an interactive TTY (refusing non-TTY self-approval).",
            file=sys.stderr,
        )
        return False
    return True


def cmd_waive(
    repo: Path,
    *,
    waiver_id: str,
    rule: str,
    symbol: str,
    reason: str,
    expires: str,
) -> int:
    if not _require_interactive_tty("waive"):
        return 2
    if rule.strip() in NON_WAIVABLE_RULES:
        print(f"ERROR: rule `{safe_display_text(str(rule))}` is non-waivable", file=sys.stderr)
        return 2
    try:
        datetime.date.fromisoformat(expires.strip())
    except ValueError:
        print(f"ERROR: invalid --expires date `{safe_display_text(str(expires))}` (expected YYYY-MM-DD)", file=sys.stderr)
        return 2
    cfg, cfg_err = load_config(repo)
    if cfg_err or cfg is None:
        print(f"ERROR: {safe_display_text(str(cfg_err))}", file=sys.stderr)
        return 2
    if not _check_local_pin_before_single_file_edit(repo, cfg.mode):
        return 1
    try:
        layer_waiver = rule.strip() in LAYER_ALL_RULE_IDS
        entry = (
            "\n[[waiver]]\n"
            f"id = {toml_str(waiver_id.strip())}\n"
            f"rule = {toml_str(rule.strip())}\n"
            f"symbol = {toml_str(symbol if layer_waiver else symbol.strip())}\n"
            f"reason = {toml_str(reason.strip())}\n"
            f"expires = {toml_str(expires.strip())}\n"
        )
        def _append(existing: str) -> str:
            updated = (existing if existing.strip() else format_empty_waivers_toml()) + (
                entry.replace("\n", "\r\n") if "\r\n" in existing else entry
            )
            # Check all rows so a legacy waiver ID cannot collide with an exact layer waiver.
            rows = tomllib.loads(updated).get("waiver", [])
            if cfg.layer_rules or layer_waiver or any(
                isinstance(row, dict) and str(row.get("rule", "")).strip() in LAYER_ALL_RULE_IDS for row in rows
            ):
                pins: dict = {}
                bundle = _policy_snapshot(repo, pins)
                if existing != (bundle.waivers_text or "") or cfg != bundle.config:
                    raise ValueError("layer policy changed while adding waiver")
                if errors := validate_layer_bundle(bundle.config.layer_rules, _layer_edges(bundle), rows):
                    raise ValueError(errors[0])
                _verify_policy_snapshot(repo, pins, check_pin=True)
            return updated

        safe_rmw_repo_file(repo, WAIVERS_REL, _append)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2
    if not _update_single_local_pin(repo, cfg.mode, WAIVERS_REL):
        return 2
    print(f"goodfence waive: added `{safe_display_text(str(waiver_id))}` to {WAIVERS_REL} (expires {expires.strip()})")
    return 0


def cmd_variant_add(
    repo: Path,
    *,
    tokens: int,
    members: list[str],
    reason: str,
    parity: str,
    signed: str,
) -> int:
    if not _require_interactive_tty("variant add"):
        return 2
    if tokens <= 0 or len(members) < 2 or not signed.strip():
        print("ERROR: variant requires --tokens > 0, >= 2 members, and non-empty --signed", file=sys.stderr)
        return 2
    cfg, cfg_err = load_config(repo)
    if cfg_err or cfg is None:
        print(f"ERROR: {safe_display_text(str(cfg_err))}", file=sys.stderr)
        return 2
    if not _check_local_pin_before_single_file_edit(repo, cfg.mode):
        return 1
    unit = load_policy_from_worktree(repo).detector

    def _append(existing: str) -> str:
        # `--tokens` is in the baseline's unit, and the file says so: a mismatched file is refused, a rowless one is tagged.
        err = parse_variants_toml(existing, detector=unit)[1] if existing.strip() else None
        if err:
            raise ValueError(f"{err}; run `goodfence migrate --detector {DETECTOR_VERSION}` or fix the file first")
        if variants_detector(existing) is None:
            existing = format_empty_variants_toml(unit)
        return existing + (entry.replace("\n", "\r\n") if "\r\n" in existing else entry)

    try:
        members_s = ", ".join(toml_str(m.strip()) for m in members)
        entry = (
            "\n[[variant]]\n"
            f"tokens = {tokens}\n"
            f"members = [{members_s}]\n"
            f"reason = {toml_str(reason.strip())}\n"
            f"parity = {toml_str(parity.strip())}\n"
            f"signed = {toml_str(signed.strip())}\n"
        )
        safe_rmw_repo_file(repo, VARIANTS_REL, _append)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2
    if not _update_single_local_pin(repo, cfg.mode, VARIANTS_REL):
        return 2
    print(f"goodfence variant add: appended signed variant ({tokens} `{unit}` tokens) to {VARIANTS_REL}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="goodfence",
        description="Zero-dependency polyglot structural ratchet and AI-agent governance CLI",
    )
    parser.add_argument("--version", action="version", version=f"goodfence {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scan repo and initialize .goodfence/ baseline files")
    p_init.add_argument("--root", type=Path, default=Path("."))
    p_init.add_argument("--langs", default="auto")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing baseline (interactive TTY required)")

    p_check = sub.add_parser("check", help="Run all structural ratchets against baseline and protected target")
    p_check.add_argument("--root", type=Path, default=Path("."))
    p_check.add_argument("--target", "--base", dest="target", default=None, help="Protected git target ref")
    p_check.add_argument("--ci", action="store_true", dest="ci_mode", help="Enforce CI protected target-tip Policy Authority v2")
    p_check.add_argument("--langs", default="auto")
    p_check.add_argument("--as-of", default=None, help="Override YYYY-MM-DD date for waiver expiry checks")
    p_check.add_argument("--format", choices=("text", "json", "sarif"), dest="fmt", default=None, help="Output format (default: text)")
    p_check.add_argument("--json", action="store_true", dest="as_json", help="Alias for --format json")
    p_check.add_argument("--output", type=Path, default=None, help="Write output atomically to PATH (refuses symlinks/dirs)")

    p_accept = sub.add_parser("accept", help="Monotonically tighten .goodfence/baseline.toml")
    p_accept.add_argument("--root", type=Path, default=Path("."))
    p_accept.add_argument("--langs", default="auto")
    p_accept.add_argument("--target", default=None, help="Protected git target ref for layer debt rekeys")

    p_rep = sub.add_parser("report", help="Print ranked clones, cycles, unresolved edges, suppressions, and largest files")
    p_rep.add_argument("--root", type=Path, default=Path("."))
    p_rep.add_argument("--langs", default="auto")
    p_rep_format = p_rep.add_mutually_exclusive_group()
    p_rep_format.add_argument("--json", action="store_true", dest="as_json")
    p_rep_format.add_argument("--layer-baseline", action="store_true", help="Export candidate layer baseline rows")

    p_rev = sub.add_parser("review", help="Build sealed Evidence Pack v2 and run blind multi-provider code review")
    p_rev.add_argument("--with", dest="with_providers", default=None, help="Comma-separated provider names from ~/.config/goodfence/providers.toml")
    p_rev.add_argument("--root", type=Path, default=Path("."))
    p_rev.add_argument("--target", "--base", dest="target", default=None, help="Protected git target ref")
    p_rev.add_argument("--out", type=Path, default=None, help="Output directory strictly outside git repo/admin dirs")
    p_rev.add_argument("--timeout", type=float, default=120.0, help="Per-provider wall-clock deadline in seconds (default: 120)")
    p_rev.add_argument("--dry-run", action="store_true", help="Seal pack, scan secrets, verify budget, print digest, send nothing")

    p_rev.add_argument("--include-context", action="store_true", help="Include unchanged context in the evidence pack")
    sub.add_parser("allowlist-hash", help="Read fixture bytes from stdin and print review allowlist entries")

    p_mig = sub.add_parser("migrate", help="Validate and canonicalize .goodfence/baseline.toml (keeps its detector tag)")
    p_mig.add_argument("--root", type=Path, default=Path("."))
    p_mig.add_argument("--langs", default="auto")
    p_mig.add_argument(
        "--detector", choices=(DETECTOR_VERSION,),
        help="Re-measure baseline.toml and variants.toml in this detector's units (interactive TTY required in local mode)",
    )

    p_pol = sub.add_parser("policy", help="Manage local policy pins (accept/status)")
    pol_sub = p_pol.add_subparsers(dest="policy_cmd", required=True)
    p_pacc = pol_sub.add_parser("accept", help="Pin current local .goodfence/*.toml policy files (interactive TTY required)")
    p_pacc.add_argument("--root", type=Path, default=Path("."))
    p_pst = pol_sub.add_parser("status", help="Inspect local .goodfence/*.toml pin drift")
    p_pst.add_argument("--root", type=Path, default=Path("."))

    p_waive = sub.add_parser("waive", help="Add a dated waiver to .goodfence/waivers.toml (interactive TTY required)")
    p_waive.add_argument("--root", type=Path, default=Path("."))
    p_waive.add_argument("--id", required=True, dest="waiver_id")
    p_waive.add_argument("--rule", required=True)
    p_waive.add_argument("--symbol", default="*")
    p_waive.add_argument("--reason", required=True)
    p_waive.add_argument("--expires", required=True, help="YYYY-MM-DD")

    p_var = sub.add_parser("variant", help="Manage intentional clone variants (interactive TTY required)")
    var_sub = p_var.add_subparsers(dest="variant_cmd", required=True)
    p_vadd = var_sub.add_parser("add", help="Append a signed [[variant]] row (interactive TTY required)")
    p_vadd.add_argument("--root", type=Path, default=Path("."))
    p_vadd.add_argument("--tokens", type=int, required=True)
    p_vadd.add_argument("--members", required=True, help="Comma-separated member fn_ids")
    p_vadd.add_argument("--reason", required=True)
    p_vadd.add_argument("--parity", required=True)
    p_vadd.add_argument("--signed", required=True)

    p_att = sub.add_parser("attach", help="Attach goodfence to a git repository")
    p_att.add_argument("repo", nargs="?", type=Path, default=Path("."), help="Repository path (default: .)")
    p_att.add_argument("--target", default=None, help="Protected target ref (e.g. origin/main)")
    p_att.add_argument("--mode", choices=("local", "team"), default="local", help="Governance mode (default: local)")
    p_att.add_argument("--pre-push", action="store_true", help="Install local .git/hooks/pre-push if unset")

    p_doc = sub.add_parser("doctor", help="Print <= 15 OK/WARN/FAIL health checks (exits 1 on FAIL)")
    p_doc.add_argument("--install", action="store_true", help="Verify install and packaged resources only (cwd-independent)")
    p_doc.add_argument("--repo", type=Path, default=None, help="Repository path to inspect (default: .)")

    p_hook = sub.add_parser("hook", help="Opt-in agent and git lifecycle hooks")
    hook_sub = p_hook.add_subparsers(dest="hook_cmd", required=True)
    p_stop = hook_sub.add_parser("stop", help="Agent Stop hook (20s budget)")
    p_stop.add_argument("--repo", type=Path, default=None, help="Repository path (default: .)")
    p_stop.add_argument("--timeout", type=int, default=DEFAULT_STOP_TIMEOUT_S, help="Timeout budget in seconds")
    p_pp = hook_sub.add_parser("pre-push", help="Git pre-push hook (exits 0 silently on unattached worktrees)")
    p_pp.add_argument("--repo", type=Path, default=None, help="Repository path (default: .)")

    p_skills = sub.add_parser("skills", help="Manage goodfence agent skills and routing snippets")
    skills_sub = p_skills.add_subparsers(dest="skills_cmd", required=True)
    p_sk_inst = skills_sub.add_parser("install", help="Install bundled skill into client skill roots & upsert snippet")
    p_sk_inst.add_argument("--source", type=Path, default=None, help="Explicit skill directory containing SKILL.md")
    p_sk_inst.add_argument("--dry-run", action="store_true", help="Print planned actions without writing")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.command == "attach":
        return run_attach_cli(repo=args.repo, target=args.target, mode=args.mode, pre_push=args.pre_push)
    if args.command == "doctor":
        return run_doctor_cli(repo=args.repo, install_only=args.install)
    if args.command == "hook":
        if args.hook_cmd == "stop":
            return run_hook_stop(repo=args.repo, timeout_s=args.timeout)
        if args.hook_cmd == "pre-push":
            return run_hook_pre_push(repo=args.repo)
        return 2
    if args.command == "skills" and args.skills_cmd == "install":
        return run_skills_install_cli(source_dir=args.source, dry_run=args.dry_run)

    if args.command == "allowlist-hash":
        limit = 1024**2
        try:
            data = sys.stdin.buffer.read(limit + 1)
            if len(data) > limit:
                raise ValueError("allowlist fixture exceeds 1 MiB")
            entries = fixture_allowlist(data)
        except (OSError, ValueError) as exc:
            return _emit_error(str(exc), exit_code=2)
        for entry in entries:
            print(entry)
        return 0

    repo = args.root.resolve()
    if args.command == "init":
        try:
            return cmd_init(repo, args.langs, force=args.force)
        except ValueError as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if args.command == "migrate":
        try:
            return cmd_migrate(repo, args.langs, detector=args.detector)
        except ValueError as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if args.command == "policy":
        if args.policy_cmd == "accept":
            return cmd_policy_accept(repo)
        if args.policy_cmd == "status":
            return cmd_policy_status(repo)
        return 2
    if args.command == "check":
        if args.as_json and args.fmt is not None and args.fmt != "json":
            return _emit_error("conflicting options: `--json` cannot be combined with `--format " + args.fmt + "`", exit_code=2, fmt=args.fmt, output_path=args.output)
        eff_fmt = "json" if args.as_json else (args.fmt or "text")
        try:
            as_of = datetime.date.fromisoformat(args.as_of) if args.as_of else None
        except ValueError as exc:
            return _emit_error(f"invalid --as-of date: {exc}", exit_code=2, fmt=eff_fmt, output_path=args.output)
        return cmd_check(
            repo,
            args.langs,
            target_ref=args.target,
            ci_mode=args.ci_mode,
            as_of=as_of,
            fmt=eff_fmt,
            output_path=args.output,
        )
    if args.command == "accept":
        try:
            return cmd_accept(repo, args.langs, target_ref=args.target)
        except ValueError as exc:
            print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
    if args.command == "report":
        try:
            return cmd_report(repo, args.langs, as_json=args.as_json, layer_baseline=args.layer_baseline)
        except ValueError as exc:
            return _emit_error(str(exc), exit_code=2, as_json=args.as_json)
    if args.command == "review":
        return run_review_cli(
            repo,
            with_providers=args.with_providers,
            target_ref=args.target,
            out_dir=args.out,
            timeout_s=args.timeout,
            dry_run=args.dry_run,
            include_context=args.include_context,
        )
    if args.command == "waive":
        return cmd_waive(
            repo,
            waiver_id=args.waiver_id,
            rule=args.rule,
            symbol=args.symbol,
            reason=args.reason,
            expires=args.expires,
        )
    if args.command == "variant" and args.variant_cmd == "add":
        members = [m.strip() for m in args.members.split(",") if m.strip()]
        return cmd_variant_add(
            repo,
            tokens=args.tokens,
            members=members,
            reason=args.reason,
            parity=args.parity,
            signed=args.signed,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
