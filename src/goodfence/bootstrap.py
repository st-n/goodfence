"""Initialize a repository and share pinned measurement with baseline commands."""

from __future__ import annotations

import sys
from pathlib import Path

from goodfence.agent.safeio import UnsafePathError, safe_rmw_repo_file, safe_write_repo_file
from goodfence.baseline import (
    BASELINE_REL, DETECTOR_VERSION, VARIANTS_REL, WAIVERS_REL, cycle_summaries_to_dict,
    format_baseline_toml, format_empty_variants_toml, format_empty_waivers_toml,
    parse_variants_toml, tighten_test_floors, write_init_files,
)
from goodfence.clones import detect_clones
from goodfence.config import GoodfenceConfig, load_config
from goodfence.cycles import compute_all_cycles
from goodfence.git_io import is_git_repo, track_worktree_reads, verify_worktree_reads
from goodfence.langs.registry import resolve_langs, scan_repository
from goodfence.layer_config import parse_layer_edges, validate_layer_bundle
from goodfence.layers import evaluate_layers
from goodfence.model import LayerKey, LayerMeasurement, ScanSnapshot
from goodfence.policy import (
    check_worktree_policy_aliases, load_policy_from_worktree, verify_local_policy_pin, write_local_policy_pin,
)
from goodfence.policy_diff import PolicyBundle
from goodfence.sarif import _emit_error, safe_display_text
from goodfence.terminal import _require_interactive_tty
from goodfence.test_integrity import collect_package_test_counts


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
            cur_tests, _ = collect_package_test_counts(snap.files_by_lang)
            prev_tests = (kept.baseline_doc.get("tests") or {}) if (overwrite and kept.baseline_doc) else {}
            init_tests = tighten_test_floors(prev_tests, cur_tests)
            if snap.layers is None:
                verify_worktree_reads(reads)
                write_init_files(repo, families, cycles, snap.suppression_counts, warn_lines=cfg.warn_lines,
                                 hard_fail_lines=cfg.fail_lines, force=overwrite, detector=detector, tests=init_tests)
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
                        layer_edges=snap.layers.edges, tests=init_tests,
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
