"""Independent-feature planning, Cargo authority adapters, retirement proofs, and lease findings."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import os
from pathlib import Path
import stat
from types import MappingProxyType
from typing import Any

from goodfence.config import CONFIG_REL, GoodfenceConfig, parse_config
from goodfence.config_values import guard_key, matches_any_glob
from goodfence.gate_configs import load_and_evaluate_gate_configs
from goodfence import git_io, git_records, source_io
from goodfence.git_records import Comparison
from goodfence.lease import LeaseInputError, LeaseResult, invalid_lease_result
from goodfence.lease_git import check_lease, open_lease_session
from goodfence.lockfile_cargo import (
    MAX_LOCKFILE_FINDINGS,
    CargoInputError,
    cargo_input_finding,
)
from goodfence.lockfile_config import CargoLockPolicy, diff_cargo_policy
from goodfence.lockfile_snapshot import compare_cargo_pair, read_cargo_pairs
from goodfence.model import Finding
from goodfence.script_ratchet import ScriptDiff, script_lang

_INPUT_RULES: frozenset[str] = frozenset({
    "goodfence-lockfile-unsupported-version",
    "goodfence-lockfile-missing",
    "goodfence-lockfile-malformed",
    "goodfence-lockfile-limit",
})


@dataclass(frozen=True, slots=True)
class CargoPlan:
    """Resolved Cargo monitoring plan for one policy-check invocation."""

    paths: tuple[str, ...]
    permissions: Mapping[str, CargoLockPolicy]
    retired: frozenset[str]
    exclusions: frozenset[str]


@dataclass(frozen=True, slots=True)
class CargoResult:
    """Bounded Cargo evaluation output with generic-read exclusions and captured candidate bytes."""

    findings: tuple[Finding, ...]
    excluded_paths: frozenset[str]
    changed_candidate_bytes: Mapping[str, bytes]
    input_failed: bool


@dataclass
class FeatureState:
    """Invocation-scoped state for independent lease, Cargo, and JUnit evaluations."""
    lease_session: Any = None
    owns_session: bool = False
    lease_result: LeaseResult | None = None
    lease_findings: tuple[Finding, ...] = ()
    cargo_findings: tuple[Finding, ...] = ()
    cargo_notices: list[str] = field(default_factory=list)
    junit_path: str | None = None
    enforce_junit: bool = True
    ci_findings: tuple[Finding, ...] = ()
    ci_notices: list[str] = field(default_factory=list)


def lease_findings(result: LeaseResult) -> tuple[Finding, ...]:
    """Convert lightweight LeaseIssue tuples into standard non-waivable Findings."""
    return tuple(
        Finding(
            "HARD FAIL",
            issue.rule,
            issue.file,
            1,
            issue.symbol,
            issue.expected,
            issue.actual,
            issue.detail,
            anchor=issue.anchor,
        )
        for issue in result.issues
    )


def open_feature_state(
    repo: Path,
    lease_path: str | None,
    lease_session: Any,
) -> tuple[Path, FeatureState, str | None]:
    """Bind or open the invocation-scoped lease session and promote verified checkout top level."""
    state = FeatureState()
    if lease_session is not None:
        state.lease_session = lease_session
        if getattr(lease_session, "toplevel", None):
            repo = Path(lease_session.toplevel)
        return repo, state, None
    if lease_path is not None:
        try:
            state.lease_session = open_lease_session(os.fspath(repo), lease_path)
            state.owns_session = True
            if state.lease_session.toplevel is not None:
                repo = Path(state.lease_session.toplevel)
        except (OSError, ValueError) as exc:
            return repo, state, str(exc)
    return repo, state, None


def bootstrap_cargo_diff(proposed: CargoLockPolicy) -> tuple[str, ...]:
    """Return loosening reasons for Cargo policy compared against the absent-target default."""
    return diff_cargo_policy(CargoLockPolicy(), proposed)[0]


def run_lease(
    state: FeatureState,
    *,
    expected_base: str | None = None,
    candidate_tree: str | None = None,
    comparison: Comparison | None = None,
) -> None:
    """Evaluate an attached lease session once and store its findings on `state`."""
    if state.lease_session is None or state.lease_result is not None:
        return
    result = check_lease(
        state.lease_session,
        expected_base=expected_base,
        candidate_tree=candidate_tree,
        comparison=comparison,
    )
    state.lease_result = result
    state.lease_findings = lease_findings(result)


def verify_lease_final(state: FeatureState) -> str | None:
    """Re-verify lease custody before returning; returns fatal message only on output custody loss."""
    session = state.lease_session
    if session is None:
        return None
    if state.lease_result is None:
        run_lease(state)
    if session.invalid_reason is not None and session.output is None:
        return None
    try:
        session.verify()
    except LeaseInputError as exc:
        if session.output is not None:
            return str(exc)
        state.lease_result = invalid_lease_result(exc.reason, exc.detail)
        state.lease_findings = lease_findings(state.lease_result)
    return None


def _conjoin_permissions(path: str, *policies: CargoLockPolicy) -> CargoLockPolicy:
    return CargoLockPolicy(
        enabled=True,
        paths=(path,),
        allow_version_change=all(p.allow_version_change for p in policies),
        allow_new_packages=all(p.allow_new_packages for p in policies),
        allow_source_change=all(p.allow_source_change for p in policies),
        allow_checksum_change=all(p.allow_checksum_change for p in policies),
        allow_dep_edge_add=all(p.allow_dep_edge_add for p in policies),
    )


def plan_cargo(
    *,
    protected: CargoLockPolicy,
    proposed: CargoLockPolicy,
    policy_only: bool,
    retired_unchanged: frozenset[str],
) -> CargoPlan:
    """Combine protected and proposed Cargo policies with Boolean permission conjunction."""
    prot_paths = frozenset(protected.paths) if protected.enabled else frozenset()
    prop_paths = frozenset(proposed.paths) if proposed.enabled else frozenset()
    retired = ((prot_paths - prop_paths) & retired_unchanged) if policy_only else frozenset()
    exclusions = prot_paths | prop_paths
    active = tuple(sorted(exclusions - retired))
    perms: dict[str, CargoLockPolicy] = {}
    for path in active:
        if path in prot_paths and path in prop_paths:
            perms[path] = _conjoin_permissions(path, protected, proposed)
        elif path in prot_paths:
            perms[path] = _conjoin_permissions(path, protected)
        else:
            # Newly monitored path: proposed permission grants cannot excuse simultaneous edits.
            perms[path] = CargoLockPolicy(enabled=True, paths=(path,))
    return CargoPlan(active, MappingProxyType(perms), retired, exclusions)


def _prefixes(path: str) -> tuple[str, ...]:
    parts = path.split("/")
    return tuple("/".join(parts[:idx]) for idx in range(1, len(parts) + 1))


def _tree_slice(
    entries: Mapping[bytes, tuple[str, str, str]],
    path: str,
) -> dict[bytes, tuple[str, str, str]]:
    wanted = {guard_key(pref) for pref in _prefixes(path)}
    child_prefix = guard_key(path) + "/"
    out: dict[bytes, tuple[str, str, str]] = {}
    for raw, meta in entries.items():
        folded = guard_key(raw.decode("utf-8", "surrogateescape"))
        if folded in wanted or folded.startswith(child_prefix):
            out[raw] = meta
    return out


def _worktree_retirement_probe(repo: Path, path: str, gitlinks: set[bytes]) -> tuple[str, tuple[int, ...], bytes | None]:
    """Inspect a worktree path without following symlinks to establish unchanged local retirement."""
    prefixes = _prefixes(path)
    for pref in prefixes:
        if pref.encode() in gitlinks:
            return "gitlink", (), None
    fd = source_io.open_dir_nofollow(repo, ())
    try:
        for pref in prefixes:
            comp = pref.rpartition("/")[2]
            folded = guard_key(comp)
            found = False
            with os.scandir(fd) as entries:
                for entry in entries:
                    if entry.name == comp:
                        found = True
                    elif guard_key(entry.name) == folded:
                        return "alias", (), None
            if not found:
                return "missing", (), None
            st = os.stat(comp, dir_fd=fd, follow_symlinks=False)
            sig = source_io.file_signature(st)
            if stat.S_ISLNK(st.st_mode):
                if pref != path:
                    return "ancestor", sig, None
                return "symlink", sig, os.fsencode(os.readlink(comp, dir_fd=fd))
            if pref == path:
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    return "regular", sig, None
                return "other", sig, None
            if not stat.S_ISDIR(st.st_mode):
                return "ancestor", sig, None
            child = source_io._child_dir(fd, comp, create=False, mode=0)
            os.close(fd)
            fd = child
        return "other", (), None
    finally:
        os.close(fd)


def _base_exact_kind(
    base_slice: dict[bytes, tuple[str, str, str]],
    path: str,
) -> tuple[str, str | None]:
    """Classify exact base evidence for local retirement proof (absent, regular blob, or symlink)."""
    prefixes = _prefixes(path)
    allowed_exact = {pref.encode() for pref in prefixes}
    if any(raw not in allowed_exact for raw in base_slice):
        return "other", None
    for pref in prefixes[:-1]:
        meta = base_slice.get(pref.encode())
        if meta is None:
            return ("missing", None) if not any(p.encode() in base_slice for p in prefixes[prefixes.index(pref):]) else ("other", None)
        if meta[1] != "tree":
            return "other", None
    leaf = base_slice.get(path.encode())
    if leaf is None:
        return "missing", None
    mode, kind, oid = leaf
    if kind == "blob" and mode in ("100644", "100755"):
        return "regular", oid
    if kind == "blob" and mode == "120000":
        return "symlink", oid
    return "other", None


def prove_retired_unchanged(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    paths: frozenset[str],
    diff_entries: list[tuple[str, str, str]],
) -> tuple[frozenset[str], str | None]:
    """Prove exact unchanged evidence (including aliases) for candidate-retired Cargo paths (§9.4)."""
    if not paths:
        return frozenset(), None
    base_entries, err = git_io.list_tree_entries_with_dirs_raw(repo, base_oid)
    if err:
        return frozenset(), err
    if candidate_tree is not None:
        cand_entries, cand_err = git_io.list_tree_entries_with_dirs_raw(repo, candidate_tree)
        if cand_err:
            return frozenset(), cand_err
        proven = frozenset(p for p in paths if _tree_slice(base_entries, p) == _tree_slice(cand_entries, p))
        return proven, None

    rc, cached_raw, cached_err = git_io.run_git_bytes(
        repo,
        [
            "diff", "--cached", "--name-status", "-z",
            "--no-ext-diff", "--no-textconv", "-M90%", "--ignore-submodules=none", base_oid, "--",
        ],
    )
    if rc != 0:
        return frozenset(), cached_err.decode("utf-8", "replace").strip() or "git diff --cached failed"
    try:
        git_records.check_diagnostics(cached_err)
        cached_entries = git_records.decode_name_status(cached_raw)
    except git_records.GitRecordError as exc:
        return (frozenset(), str(exc))

    wt_listing, wt_err = git_io.list_worktree_paths_raw(repo)
    if wt_err or wt_listing is None:
        return frozenset(), wt_err or "cannot list worktree paths"
    gitlinks = {raw for raw, marker in wt_listing.items() if marker == "gitlink"}
    changed = {
        guard_key(p)
        for entry in (*diff_entries, *cached_entries)
        for p in ((entry[1], entry[2]) if entry[0].startswith(("R", "C")) else (entry[2],))
    }

    proven_list: list[str] = []
    probes: dict[str, tuple[str, tuple[int, ...], bytes | None]] = {}
    for path in sorted(paths):
        pref_folded = {guard_key(pref) for pref in _prefixes(path)}
        child_prefix = guard_key(path) + "/"
        if any(c in pref_folded or c.startswith(child_prefix) for c in changed):
            continue
        base_kind, base_leaf_oid = _base_exact_kind(_tree_slice(base_entries, path), path)
        if base_kind == "other":
            continue
        try:
            wt_probe = _worktree_retirement_probe(repo, path, gitlinks)
        except OSError:
            continue
        wt_kind, wt_sig, wt_link = wt_probe
        if base_kind == "missing" and wt_kind == "missing":
            proven_list.append(path)
            probes[path] = wt_probe
        elif base_kind == "regular" and wt_kind == "regular" and base_leaf_oid is not None:
            if path.encode() not in wt_listing:
                continue
            meta, meta_err = git_io.cat_file_batch_check(repo, [base_leaf_oid])
            if meta_err or base_leaf_oid not in meta:
                return frozenset(), meta_err or "cannot verify base Cargo.lock metadata"
            if meta[base_leaf_oid][0] == "blob" and meta[base_leaf_oid][1] == wt_sig[6]:
                proven_list.append(path)
                probes[path] = wt_probe
        elif base_kind == "symlink" and wt_kind == "symlink" and base_leaf_oid is not None:
            blobs, b_err = git_io.read_blobs_batch(repo, [base_leaf_oid])
            if b_err:
                return frozenset(), b_err
            if blobs.get(base_leaf_oid) == wt_link:
                proven_list.append(path)
                probes[path] = wt_probe

    if proven_list:
        def _verify_retired() -> None:
            fresh_listing, fresh_err = git_io.list_worktree_paths_raw(repo)
            if fresh_err or fresh_listing is None:
                raise ValueError("cannot re-verify retired Cargo.lock paths")
            fresh_gl = {raw for raw, marker in fresh_listing.items() if marker == "gitlink"}
            for path, expected in probes.items():
                if _worktree_retirement_probe(repo, path, fresh_gl) != expected:
                    raise ValueError(f"retired Cargo.lock binding changed during check: {path}")

        if not source_io.track_layer_listing(_verify_retired):
            _verify_retired()

    return frozenset(proven_list), None


def evaluate_cargo(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    plan: CargoPlan,
) -> CargoResult:
    """Preflight and evaluate all planned Cargo.lock pairs within the invocation finding budget."""
    if not plan.paths:
        return CargoResult((), plan.exclusions, MappingProxyType({}), False)
    findings: list[Finding] = []
    changed_bytes: dict[str, bytes] = {}
    input_failed = False
    for pair in read_cargo_pairs(repo, base_oid, candidate_tree, plan.paths):
        if pair.after is not None and pair.before != pair.after:
            changed_bytes[pair.path] = pair.after
        remaining = MAX_LOCKFILE_FINDINGS - len(findings)
        if remaining <= 0:
            extra = compare_cargo_pair(pair, plan.permissions[pair.path], max_findings=1)
            if extra:
                findings[-1] = cargo_input_finding(
                    pair.path, "comparison", CargoInputError("limit", "findings"),
                )
                input_failed = True
                break
            continue
        pair_findings = compare_cargo_pair(
            pair, plan.permissions[pair.path], max_findings=remaining,
        )
        if any(f.rule in _INPUT_RULES for f in pair_findings):
            input_failed = True
        findings.extend(pair_findings)
        if any(f.rule == "goodfence-lockfile-limit" and f.actual == "comparison limit" for f in pair_findings):
            input_failed = True
            break
    return CargoResult(
        tuple(findings),
        plan.exclusions,
        MappingProxyType(changed_bytes),
        input_failed,
    )


def run_cargo_check(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    *,
    protected: CargoLockPolicy,
    proposed: CargoLockPolicy,
    proposed_valid: bool,
    policy_only: bool,
    diff_entries: list[tuple[str, str, str]],
    state: FeatureState,
) -> tuple[CargoResult | None, str | None]:
    """Plan, prove retirements, and evaluate Cargo lockfiles, recording results on `state`."""
    eff_proposed = proposed if proposed_valid else CargoLockPolicy()
    prot_paths = frozenset(protected.paths) if protected.enabled else frozenset()
    prop_paths = frozenset(eff_proposed.paths) if eff_proposed.enabled else frozenset()
    retiring = (prot_paths - prop_paths) if (policy_only and proposed_valid) else frozenset()
    if retiring:
        retired_unchanged, ret_err = prove_retired_unchanged(
            repo, base_oid, candidate_tree, retiring, diff_entries,
        )
        if ret_err:
            return None, ret_err
        if candidate_tree is None:
            for path in sorted(retiring - retired_unchanged):
                state.cargo_notices.append(
                    f"[CARGO] Clean local retirement proof unavailable for `{path}`; "
                    "run a clean policy-only retirement comparison."
                )
    else:
        retired_unchanged = frozenset()

    plan = plan_cargo(
        protected=protected,
        proposed=eff_proposed,
        policy_only=policy_only,
        retired_unchanged=retired_unchanged,
    )
    try:
        result = evaluate_cargo(repo, base_oid, candidate_tree, plan)
    except (OSError, ValueError) as exc:
        return None, str(exc)
    state.cargo_findings = result.findings
    return result, None


def run_gate_configs_check(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    touched: set[str],
    *,
    protected_cfg: GoodfenceConfig | None,
    proposed_cfg: GoodfenceConfig | None,
    state: FeatureState,
) -> str | None:
    """Evaluate CI-gate surfaces and canonical linter-config slices, recording results on `state`."""
    configs: list[GoodfenceConfig] = []
    if protected_cfg is not None and touched:
        configs.append(protected_cfg)
    if proposed_cfg is not None and (
        not configs
        or proposed_cfg.ci != configs[0].ci
        or proposed_cfg.shell != configs[0].shell
        or proposed_cfg.powershell != configs[0].powershell
        or proposed_cfg.exclude_dirs != configs[0].exclude_dirs
        or proposed_cfg.generated_globs != configs[0].generated_globs
        or proposed_cfg.vendor_globs != configs[0].vendor_globs
    ):
        configs.append(proposed_cfg)
    all_findings: list[Finding] = []
    all_notices: list[str] = []
    for cfg in configs:
        findings, notices, err = load_and_evaluate_gate_configs(repo, base_oid, candidate_tree, touched, cfg)
        if err is not None:
            return err
        all_findings.extend(findings)
        for notice in notices:
            if notice not in all_notices:
                all_notices.append(notice)
    state.ci_findings = tuple(all_findings)
    state.ci_notices = all_notices
    return None


def run_feature_checks(
    repo: Path,
    base_oid: str,
    candidate_tree: str | None,
    *,
    protected: CargoLockPolicy,
    proposed: CargoLockPolicy,
    proposed_valid: bool,
    touched: set[str],
    diff_entries: list[tuple[str, str, str]],
    protected_cfg: GoodfenceConfig | None,
    proposed_cfg: GoodfenceConfig | None,
    state: FeatureState,
    policy_only: bool | None = None,
) -> tuple[CargoResult | None, str | None]:
    """Run Cargo lockfile and CI-gate feature checks for one policy invocation."""
    cargo_res, cargo_err = run_cargo_check(
        repo, base_oid, candidate_tree,
        protected=protected, proposed=proposed, proposed_valid=proposed_valid,
        policy_only=(not touched) if policy_only is None else policy_only,
        diff_entries=diff_entries, state=state,
    )
    if cargo_err or cargo_res is None:
        return None, cargo_err or "Cargo lockfile check failed"
    ci_err = run_gate_configs_check(
        repo, base_oid, candidate_tree, touched,
        protected_cfg=protected_cfg, proposed_cfg=proposed_cfg, state=state,
    )
    return (None, ci_err) if ci_err else (cargo_res, None)


def load_base_sources_for_diff(
    repo: Path,
    target_commit: str,
    diff_entries: list[tuple[str, str, str]],
    head_sources: Mapping[str, bytes],
    *,
    exclude_paths: frozenset[str] = frozenset(),
) -> tuple[dict[str, bytes], str | None]:
    """Load target-commit bytes keyed by candidate path for modified/exact-blob-renamed files."""
    from collections import defaultdict
    import hashlib

    pairs: list[tuple[str, str]] = []
    present_head = {new for status, _, new in diff_entries if status != "D" and new}
    deleted_non_script: set[str] = set()
    added_non_script: set[str] = set()
    for status, old, new in diff_entries:
        is_script = bool((old and script_lang(old)) or (new and script_lang(new)))
        if is_script:
            if new in head_sources and new not in exclude_paths and old and (status in ("M", "T") or status.startswith("R")):
                pairs.append((old, old))
            elif status == "D" and old and script_lang(old) and old not in exclude_paths:
                pairs.append((old, old))
            continue
        if status in ("M", "T") and old and new in head_sources and new not in exclude_paths:
            pairs.append((old, new))
        else:
            if (status == "D" or status.startswith("R")) and old and old not in present_head and old not in exclude_paths:
                deleted_non_script.add(old)
            if status.startswith(("A", "R", "C")) and new in head_sources and new not in exclude_paths:
                added_non_script.add(new)
    if not pairs and not deleted_non_script:
        return {}, None
    entries, err = git_io.list_tree_entries(repo, target_commit)
    if err is not None:
        return {}, err
    tree_map = {rel: (mode, obj_type, oid) for mode, obj_type, oid, rel in entries}
    origin: dict[str, str] = {}
    paired_del: set[str] = set()
    if deleted_non_script and added_non_script and tree_map:
        cfg = GoodfenceConfig()
        if (cm := tree_map.get(CONFIG_REL)) is not None and cm[1] == "blob" and cm[0] in ("100644", "100755"):
            cb, cerr = git_io.read_blobs_batch(repo, [cm[2]])
            if cerr is None and cm[2] in cb:
                try: cfg = parse_config(cb[cm[2]].decode("utf-8"))[0] or cfg
                except (ValueError, UnicodeDecodeError): pass
        _excl = lambda p: bool(set(p.split("/")).intersection(cfg.exclude_dirs)) or matches_any_glob(p, cfg.generated_globs + cfg.vendor_globs)
        # D4 + D5: Exact-blob, exact-case-suffix rename pairing; excluded base cannot explain checked head.
        oid_len = len(next(iter(tree_map.values()))[2])
        hasher = hashlib.sha256 if oid_len == 64 else hashlib.sha1
        del_c: dict[tuple[str, str], list[str]] = defaultdict(list)
        del_e: dict[tuple[str, str], list[str]] = defaultdict(list)
        for old in sorted(deleted_non_script):
            meta = tree_map.get(old)
            if meta is not None and meta[1] == "blob" and meta[0] in ("100644", "100755"):
                (del_e if _excl(old) else del_c)[(meta[2], Path(old).suffix)].append(old)
        add_c: dict[tuple[str, str], list[str]] = defaultdict(list)
        add_e: dict[tuple[str, str], list[str]] = defaultdict(list)
        for new in sorted(added_non_script):
            if new in tree_map: continue
            raw = head_sources[new]
            oid = hasher(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
            (add_e if _excl(new) else add_c)[(oid, Path(new).suffix)].append(new)
        for key, adds in add_c.items():
            dels = del_c.get(key, [])
            for old, new in zip(dels, adds):
                pairs.append((old, new)); origin[new] = old; paired_del.add(old)
            del dels[:min(len(dels), len(adds))]
        for key, adds in add_e.items():
            dels = sorted(del_c.pop(key, []) + del_e.pop(key, []))
            for old, new in zip(dels, adds):
                pairs.append((old, new)); origin[new] = old; paired_del.add(old)
    wanted = [(new, meta[2]) for old, new in pairs if (meta := tree_map.get(old)) is not None and meta[1] == "blob" and meta[0] in ("100644", "100755")]
    del_wanted = [(old, meta[2]) for old in sorted(deleted_non_script - paired_del) if (meta := tree_map.get(old)) is not None and meta[1] == "blob" and meta[0] in ("100644", "100755")]
    if not wanted and not del_wanted:
        return {}, None
    blobs, berr = git_io.read_blobs_batch(repo, [oid for _, oid in wanted] + [oid for _, oid in del_wanted])
    if berr is not None:
        return {}, berr
    out: dict[str, Any] = {}
    for new, oid in wanted:
        if oid not in blobs: return {}, f"missing git blob `{oid}` for `{new}`"
        out[new] = blobs[oid]
    deleted_map = {old: blobs[oid] for old, oid in del_wanted if oid in blobs}
    if origin or deleted_map:
        out["\x00meta"] = (origin, deleted_map)
    return out, None


def load_diff_sources(
    repo: Path, target_commit: str, tree_oid: str | None, diff_entries: list[tuple[str, str, str]],
    cargo_res: CargoResult, *, load_added: Any, load_head: Any,
) -> tuple[dict[str, list[tuple[int, str]]], dict[str, bytes], dict[str, bytes], str | None]:
    added, err = load_added(
        repo, target_commit, head_tree=tree_oid, exclude_paths=cargo_res.excluded_paths,
    )
    if err is not None:
        return {}, {}, {}, err
    head, err = load_head(
        repo, target_commit, added, tree_oid=tree_oid, diff_entries=diff_entries,
        exclude_paths=cargo_res.excluded_paths,
    )
    if err is not None:
        return {}, {}, {}, err
    base, err = load_base_sources_for_diff(
        repo, target_commit, diff_entries, head, exclude_paths=cargo_res.excluded_paths,
    )
    if err is not None:
        return {}, {}, {}, err
    if cargo_res.changed_candidate_bytes:
        head = {**head, **cargo_res.changed_candidate_bytes}
    return ScriptDiff(added, MappingProxyType(base)), head, base, None
