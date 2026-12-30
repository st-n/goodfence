"""Measure first-parent policy tightenings and opt-in, never-transmitted local counts."""

from __future__ import annotations

import argparse
import contextvars
import datetime
import functools
import json
import os
import posixpath
import re
import sys
import threading
import time
from pathlib import Path

from goodfence.agent.launch import _deadline as _caller_deadline, subprocess_deadline
from goodfence.agent.safeio import (UnsafePathError, _flock, _locked_rmw_at, _open_state_dir, private_leaf,
                                    read_private_text, state_dir_path)
from goodfence.config import CPP_LAYER_ONLY, SHADER_LANGS
from goodfence.config_values import SCRIPT_LANGS
from goodfence.git_io import (cat_file_batch_check, discover_git_toplevel, git_revision_snapshot, pin_revision_snapshot,
                              read_blobs_batch, resolve_commit, run_git_bytes, shallow_status)
from goodfence.langs.registry import _ext_to_lang, resolve_langs

RULES = ("goodfence-test-skip-added", "goodfence-layer-forbidden", "goodfence-layer-unresolved", "goodfence-cycle-new",
         "goodfence-clone-new", "goodfence-clone-grown", "goodfence-suppression-grown", "goodfence-file-size-limit",
         "goodfence-gate-bypass-added", "goodfence-script-suppression-widened", "goodfence-parse-limit",
         "goodfence-function-size-limit", "goodfence-test-gutted", "goodfence-test-surface-dropped",
         "goodfence-test-oracle-touched", "goodfence-test-unexecuted", "goodfence-ci-gate-removed",
         "goodfence-ci-required-missing")
LANGS = ("cpp", "csharp", "jsts", "kotlin", "python", "rust", "swift", "unknown") + SHADER_LANGS + SCRIPT_LANGS
EVENTS = ("blocked", "fixed")
ENABLE_COPY = (  # FABLE_CONSENT_LOCKED s3(a); byte-identical in rust/src/impact/cli.rs (a Rust test enforces it).
    "Local impact counts are on: agent blocks and paired clears, stored only on this machine.",
    "These counts are never uploaded. Turn off anytime: goodfence impact --disable-local",
    "The public CI Scoreboard is separate and stays off unless you set it up in a repository.",
)
CLASSES = ("clones", "cycles", "suppressions", "size", "layers", "waivers")
GIT_KEYS = ("clone_families", "cyclic_module_units", "packages_acyclic", "suppression_units", "warn_limit_tightenings",
            "hard_limit_tightenings", "forbidden_rows", "unresolved_rows", "waivers_closed", "closed_already_expired",
            "open_expired_at_tip")  # Text labels mirror these JSON keys; clone families keep their longer label.
_LABELS = {key: key.replace("_", " ").capitalize() for key in GIT_KEYS}
_LABELS["clone_families"] = "Clone-family allowances retired"
CARD_KEYS = ("clone_families", "packages_acyclic", "forbidden_rows", "waivers_closed")
SUFFIX_LANG = {**_ext_to_lang(("cpp", "csharp", "jsts", "python", *SHADER_LANGS, *SCRIPT_LANGS)),
               **dict.fromkeys(CPP_LAYER_ONLY, "cpp"), ".asmdef": "csharp", ".asmref": "csharp", ".rs": "rust",
               ".kt": "kotlin", ".kts": "kotlin", ".swift": "swift"}
MARKER, ENABLED, COUNTS = ".goodfence-no-local-metrics", "enabled", "counts.json"
DEFAULT_COMMITS, MAX_COMMITS, TREE_CAP, BYTE_CAP, BLOB_CAP, DEADLINE_S = 256, 1024, 128, 16 << 20, 1 << 20, 10.0
ROWS_CAP, COUNT_MAX = 12 * len(LANGS) * len(RULES) * len(EVENTS), 2**31 - 1
COUNTS_CAP = 390 * 1024  # All 5,616 rows at COUNT_MAX occupy 398,954 bytes.
CARD_FAIL = "goodfence impact: anonymous export unavailable\n"
VETOED = "local metrics are vetoed for this environment or repository"
_KIND = {"100644": "blob", "100755": "blob", "120000": "link", "040000": "tree", "160000": "commit"}

class ImpactError(Exception):
    """Invalid usage, an unavailable explicit source, or a fatal I/O or resource error (exit 2)."""

def _git(top: Path, args: list[str], data: bytes | None = None, cap: int = 1 << 16) -> bytes:
    rc, out, err = run_git_bytes(top, args, input_data=data, limit=cap)
    if rc != 0:
        raise ImpactError(f"git {args[0]} failed: {err.decode(errors='replace').strip()[:200]}")
    return out

def _status_ok(status: str, old: tuple | None, new: tuple | None) -> bool:
    """Valid modes only: A adds, D deletes, M keeps the object kind (blob, link, tree, commit) and T changes it."""
    kinds = [e and _KIND.get(e[0], "invalid") for e in (old, new)]
    if "invalid" in kinds or status in "AD":
        return "invalid" not in kinds and [k is None for k in kinds] == [status == "A", status == "D"]
    return None not in kinds and (kinds[0] == kinds[1]) == (status == "M")

def _diff_records(out: bytes, order: dict[str, int], width: int, tick=lambda: None) -> dict[str, tuple]:
    """Parse `diff-tree --stdin -z`: one header per changed child, then one record or a delete/add type change."""
    rec = rb":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{%d}) ([0-9a-f]{%d}) ([ADMT])\0\.goodfence\0" % (width, width)
    header, recs, pos, last, zero = re.compile(rb"([0-9a-f]{%d})\0((?:%s){1,2})" % (width, rec)), {}, 0, -1, "0" * width
    while pos < len(out):
        tick()
        if (m := header.match(out, pos)) is None or order.get(child := m[1].decode(), -1) <= last:
            raise ImpactError("malformed git diff-tree output")
        items = [(st.decode(), *(None if e == ("000000", zero) else e for e in
                                  ((om.decode(), oo.decode()), (nm.decode(), no.decode()))))
                 for om, nm, oo, no, st in re.findall(rec, m[2])]
        if any({"000000", zero} & {*(old or ()), *(new or ())} or not _status_ok(st, old, new)
               for st, old, new in items) or (
                len(items) == 2 and len({_KIND[e[0]] for _, old, new in items for e in (old, new) if e}) != 2):
            raise ImpactError("inconsistent git diff-tree status")  # A delete/add pair must change the object kind.
        if sorted(x[0] for x in items) == ["A", "D"]:  # A type change can arrive as a complementary pair.
            items = [("T", *(x[1] for x in items if x[0] == "D"), *(x[2] for x in items if x[0] == "A"))]
        if len(items) != 1:
            raise ImpactError("malformed git diff-tree record group")
        recs[child], pos, last = items[0][1:], m.end(), order[child]
    return recs

def history(root: Path, since: datetime.date | None, limit: int) -> dict:
    deadline = time.monotonic() + DEADLINE_S
    def tick() -> None:
        if time.monotonic() > deadline:
            raise ImpactError("history deadline exceeded (10s)")
    def entry(commit: str) -> tuple[str, str] | None:
        out = _git(top, ["ls-tree", "-z", "--end-of-options", commit, "--", ".goodfence"])
        pattern = rb"([0-7]{6}) (?:blob|tree|commit) ([0-9a-f]{%d})\t\.goodfence\0" % len(tip)
        if out and (m := re.fullmatch(pattern, out)) is None:
            raise ImpactError("malformed git ls-tree framing")
        return (m[1].decode(), m[2].decode()) if out else None
    with git_revision_snapshot(), subprocess_deadline(DEADLINE_S):  # Discovery runs inside the overall deadline too.
        top, err = discover_git_toplevel(root)
        if top is None:
            raise ImpactError(err or f"not a Git repository: {root}")
        (shallow, err), (tip, head_err) = shallow_status(top), resolve_commit(top, "HEAD")
        if shallow or err or tip is None:
            raise ImpactError(err or ("shallow history is not supported" if shallow else f"unborn HEAD: {head_err}"))
        frame = len(tip) + 16  # Output caps follow N: one `timestamp oid` row, or up to two raw records per child.
        args = ["rev-list", "--first-parent", "--timestamp", f"--max-count={limit + 1}", "--end-of-options"]
        out = _git(top, [*args, tip, "--"], cap=(limit + 1) * frame)
        rows = [re.fullmatch(rb"([0-9]{1,12}) ([0-9a-f]{%d})" % len(tip), line) for line in out.split(b"\n")[:-1]]
        oids = [m[2].decode() for m in rows if m]
        if (not out.endswith(b"\n") or not 0 < len(rows) <= limit + 1 or None in rows
                or oids[0] != tip or len(set(oids)) < len(oids)):
            raise ImpactError("malformed git rev-list output")
        days = [datetime.datetime.fromtimestamp(int(m[1]), datetime.UTC).date() for m in rows]
        args = ["diff-tree", "--stdin", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv",
                "--no-abbrev", "--", ".goodfence"]
        data = "".join(f"{c} {p}\n" for c, p in zip(oids, oids[1:])).encode()
        order = {oid: k for k, oid in enumerate(oids[:-1])}
        recs = _diff_records(_git(top, args, data, cap=limit * 5 * frame), order, len(tip), tick)
        state = [entry(tip)]
        for k in range(1, len(oids)):  # An omitted header means the policy entry did not change.
            tick()
            if (rec := recs.get(oids[k - 1])) is not None and rec[1] != state[-1]:
                raise ImpactError("git diff-tree adjacency mismatch")
            state.append(rec[0] if rec else state[-1])
        if (entry(oids[-1]) if len(oids) > 1 else state[0]) != state[-1]:
            raise ImpactError("git policy seed mismatch")
        return _window(top, oids, days, state, since, limit, tick)

def _window(top, oids, days, state, since, limit, tick) -> dict:
    """Charge distinct policy trees newest-first, stop before tree 129 or the byte cap, then parse each once."""
    from goodfence.agent.prepush_refs import read_policy_tree_listings
    from goodfence.policy_diff import (POLICY_FILES, load_policy_from_tree, policy_listing_signature, waiver_expiry,
                                       waiver_rows_valid)
    tree = [s[1] if s and s[0] == "040000" else None for s in state] + [None]
    children, flags = min(limit, len(oids)), dict.fromkeys(("commit", "tree", "byte"), False)
    raw_listings, cand_sigs, blob_info = read_policy_tree_listings(top, tree, oids, children, TREE_CAP, POLICY_FILES, BYTE_CAP, tick, _git, cat_file_batch_check, policy_listing_signature, ImpactError)
    rep, listings, sizes, retained = {}, {}, {}, 0
    for k in range(-1, children):  # k == -1 charges the tip; each child k charges its parent's tree.
        tick()
        if (t := tree[k + 1]) is not None and t not in rep:
            if len(rep) == TREE_CAP:
                flags["tree"] = True
                break
            listing, sig = raw_listings[t], cand_sigs[t]
            unseen = sorted({e[1] for e in sig if e and e[0] == "blob"} - sizes.keys())
            if any(blob_info[o][0] != "blob" or blob_info[o][1] > BLOB_CAP for o in unseen):
                raise ImpactError("policy object is not a blob of at most 1 MiB")
            if sum(sizes.values()) + sum(blob_info[o][1] for o in unseen) > BYTE_CAP:
                flags["byte"] = True
                break
            sizes.update({o: blob_info[o][1] for o in unseen})
            rep[t], listings[t] = oids[k + 1], (listing, sig)
        retained = k + 1
    flags["commit"] = retained == children and len(oids) == limit + 1
    blobs, err = read_blobs_batch(top, sorted(sizes)) if sizes else ({}, None)
    if err or set(blobs) != set(sizes):
        raise ImpactError(err or "missing policy blob")
    texts = {oid: text for oid, raw in blobs.items() if (text := raw.decode("utf-8", "replace")).encode() == raw}
    parsed, by_sig = {}, {}
    for t, (listing, sig) in listings.items():  # Mode-only changes share a signature: no fetch, no parse.
        tick()
        if sig not in by_sig:
            need, bundle = {e[1] for e in sig if e and e[0] == "blob"}, None
            if need <= texts.keys() and all(e is None or e[0] == "blob" for e in sig):
                bundle, err = load_policy_from_tree(top, rep[t], prefetch=(listing, {o: texts[o] for o in need}))
                if bundle is None:
                    raise ImpactError(err or "policy load failed")
            by_sig[sig] = (bundle if bundle and not bundle.errors and waiver_rows_valid(bundle) else None, bool(sig[1]))
        parsed[t] = by_sig[sig]
    root = len(oids) <= limit and retained == len(oids)
    cov = {"commits_examined": retained, "root_reached": root, "policy_at_tip": tree[0] is not None,
           "policy_transitions": 0, "unparseable_snapshots": sum(1 for v in parsed.values() if v[0] is None),
           **{f"truncated_by_{name}_cap": flag for name, flag in flags.items()},
           "since": since.isoformat() if since else None, "omitted": dict.fromkeys(CLASSES, 0)}
    sig = [listings.get(tree[k], (b"", (None,) * 4))[1] for k in range(retained + 1)]  # No tree: four absent entries.
    bundle = [parsed.get(tree[k], (None,))[0] for k in range(retained + 1)]
    measured = dict.fromkeys(GIT_KEYS, 0)
    for k in reversed(range(retained - root)):  # Oldest first; the root has no comparable parent.
        tick()
        if since and days[k] < since or sig[k] == sig[k + 1]:
            continue
        cov["policy_transitions"] += 1
        if bundle[k] and bundle[k + 1] and bundle[k].has_baseline and bundle[k + 1].has_baseline:
            for cls in _compare(bundle[k + 1], bundle[k], days[k], measured):
                cov["omitted"][cls] += 1
    measured["open_expired_at_tip"] = None if not (bundle[0] and bundle[0].has_baseline) else sum(
        1 for row in bundle[0].waivers_raw if (waiver_expiry(row) or days[0]) < days[0])
    tick()  # Nothing is published after the overall deadline.
    return {"coverage": cov, "measured": measured if any(v[1] for v in parsed.values()) else None}

def _compare(p, c, day, m) -> set[str]:
    """Credit measured retirements between adjacent valid initialized bundles; return withheld classes."""
    from goodfence.clones import clone_waiver_covers, member_overlap
    from goodfence.layer_config import LAYER_ALL_RULE_IDS
    from goodfence.policy_diff import effective_fail_lines as fail, effective_warn_lines as warn, waiver_expiry
    from goodfence.policy_layers import layer_rules_equivalent, resolver_equal
    held: set[str] = set()
    def credit(cls, key, n, hold):
        held.update([cls] if n > 0 and hold else [])
        m[key] += n if n > 0 and not hold else 0
    oc, nc = p.config, c.config
    active = [w for w in c.waivers_raw if (waiver_expiry(w) or day) >= day]
    prior = {json.dumps(w, sort_keys=True, default=str) for w in p.waivers_raw}
    added = [(w["rule"].strip(), str(w.get("symbol", "*")).strip()) for w in active
             if json.dumps(w, sort_keys=True, default=str) not in prior]
    def replaced(rule: str, covers=lambda sym: True) -> bool:  # A new active permission can stand in for an allowance.
        return any(r == rule and (sym == "*" or covers(sym)) for r, sym in added)
    narrowed = not set(resolve_langs(oc.languages)) <= set(resolve_langs(nc.languages)) or any(
        set(getattr(nc, f)) - set(getattr(oc, f)) for f in ("exclude_dirs", "generated_globs", "vendor_globs"))
    old = {frozenset(f.members): f for f in p.baseline_families}
    new = {frozenset(f.members) for f in c.baseline_families}
    signed = [frozenset(v.get("members") or ()) for v in c.variants if str(v.get("signed", "")).strip()]
    has_predecessor, has_successor = member_overlap(old), member_overlap([*new, *signed])
    ambiguous = narrowed or p.detector != c.detector or any(key not in old and not has_predecessor(key) for key in new)
    clone_waivers = [w for w in active if w["rule"].strip() in RULES[4:6]]
    for key, f in ((key, f) for key, f in old.items() if key not in new):  # Disappearing member sets only.
        credit("clones", "clone_families", 1, ambiguous or has_successor(key)
               or any(clone_waiver_covers(str(w.get("symbol", "*")).strip(), f) for w in clone_waivers))
    gate_cut = narrowed or bool(set(oc.cycles_gate) - set(nc.cycles_gate))
    ocyc, ncyc = (b.baseline_doc.get("cycles") or {} for b in (p, c))
    for pkg in sorted(ocyc.keys() & ncyc.keys()):
        before, after = int(ocyc[pkg]["in_cycle"]), int(ncyc[pkg]["in_cycle"])
        hold = gate_cut or replaced("goodfence-cycle-new", lambda sym: sym.startswith(f"{pkg}::"))
        credit("cycles", "cyclic_module_units", before - after, hold)
        credit("cycles", "packages_acyclic", int(before > 0 and after == 0), hold)
    osup, nsup = (b.baseline_doc.get("suppressions") or {} for b in (p, c))
    for pkg in osup.keys() & nsup.keys():
        credit("suppressions", "suppression_units", int(osup[pkg]) - int(nsup[pkg]),
               narrowed or replaced("goodfence-suppression-grown", lambda sym: sym == f"suppressions.{pkg}"))
    size_hold = narrowed or replaced("goodfence-file-size-limit")  # Any file's waiver offsets a global tightening.
    credit("size", "warn_limit_tightenings", int(warn(c) < warn(p)), size_hold)
    credit("size", "hard_limit_tightenings", int(fail(c) < fail(p)), size_hold)
    rules = {r.id: r for r in nc.layer_rules}
    stable = {lang for lang in {k for r in oc.layer_rules for k in r.langs} if resolver_equal(oc, nc, lang)}
    same = {(r.id, lang) for r in oc.layer_rules if r.id in rules and layer_rules_equivalent(r, rules[r.id])
            for lang in r.langs if lang in stable}
    added_edges = {(k.rule, k.lang) for k in c.layer_edges - p.layer_edges}
    moved = {tuple(json.loads(w["symbol"])) for w in c.waivers_raw if w["rule"].strip() in LAYER_ALL_RULE_IDS}
    for key in p.layer_edges - c.layer_edges:  # Deleted or changed rules earn nothing.
        if (key.rule, key.lang) in same:
            credit("layers", "unresolved_rows" if key.kind == "unresolved" else "forbidden_rows", 1,
                   narrowed or (key.rule, key.lang) in added_edges or key.as_tuple() in moved)
    pw, cw = ({w["id"].strip(): w for w in b.waivers_raw} for b in (p, c))
    fresh = [cw[i] for i in cw.keys() - pw.keys()]
    for wid in pw.keys() - cw.keys():  # Same-ID renewals and edits earn nothing.
        rule, sym = pw[wid]["rule"].strip(), str(pw[wid].get("symbol", "*")).strip()
        hold = any(w["rule"].strip() == rule and str(w.get("symbol", "*")).strip() in (sym, "*") for w in fresh)
        if rule in LAYER_ALL_RULE_IDS and tuple(json.loads(sym)[:2]) not in same:
            hold = True
        credit("waivers", "waivers_closed", 1, hold)
        m["closed_already_expired"] += int(not hold and (waiver_expiry(pw[wid]) or day) < day)
    return held

def _month(text: str | None = None) -> int:
    now = datetime.datetime.now(datetime.UTC)  # Months are indexed as year * 12 + month - 1.
    return int(text[:4]) * 12 + int(text[5:7]) - 1 if text else now.year * 12 + now.month - 1

def _month_str(idx: int) -> str:
    return f"{idx // 12:04d}-{idx % 12 + 1:02d}"

def dump_counts(counts: dict) -> str:
    rows = sorted([month, 1, lang, rule, event, n] for (month, lang, rule, event), n in counts.items())
    return json.dumps(rows, separators=(",", ":"), ensure_ascii=True) + "\n"

def parse_counts(text: str | None) -> dict:
    """Validate the whole counts file; a missing file (None) is empty and anything malformed raises."""
    counts: dict = {}
    try:
        rows = [] if text is None else json.loads(text, parse_constant=float.fromhex)
        if text is not None and (len(text) > COUNTS_CAP or not text.isascii()
                                 or not isinstance(rows, list) or len(rows) > ROWS_CAP):
            raise ValueError
        for row in rows:
            if not (isinstance(row, list) and len(row) == 6 and isinstance(row[0], str) and row[0] >= "0001"
                    and re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", row[0]) and type(row[1]) is int and row[1] == 1
                    and row[2] in LANGS and row[3] in RULES and row[4] in EVENTS
                    and type(row[5]) is int and 1 <= row[5] <= COUNT_MAX) or (row[0], *row[2:5]) in counts:
                raise ValueError
            counts[(row[0], *row[2:5])] = row[5]
        if text is not None and dump_counts(counts) != text:  # Sorted, compact, unique and LF-terminated.
            raise ValueError
    except (ValueError, RecursionError, TypeError) as exc:
        raise ValueError("invalid local counts file") from exc
    return counts

def env_veto() -> bool:
    return bool(os.environ.get("CI") or os.environ.get("GOODFENCE_NO_LOCAL_METRICS"))

def repo_veto(root: Path) -> bool:
    """A marker in the worktree root or the pinned HEAD tree vetoes; any lookup error vetoes too."""
    top, err = discover_git_toplevel(root)
    try:
        os.lstat((top or root) / MARKER)
        return True
    except FileNotFoundError:
        tip = resolve_commit(top, "HEAD")[0] if top else None
    except OSError:
        return True
    return err is not None or top is not None and (tip is None or _committed_veto(top, tip))

@functools.lru_cache(maxsize=32)
def _committed_veto(top: Path, tip: str) -> bool:  # Immutable for a pinned HEAD, so cached once.
    rc, out, _ = run_git_bytes(top, ["ls-tree", "-z", "--end-of-options", tip, "--", MARKER])
    return rc != 0 or bool(out)

def _open(checked: Path | None, create: bool) -> tuple[Path, int]:
    """Only an explicit non-Git root bounds local state outside repositories."""
    if (checked is not None and discover_git_toplevel(checked)[0] is None
            and state_dir_path("impact").resolve().is_relative_to(checked.resolve())):
        raise UnsafePathError("local metrics state is inside the checked root")  # Checked before any creation.
    return _open_state_dir(("impact",), create=create, repo=checked)  # Worktrees and Git admin dirs always reject.

def _consented(fd: int) -> bool:
    return read_private_text(fd, ENABLED, 2) == "1\n"

def _bump(root: Path, lang: str, rule: str, event: str) -> None:
    path, fd = _open(root, False)
    try:  # This FD is ours until `_locked_rmw_at` takes custody; a negative probe short-circuits without the lock.
        if repo_veto(root) or not _consented(fd):
            return os.close(fd)
        now, marker = _month(), (discover_git_toplevel(root)[0] or root) / MARKER
    except BaseException:
        os.close(fd)
        raise
    def update(existing: str | None) -> str:
        if not _consented(fd) or os.path.lexists(marker):  # Recheck consent and the worktree at publication.
            raise PermissionError("local metrics consent withdrawn or vetoed")
        counts = {k: v for k, v in parse_counts(existing).items() if now - 11 <= _month(k[0]) <= now}
        if (n := counts.get(key := (_month_str(now), lang, rule, event), 0)) >= COUNT_MAX:
            raise ValueError("local count overflow")
        return dump_counts({**counts, key: n + 1})
    _locked_rmw_at(fd, path / COUNTS, "", update, default_mode=0o600, deadline=time.monotonic(),
                   max_bytes=COUNTS_CAP, private=True, lock_parent=True)

def attribute(findings) -> tuple[str, str] | None:
    """First exact rule among HARD FAIL `(rule, file, severity)` rows; conflicting or missing sites give `unknown`."""
    rows = [(r, f if isinstance(f, str) else "") for r, f, s in findings if s == "HARD FAIL"]
    for rule in RULES:
        if langs := {"rust" if posixpath.basename(f) == "Cargo.toml" else
                     SUFFIX_LANG.get(posixpath.splitext(f)[1].lower(), "unknown") for r, f in rows if r == rule}:
            return rule, langs.pop() if len(langs) == 1 else "unknown"

def _bounded(fn, deadline: float, wait: bool = True, ctx: contextvars.Context | None = None) -> None:
    """Run an optional observer that can neither raise nor delay the caller past `deadline` (at most one second)."""
    budget = min(1.0, max(0.0, deadline - time.monotonic()))
    def run() -> None:
        try:
            with subprocess_deadline(budget):
                fn()
        except Exception:
            pass
    try:  # The worker inherits the caller's context, so a pinned HEAD snapshot is reused rather than re-resolved.
        if budget > 0:
            worker = threading.Thread(target=(ctx or contextvars.copy_context()).copy().run, args=(run,), daemon=True)
            worker.start()
            worker.join(min(1.0, max(0.0, deadline - time.monotonic())) if wait else 0)  # Startup latency counts.
    except Exception:
        pass

def observe_check(repo: Path, findings) -> None:  # Policy evaluation already deduplicated these findings.
    if pick := attribute((f.rule, f.file, f.severity) for f in findings):
        _bounded(lambda: _bump(repo, pick[1], pick[0], "blocked"), _caller_deadline.get())

class Ready:
    """Stop-hook eligibility (consent, no veto) prepared alongside the checker; only a finished True counts."""
    def __init__(self, root: Path, deadline: float) -> None:
        self.ok, self.root, self.ctx = None, root, contextvars.copy_context()
        self.ctx.run(pin_revision_snapshot)  # The Stop parent pins one HEAD for both probe and observation.
        def probe() -> None:
            _, fd = _open(root, False)
            try:
                self.ok = _consented(fd) and not repo_veto(root)
            finally:
                os.close(fd)
        _bounded(probe, deadline, wait=False, ctx=self.ctx)
    def seed(self, hard_fails: list) -> list | None:
        pick = attribute((f.get("rule"), f.get("file"), f.get("severity")) for f in hard_fails)
        return list(pick) if self.ok is True and pick is not None else None
    def observe(self, deadline: float, pick, event: str) -> None:
        if self.ok is True and isinstance(pick, list) and len(pick) == 2 and pick[0] in RULES and pick[1] in LANGS:
            _bounded(lambda: _bump(self.root, pick[1], pick[0], event), deadline, ctx=self.ctx)

def _admin(enable: bool, disable: bool, reset: bool) -> int:
    """Administration acts on this OS user's state from any directory, including `$HOME`."""
    from goodfence.terminal import _require_interactive_tty
    cwd = Path.cwd()
    if enable and not _require_interactive_tty("impact --enable-local"):
        return 2
    if enable and (env_veto() or repo_veto(cwd)):
        raise ImpactError(VETOED)
    try:
        path, fd = _open(None, enable)  # Only enable creates the directory; revocation never does.
    except FileNotFoundError:
        return 0
    if enable:
        def grant(_: str | None) -> str:  # A veto that arrived after the first probe still wins under the lock.
            if repo_veto(cwd):
                raise ImpactError(VETOED)
            return "1\n"
        _locked_rmw_at(fd, path / ENABLED, "", grant, default_mode=0o600, max_bytes=2, private=True, lock_parent=True)
        print(*ENABLE_COPY, sep="\n")
        return 0
    try:
        with _flock(fd, time.monotonic() + DEADLINE_S):
            for name in [n for n in [ENABLED] * disable + [COUNTS] * reset if n in os.listdir(fd)]:  # Revoke first.
                if not private_leaf(os.stat(name, dir_fd=fd, follow_symlinks=False)):
                    raise UnsafePathError(f"refusing unsafe local metrics file {name!r}")
                os.unlink(name, dir_fd=fd)
                os.fsync(fd)
    finally:
        os.close(fd)
    return 0

def local_report(root: Path, since: datetime.date | None, explicit: bool, checked: bool = False) -> dict | None:
    """Read consent, vetoes and counts under the state lock without creating or pruning state."""
    counts, consent, vetoed, fd = {}, False, env_veto() or repo_veto(root), -1
    try:
        if not vetoed:
            _, fd = _open(root if checked else None, False)
            with _flock(fd, time.monotonic() + DEADLINE_S):
                if not (vetoed := repo_veto(root)):
                    consent, counts = _consented(fd), parse_counts(read_private_text(fd, COUNTS, COUNTS_CAP))
    except FileNotFoundError:
        pass  # A missing state directory holds no counts.
    finally:
        if fd >= 0:
            os.close(fd)
    if vetoed and explicit:
        raise ImpactError(VETOED)
    if vetoed or not (explicit or consent):
        return None
    now = _month()  # A mid-month --since starts at the next month; retention keeps twelve months.
    start = max(now - 11, -1 if since is None else since.year * 12 + since.month - 1 + (since.day > 1))
    inside, span = [(k[3], v) for k, v in counts.items() if start <= _month(k[0]) <= now], start <= now
    return {"coverage": {"first_month": _month_str(start) if span else None,
                         "last_month": _month_str(now) if span else None},
            "measured": {"blocked_checks": sum(v for e, v in inside if e == "blocked"),
                         "paired_clears": sum(v for e, v in inside if e == "fixed")}}

def card(doc: dict, local_only: bool) -> str | None:
    """One compact ASCII line of bucketed counts, or None when the selected source is unavailable."""
    name, keys = ("user_at_least", ("blocked_checks",)) if local_only else ("git_window_at_least", CARD_KEYS)
    if (source := doc["measured"]["local" if local_only else "git"]) is None:
        return None
    body = {k: max(b for b in (0, 1, 5, 20) if b <= source[k]) for k in keys}
    line = json.dumps({"v": 1, name: body}, separators=(",", ":"), ensure_ascii=True) + "\n"
    return line if len(line) <= 128 else None

def render_text(doc: dict) -> str:
    lines, cov, git, local = [], doc["coverage"]["git"], doc["measured"]["git"], doc["measured"]["local"]
    if cov is not None:
        n, t = cov["commits_examined"], cov["policy_transitions"]
        head = [f"{n} first-parent commit{'s' * (n != 1)} examined"]
        head.append("root reached" if cov["root_reached"] else "root not reached")
        head.extend(f"truncated by {c} cap" for c in ("commit", "tree", "byte") if cov[f"truncated_by_{c}_cap"])
        head.extend([f"since {cov['since']}"] if cov["since"] else [])
        lines += ["Git · " + " · ".join(head), f"Policy directory {'present' if cov['policy_at_tip'] else 'absent'} "
                  f"at tip · {t} policy transition{'s' * (t != 1)}"]
        lines += ["No initialized policy in window"] if git is None else [
            f"{_LABELS[key]:<31}  {'n/a' if git[key] is None else git[key]}" for key in GIT_KEYS]
        lines += [f"{'Unparseable policy snapshots':<31}  {cov['unparseable_snapshots']}",
                  "Conservatively omitted pairs · " + " · ".join(f"{c} {cov['omitted'][c]}" for c in CLASSES)]
    if local is not None:
        lc = doc["coverage"]["local"]
        lines += ["Local · this OS user, all participating repositories · "
                  + (f"{lc['first_month']} to {lc['last_month']}" if lc["first_month"] else "empty interval"),
                  f"{'Checks blocked':<31}  {local['blocked_checks']}",
                  f"{'Paired clears':<31}  {local['paired_clears']}"]
    return "\n".join(lines) + "\n"

class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # Usage errors exit 2 through the buffered error path.
        raise ImpactError(message)

def _options(argv: list[str]):
    p = _Parser(prog="goodfence impact", allow_abbrev=False, description=(
        f"Measured policy tightenings (--since YYYY-MM-DD, --max-commits 1-{MAX_COMMITS}) and opt-in local counts "
        "(--enable-local needs a TTY; disable keeps counts; reset keeps consent)"))
    mode = p.add_mutually_exclusive_group()
    for flag in ("--root", "--since", "--max-commits", "--git-only", "--local-only", "--json", "--export-anonymous",
                 "--enable-local", "--disable-local", "--reset-local"):
        (mode if flag.endswith("-only") else p).add_argument(flag, **(
            {"default": None} if flag in ("--root", "--since", "--max-commits") else {"action": "store_true"}))
    args = p.parse_args(argv)
    admin = args.enable_local + args.disable_local + args.reset_local
    if admin and (args.enable_local and admin > 1 or [args.root, args.since, args.max_commits] != [None] * 3
                  or args.git_only or args.local_only or args.json or args.export_anonymous):
        raise ImpactError("administration flags cannot be combined with report flags or each other")
    if args.local_only and (args.root is not None or args.max_commits is not None):
        raise ImpactError("--local-only does not accept --root or --max-commits")
    if args.max_commits is not None and not (re.fullmatch(r"[0-9]{1,4}", args.max_commits)
                                             and 1 <= int(args.max_commits) <= MAX_COMMITS):
        raise ImpactError(f"--max-commits must be an integer from 1 to {MAX_COMMITS}")
    try:
        if args.since is not None and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", args.since):
            raise ValueError
        return args, args.since and datetime.date.fromisoformat(args.since), int(args.max_commits or DEFAULT_COMMITS)
    except ValueError:
        raise ImpactError("--since must be a real YYYY-MM-DD date") from None

def run_impact_cli(argv: list[str]) -> int:
    export = "--export-anonymous" in argv  # Every export failure prints one fixed line: no paths or host errors.
    try:
        args, since, limit = _options(argv)
        if args.enable_local or args.disable_local or args.reset_local:
            return _admin(args.enable_local, args.disable_local, args.reset_local)
        root = Path(args.root or ".").absolute()
        git = {"coverage": None, "measured": None} if args.local_only else history(root, since, limit)
        try:
            with git_revision_snapshot():
                local = None if args.git_only else local_report(root, since, args.local_only, args.root is not None)
        except (OSError, ValueError) as exc:
            if args.local_only:
                raise ImpactError(f"local counts unavailable: {exc}") from None
            local = None  # Optional local data is omitted when unavailable.
        doc = {"schema": 1, **{k: {"git": git[k], "local": local and local[k]} for k in ("coverage", "measured")}}
        if export and (line := card(doc, args.local_only)) is None:
            raise ImpactError("empty export source")
    except (ImpactError, OSError, ValueError) as exc:
        sys.stderr.write(CARD_FAIL if export else f"goodfence impact: {exc}\n")
        return 2
    sys.stdout.write(line if export else json.dumps(doc, indent=2) + "\n" if args.json else render_text(doc))
    return 0
