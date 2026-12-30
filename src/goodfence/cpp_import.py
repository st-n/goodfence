"""Offline proposal, pinned comparison and append-only installation of C++ policy."""

from __future__ import annotations

import sys
from collections import Counter
from dataclasses import replace
from itertools import chain

from goodfence import compdb, layer_config, terminal, ue
from goodfence.agent import safeio
from goodfence.config import CONFIG_REL, CppLayerConfig, parse_config
from goodfence.langs import _cpp_resolve as cpp
from goodfence.import_session import Session, _Refused, _committed, _policy, _require, _worktree, open_session

_MANAGED = ("db-", "ue-")
_MARK = ue._MARK
_ENVELOPE = """
[layers.cpp]
include_roots = []
[[layers.forbid]]
id = "validation"
langs = ["cpp"]
from = ["**"]
to = ["**"]
reason = "Validate search fragment"
"""


def _log(message):
    print(message, file=sys.stderr)


def _search_tables(profiles):
    text = layer_config.format_cpp_config(CppLayerConfig((), search=profiles))
    return text.partition("\n\n")[2]


def _fragment(db, unreal):
    if unreal:
        if not unreal.rules:
            return "# No complete Unreal rule group\n"
        text = unreal.render_toml()
        cfg, error = parse_config(text)
        _require(not error and cfg.cpp == unreal.cpp and cfg.layer_rules == unreal.rules, "invalid UE fragment")
    else:
        text = _search_tables(db.profiles)
        cfg, error = parse_config(_ENVELOPE + text)
        _require(not error and cfg.cpp.search == db.profiles, "invalid search fragment")
    return text.rstrip("\n") + "\n"


class _GeneratedMisses(cpp._ClosureSink):
    """Advisory examples from literal misses in actual DB contexts only."""

    def __init__(self):
        self.samples = set()

    def record(self, ref):
        if ref.site.provenance not in ("quoted header miss", "angle header miss"):
            return
        name = ref.raw_operand[1:-1]
        if (layer_config.is_external_name("cpp", name) and
                {"build", "generated"} & set(name.lower().split("/")[:-1])):
            self.samples.add((ref.source, ref.site.line, name))
            if len(self.samples) > 16:
                self.samples.remove(max(self.samples))


def _report_misses(db, snapshot, config):
    audit = _GeneratedMisses()
    cfg = replace(config.cpp or CppLayerConfig(()), search=db.profiles)
    cpp.scan_cpp_layers(cfg, (), audit, paths=snapshot.all_repo_paths, blocked=snapshot.blocked,
                        eligible=frozenset(p for p, _ in db.tu_chains), read=snapshot.source_bytes,
                        raw_blobs={}, extracted={})
    for site in sorted(audit.samples):
        _log("generated-candidate " + layer_config.compact_json(site)[:2048])


def _coverage(db, snapshot, manual):
    """Check the actual selector language over the whole snapshot, including excluded seeds."""
    probes = cpp._Probes(cpp._ClosureSink())
    profiles = {p.id: p for p in db.profiles}
    plan = cpp._Selectors((p.id, p.from_globs) for p in db.profiles)
    other = cpp._Selectors([(True, manual)])
    remaining = set(db.tu_chains)
    for path in sorted(snapshot.all_repo_paths):
        if cpp._suffix(path) not in cpp.CPP_SEEDS:
            continue
        for key in plan.matching(path, probes.charge):
            p = profiles[key]
            item = path, (p.quote_roots, p.include_roots, p.system_roots)
            if item not in remaining:
                return "coverage"
            remaining.remove(item)
            if any(other.matching(path, probes.charge)):
                return "manual-profile-overlap"
    if remaining:
        return "coverage"


def _drift(config, snapshot, db, unreal):
    if unreal:
        drift = set(ue.verify_unreal(unreal, config, snapshot))
        if db and (reason := _coverage(db, snapshot, ())):
            drift.add(reason)
        return drift
    drift = set()
    profiles = config.cpp.search if config.cpp else ()
    if tuple(p for p in profiles if p.id.startswith(_MANAGED)) != db.profiles:
        drift.add("profiles")
    if any(r.id.startswith(_MANAGED) for r in config.layer_rules):
        drift.add("rules")
    manual = tuple(s for p in profiles if not p.id.startswith(_MANAGED) for s in p.from_globs)
    if reason := _coverage(db, snapshot, manual):
        drift.add(reason)
    return drift


def _missing(current, expected):
    existing = {p.id: p for p in current if p.id.startswith(_MANAGED)}
    _require(existing.items() <= {p.id: p for p in expected}.items(), "conflicting or stale managed tables")
    return tuple(p for p in expected if p.id not in existing)


def _combined(config, profiles, rules):
    search = config.cpp.search if config.cpp else ()
    return (len({p.id for p in search + profiles}), len({r.id for r in config.layer_rules + rules}))


def _merge(texts, config, snapshot, db, unreal, fragment):
    original = texts[CONFIG_REL]
    profiles = unreal.cpp.search if unreal else db.profiles
    rules = unreal.rules if unreal else ()
    extra_rules = _missing(config.layer_rules, rules)
    existing = config.cpp.search if config.cpp else ()
    extra = _missing(existing, profiles)
    if unreal:
        _require(not config.cpp or replace(config.cpp, search=()) == replace(unreal.cpp, search=()),
                 "incompatible Unreal globals")
        base = unreal.cpp
    else:
        base = config.cpp
    def ordered(rows):
        return tuple(sorted(rows, key=lambda row: row.id))

    expected = replace(config, cpp=replace(base, search=ordered(existing + extra)),
                       layer_rules=ordered(config.layer_rules + extra_rules))
    drift = _drift(expected, snapshot, db, unreal)
    if unreal and "inventory" in drift and _MARK not in original:
        drift.remove("inventory")
        marker = _MARK + unreal.inventory_sha256
    else:
        marker = ""
    _require(not drift, "incompatible managed policy or overlapping manual search")
    roots = [expected.cpp.include_roots]
    for p in expected.cpp.search:
        roots.extend((p.quote_roots, p.include_roots, p.system_roots))
    _require(all(cpp._root(r) in snapshot.dirs for r in chain.from_iterable(roots)), "missing C++ root")
    if not config.cpp:
        # An owner may already have committed the matching inventory comment.
        additions = fragment if marker else fragment.partition("\n")[2]
    else:
        additions = "\n\n".join(filter(None, (
            marker, _search_tables(extra), layer_config.format_layer_rules(extra_rules),
        )))
    if not additions:
        return original
    newline = "\r\n" if "\r\n" in original else "\n"
    appended = additions.rstrip("\n") + "\n"
    merged = original + newline + appended.replace("\n", newline)
    _require(_policy({**texts, CONFIG_REL: merged}) == expected, "cannot append without changing existing policy")
    return merged


def _diagnostics(db, unreal, proposal):
    counts = Counter(dict(proposal.audits))
    if db:
        for name in ("databases", "rows", "variants", "scope", "tus", "uncovered"):
            counts.setdefault(name, 0)
        for reason, digest in db.examples:
            _log(f"{reason} sha256={digest}")
        for path in db.uncovered[:16]:
            _log("uncovered " + ascii(path)[:2048])
        if counts["forced-header"]:
            _log("Forced header contents and transitive edges are outside the proposal.")
    if unreal:
        _log("UHT matching applies repository-wide.")
        counts["modules"] = sum(bool(name) for _, name, _, _ in unreal.inventory)
        counts["descriptors"] = len(unreal.inventory) - counts["modules"]
        seen = Counter()
        for row in chain(unreal.reports, unreal.recommendations):
            kind = row[0]
            seen[kind] += 1
            if kind in ("incoming", "portability") or seen[kind] <= 16:
                # Never print raw source operands or arbitrary descriptor field values.
                if kind in ("unresolved", "missing-marker") or kind.startswith("uht-") and len(row) == 4:
                    row = row[:-1]
                if kind == "tracked-takeover":
                    row = row[:3]
                _log(layer_config.compact_json(row)[:2048])
    _log(" ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for reason, n in sorted(proposal.manual):
        _log(f"manual {reason}={n}")


def _run(args):
    has_db = bool(args.db or args.colcon)
    _require(has_db or args.unreal, "supply --db, --colcon or --unreal")
    _require(has_db or not (args.map_prefix or args.scope), "--map-prefix and --scope require a database")
    _require(not args.scope or not (args.unreal or args.verify), "--scope conflicts with --unreal and --verify")
    if args.write and not terminal._require_interactive_tty("cpp-import --write"):
        return 2
    session = open_session(args, language="cpp")
    config, snapshot, drift = session.config, session.snapshot, session.drift
    if args.write:
        _require(args.unreal or config.cpp, "writing DB tables requires an existing C++ policy")
    db = None
    if has_db:
        db = compdb.import_db(snapshot, dbs=args.db, colcon=args.colcon, mappings=args.map_prefix,
                              scopes=args.scope, unreal=args.unreal)
        _require(db.status_code != 2, "invalid or unstable compilation database input")
    unreal = ue.propose_unreal(snapshot, db) if args.unreal else None
    proposal = unreal or db
    _require(proposal.status_code != 2, "invalid or unstable Unreal input")
    _diagnostics(db, unreal, proposal)
    fragment = _fragment(db, unreal)
    profiles = unreal.cpp.search if unreal else db.profiles
    sizes = _combined(config, profiles, unreal.rules if unreal else ())
    _log(f"combined profiles={sizes[0]} rules={sizes[1]}")
    if max(sizes) > 256:
        drift.add("policy-limit")
    if proposal.status_code:
        drift.add("incomplete")
    if args.verify:
        if unreal:
            for row in unreal.disclosures(config):
                _log(layer_config.compact_json(row))
        if not proposal.status_code:
            drift.update(_drift(config, snapshot, db, unreal))
    elif not unreal and not config.cpp:
        _log("Add [layers.cpp] with include_roots = [] and a reviewed C++ forbid rule.")
    if not unreal and db.profiles:
        _report_misses(db, snapshot, config)

    if args.write and not drift:
        merged = _merge(session.texts, config, snapshot, db, unreal, fragment)
        changed = session.publish(merged, proposal.verify_inputs)
        _log("Config updated." if changed else "Config already matches.")
        if changed and config.mode == "local":
            _log("Separate local pin review required. Inspect the diff before running goodfence policy accept.")
        return 0
    session.revalidate(proposal.verify_inputs)
    for reason in sorted(drift):
        _log("review " + reason)
    if not args.verify and not args.write:
        if drift and not fragment.startswith("# Partial"):
            fragment = "# Partial proposal - review required\n" + fragment
        if hasattr(sys.stdout, "buffer"):
            sys.stdout.buffer.write(fragment.encode())
        else:
            sys.stdout.write(fragment)
    _log("incomplete" if drift else "verified" if args.verify else "complete")
    return int(bool(drift))


def run_cpp_import(args) -> int:
    """Delay publication until all validation and input checks have succeeded."""
    try:
        return _run(args)
    except _Refused as exc:
        _log(f"cpp-import refused: {exc}")
    except (OSError, ValueError, RuntimeError, MemoryError, OverflowError):
        _log("cpp-import failed due to invalid, unsafe or changed inputs or an I/O error")
    return 2
