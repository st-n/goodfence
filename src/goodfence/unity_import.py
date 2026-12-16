"""Offline Unity discovery, managed policy installation and pinned verification."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import sys
import tomllib

from goodfence import git_io, import_session, terminal
from goodfence.config import CONFIG_REL
from goodfence.engine_config import Csharp, EngineOptions, format_engine
from goodfence.langs._unity_index import unity_index
from goodfence.layer_config import format_layer_rules
from goodfence.layers import LayerInputReadError, engine_context
from goodfence.policy_diff import resolve_policy_langs
from goodfence.policy_layers import UNITY_RULES, unity_rules

_SETTINGS = format_engine(EngineOptions(csharp=Csharp(unity=True)))
_PROPOSAL = _SETTINGS + "\n\n" + format_layer_rules(UNITY_RULES)


def _log(message):
    print(message, file=sys.stderr)


def _summary(index):
    source = Counter(role for roles in index.roles.values() for role in roles.source)
    dest = Counter(role for roles in index.roles.values() for role in roles.destination)
    scripts = sum(path.lower().endswith(".cs") for path in index.owners)
    _log(f"assemblies={len(index.names)} scripts={scripts} references={len(index.refs)}")
    for role in ("runtime", "editor", "tests", "default"):
        _log(f"{role} source={source[role]} destination={dest[role]}")
    unresolved = 0
    for ref in index.refs:
        if any(c.kind == "unresolved" for c in ref.candidates):
            unresolved += 1
            if unresolved <= 8:
                _log(f"unresolved external {ascii(ref.source)[:256]}:{ref.site.line} {ascii(ref.raw_operand)[:256]}")
    _log(f"unresolved={unresolved} notices={len(index.notices)}")
    for notice in index.notices[:8]:
        _log(ascii(notice)[:512])


def _prepare(session):
    """Append only absent tables and validate the complete result against the intended values."""
    cfg, texts = session.config, session.texts
    original = texts.get(CONFIG_REL, "")
    existing = unity_rules(cfg)
    if "csharp" not in resolve_policy_langs(cfg, None):
        return None, "C# disabled"
    if any(rule not in UNITY_RULES for rule in existing):
        return None, "conflicting unity- rule"
    missing = tuple(rule for rule in UNITY_RULES if rule not in existing)
    if len(cfg.layer_rules) + len(missing) > 256:
        return None, "policy-limit"
    additions = []
    if not cfg.engine.csharp.unity:
        if "csharp" in tomllib.loads(original).get("layers", {}):
            return None, "manual replacement of [layers.csharp] required"
        additions.append(_SETTINGS)
    if missing:
        additions.append(format_layer_rules(missing))
    if not additions:
        return original, None

    newline = "\r\n" if "\r\n" in original else "\n"
    fragment = "\n\n".join(additions).rstrip("\n") + "\n"
    merged = original + newline + fragment.replace("\n", newline)
    engine = replace(cfg.engine, csharp=replace(cfg.engine.csharp, unity=True))
    rules = tuple(sorted(cfg.layer_rules + missing, key=lambda rule: rule.id))
    expected = replace(cfg, engine=engine, layer_rules=rules)
    try:
        actual = import_session._policy({**texts, CONFIG_REL: merged})
    except import_session._Refused:
        return None, "cannot append managed tables to existing policy"
    if actual != expected:
        return None, "appending would change existing policy"
    return merged, None


def _worktree_head(repo):
    top, error = git_io.discover_git_toplevel(repo)
    if error or top not in (None, repo):
        raise ValueError("invalid Git root")
    if top is None:
        return None
    # An enclosing check may already have memoized the revision.
    with git_io.git_revision_snapshot():
        head, error = git_io.resolve_commit(repo, "HEAD")
    if not head or error:
        raise ValueError("cannot pin HEAD")
    return head


def _run(args):
    if args is None or (args.write and args.verify):
        return 2
    if args.write and not terminal._require_interactive_tty("unity-import --write"):
        return 2
    session = import_session.open_session(args, language="csharp")
    # Session pins verification to committed blobs. Publication uses live metadata
    # and additionally binds the checkout to the commit at discovery.
    head = _worktree_head(session.repo) if args.write else session.head

    def verify_inputs():
        if (args.write or args.verify) and head != _worktree_head(session.repo):
            raise import_session._Refused("HEAD changed")

    cfg = session.config
    index = unity_index(engine_context(session.snapshot, cfg, UNITY_RULES))
    _summary(index)
    drift = set(session.drift)
    if args.verify:
        if not cfg.engine.csharp.unity:
            drift.add("Unity disabled")
        if unity_rules(cfg) != UNITY_RULES:
            drift.add("managed rules")
    else:
        merged, conflict = _prepare(session)
        if conflict:
            drift.add(conflict)
    session.revalidate(verify_inputs)
    if args.write and not drift:
        changed = session.publish(merged, verify_inputs)
        _log("Config updated." if changed else "Config already matches.")
        if changed and cfg.mode == "local":
            _log("Inspect the diff before running goodfence policy accept to update the local pin.")
        return 0
    for reason in sorted(drift):
        _log("review required: " + reason)
    if not args.verify and not args.write:
        sys.stdout.write(_PROPOSAL)
    if args.verify and not drift:
        _log("verified")
    return int(bool(drift))


def run_unity_import(args) -> int:
    """Never echo descriptor bodies, arbitrary exception text or raw terminal escapes."""
    try:
        return _run(args)
    except import_session._Refused as exc:
        _log(f"unity-import refused: {exc}")
    except LayerInputReadError as exc:
        _log(f"unity-import: {exc.cause} at {ascii(exc.path)[:512]}")
        if exc.cause in ("unity-assembly-cycle", "unity-self-reference"):
            _log("cycle witness " + ascii(exc.detail)[:1024])
    except (OSError, ValueError, RuntimeError, MemoryError, OverflowError):
        _log("unity-import failed due to invalid, unsafe or changed inputs or an I/O error")
    return 2
