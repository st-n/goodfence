"""Read Git's pre-push protocol and check immutable objects against target authority."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import signal
import sys
import tempfile
import threading
import time

from goodfence import git_io, policy
from goodfence.agent.attach import MARKER_REL
from goodfence.agent.launch import subprocess_deadline
from goodfence.agent.prepush_refs import (
    MAX_BYTES, RefUpdate, Refusal, allowed_orphans, candidates, load_toml, parse, parse_batch_trees,
    remote_destination, same_remote_url, valid_ref,
)
from goodfence.agent.safeio import safe_read_repo_file
from goodfence.config import CONFIG_REL, NewerPolicyError, parse_config
from goodfence.config_values import matches_guard
from goodfence.policy_diff import _authority_bundle


def _check_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise Refusal("deadline exceeded")


@contextmanager
def _budget(timeout):
    # run_bounded carries the same absolute deadline through all Git calls.
    # Also interrupt CPU-bound policy scans in the command-line process.
    def expired(*_):
        raise Refusal("deadline exceeded")

    with subprocess_deadline(timeout) as deadline:
        _check_time(deadline)
        if (threading.current_thread() is not threading.main_thread()
                or not hasattr(signal, "setitimer") or signal.getitimer(signal.ITIMER_REAL)[0]):
            yield deadline
            return
        prior = signal.signal(signal.SIGALRM, expired)
        try:
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, deadline - time.monotonic()))
            yield deadline
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prior)


def _read_updates(deadline: float) -> bytes:
    raw = bytearray()
    while len(raw) <= MAX_BYTES:
        _check_time(deadline)
        if not select.select([0], [], [], max(0, deadline - time.monotonic()))[0]:
            raise Refusal("deadline exceeded")
        part = os.read(0, min(65536, MAX_BYTES + 1 - len(raw)))
        if not part:
            break
        raw.extend(part)
    return bytes(raw)


@dataclass(frozen=True)
class Git:
    root: Path
    bare: bool = False

    def read(self, *args: str, data=None, missing=False) -> bytes | None:
        rc, out, _ = git_io._git(self.root, list(args), input_data=data, bare=self.bare)
        if rc == 1 and missing:
            return None
        if rc:
            # Child diagnostics can contain arbitrary config, ref and URL bytes.
            raise Refusal("Git object or administration unavailable")
        return out

    def text(self, *args: str, **opts) -> str | None:
        out = self.read(*args, **opts)
        return None if out is None else os.fsdecode(out.removesuffix(b"\n"))

    def remote_ref(self, name, remotes):
        def symbolic(ref):
            return self.text("symbolic-ref", "-q", "--no-recurse", ref, missing=True)
        return remote_destination(name, remotes, symbolic)

    def resolve(self, name: str) -> str | None:
        return self.text("rev-parse", "-q", "--verify", "--end-of-options", name, missing=True)


@dataclass(frozen=True)
class Target:
    remote: str
    branch: str

    @property
    def tracking(self):
        return f"refs/remotes/{self.remote}/{self.branch}"


def _target(git, name, remotes):
    if not isinstance(name, str) or not name:
        raise Refusal("no policy target configured")
    for tier in candidates(name, remotes):
        if len(tier) == 2 and all(git.resolve(n) for n in tier):
            raise Refusal("ambiguous policy target")
        if len(tier) == 1 and git.resolve(tier[0]):
            if tier[0].startswith("refs/remotes/"):
                dest = git.remote_ref(tier[0], remotes)
                if not dest:
                    continue
                if name.endswith("/HEAD"):
                    name = dest
            break
    short = name.removeprefix("refs/remotes/")
    for remote in sorted(remotes | {"origin"}, key=len, reverse=True):
        if short.startswith(remote + "/"):
            target = Target(remote, short[len(remote) + 1:])
            break
    else:
        branch = short.removeprefix("refs/heads/")
        configured = git.text("config", "--get", f"branch.{branch}.remote", missing=True)
        default = next(iter(remotes)) if len(remotes) == 1 else "origin"
        target = Target(configured or default, branch)
    if not valid_ref(os.fsencode(target.tracking)):
        raise Refusal("invalid policy target")
    return target


def _local(admin: Path):
    back = git_io._admin_hint(admin / "gitdir")
    worktree = (back or admin).parent
    snapshot = {}
    pinned = policy.load_policy_from_worktree(worktree, pin_snapshot=snapshot)
    if not pinned.has_baseline:
        raise Refusal("local policy is missing")
    if pinned.errors or pinned.config.mode != "local" or policy.verify_local_policy_pin(worktree, current=snapshot):
        raise Refusal("local policy differs from its pin")
    return pinned


def _environment(root, admin, common):
    expected = {"GIT_DIR": admin, "GIT_COMMON_DIR": common, "GIT_WORK_TREE": root,
                "GIT_OBJECT_DIRECTORY": common / "objects"}
    try:
        if all(k not in os.environ or os.path.samefile(os.environ[k], v) for k, v in expected.items()):
            return
    except OSError:
        pass
    raise Refusal("Git environment does not match this repository")


def _objects(git, updates):
    ids = dict.fromkeys(oid for u in updates for oid in (u.new, u.old) if oid)
    if not ids:
        return {}
    ask = "".join(f"{oid}^{{}}\n" for oid in ids)
    rows = git.read("cat-file", "--batch-check", data=ask.encode()).splitlines()
    commits = {}
    for oid, row in zip(ids, rows, strict=True):
        fields = row.split()
        if len(fields) != 3 or fields[1] not in (b"tree", b"blob", b"commit"):
            raise Refusal("object unavailable, fetch first")
        commits[oid] = fields[0].decode() if fields[1] == b"commit" else None
    return commits


def _tips(git: Git, pushed):
    rows = git.read("for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/remotes")
    tips = {}
    if head := git.resolve("HEAD^{commit}"):
        tips["HEAD"] = head
    for row in rows.split(b"\n"):
        if row:
            oid, name = row.split(b" ", 1)
            tips[os.fsdecode(name)] = oid.decode()
    if len(tips) - int("HEAD" in tips) > 100_000:
        raise Refusal("too many branch refs")
    tips.update((oid, oid) for oid in pushed)
    return tips


def _policy_tree_blobs(git, tree_sizes, basenames):
    wanted = set(basenames)
    small = [t for t, sz in tree_sizes.items() if sz <= 1 << 16]
    entries: dict[str, dict[bytes, str]] = {}
    if small and sum(tree_sizes[t] for t in small) <= 4 << 20:
        out = git.read("cat-file", "--batch", data=("\n".join(small) + "\n").encode("ascii"))
        for t, raw_entries in parse_batch_trees(out, small, tree_sizes, len(small[0]) // 2, wanted, Refusal).items():
            seen: set[bytes] = set()
            found_map: dict[bytes, str] = {}
            for canon_mode, name_b, oid_hex in raw_entries:
                if name_b in seen:
                    raise Refusal("duplicate policy entry")
                seen.add(name_b)
                if (int(canon_mode, 8) & 0o170000) == 0o100000:
                    found_map[name_b] = oid_hex
            entries[t] = found_map
    names = tuple(b.decode("ascii") for b in basenames)
    for t in tree_sizes:
        if t in entries:
            continue
        listing = git.read("ls-tree", "-z", t, "--", *names)
        seen, found_map = set(), {}
        for rec in listing.split(b"\0"):
            if not rec:
                continue
            meta, sep, name_b = rec.partition(b"\t")
            parts = meta.split()
            if not sep or len(parts) != 3:
                raise Refusal("incomplete policy lookup")
            if name_b not in wanted:
                continue
            if name_b in seen:
                raise Refusal("duplicate policy entry")
            seen.add(name_b)
            mode_b = parts[0].lstrip(b"0") or b"0"
            if (all(48 <= b <= 55 for b in mode_b)
                    and (int(mode_b, 8) & 0o170000) == 0o100000 and parts[1] == b"blob"):
                found_map[name_b] = parts[2].decode("ascii")
        entries[t] = found_map
    return entries


def _policies(git, tips, required, remotes, newer=None):
    """`newer` also receives the refusal of each invalid tip whose policy needs an update."""
    # One batch covers all unique objects, even when thousands of tags point at HEAD.
    ids = list(dict.fromkeys(tips.values()))
    if not ids:
        return {}, set()
    paths = policy.POLICY_FILES
    basenames = tuple(p.removeprefix(".goodfence/").encode("ascii") for p in paths)
    ask = "".join(f"{oid}:.goodfence\n" for oid in ids)
    rows = git.read("cat-file", "--batch-check", data=ask.encode()).splitlines()
    if len(rows) != len(ids):
        raise Refusal("incomplete policy lookup")
    commit_tree, tree_sizes = {}, {}
    for oid, row in zip(ids, rows, strict=True):
        fields = row.split()
        if len(fields) == 3 and fields[1] == b"tree" and fields[2].isdigit() and len(fields[0]) in (40, 64):
            tree_oid = fields[0].decode("ascii")
            commit_tree[oid] = tree_oid
            tree_sizes[tree_oid] = int(fields[2])
    if not tree_sizes:
        return {}, set()
    tree_entries = _policy_tree_blobs(git, tree_sizes, basenames)
    cand_blobs = list(dict.fromkeys(b_oid for e in tree_entries.values() for b_oid in e.values()))
    valid_blobs: set[str] = set()
    if cand_blobs:
        b_rows = git.read("cat-file", "--batch-check", data=("\n".join(cand_blobs) + "\n").encode("ascii")).splitlines()
        if len(b_rows) != len(cand_blobs):
            raise Refusal("incomplete policy lookup")
        valid_blobs = {
            b_oid for b_oid, row in zip(cand_blobs, b_rows, strict=True)
            if len((f := row.split())) == 3 and f[1] == b"blob"
        }
    found, invalid, cache, blobs, targets = {}, set(), {}, {}, {}
    for oid in ids:
        tree_oid = commit_tree.get(oid)
        if not tree_oid:
            continue
        entries = tree_entries[tree_oid]
        key = tuple(b_oid if b_oid in valid_blobs else None for b_oid in (entries.get(b) for b in basenames))
        if not any(key[:2]):
            continue
        if key not in cache:
            texts = {}
            for path, blob in zip(paths, key, strict=True):
                if blob:
                    if blob not in blobs:
                        blobs[blob] = git.read("cat-file", "blob", blob)
                    texts[path] = blobs[blob]
            try:
                bundle = _authority_bundle({p: raw.decode() for p, raw in texts.items()}, [])
                if bundle.errors:
                    raise Refusal("invalid committed policy")
                doc = load_toml(bundle.config_text or "")
                allowed_orphans(doc)
                name = doc.get("target")
                if name and name not in targets:
                    targets[name] = _target(git, name, remotes)
                cache[key] = targets.get(name)
            except ValueError:
                cache[key] = False
            except NewerPolicyError as exc:
                cache[key] = exc
        if isinstance(cache[key], NewerPolicyError):
            if oid in required or newer is None:
                raise cache[key]
            newer[oid] = cache[key]
            invalid.add(oid)
            continue
        if cache[key] is False:
            if oid in required:
                raise Refusal("invalid committed policy")
            invalid.add(oid)
            continue
        found[oid] = cache[key]
    return found, invalid


def _attachment(git, admin, common, pushed, remotes, remote):
    packed = common / "packed-refs"
    if packed.exists() and packed.stat().st_size > 256 << 20:
        raise Refusal("packed-refs exceeds limit")
    tips = _tips(git, pushed)
    preferred = remote if remote in remotes else "origin"
    default = git.text("symbolic-ref", "-q", f"refs/remotes/{preferred}/HEAD", missing=True)
    required = pushed | {tips.get("HEAD"), tips.get(default)}
    newer = {}
    found, invalid = _policies(git, tips, required, remotes, newer)
    for directory in dict.fromkeys((admin, common)):
        try:
            marker = json.loads(safe_read_repo_file(directory, MARKER_REL))
        except FileNotFoundError:
            continue
        if not isinstance(marker, dict) or marker.get("mode") not in ("team", "local"):
            raise Refusal("invalid attachment marker")
        pinned = _local(directory) if marker["mode"] == "local" else None
        target = _target(git, marker.get("target"), remotes)
        if tips.get(target.tracking) in invalid:
            raise newer.get(tips[target.tracking]) or Refusal("invalid committed policy")
        return target, pinned

    owners = {name: found[oid] for name, oid in tips.items()
              if found.get(oid) and found[oid].tracking == name}
    head = found.get(tips.get("HEAD"))
    if head and head.tracking in owners:
        return head, None
    if newer:
        # Only the target and the default branch speak for this repository, not a trial of a later release elsewhere.
        speakers = [head.tracking] if head else []
        for name in dict.fromkeys((preferred, "origin")):
            named = git.text("symbolic-ref", "-q", f"refs/remotes/{name}/HEAD", missing=True)
            # After a rename on the server, origin/HEAD can name a branch that a prune removed.
            speakers += [named] if named in tips else [f"refs/remotes/{name}/main", f"refs/remotes/{name}/master"]
        for name in speakers:
            if refusal := newer.get(tips.get(name)):
                raise refusal
    if not found:
        return None, None
    if len(owners) == 1:
        return next(iter(owners.values())), None
    if default in owners:
        return owners[default], None
    if owners:
        raise Refusal("several branches claim the target, run goodfence attach")
    # A target can be absent before its first push. Never accept a weaker,
    # existing tracking branch that does not itself claim authority.
    target = head or next((t for t in found.values() if t), None)
    if not target or target.tracking in tips:
        raise (target and newer.get(tips[target.tracking])) or Refusal("no authoritative target, run goodfence attach")
    return target, None


@contextmanager
def _private_view(common, fmt, head):
    with tempfile.TemporaryDirectory(prefix="gf-prepush-") as name:
        root = Path(name).resolve()
        dot = root / ".git"
        (dot / "objects").mkdir(parents=True)
        (dot / "refs").mkdir()
        if (common / "info/attributes").exists():
            (dot / "info").mkdir()
            (dot / "info/attributes").write_bytes(safe_read_repo_file(common, "info/attributes"))
        (dot / "HEAD").write_text(head + "\n")
        config = "[core]\nrepositoryformatversion = 0\n"
        if fmt == "sha256":
            config = "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n"
        (dot / "config").write_text(config)
        # Git accepts C-quoted path elements, including colons and quotes.
        source = json.dumps(str(common / "objects"), ensure_ascii=False)
        token = git_io._object_source.set((root, source))
        try:
            yield Git(root)
        finally:
            git_io._object_source.reset(token)


def _config(git, oid):
    bundle, err = policy.load_policy_from_tree(git.root, oid)
    raw = bundle.config_text if bundle else None
    if err:
        raise Refusal("cannot read committed policy")
    return load_toml(raw or "")


def _subset(git, source, *, overlay=None, protected=()):
    """Build a policy-only base or apply the target policy to an orphan in private storage."""
    entries = []
    for oid in (source, overlay):
        if not oid:
            continue
        for row in git.read("ls-tree", "-rz", oid).split(b"\0"):
            if not row:
                continue
            path = os.fsdecode(row.split(b"\t", 1)[1])
            managed = path.startswith(".goodfence/")
            if overlay:
                keep = managed == (oid == overlay)
            else:
                keep = managed or matches_guard(path, tuple(protected))
            if keep:
                entries.append(row + b"\0")
    return _write_commit(git, entries)


def _write_commit(git, entries):
    # Git can freshen the mtime of an existing alternate when writing
    # identical trees. Build synthetic objects with no alternate visible.
    token = git_io._object_source.set(None)
    try:
        git.read("read-tree", "--empty")
        if entries:
            git.read("update-index", "--info-only", "-z", "--index-info", data=b"".join(entries))
        tree = git.text("write-tree", "--missing-ok")
        person = "goodfence <hook@example.invalid> 0 +0000"
        commit = f"tree {tree}\nauthor {person}\ncommitter {person}\n\npolicy\n"
        return git.text("hash-object", "-t", "commit", "-w", "--stdin", data=commit.encode())
    finally:
        git_io._object_source.reset(token)


def _project_policy(repo, oid):
    bundle, err = policy.load_policy_from_tree(repo, oid)
    if not bundle or not bundle.config_text:
        return bundle, err
    raw = bundle.config_text
    doc = load_toml(raw)
    allowed_orphans(doc)
    if "hooks" not in doc or parse_config(raw)[0] is not None:
        return bundle, err
    # S0's strict schema predates [hooks]. Project only this validated table
    # when necessary, verifying every other TOML value survives unchanged.
    doc.pop("hooks")
    stripped = re.sub(r"(?ms)^\s*\[hooks\][^\n]*\n.*?(?=^\s*\[|\Z)", "", raw)
    if load_toml(stripped) != doc or any(f.symbol != CONFIG_REL for f in bundle.errors):
        return bundle, err
    blobs = dict(zip(policy.POLICY_FILES, (stripped, bundle.baseline_text, bundle.variants_text, bundle.waivers_text)))
    return _authority_bundle(blobs, []), None


def _same_remote(git, target, remotes, args, repo_root):
    if not args:
        return True
    name, url = args
    if name in remotes and name == target.remote:
        return True
    if target.remote not in remotes:
        return False
    for flags in (["--push"], []):
        urls = git.text("remote", "get-url", *flags, "--all", "--", target.remote)
        if any(same_remote_url(url, candidate, repo_root) for candidate in urls.splitlines()):
            return True
    return False


def _merge_fallback_args(git, head, tip, base):
    person = "goodfence <hook@example.invalid> 0 +0000"

    def syn(oid, label, parent=None):
        tree = git.text("rev-parse", "--verify", "--end-of-options", f"{oid}^{{tree}}")
        line = f"parent {parent}\n" if parent else ""
        body = f"tree {tree}\n{line}author {person}\ncommitter {person}\n\n{label}\n"
        return git.text("hash-object", "-t", "commit", "-w", "--stdin", data=body.encode())

    b_syn = syn(base, "base")
    return syn(tip, "tip", b_syn), syn(head, "head", b_syn)


def _merge(git, head, tip, bases):
    # merge-tree may freshen existing trees and blobs even in an alternate.
    # Give the writer its own pack of the three input snapshots. Criss-cross
    # merges need ancestry too so Git can recursively merge the common bases.
    walk = ["--no-walk=unsorted", bases[0]] if len(bases) == 1 else []
    objects = git.read("rev-list", "--objects", "--no-object-names", *walk, tip, head)
    with tempfile.TemporaryDirectory(dir=git.root) as directory:
        pack = Path(directory) / "pack"
        pack.mkdir()
        git.read("pack-objects", "--window=0", "--compression=1", str(pack / "pack"), data=objects)
        token = git_io._object_source.set((git.root, json.dumps(directory, ensure_ascii=False)))
        try:
            base_args = ["merge-tree", "--write-tree", "--name-only", "--no-messages", "-z"]
            explicit = ["--merge-base=" + bases[0]] if len(bases) == 1 else []
            rc, out, err = git_io._git(git.root, [*base_args, *explicit, tip, head])
            if len(bases) == 1 and rc == 129 and (b"merge-base" in err or b"unknown option" in err):
                t_syn, h_syn = _merge_fallback_args(git, head, tip, bases[0])
                rc, out, err = git_io._git(git.root, [*base_args, t_syn, h_syn])
            if rc not in (0, 1) or not out.endswith(b"\0"):
                raise Refusal("merge unavailable")
            merged, *paths = out[:-1].split(b"\0")
            if bool(rc) != bool(paths):
                raise Refusal("incomplete merge")
            return merged.decode(), set(paths)
        finally:
            git_io._object_source.reset(token)


def _entries(git, tree):
    return {row.split(b"\t", 1)[1]: row + b"\0"
            for row in git.read("ls-tree", "-rz", tree).split(b"\0") if row}


def _overlay(git, tree, source, paths):
    entries = _entries(git, tree)
    for path in paths:
        entries.pop(path, None)
        if path in source:
            entries[path] = source[path]
    return _write_commit(git, entries.values())


def _ancestor(git, bases):
    bases.sort()
    if len(bases) == 1:
        return bases[0], set()
    if len(bases) == 2:
        a, b = bases
        common = (git.text("merge-base", "--all", a, b, missing=True) or "").splitlines()
        if common:
            merged, paths = _merge(git, b, a, common)
            return _overlay(git, merged, _entries(git, a), paths), paths
    first = _entries(git, bases[0])
    paths = set()
    for other in bases[1:]:
        entries = _entries(git, other)
        paths.update(p for p in first.keys() | entries.keys() if first.get(p) != entries.get(p))
    return bases[0], paths


def _topic(git, head, tip):
    bases = (git.text("merge-base", "--all", head, tip, missing=True) or "").splitlines()
    if not bases:
        return "orphan", tip
    if tip in bases:
        return "tree", tip
    ancestor, paths = _ancestor(git, bases)
    merged, conflicts = _merge(git, head, tip, [ancestor])
    paths.update(conflicts)
    if not paths:
        return merged, tip
    print("goodfence pre-push: conflicts with target, checked against target policy", file=sys.stderr)
    candidate = _overlay(git, merged, _entries(git, head), paths)
    base = _overlay(git, tip, _entries(git, ancestor), {p for p in paths if not p.startswith(b".goodfence/")})
    return candidate, base


def _plan(git, updates, target, same, tracking, commits):
    branch = os.fsencode("refs/heads/" + target.branch) if same else None
    tip = tracking or next((u.new for u in updates if u.remote == branch), None)
    evaluations = {}
    topics = {}
    heads = {commits[u.new] for u in updates if u.remote != branch and commits[u.new]}
    if tip and heads:
        data = ("\n".join(["^" + tip, *heads]) + "\n").encode()
        pending = set(git.text("rev-list", "--stdin", data=data).splitlines())
        topics.update((h, None) for h in heads - pending)
    for u in updates:
        head = commits[u.new]
        if head and head != u.new and u.remote.startswith(b"refs/heads/"):
            raise Refusal("branch is not a commit")
        if not head:
            if not u.remote.startswith(b"refs/tags/"):
                raise Refusal("missing object or branch is not a commit")
            print("goodfence pre-push: tag is not a commit", file=sys.stderr)
            continue
        if u.remote == branch:
            if u.old and commits[u.old] != u.old:
                raise Refusal("old remote tip is not a commit, fetch first")
            kind, base = ("tree", u.old or tracking) if u.old or tracking else ("first", head)
        else:
            if not tip:
                raise Refusal("policy target not available, fetch it or push it first")
            if head not in topics:
                topics[head] = _topic(git, head, tip)
            if topics[head] is None:
                continue
            kind, base = topics[head]
            if kind == "orphan" and u.remote not in allowed_orphans(_config(git, tip)):
                raise Refusal("no common ancestor with target")
        evaluations.setdefault((head, kind, base), []).append(u.remote)
    return evaluations


def _evaluate(git, head, kind, base, pinned):
    (git.root / ".git/HEAD").write_text(head + "\n")
    if kind == "first":
        protected = pinned.config.protected_globs if pinned else _config(git, head).get("protected_globs", [])
        base = _subset(git, head, protected=protected)
        candidate = head
    elif kind == "orphan":
        candidate = _subset(git, head, overlay=base)
        base = _subset(git, base)
    else:
        candidate = head if kind == "tree" else kind
    if not pinned:
        old = _config(git, base)
        new = _config(git, candidate)
        if (old and not new) or not git.resolve(candidate + ":" + policy.BASELINE_REL):
            return ["goodfence-baseline-invalid"]
        if allowed_orphans(new) - allowed_orphans(old):
            changes = git.read("diff-tree", "-r", "--no-commit-id", "--name-only", "-z", base, candidate)
            if any(os.fsdecode(p) not in policy.POLICY_FILES for p in changes.split(b"\0") if p):
                return ["goodfence-policy-mixed"]
    outcome = policy.evaluate_commit(git.root, base, candidate, pinned, _project_policy)
    if outcome.fatal_error:
        raise Refusal("commit evaluation failed")
    return [f.rule for f in outcome.findings if f.severity == "HARD FAIL"]


def _push(root, args, data, deadline):
    if "GIT_ALTERNATE_OBJECT_DIRECTORIES" in os.environ:
        raise Refusal("Git environment does not match this repository")
    bare = not (root / ".git").exists() and (root / "HEAD").is_file() and (root / "objects").is_dir()
    git = Git(root, bare)
    admin = Path(git.text("rev-parse", "--absolute-git-dir"))
    common = Path(git.text("rev-parse", "--path-format=absolute", "--git-common-dir"))
    fmt = git.text("rev-parse", "--show-object-format")
    if data is None:
        head = git.resolve("HEAD^{commit}")
        updates = [RefUpdate(b"refs/for/HEAD", head, None)] if head else []
        args = []
    else:
        updates = parse(data, {"sha1": 40, "sha256": 64}[fmt])
    _environment(root, admin, common)
    commits = _objects(git, updates)
    updates = [u for u in updates if not u.remote.startswith(b"refs/notes/")]
    if not updates:
        return 0
    remotes = set(git.text("remote").splitlines())
    pushed = {commits[oid] for u in updates for oid in (u.new, u.old) if oid and commits[oid]}
    target, pinned = _attachment(git, admin, common, pushed, remotes, args[0] if args else None)
    if not target:
        return 0
    if git.text("rev-parse", "--is-shallow-repository") != "false":
        raise Refusal("shallow repository, fetch full history")
    same = _same_remote(git, target, remotes, args, root if bare else Path(git.text("rev-parse", "--show-toplevel")))
    if same and any(not u.new and u.remote == os.fsencode("refs/heads/" + target.branch) for u in updates):
        raise Refusal("refusing to delete the policy target branch")
    updates = [u for u in updates if u.new]
    if not updates:
        return 0
    dest = git.remote_ref(target.tracking, remotes)
    if not dest:
        raise Refusal("invalid policy target")
    tip = git.resolve(dest + "^{commit}")
    rc = 0
    with _private_view(common, fmt, updates[0].new) as view:
        jobs = _plan(view, updates, target, same, tip, commits)
        for job in jobs:
            _check_time(deadline)
            with git_io.git_revision_snapshot():
                hard = _evaluate(view, *job, pinned)
            if hard:
                rules = sorted({r for r in hard if re.fullmatch("goodfence-[a-z0-9-]+", r)})
                print("goodfence pre-push: rc=1", *rules, file=sys.stderr)
                rc = 1
    return rc


def run_hook_pre_push(args=(), *, repo=None, data=None, timeout=120) -> int:
    """Two arguments are always opaque Git arguments, even when they start with '--'."""
    try:
        with _budget(timeout) as deadline, git_io.git_revision_snapshot():
            _check_time(deadline)
            manual = list(args) == ["--head"]
            if not manual and len(args) not in (0, 2):
                raise Refusal("expected a remote name and URL, --head, or no arguments")
            if manual or (data is None and sys.stdin.isatty()):
                data = None
            elif data is None:
                data = _read_updates(deadline)
            if data == b"":
                return 0
            result = _push((repo or Path.cwd()).resolve(), args, data, deadline)
            _check_time(deadline)
            return result
    except (Refusal, NewerPolicyError) as exc:
        print(f"goodfence pre-push: rc=2 {exc}", file=sys.stderr)
    except Exception:
        print("goodfence pre-push: rc=2 invalid repository or policy", file=sys.stderr)
    return 2
