"""Task-scope lease schema, external custody primitives, and pure evaluation."""

from __future__ import annotations

import errno
import os
import stat

from goodfence.config_values import _has_control, _selectors, matches_any_glob, matches_guard
from goodfence.source_io import _DIR_FLAGS, _identity, UnsafePathError, file_signature, read_external_at

MAX_LEASE_BYTES, MAX_LEASE_REF_BYTES, MAX_LEASE_SELECTORS = 65_536, 1_024, 256
MAX_LEASE_SELECTOR_BYTES, MAX_LEASE_NESTING, _MAX_GIT_ENTRIES = 1_024, 8, 100_000

LEASE_RULES: frozenset[str] = frozenset({
    "goodfence-lease-out-of-scope", "goodfence-lease-new-file-forbidden",
    "goodfence-lease-max-files-exceeded", "goodfence-lease-invalid",
})
INVALID_REASONS: frozenset[str] = frozenset(
    "missing in-repository symlink unsafe-ancestor unsafe-file unsafe-administration oversize "
    "invalid-utf8 invalid-toml invalid-schema unknown-key invalid-selector invalid-value "
    "invalid-base ambiguous-base base-mismatch unsupported-index incomplete-comparison "
    "git-failure git-limit timeout changed-during-read".split()
)
_LEASE_KEYS = frozenset({"schema", "base", "allow_globs", "deny_globs", "max_touched_files", "forbid_new_files"})
_HEX_CHARS = frozenset("0123456789ABCDEFabcdef")
_BAD_BASE_CHARS = frozenset("^~:?*[\\")
_JSON_ESC = str.maketrans({"\\": "\\\\", '"': '\\"', "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"})

def _record(name: str, fields: str):
    names = tuple(fields.split())
    def __new__(cls, *args, **kw):
        if kw:
            args = (*args, *(kw.pop(k) for k in names[len(args):]))
        if kw or len(args) != len(names):
            raise TypeError(f"{name}() expects {len(names)} arguments")
        return tuple.__new__(cls, args)
    props = {f: property(lambda s, i=i: s[i]) for i, f in enumerate(names)}
    return type(name, (tuple,), {"__slots__": (), "__new__": __new__, "_fields": names, **props})


Lease = _record("Lease", "base allow_globs deny_globs max_touched_files forbid_new_files")
LeaseIssue = _record("LeaseIssue", "rule file symbol expected actual detail anchor")
LeaseResult = _record("LeaseResult", "base touched_files issues")
DirRecord = tuple[int, int, int, int]
AncestorTrail = tuple[tuple[str, DirRecord], ...]


class LeaseInputError(ValueError):
    """Typed failure preventing a usable lease evaluation or custody binding."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in INVALID_REASONS:
            raise ValueError(f"unknown lease failure reason: {reason!r}")
        self.reason = reason
        self.detail = detail or reason
        super().__init__(self.detail)


def _need(cond: object, reason: str, detail: str) -> None:
    if not cond:
        raise LeaseInputError(reason, detail)


def _jstr(s: str) -> str:
    if s.isascii() and s.isprintable() and '"' not in s and "\\" not in s:
        return f'"{s}"'
    out = ['"']
    for ch in s.translate(_JSON_ESC):
        c = ord(ch)
        if 0x20 <= c < 0x7F:
            out.append(ch)
        elif c <= 0xFFFF:
            out.append(f"\\u{c:04x}")
        else:
            hi, lo = divmod(c - 0x10000, 0x400)
            out.append(f"\\u{0xD800 + hi:04x}\\u{0xDC00 + lo:04x}")
    out.append('"')
    return "".join(out)

def _anchor(*parts: str) -> str:
    return "[" + ",".join(_jstr(p) for p in parts) + "]"

def serialize_lease_path(path: str) -> str:
    """Keep valid Unicode spellings; losslessly hex-encode paths with undecodable bytes."""
    try:
        path.encode("utf-8")
        return path
    except UnicodeEncodeError:
        return "./@bytes/" + path.encode("utf-8", "surrogateescape").hex()

def invalid_lease_issue(reason: str, detail: str = "", *, path: str = ".") -> LeaseIssue:
    if reason not in INVALID_REASONS:
        raise ValueError(f"unknown lease failure reason: {reason!r}")
    return LeaseIssue(
        "goodfence-lease-invalid", path, "task-scope", "valid external lease",
        reason, detail or reason, _anchor("lease/1", "invalid", reason),
    )

def invalid_lease_result(reason: str, detail: str = "", *, path: str = ".") -> LeaseResult:
    return LeaseResult(None, None, (invalid_lease_issue(reason, detail, path=path),))

def classify_base(base: object) -> tuple[str, str]:
    """Classify and pre-validate a lease base as oid, head, qualified, or short."""
    _need(isinstance(base, str) and base and len(base.encode("utf-8")) <= MAX_LEASE_REF_BYTES,
          "invalid-base", "lease base must be a nonempty bounded string")
    _need(not (_has_control(base) or base == "@" or base.startswith(("-", "/")) or base.endswith("/")
               or "//" in base or ".." in base or "@{" in base
               or any(ch.isspace() or ch in _BAD_BASE_CHARS for ch in base)), "invalid-base", "invalid lease base syntax")
    if all(ch in _HEX_CHARS for ch in base):
        _need(len(base) in (40, 64), "invalid-base", "unsupported hexadecimal base width")
        return "oid", base.lower()
    if base == "HEAD":
        return "head", "HEAD"
    if base.startswith("refs/"):
        _need(len(base) > 5, "invalid-base", "incomplete qualified ref")
        return "qualified", base
    return "short", base

def _check_toml_nesting(text: str) -> None:
    """Quote- and comment-aware bracket/brace nesting preflight before tomllib."""
    depth, i, n = 0, 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            nl = text.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
        elif ch in ('"', "'"):
            multi, esc = text.startswith(ch * 3, i), ch == '"'
            i += 3 if multi else 1
            while i < n and (multi or text[i] != "\n"):
                if esc and text[i] == "\\":
                    i += 2
                elif multi and text.startswith(ch * 3, i):
                    i += 3 + (i + 3 < n and text[i + 3] == ch) + (i + 4 < n and text[i + 3:i + 5] == ch * 2)
                    break
                elif not multi and text[i] == ch:
                    i += 1
                    break
                else:
                    i += 1
        elif ch in "[{":
            depth += 1
            _need(depth <= MAX_LEASE_NESTING, "invalid-toml", "lease nesting depth exceeded")
            i += 1
        else:
            depth = depth - 1 if (ch in "]}" and depth) else depth
            i += 1

def _parse_selector_array(data: dict[str, object], field: str, *, required: bool) -> tuple[str, ...]:
    if field not in data:
        _need(not required, "invalid-value", f"missing required field `{field}`")
        return ()
    raw_val = data[field]
    _need(isinstance(raw_val, list) and (not required or raw_val) and len(raw_val) <= MAX_LEASE_SELECTORS
          and all(isinstance(item, str) for item in raw_val), "invalid-value", f"invalid `{field}` array")
    try:
        return _selectors(data, field, "lease", empty=not required)
    except ValueError as exc:
        msg = str(exc)
        reason = "invalid-selector" if ("duplicate" in msg or "selector" in msg or "invalid value" in msg) else "invalid-value"
        raise LeaseInputError(reason, f"invalid selector in `{field}`") from exc

def _fast_parse_str_array(v: str) -> list[str] | None:
    pos, n, items = 1, len(v), []
    while True:
        while pos < n and v[pos] in " \t": pos += 1
        if pos >= n: return None
        if v[pos] == "]":
            rest = v[pos + 1:].lstrip(" \t")
            return None if (rest and rest[0] != "#") else items
        if items:
            if v[pos] != ",": return None
            pos += 1
            while pos < n and v[pos] in " \t": pos += 1
            if pos >= n or v[pos] == "]": return None
        if v[pos] not in ('"', "'") or (end := v.find(v[pos], pos + 1)) == -1: return None
        items.append(v[pos + 1:end])
        pos = end + 1

def _fast_parse_lease_toml(text: str) -> dict[str, object] | None:
    """Parse trivial flat ASCII lease TOML without importing tomllib; fall back on any nuance."""
    if (not text.isascii() or "\r" in text or "\\" in text or '"""' in text or "'''" in text
            or not text.replace("\n", " ").replace("\t", " ").isprintable()):
        return None
    out: dict[str, object] = {}
    for raw_line in text.split("\n"):
        if not (line := raw_line.lstrip(" \t")) or line[0] == "#": continue
        key_raw, eq, val_raw = line.partition("=")
        key, v = key_raw.rstrip(" \t"), val_raw.lstrip(" \t")
        if not eq or not v or key not in _LEASE_KEYS or key in out: return None
        if v[0] in ('"', "'"):
            end = v.find(v[0], 1)
            rest = v[end + 1:].lstrip(" \t") if end != -1 else "x"
            if end == -1 or (rest and rest[0] != "#"): return None
            out[key] = v[1:end]
        elif v[0] == "[":
            if (items := _fast_parse_str_array(v)) is None: return None
            out[key] = items
        else:
            tok = v.split("#", 1)[0].rstrip(" \t")
            if tok in ("true", "false"): out[key] = tok == "true"
            elif tok.isdigit() and len(tok) <= 18 and (tok == "0" or tok[0] != "0"): out[key] = int(tok)
            else: return None
    return out


def parse_lease(raw: bytes) -> Lease:
    """Strictly validate raw lease TOML bytes into an immutable Lease."""
    _need(isinstance(raw, (bytes, bytearray)), "invalid-value", "lease input must be bytes")
    _need(len(raw) <= MAX_LEASE_BYTES, "oversize", f"lease exceeds {MAX_LEASE_BYTES} bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LeaseInputError("invalid-utf8", "lease is not valid UTF-8") from exc
    data = _fast_parse_lease_toml(text)
    if data is None:
        _check_toml_nesting(text)
        import tomllib
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            raise LeaseInputError("invalid-toml", "malformed lease TOML") from exc
    _need(type(data.get("schema")) is int and data["schema"] == 1, "invalid-schema", "lease schema must be integer 1")
    _need(not (set(data) - _LEASE_KEYS), "unknown-key", "lease contains unsupported keys or tables")
    _, norm_base = classify_base(data.get("base"))
    allow_globs = _parse_selector_array(data, "allow_globs", required=True)
    deny_globs = _parse_selector_array(data, "deny_globs", required=False)
    max_touched, forbid_new = data.get("max_touched_files"), data.get("forbid_new_files", False)
    _need("max_touched_files" not in data or (type(max_touched) is int and max_touched > 0),
          "invalid-value", "max_touched_files must be a positive integer")
    _need(type(forbid_new) is bool, "invalid-value", "forbid_new_files must be a boolean")
    return Lease(norm_base, allow_globs, deny_globs, max_touched, forbid_new)

def lease_endpoints(entries) -> frozenset[str]:
    return frozenset(path for status, old, new in entries for path in ((old, new) if status.startswith(("R", "C")) else (new,)))

def lease_new_candidates(comparison) -> frozenset[str]:
    entries = comparison.tracked + comparison.staged
    return frozenset(n for s, _, n in entries if s.startswith(("A", "R", "C"))) | comparison.untracked

def evaluate_lease(lease: Lease, comparison, base_present: frozenset[str]) -> LeaseResult:
    """Evaluate a validated Lease against complete Comparison and base-leaf membership."""
    entries = comparison.tracked + comparison.staged
    if len(entries) + len(comparison.untracked) > _MAX_GIT_ENTRIES:
        raise LeaseInputError("git-limit", f"combined changed records exceed {_MAX_GIT_ENTRIES}")
    touched = lease_endpoints(entries) | comparison.untracked
    _need(len(touched) <= _MAX_GIT_ENTRIES, "git-limit", f"distinct lease endpoints exceed {_MAX_GIT_ENTRIES}")
    new_paths = (lease_new_candidates(comparison) - base_present) if lease.forbid_new_files else frozenset()
    issues: list[LeaseIssue] = []
    for path in sorted(touched):
        if matches_guard(path, lease.deny_globs):
            actual, detail = "explicitly denied", "This changed path matches deny_globs."
        elif not matches_any_glob(path, lease.allow_globs):
            actual, detail = "outside allow_globs", "This changed path does not match allow_globs."
        else:
            actual = detail = ""
        if actual:
            issues.append(LeaseIssue("goodfence-lease-out-of-scope", path, "task-scope",
                                     "allowed and not denied", actual, detail, _anchor("lease/1", "scope", path)))
        if path in new_paths:
            issues.append(LeaseIssue("goodfence-lease-new-file-forbidden", path, "task-scope", "existing base file",
                                     "new file", "forbid_new_files prohibits introducing paths absent from the lease base.",
                                     _anchor("lease/1", "new", path)))
    if lease.max_touched_files is not None and len(touched) > lease.max_touched_files:
        issues.append(LeaseIssue("goodfence-lease-max-files-exceeded", ".", "task-scope",
                                 f"<= {lease.max_touched_files} touched files", f"{len(touched)} touched files",
                                 "Touched file count exceeds max_touched_files.", _anchor("lease/1", "count")))
    return LeaseResult(comparison.base_oid, len(touched), tuple(issues))

def _dir_record(st: os.stat_result) -> DirRecord:
    return st.st_dev, st.st_ino, st.st_uid, st.st_mode

def _external_dir_ok(st: os.stat_result, *, immediate: bool) -> bool:
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()):
        return False
    return not (st.st_mode & 0o022) or (not immediate and st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX))

def parse_external_path(raw: str | os.PathLike[str]) -> tuple[str, tuple[str, ...], str]:
    """Validate raw external path spelling before normalization and expand relative paths via getcwd."""
    text = raw if isinstance(raw, str) else os.fspath(raw)
    _need(isinstance(text, str) and text and "\0" not in text, "invalid-value", "external path must be a nonempty string")
    _need(not text.endswith("/"), "unsafe-file", "external path cannot end with a separator")
    _need("//" not in text, "unsafe-ancestor", "external path contains repeated separators")
    parts = text[1:].split("/") if text.startswith("/") else text.split("/")
    _need(parts and parts[-1] not in ("", ".", ".."), "unsafe-file", "invalid external leaf component")
    _need(not any(part in ("", ".", "..") for part in parts[:-1]), "unsafe-ancestor", "external path contains traversal component")
    prefix = () if text.startswith("/") else tuple(part for part in os.getcwd().split("/") if part)
    full = prefix + tuple(parts)
    return "/" + "/".join(full), full[:-1], full[-1]

def _step_external_dir(fd: int, name: str, *, immediate: bool, expected: DirRecord | None = None) -> tuple[int, DirRecord]:
    verify = expected is not None
    try:
        lst = os.stat(name, dir_fd=fd, follow_symlinks=False)
        _need(not stat.S_ISLNK(lst.st_mode), "changed-during-read" if verify else "symlink", "symlinked external ancestor")
        _need(not verify or _dir_record(lst) == expected, "changed-during-read", "external ancestor changed")
        _need(verify or _external_dir_ok(lst, immediate=immediate), "unsafe-ancestor", "untrusted external ancestor directory")
        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    except LeaseInputError:
        raise
    except FileNotFoundError as exc:
        raise LeaseInputError("changed-during-read" if verify else "missing", "missing external ancestor") from exc
    except OSError as exc:
        reason = "changed-during-read" if verify else ("symlink" if exc.errno == errno.ELOOP else "unsafe-ancestor")
        raise LeaseInputError(reason, "cannot open external ancestor directory") from exc
    try:
        fst = os.fstat(child)
        rec = _dir_record(fst)
        _need(rec == (expected if verify else _dir_record(lst)) and _external_dir_ok(fst, immediate=immediate),
              "changed-during-read", "external ancestor changed during walk")
        return child, rec
    except BaseException:
        os.close(child)
        raise

def _walk_external(names: tuple[str, ...], expected: AncestorTrail | None = None) -> tuple[int, AncestorTrail]:
    verify = expected is not None
    reason = "changed-during-read" if verify else "unsafe-ancestor"
    try:
        fd = os.open("/", _DIR_FLAGS)
    except OSError as exc:
        raise LeaseInputError(reason, "cannot open root directory") from exc
    try:
        froot = os.fstat(fd)
        rec = _dir_record(froot)
        target = expected[0][1] if verify else rec
        _need(_dir_record(os.stat("/", follow_symlinks=False)) == target and rec == target, reason, "untrusted or changed root directory")
        _need(_external_dir_ok(froot, immediate=not names), reason, "untrusted root directory")
        trail: list[tuple[str, DirRecord]] = [("/", rec)]
        for idx, name in enumerate(names):
            exp = expected[idx + 1][1] if verify else None
            child, rec = _step_external_dir(fd, name, immediate=idx == len(names) - 1, expected=exp)
            os.close(fd)
            fd = child
            trail.append((name, rec))
        return fd, tuple(trail)
    except BaseException:
        os.close(fd)
        raise

open_external_parent = _walk_external

def verify_external_ancestors(parent_fd: int, trail: AncestorTrail) -> None:
    """Re-walk from / and verify every ancestor and the held parent descriptor are unchanged."""
    try:
        _need(_dir_record(os.fstat(parent_fd)) == trail[-1][1], "changed-during-read", "external parent directory changed")
        fd, _ = _walk_external(tuple(name for name, _ in trail[1:]), trail)
        try:
            _need(_identity(os.fstat(fd)) == _identity(os.fstat(parent_fd)), "changed-during-read", "external parent identity changed")
        finally:
            os.close(fd)
    except LeaseInputError:
        raise
    except OSError as exc:
        raise LeaseInputError("changed-during-read", "external ancestor became inaccessible") from exc

def check_not_in_boundaries(canonical_path: str, trail: AncestorTrail, leaf_identity: tuple[int, int] | None,
                            forbidden_paths: tuple[str, ...], forbidden_ids: frozenset[tuple[int, int]]) -> None:
    """Enforce both component-boundary containment and directory/leaf identity exclusion."""
    _need(not any(r == "/" or canonical_path == r or canonical_path.startswith(r + "/") for r in forbidden_paths),
          "in-repository", "external path lies inside a repository boundary")
    _need(not any((dev, ino) in forbidden_ids for _n, (dev, ino, _u, _m) in trail) and leaf_identity not in forbidden_ids,
          "in-repository", "external path aliases a repository boundary")

def read_external_lease(parent_fd: int, name: str) -> tuple[bytes, tuple[int, ...]]:
    """Read and validate an external lease file under an already-verified parent FD."""
    try:
        _need(not stat.S_ISLNK(os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode), "symlink", "lease path is a symlink")
        return read_external_at(parent_fd, name, limit=MAX_LEASE_BYTES)
    except LeaseInputError:
        raise
    except FileNotFoundError as exc:
        raise LeaseInputError("missing", "lease file does not exist") from exc
    except UnsafePathError as exc:
        reason = str(exc) if str(exc) in INVALID_REASONS else "unsafe-file"
        raise LeaseInputError(reason, f"lease file rejected ({reason})") from exc
    except OSError as exc:
        reason = "symlink" if exc.errno == errno.ELOOP else "unsafe-file"
        raise LeaseInputError(reason, "cannot read external lease file") from exc

def verify_external_leaf(parent_fd: int, name: str, signature: tuple[int, ...]) -> None:
    """Re-verify that the external leaf still matches its exact pre-read signature."""
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        raise LeaseInputError("changed-during-read", "lease file disappeared or became unreadable") from exc
    _need(file_signature(current) == signature, "changed-during-read", "lease file changed during evaluation")

def _check_output_leaf(parent_fd: int, name: str, lease_ref, *, expected_sig: tuple[int, ...] | None = None, verify: bool = False):
    _need((_identity(os.fstat(parent_fd)), name) != (lease_ref[0], lease_ref[1]), "unsafe-file", "output path aliases lease")
    try:
        st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        _need(not (verify and expected_sig is not None), "changed-during-read", "existing output file disappeared")
        return None, None, 0o600
    except OSError as exc:
        raise LeaseInputError("unsafe-file", "cannot inspect output file") from exc
    _need(not verify or (expected_sig is not None and file_signature(st) == expected_sig),
          "changed-during-read", "output file changed after preflight")
    _need(verify or not stat.S_ISLNK(st.st_mode), "symlink", "output leaf is a symlink")
    _need(verify or (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1 and not st.st_mode & 0o022),
          "unsafe-file", "existing output file is unsafe")
    leaf_id = _identity(st)
    _need(lease_ref[2] is None or leaf_id != lease_ref[2], "unsafe-file", "output leaf aliases lease")
    return (file_signature(st), leaf_id, stat.S_IMODE(st.st_mode))

class LeasedOutput:
    """Held external output destination with pre-publication custody revalidation."""

    __slots__ = ("parent_fd", "name", "mode", "_canonical", "_trail", "_sig", "_lease_ref", "_check_host", "_closed")

    def __init__(self, parent_fd, name, mode, canonical, trail, sig, lease_ref, check_host) -> None:
        self.parent_fd, self.name, self.mode = parent_fd, name, mode
        self._canonical, self._trail, self._sig = canonical, trail, sig
        self._lease_ref, self._check_host, self._closed = lease_ref, check_host, False

    def verify(self) -> None:
        _need(not self._closed, "changed-during-read", "output custody session is closed")
        verify_external_ancestors(self.parent_fd, self._trail)
        _, leaf_id, _ = _check_output_leaf(self.parent_fd, self.name, self._lease_ref, expected_sig=self._sig, verify=True)
        forbidden_paths, forbidden_ids = self._check_host()
        check_not_in_boundaries(self._canonical, self._trail, leaf_id, forbidden_paths, forbidden_ids)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            os.close(self.parent_fd)

def open_leased_output(raw_output, *, forbidden_paths, forbidden_ids, lease_ref, check_host) -> LeasedOutput:
    """Bind and validate an external leased report destination without creating parents."""
    canonical, ancestors, leaf = parse_external_path(raw_output)
    parent_fd, trail = open_external_parent(ancestors)
    try:
        sig, leaf_id, mode = _check_output_leaf(parent_fd, leaf, lease_ref)
        check_not_in_boundaries(canonical, trail, leaf_id, forbidden_paths, forbidden_ids)
        return LeasedOutput(parent_fd, leaf, mode, canonical, trail, sig, lease_ref, check_host)
    except BaseException:
        os.close(parent_fd)
        raise
