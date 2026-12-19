"""Pure byte protocol and limits for Git's pre-push hook."""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import tomllib
import unicodedata
from urllib.parse import unquote_to_bytes

MAX_BYTES = 16 << 20
MAX_LINE = 8192
MAX_PENDING = 65_536


class Refusal(ValueError):
    """A fixed diagnostic safe to display without quoting input."""


@dataclass(frozen=True, slots=True)
class RefUpdate:
    remote: bytes
    new: str | None
    old: str | None


def valid_ref(name: bytes) -> bool:
    return (
        name.startswith(b"refs/") and not name.endswith(b".")
        and not re.search(rb"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{", name)
        and all(s and not s.startswith(b".") and not s.endswith(b".lock") for s in name.split(b"/"))
    )


def parse(data: bytes, width: int) -> list[RefUpdate]:
    if len(data) > MAX_BYTES or width not in (40, 64):
        raise Refusal("invalid input size or object format")
    if data and not data.endswith(b"\n"):
        raise Refusal("truncated input")
    updates = []
    pending = 0
    seen = set()
    zero = b"0" * width
    for raw in data.split(b"\n")[:-1]:
        line = raw.removesuffix(b"\r")
        if len(line) > MAX_LINE or re.search(rb"[\0-\x1f\x7f]", line):
            raise Refusal("overlong line or control byte")
        fields = line.rsplit(b" ", 3)
        if len(fields) != 4 or not fields[0].strip():
            raise Refusal("malformed input")
        local, new, ref, old = fields
        if not valid_ref(ref) or ref in seen:
            raise Refusal("invalid or duplicate remote ref")
        seen.add(ref)
        if any(len(s) != width or not re.fullmatch(b"[0-9a-f]+", s) for s in (new, old)):
            raise Refusal("bad object id")
        if (local == b"(delete)") != (new == zero):
            raise Refusal("inconsistent deletion")
        if new == old and new != zero:
            continue
        # Notes are validated but never scheduled for evaluation.
        if not ref.startswith(b"refs/notes/"):
            pending += 1
            if pending > MAX_PENDING:
                raise Refusal("too many pending refs")
        updates.append(RefUpdate(ref, None if new == zero else new.decode(), None if old == zero else old.decode()))
    return updates


def allowed_orphans(doc: dict) -> set[bytes]:
    table = doc.get("hooks", {})
    if not isinstance(table, dict) or table.keys() - {"allow_orphan_refs"}:
        raise Refusal("invalid hooks policy")
    refs = table.get("allow_orphan_refs", [])
    if not isinstance(refs, list) or any(not isinstance(r, str) or not valid_ref(r.encode()) for r in refs):
        raise Refusal("allow_orphan_refs requires exact refs")
    return {r.encode() for r in refs}


def python_template(exe: str, *, forward: bool) -> str:
    """The only difference from the pinned v0.12 template is argument forwarding."""
    py = shlex.quote(exe)
    args = ' "$@"' if forward else ''
    return (f"#!/bin/sh\n[ -x {py} ] || {{ echo 'goodfence: Python interpreter missing; "
            f"re-run goodfence attach' >&2; exit 2; }}\nexec {py} -E -P -m goodfence hook pre-push{args}\n")


def managed_python(raw: bytes) -> bool:
    try:
        text = raw.decode()
        command = shlex.split(text.splitlines()[-1])
        exe = command[1]
        return os.path.isabs(exe) and any(text == python_template(exe, forward=f) for f in (True, False))
    except (IndexError, ValueError):
        return False


def _ls_files_dir_error(err: bytes, check) -> str | None:
    try:
        check(err)
    except ValueError as exc:
        return str(exc)
    return None


def audit_records(records, out):
    out = out.removeprefix(b"\xef\xbb\xbf")
    fields = iter(out[:-1].split(b"\0"))
    for path in records:
        for key in (b"filter", b"working-tree-encoding"):
            if (next(fields, None), next(fields, None)) != (path, key) or next(fields, None) not in (b"unspecified", b"unset"):
                raise ValueError(f"unsupported {key.decode()} attribute for {os.fsdecode(path)!r}")
    if next(fields, None) is not None:
        raise ValueError("invalid Git attribute records")


def candidates(ref, remotes):
    """Each tuple is a tier. Multiple matches within a tier are ambiguous."""
    if ref in ("origin/HEAD", "refs/remotes/origin/HEAD"):
        return [(f"refs/remotes/origin/{name}",) for name in ("HEAD", "main", "master")]
    if ref.startswith("refs/"):
        return [(ref,)]
    remote = (f"refs/remotes/{ref}",)
    if any(ref.startswith(r + "/") for r in (*remotes, "origin")):
        return [remote]
    local = (f"refs/heads/{ref}", f"refs/tags/{ref}")
    return [remote, local] if "/" in ref else [local, (f"refs/remotes/origin/{ref}",)]


def remote_destination(name, remotes, symbolic):
    short = name.removeprefix("refs/remotes/")
    remote = max((r for r in (*remotes, "origin") if short.startswith(r + "/")),
                 key=len, default=short.partition("/")[0])
    for _ in range(8):
        if not name.startswith(f"refs/remotes/{remote}/"):
            return None
        dest = symbolic(name)
        if dest is None:
            return name
        name = dest
    return None


_SYMREF_NO_RECURSE_UNSUPPORTED: set[str] = set()


def read_loose_symref(common: Path, admin: Path, ref: str, read_at) -> tuple[int, bytes, bytes]:
    """Single-hop non-recursive loose symref reader for Git < 2.40 (pre-reftable)."""
    if ref != "HEAD" and (not ref.startswith("refs/") or not valid_ref(os.fsencode(ref))):
        return 128, b"", b"invalid symbolic ref"
    if (common / "reftable").exists():
        return 128, b"", b"reftable requires Git >= 2.40 for symbolic-ref --no-recurse"
    base = admin if ref == "HEAD" else common
    parts = ref.split("/")
    if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
        fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                try:
                    nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except OSError as exc:
                    if exc.errno in (errno.ENOTDIR, errno.ELOOP) and stat.S_ISLNK(
                        os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode
                    ):
                        raise OSError("refusing symlink in Git refs") from exc
                    raise
                os.close(fd)
                fd = nxt
            raw, _ = read_at(fd, parts[-1], 8192)
        except (FileNotFoundError, NotADirectoryError):
            return 1, b"", b""
        finally:
            os.close(fd)
    else:
        cur = base
        for part in parts:
            cur = cur / part
            try:
                st = cur.lstat()
            except FileNotFoundError:
                return 1, b"", b""
            if stat.S_ISLNK(st.st_mode):
                raise OSError("refusing symlink in Git refs")
        if not stat.S_ISREG(st.st_mode):
            return 1, b"", b""
        if st.st_size > 8192:
            raise OSError("symbolic ref exceeds 8192 bytes")
        raw = cur.read_bytes()
    line = raw.rstrip(b"\r\n")
    if b"\n" in line or b"\r" in line or b"\0" in line:
        return 128, b"", b"corrupt symbolic ref"
    if line.startswith(b"ref:"):
        target = line[4:].strip()
        if not target:
            return 128, b"", b"corrupt symbolic ref"
        return 0, target + b"\n", b""
    return 1, b"", b""


def symref_no_recurse(exe: str, common: Path, admin: Path, ref: str, call, read_at) -> tuple[int, bytes, bytes]:
    """Resolve a single symref hop via `symbolic-ref --no-recurse` or safe loose-ref fallback on Git < 2.40."""
    if exe not in _SYMREF_NO_RECURSE_UNSUPPORTED:
        rc, out, err = call(["symbolic-ref", "-q", "--no-recurse", ref])
        if rc != 129 or b"no-recurse" not in err:
            return rc, out, err
        _SYMREF_NO_RECURSE_UNSUPPORTED.add(exe)
    return read_loose_symref(common, admin, ref, read_at)


def parse_raw_tree_entries(
    body: bytes, raw_len: int, wanted: set[bytes] | frozenset[bytes] | dict[bytes, object], error_cls,
) -> list[tuple[bytes, bytes, str]]:
    """Parse raw Git tree bytes, returning `(canon_mode, name, oid_hex)` for entries in `wanted`."""
    cur, out = 0, []
    while cur < len(body):
        sp = body.find(b" ", cur)
        nul = body.find(b"\0", sp + 1) if sp > cur else -1
        if sp <= cur or nul <= sp + 1 or nul + 1 + raw_len > len(body):
            raise error_cls("malformed git tree object")
        mode_b, name_b = body[cur:sp], body[sp + 1:nul]
        oid_hex = body[nul + 1:nul + 1 + raw_len].hex()
        cur = nul + 1 + raw_len
        if not mode_b or any(b < 48 or b > 55 for b in mode_b):
            raise error_cls("malformed git tree object")
        if name_b in wanted:
            out.append((mode_b.lstrip(b"0") or b"0", name_b, oid_hex))
    return out


def parse_batch_trees(
    out: bytes, trees: list[str], sizes: dict[str, int], raw_len: int, wanted, error_cls, *, tick=None,
) -> dict[str, list[tuple[bytes, bytes, str]]]:
    """Parse `git cat-file --batch` tree records into matched `(canon_mode, name, oid_hex)` lists."""
    pos, result = 0, {}
    for t in trees:
        if tick is not None:
            tick()
        hdr = f"{t} tree {sizes[t]}\n".encode("ascii")
        start, end = pos + len(hdr), pos + len(hdr) + sizes[t]
        if not out.startswith(hdr, pos) or out[end:end + 1] != b"\n":
            raise error_cls("malformed git cat-file --batch tree response")
        result[t] = parse_raw_tree_entries(out[start:end], raw_len, wanted, error_cls)
        pos = end + 1
    if pos != len(out):
        raise error_cls("malformed git cat-file --batch tree response")
    return result


def read_policy_tree_listings(
    top: Path, tree: list[str | None], oids: list[str], children: int, tree_cap: int,
    policy_files: tuple[str, ...], byte_cap: int, tick, git_fn, batch_check_fn, sig_fn, error_cls,
) -> tuple[dict[str, bytes], dict[str, tuple], dict[str, tuple[str, int]]]:
    """Read up to `tree_cap` `.goodfence` trees in one `cat-file --batch` + one blob `batch-check`."""
    cand_rep: dict[str, str] = {}
    for k in range(-1, children):
        if (t := tree[k + 1]) is not None and t not in cand_rep and len(cand_rep) < tree_cap:
            cand_rep[t] = oids[k + 1]
    if not cand_rep:
        return {}, {}, {}
    width = len(oids[0])
    names = {p.removeprefix(".goodfence/").encode("ascii"): p for p in policy_files}
    tree_oids = sorted(cand_rep)
    info, err = batch_check_fn(top, tree_oids)
    if err or any(info[t][0] != "tree" for t in tree_oids):
        raise error_cls(err or "policy directory is not a tree object")
    small = [t for t in tree_oids if info[t][1] <= 1 << 16]
    listings: dict[str, bytes] = {}
    if small and sum(info[t][1] for t in small) <= byte_cap:
        sizes = {t: info[t][1] for t in small}
        payload = ("\n".join(small) + "\n").encode("ascii")
        limit = sum(sizes[t] + len(f"{t} tree {sizes[t]}\n") + 1 for t in small)
        out = git_fn(top, ["cat-file", "--batch"], payload, cap=limit)
        for t, raw_entries in parse_batch_trees(out, small, sizes, width // 2, names, error_cls, tick=tick).items():
            entries = []
            for canon_mode, name_b, oid_hex in raw_entries:
                m = int(canon_mode, 8)
                ft = m & 0o170000
                if ft == 0o100000:
                    mode, kind = ("100755" if m & 0o100 else "100644"), "blob"
                elif ft == 0o120000:
                    mode, kind = "120000", "blob"
                elif ft == 0o160000:
                    mode, kind = "160000", "commit"
                else:
                    mode, kind = "040000", "tree"
                entries.append(f"{mode} {kind} {oid_hex}\t{names[name_b]}\0".encode("ascii"))
            listings[t] = b"".join(entries)
    for t in tree_oids:
        if t not in listings:
            tick()
            listings[t] = git_fn(top, ["ls-tree", "-z", "--end-of-options", cand_rep[t], "--", *policy_files])
    sigs = {t: sig_fn(listings[t], width) for t in cand_rep}
    blobs = sorted({e[1] for s in sigs.values() for e in s if e and e[0] == "blob"})
    blob_info, err = batch_check_fn(top, blobs) if blobs else ({}, None)
    if err:
        raise error_cls(err)
    return listings, sigs, blob_info


def target_specs(repo, ref, run):
    if ref == "@":
        return ["HEAD"]
    if re.fullmatch(r"HEAD(?:[~^]\d*)*", ref):
        return [ref]
    rc, remotes, err = run(repo, ["remote"])
    if rc:
        raise ValueError(err.strip() or "Git remotes unavailable")
    tiers = candidates(ref, remotes.splitlines())
    names = [name for tier in tiers for name in tier]
    if not all(valid_ref(os.fsencode(n)) for n in names):
        return []
    rc, out, err = run(repo, ["for-each-ref", "--format=%(refname)", *names])
    if rc:
        raise ValueError(err.strip() or "Git refs unavailable")

    def symbolic(name):
        rc, text, err = run(repo, ["symbolic-ref", "-q", "--no-recurse", name])
        if rc not in (0, 1):
            raise ValueError(err.strip() or "invalid symbolic ref")
        return text.strip() if not rc else None

    present = set(out.splitlines())
    for tier in tiers:
        matches = present.intersection(tier)
        if len(matches) > 1:
            return []
        if matches:
            name = matches.pop()
            if not name.startswith("refs/remotes/"):
                return [name]
            if dest := remote_destination(name, remotes.splitlines(), symbolic):
                return [dest]
    return []


def hook_environment_warning():
    if (os.environ.get("GIT_CONFIG_GLOBAL", os.devnull) != os.devnull or
            any("GIT_CONFIG_" + k in os.environ for k in ("SYSTEM", "COUNT", "PARAMETERS"))):
        return "\n  WARNING: Git environment configuration may use another hooks path"
    return ""


def _native_template(text, exe):
    q = shlex.quote(exe)
    body = (f"[ -x {q} ] || {{ echo 'goodfence: native binary missing; re-run upgrade' >&2; exit 2; }}\n"
            f'exec {q} hook pre-push "$@"\n')
    header = r"#!/bin/sh\n# goodfence-managed-hook: native/v1\n# goodfence-binary-sha256: [0-9a-f]{64}\n"
    digest = hashlib.sha256(body.encode()).hexdigest()
    return bool(re.fullmatch(header + rf"(?:# goodfence-hook-body-sha256: {digest}\n)?" + re.escape(body), text))


def hook_health(path: Path):
    if not os.access(path, os.X_OK):
        return "WARN", "hooks: pre-push present but disabled"
    try:
        with path.open("rb") as f:
            raw = f.read(65537)
        text = raw.decode()
        exe = shlex.split(text.splitlines()[-1])[1]
        if len(raw) <= 65536 and os.path.isabs(exe) and (managed_python(raw) or _native_template(text, exe)):
            if Path(exe).is_file() and os.access(exe, os.X_OK):
                return "OK", "hooks: pre-push present (pre-push)"
            return "WARN", "hooks: pre-push interpreter or binary missing or disabled"
    except (OSError, IndexError, ValueError):
        pass
    return "WARN", "hooks: unrecognised pre-push hook"


def index_record(record):
    meta, sep, path = record.partition(b"\t")
    if not sep or not path:
        raise ValueError("invalid git ls-files stage record")
    mode = meta.partition(b" ")[0]
    if mode not in (b"100644", b"100755", b"120000", b"160000"):
        raise ValueError("invalid git ls-files mode")
    return path, {b"160000": "gitlink", b"120000": "symlink"}.get(mode, "")


_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def load_toml(text: str) -> dict:
    """Parse TOML, converting RecursionError to TOMLDecodeError and rejecting out-of-i64 integers."""
    try:
        doc = tomllib.loads(text)
    except RecursionError as exc:
        raise tomllib.TOMLDecodeError("TOML nesting too deep", text, 0) from exc
    stack: list[object] = [doc]
    while stack:
        val = stack.pop()
        if isinstance(val, dict):
            stack.extend(val.values())
        elif isinstance(val, list):
            stack.extend(val)
        elif isinstance(val, int) and not isinstance(val, bool) and not (_I64_MIN <= val <= _I64_MAX):
            raise tomllib.TOMLDecodeError("integer out of 64-bit signed range", text, 0)
    return doc


_ATTR_MONITORED_EXTS = (
    ".py", ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".cs", ".swift", ".kt", ".kts",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".wgsl", ".wesl", ".hlsl", ".hlsli",
    ".ush", ".usf", ".fxh", ".cginc", ".compute", ".gdshader", ".gdshaderinc",
    ".sh", ".bash", ".ps1", ".psm1", ".psd1",
)
_ATTR_MONITORED_FILES = frozenset({
    "cargo.toml", "cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock",
})


def _is_attr_monitored(raw: bytes) -> bool:
    path = os.fsdecode(raw).casefold()
    return (
        path.startswith(".goodfence/")
        or path.endswith(_ATTR_MONITORED_EXTS)
        or path.rpartition("/")[2] in _ATTR_MONITORED_FILES
    )


def audit_bom_gitattributes(repo: Path, tree_or_rev: str, run_git_bytes, read_blobs_batch) -> str | None:
    """Audit BOM-prefixed `.gitattributes` blobs that `git check-attr --source=<tree>` overlooks."""
    rc, out_b, _ = run_git_bytes(repo, ["ls-tree", "-r", "-z", "--end-of-options", tree_or_rev])
    if rc != 0 or not out_b:
        return None
    attr_oids: list[tuple[bytes, str]] = []
    records: list[bytes] = []
    for rec in out_b.split(b"\0"):
        if not rec:
            continue
        meta_b, sep, rel_b = rec.partition(b"\t")
        if not sep or not rel_b:
            continue
        parts = meta_b.split()
        if len(parts) < 3:
            continue
        mode, obj_type, oid_b = parts[0], parts[1], parts[2]
        if _is_attr_monitored(rel_b):
            records.append(rel_b)
        if obj_type == b"blob" and mode in (b"100644", b"100755") and (
            rel_b == b".gitattributes" or rel_b.endswith(b"/.gitattributes")
        ):
            attr_oids.append((rel_b, oid_b.decode("ascii", errors="replace")))
    if not attr_oids or not records:
        return None
    blobs, err = read_blobs_batch(repo, [oid for _, oid in attr_oids])
    if err is not None:
        return err
    if not any(blobs.get(oid, b"").startswith(b"\xef\xbb\xbf") for _, oid in attr_oids):
        return None
    records.sort()
    with tempfile.TemporaryDirectory(prefix="gf-boma-") as td_s:
        td = Path(td_s)
        (td / ".git" / "objects").mkdir(parents=True)
        (td / ".git" / "refs").mkdir()
        (td / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (td / ".git" / "config").write_text("[core]\nrepositoryformatversion = 0\n", encoding="utf-8")
        for rel_b, oid in attr_oids:
            rel = os.fsdecode(rel_b)
            segs = rel.split("/")
            if rel.startswith("/") or any(s in ("", ".", "..") for s in segs):
                return f"invalid .gitattributes path {rel!r}"
            dst = td / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(blobs.get(oid, b"").removeprefix(b"\xef\xbb\xbf"))
        body = b"\0".join(records) + b"\0"
        rc, out, err_b = run_git_bytes(
            td, ["check-attr", "--stdin", "-z", "filter", "working-tree-encoding"], input_data=body,
        )
        if rc or err_b or not out.endswith(b"\0"):
            return err_b.decode(errors="replace") or "Git attribute lookup failed"
        try:
            audit_records(records, out)
        except ValueError as exc:
            return str(exc)
    return None


def _percent_decode(text: str) -> str:
    raw = unquote_to_bytes(text)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return text


def _strip_trailing_slash_dot(s: str, preserve_root: bool) -> str:
    while True:
        if preserve_root and s == "/":
            break
        if s.endswith("/."):
            rest = s[:-2]
            s = "/" if (not rest and preserve_root) else rest
        elif len(s) > int(preserve_root) and s.endswith("/"):
            s = s[:-1]
        else:
            break
    if not preserve_root and s == ".":
        return ""
    return s


def _normalize_path_tail(s: str, preserve_root: bool) -> str:
    collapsed = re.sub(r"/+", "/", s)
    trimmed = _strip_trailing_slash_dot(collapsed, preserve_root)
    if not preserve_root:
        trimmed = trimmed.lstrip("/")
        trimmed = _strip_trailing_slash_dot(trimmed, False)
    if trimmed not in (".git", "/.git") and trimmed.endswith(".git"):
        trimmed = _strip_trailing_slash_dot(trimmed[:-4], preserve_root)
    return trimmed


def _normalize_host(raw: str) -> str:
    lower = raw.lower()
    return "github.com" if lower == "ssh.github.com" else lower


def _stat_dev_ino(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino) if st.st_ino != 0 else None


def _canonicalize_best(path: Path) -> tuple[Path, tuple[int, int] | None]:
    if path.exists():
        real = Path(os.path.realpath(path))
        return real, _stat_dev_ino(real)
    alt = Path(str(path) + ".git")
    if alt.exists():
        real = Path(os.path.realpath(alt))
        return real, _stat_dev_ino(real)
    cur = path
    tail: list[str] = []
    while True:
        parent = cur.parent
        if parent == cur:
            break
        tail.append(cur.name)
        if parent.exists():
            real = Path(os.path.realpath(parent))
            for part in reversed(tail):
                real = real / part
            return real, None
        cur = parent
    return path, None


def _parse_local_remote(raw: str, repo_root: Path) -> tuple[str, str, tuple[int, int] | None]:
    p = Path(raw)
    joined = p if p.is_absolute() else (repo_root / p)
    cleaned = Path(os.path.normpath(str(joined)))
    real, dev_ino = _canonicalize_best(cleaned)
    text = str(real).replace("\\", "/")
    return "local", _normalize_path_tail(text, text.startswith("/")), dev_ino


_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://(.*)$")


def remote_key(raw: str, repo_root: Path) -> tuple:
    """Canonical remote key for N-PP1 / Carbon F5 matching `rust/src/prepush/remote.rs`."""
    if m := _SCHEME_RE.match(raw):
        scheme = m.group(1).lower()
        rest = m.group(2)
        if scheme == "file":
            if rest.startswith("/"):
                local_raw = rest
            elif rest[:10].lower() == "localhost/":
                local_raw = rest[9:]
            else:
                local_raw = rest
            return _parse_local_remote(_percent_decode(local_raw), repo_root)
        authority, _, path_raw = rest.partition("/")
        hostport = authority.rsplit("@", 1)[-1]
        port: int | None = None
        if hostport.startswith("["):
            end = hostport.find("]")
            if end != -1:
                raw_host = hostport[1:end]
                tail = hostport[end + 1:]
                if tail.startswith(":") and tail[1:].isdigit():
                    port = int(tail[1:])
            else:
                raw_host = hostport
        elif ":" in hostport:
            h, p_str = hostport.rsplit(":", 1)
            if p_str.isdigit():
                raw_host, port = h, int(p_str)
            else:
                raw_host = hostport
        else:
            raw_host = hostport
        lower_host = raw_host.lower()
        if (
            (scheme, port) in (("http", 80), ("https", 443), ("git", 9418), ("ftp", 21), ("ftps", 990))
            or (scheme in ("ssh", "git+ssh", "ssh+git") and port == 22)
            or (scheme in ("ssh", "git+ssh", "ssh+git") and lower_host == "ssh.github.com" and port == 443)
        ):
            port = None
        host = _normalize_host(lower_host)
        folded = unicodedata.normalize("NFKC", _percent_decode(path_raw)).casefold()
        return ("net", host, port, _normalize_path_tail(folded, False))

    scp_host: str | None = None
    scp_path = ""
    if raw.startswith("[") and "]:" in raw:
        end = raw.index("]:")
        scp_host, scp_path = raw[1:end], raw[end + 2:]
    elif ":" in raw:
        colon = raw.index(":")
        left = raw[:colon]
        if left and "/" not in left and not (colon == 1 and left[0].isascii() and left[0].isalpha()):
            cand = left.rsplit("@", 1)[-1]
            if cand.startswith("[") and cand.endswith("]"):
                cand = cand[1:-1]
            if cand:
                scp_host, scp_path = cand, raw[colon + 1:]
    if scp_host is not None:
        folded = unicodedata.normalize("NFKC", _percent_decode(scp_path)).casefold()
        return ("net", _normalize_host(scp_host), None, _normalize_path_tail(folded, False))

    return _parse_local_remote(raw, repo_root)


def same_remote_url(a: str, b: str, repo_root: Path) -> bool:
    ka = remote_key(a, repo_root)
    kb = remote_key(b, repo_root)
    if ka[0] != kb[0]:
        return False
    if ka[0] == "net":
        return ka == kb
    return ka[1] == kb[1] or (ka[2] is not None and ka[2] == kb[2])


def doctor_hooks_row(toplevel: Path, hooks: Path, is_default: bool) -> tuple[str, str]:
    """Check effective `core.hooksPath` (including `GIT_CONFIG_*` env overrides) and hook health."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(toplevel), "config", "--get", "core.hooksPath"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "WARN", "hooks: cannot determine effective core.hooksPath"
    if proc.returncode == 0:
        effective = proc.stdout.strip()
        return "WARN", f"hooks: custom core.hooksPath={effective} overrides repository hooks"
    if proc.returncode != 1:
        return "WARN", "hooks: cannot determine effective core.hooksPath"
    if (hooks / "pre-push").is_file():
        return hook_health(hooks / "pre-push")
    if not is_default:
        return "WARN", f"hooks: custom core.hooksPath={hooks} has no pre-push"
    return "WARN", "hooks: no pre-push hook (opt-in via `goodfence attach --pre-push`)"


def stop_target_label(repo: Path, target: str, configured: str | None, run) -> tuple[str, bool]:
    """Keep an explicit target's spelling. Only a symbolic default merits the set-head hint."""
    origin = "refs/remotes/origin/HEAD"
    if configured and configured not in (origin, "origin/HEAD"):
        return configured, False
    if target in (origin, "origin/HEAD") and (names := target_specs(repo, target, run)):
        target = names[0]
    rc, ref, _ = run(repo, ["symbolic-ref", "-q", origin])
    return target, not rc and target.startswith("refs/remotes/origin/") and target == ref.rstrip("\n")


def origin_head_warning(repo: Path, target: str | None, run, resolve, display) -> str | None:
    """Probe the exact remote HEAD without the normal main/master fallback."""
    origin = "refs/remotes/origin/HEAD"
    rc, ref, _ = run(repo, ["symbolic-ref", "-q", origin])
    if rc not in (0, 1) or (not rc and not ref.startswith("refs/remotes/origin/")):
        return None
    branch = ref.rstrip("\n").removeprefix("refs/remotes/") if not rc else None
    status, oid, _ = run(repo, ["rev-parse", "--verify", "-q", "--end-of-options", origin + "^{commit}"])
    if status == 1 and branch and run(repo, ["show-ref", "--verify", "--quiet", origin])[0] == 1:
        return f"git: origin/HEAD is dangling ({display(branch)} is missing). Run `git remote set-head origin -a`."
    if status or not target:
        return None
    name = target.removeprefix("refs/remotes/")
    if name in (branch, "origin/HEAD"):
        return None
    configured = resolve(repo, target)[0]
    different_branch = branch and name.startswith("origin/")
    if not configured or (oid.strip() == configured and not different_branch):
        return None
    return (f"git: origin/HEAD ({display(branch or 'origin/HEAD')} {oid[:12]}) differs from configured target "
            f"({display(target)} {configured[:12]}). This may be intentional or origin/HEAD may be stale. "
            "If the default branch moved, run `git remote set-head origin -a`.")
