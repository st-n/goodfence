"""Portable git subprocess helpers, tree readers, and dot-dir-aware repository discovery."""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
from pathlib import Path

from goodfence.config import DEFAULT_EXCLUDE_DIRS, matches_any_glob

IGNORED_DIRS: frozenset[str] = frozenset(DEFAULT_EXCLUDE_DIRS) | frozenset({".git", ".goodfence"})
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GIT_C_ESCAPES: dict[str, int] = {
    '"': ord('"'),
    "\\": ord("\\"),
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
}


def _unquote_git_c_path(raw: str) -> str | None:
    """Decodes a git C-quoted `\"b/...\"` diff header (octal UTF-8 and C escapes) or returns `None`."""
    s = raw.removesuffix("\t")
    if len(s) < 2 or s[0] != '"' or s[-1] != '"':
        return None
    inner = s[1:-1]
    buf = bytearray()
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch != "\\":
            if ch == '"':
                return None
            buf.extend(ch.encode("utf-8"))
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = inner[i + 1]
        esc_byte = _GIT_C_ESCAPES.get(nxt)
        if esc_byte is not None:
            buf.append(esc_byte)
            i += 2
            continue
        if i + 3 < n and all(c in "01234567" for c in inner[i + 1 : i + 4]):
            val = int(inner[i + 1 : i + 4], 8)
            if val > 255:
                return None
            buf.append(val)
            i += 4
            continue
        return None
    decoded = buf.decode("utf-8", errors="replace")
    if not decoded.startswith("b/") or len(decoded) <= 2:
        return None
    return decoded[2:]


def run_git(repo: Path, args: list[str], *, input_data: bytes | None = None) -> tuple[int, str, str]:
    """Runs a git command in `repo` and returns `(returncode, stdout, stderr)`."""
    if input_data is not None:
        proc_b = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), *args],
            input=input_data,
            capture_output=True,
            check=False,
        )
        return (
            proc_b.returncode,
            proc_b.stdout.decode("utf-8", errors="replace"),
            proc_b.stderr.decode("utf-8", errors="replace"),
        )
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_git_bytes(repo: Path, args: list[str], *, input_data: bytes | None = None) -> tuple[int, bytes, bytes]:
    """Runs a git command in `repo` returning raw byte stdout/stderr."""
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        input=input_data,
        capture_output=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def resolve_git_worktree_paths(repo: Path) -> tuple[list[Path], str | None]:
    """Returns resolved absolute paths for all worktree toplevels, worktree git-dir, and git-common-dir."""
    rc, out, err = run_git(
        repo,
        ["rev-parse", "--path-format=absolute", "--show-toplevel", "--absolute-git-dir", "--git-common-dir"],
    )
    if rc != 0:
        return [], err.strip() or "git rev-parse failed for worktree paths"
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if len(lines) < 3:
        return [], f"unexpected git rev-parse output: {out!r}"
    roots: list[Path] = []
    seen: set[Path] = set()
    for p in lines[:3]:
        rp = Path(p).resolve()
        if rp not in seen:
            seen.add(rp)
            roots.append(rp)
    wt_rc, wt_out, _ = run_git_bytes(repo, ["worktree", "list", "--porcelain", "-z"])
    if wt_rc == 0:
        for rec in wt_out.split(b"\x00"):
            if rec.startswith(b"worktree "):
                wt_raw = rec[len(b"worktree ") :]
                if wt_raw:
                    rp = Path(os.fsdecode(wt_raw)).resolve()
                    if rp not in seen:
                        seen.add(rp)
                        roots.append(rp)
    return roots, None


def cat_file_batch_check(repo: Path, oids: list[str]) -> tuple[dict[str, tuple[str, int]], str | None]:
    """Queries `(obj_type, size)` for git object IDs via `git cat-file --batch-check` without reading content."""
    unique = sorted(set(oids))
    if not unique:
        return {}, None
    payload = ("\n".join(unique) + "\n").encode("ascii")
    rc, out_b, err_b = run_git_bytes(repo, ["cat-file", "--batch-check"], input_data=payload)
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or "git cat-file --batch-check failed"
    lines = out_b.splitlines()
    if len(lines) != len(unique):
        return {}, f"unexpected git cat-file --batch-check line count ({len(lines)} != {len(unique)})"
    info: dict[str, tuple[str, int]] = {}
    for oid, raw_line in zip(unique, lines):
        parts = raw_line.decode("ascii", errors="replace").split()
        if len(parts) >= 2 and parts[1] == "missing":
            return {}, f"missing git object `{oid}`"
        if len(parts) < 3:
            return {}, f"malformed git cat-file --batch-check line for `{oid}`: {raw_line!r}"
        info[oid] = (parts[1], int(parts[2]))
    return info, None


def peek_blob_prefix(repo: Path, oid: str, max_bytes: int = 8192) -> tuple[bytes, str | None]:
    """Streams at most `max_bytes` from `git cat-file blob <oid>` without buffering the whole blob."""
    proc = subprocess.Popen(
        ["git", "--no-optional-locks", "-C", str(repo), "cat-file", "blob", oid],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    buf = bytearray()
    try:
        assert proc.stdout is not None
        while len(buf) < max_bytes:
            chunk = proc.stdout.read(max_bytes - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        proc.stdout.close()
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        err_b = proc.stderr.read() if proc.stderr is not None else b""
        if proc.stderr is not None:
            proc.stderr.close()
    finally:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
    if not buf and proc.returncode not in (0, -13, -15):
        return b"", err_b.decode("utf-8", errors="replace").strip() or f"git cat-file blob failed for `{oid}`"
    return bytes(buf), None


def git_diff_raw_z(
    repo: Path,
    base: str,
    head: str,
) -> tuple[list[tuple[str, str, str, str, str, bytes]], str | None]:
    """Returns `(mode_base, mode_head, oid_base, oid_head, status, raw_path)` sorted by `raw_path`."""
    rc, out_b, err_b = run_git_bytes(
        repo, ["-c", "core.quotePath=false", "diff", "--raw", "-z", "--no-renames", "--no-abbrev", base, head]
    )
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git diff --raw failed for {base}..{head}"
    tokens = out_b.split(b"\x00")
    entries: list[tuple[str, str, str, str, str, bytes]] = []
    i = 0
    while i < len(tokens):
        meta_b = tokens[i]
        i += 1
        if not meta_b:
            continue
        if not meta_b.startswith(b":") or i >= len(tokens):
            return [], f"malformed git diff --raw -z record: {meta_b!r}"
        parts = meta_b[1:].decode("ascii", errors="replace").split()
        if len(parts) != 5:
            return [], f"malformed git diff --raw -z metadata: {meta_b!r}"
        raw_path = tokens[i]
        i += 1
        entries.append((parts[0], parts[1], parts[2], parts[3], parts[4], raw_path))
    entries.sort(key=lambda item: item[5])
    return entries, None


def list_tree_entries_raw(repo: Path, tree_or_rev: str) -> tuple[dict[bytes, tuple[str, str, str]], str | None]:
    """Returns `{raw_path_bytes: (mode, obj_type, oid)}` via `git ls-tree -r -z` without lossy decoding."""
    rc, out_b, err_b = run_git_bytes(repo, ["ls-tree", "-r", "-z", tree_or_rev])
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or f"git ls-tree failed for `{tree_or_rev}`"
    entries: dict[bytes, tuple[str, str, str]] = {}
    for rec in out_b.split(b"\x00"):
        if not rec:
            continue
        tab_idx = rec.find(b"\t")
        if tab_idx == -1:
            continue
        meta = rec[:tab_idx].decode("ascii", errors="replace").split()
        if len(meta) < 3:
            continue
        entries[rec[tab_idx + 1 :]] = (meta[0], meta[1], meta[2])
    return entries, None


def git_diff_literal_patch(repo: Path, base: str, head: str, raw_paths: list[bytes]) -> tuple[bytes, str | None]:
    """Runs `git --literal-pathspecs -c core.quotePath=false diff --text --no-ext-diff --no-textconv --full-index --no-renames --no-color`."""
    if not raw_paths:
        return b"", None
    cmd = [
        "git", "--no-optional-locks", "--literal-pathspecs", "-C", str(repo),
        "-c", "core.quotePath=false",
        "diff", "--text", "--no-ext-diff", "--no-textconv", "--full-index", "--no-renames", "--no-color",
        "--src-prefix=a/", "--dst-prefix=b/",
        base, head, "--", *[os.fsdecode(p) for p in raw_paths],
    ]
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        return b"", proc.stderr.decode("utf-8", errors="replace").strip() or "git diff patch failed"
    return proc.stdout, None


def git_grep_literal_word_z(repo: Path, rev: str, symbol: str) -> tuple[list[bytes], str | None]:
    """Runs `git grep -l -z -a -w -F -e <symbol> <rev>` and returns sorted raw paths with `<rev>:` stripped."""
    rc, out_b, err_b = run_git_bytes(repo, ["grep", "-l", "-z", "-a", "-w", "-F", "-e", symbol, rev])
    if rc == 1:
        return [], None
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git grep failed for `{symbol}`"
    prefix = rev.encode("ascii") + b":"
    paths = {rec[len(prefix) :] if rec.startswith(prefix) else rec for rec in out_b.split(b"\x00") if rec}
    return sorted(paths), None


def is_git_repo(repo: Path) -> bool:
    rc, out, _ = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    return rc == 0 and out.strip() == "true"


def resolve_git_toplevel(path: Path) -> Path | None:
    """Resolves `git rev-parse --show-toplevel` for `path`, or `None` if outside a git worktree."""
    rc, out, _ = run_git(path, ["rev-parse", "--show-toplevel"])
    if rc != 0 or not out.strip():
        return None
    return Path(out.strip()).resolve()


def resolve_git_dir(repo: Path) -> Path | None:
    """Resolves the per-worktree git admin directory (`git rev-parse --git-dir`)."""
    rc, out, _ = run_git(repo, ["rev-parse", "--git-dir"])
    if rc != 0 or not out.strip():
        return None
    raw = Path(out.strip())
    return (raw if raw.is_absolute() else (repo / raw)).resolve()


def is_shallow_repo(repo: Path) -> bool:
    rc, out, _ = run_git(repo, ["rev-parse", "--is-shallow-repository"])
    return rc == 0 and out.strip().lower() == "true"


def resolve_commit(repo: Path, ref: str) -> tuple[str | None, str | None]:
    rc, out, err = run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if rc != 0 or not out.strip():
        return None, err.strip() or f"cannot resolve commit `{ref}`"
    return out.strip(), None


def resolve_target_ref(
    repo: Path,
    cli_target: str | None = None,
    config_target: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolves protected target ref: `--target` > `.goodfence/config.toml` > `origin/HEAD` > error.

    Never falls back to `HEAD~1` or `@{upstream}`.
    """
    if cli_target and cli_target.strip():
        return cli_target.strip(), None
    if config_target and config_target.strip():
        return config_target.strip(), None
    rc, out, _ = run_git(repo, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc == 0 and out.strip():
        return out.strip(), None
    rc_full, out_full, _ = run_git(repo, ["symbolic-ref", "refs/remotes/origin/HEAD"])
    if rc_full == 0 and out_full.strip():
        return out_full.strip(), None
    return (
        None,
        "cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, "
        "or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)",
    )


def resolve_merge_base(
    repo: Path,
    target_ref: str | None,
    *,
    config_target: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolves `git merge-base HEAD <target>` and fails closed on shallow clones."""
    if not is_git_repo(repo):
        return None, "not a git repository"
    if is_shallow_repo(repo):
        return None, "shallow clone detected (`--is-shallow-repository=true`): fetch full history before running goodfence check"
    resolved_target, err = resolve_target_ref(repo, cli_target=target_ref, config_target=config_target)
    if err is not None or resolved_target is None:
        return None, err or "missing target ref"
    rc, out, mb_err = run_git(repo, ["merge-base", "HEAD", resolved_target])
    if rc != 0 or not out.strip():
        detail = mb_err.strip() or f"ref `{resolved_target}` not found or unrelated to HEAD"
        return None, f"cannot resolve `git merge-base HEAD {resolved_target}`: {detail}"
    return out.strip(), None


def compute_prospective_merge_tree(repo: Path, target_commit: str, head_ref: str = "HEAD") -> tuple[str | None, str | None]:
    """Computes the prospective merge tree OID `P` via `git merge-tree --write-tree <target> <head>`."""
    rc, out, err = run_git(repo, ["merge-tree", "--write-tree", target_commit, head_ref])
    if rc == 0:
        first_line = out.splitlines()[0].strip() if out.splitlines() else ""
        if len(first_line) >= 40:
            return first_line.split()[0], None
        return None, f"unexpected `git merge-tree --write-tree` output: {out.strip()!r}"
    if rc == 1:
        return None, f"merge conflict between `{head_ref}` and target `{target_commit[:12]}`; resolve conflicts before running CI check"
    return None, err.strip() or f"`git merge-tree --write-tree` failed (rc={rc})"


def list_tree_entries(repo: Path, tree_or_rev: str) -> tuple[list[tuple[str, str, str, str]], str | None]:
    """Lists `(mode, obj_type, oid, rel_path)` for all entries in `tree_or_rev` via `git ls-tree -r -z`."""
    rc, out_b, err_b = run_git_bytes(repo, ["ls-tree", "-r", "-z", tree_or_rev])
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git ls-tree failed for `{tree_or_rev}`"
    entries: list[tuple[str, str, str, str]] = []
    for rec in out_b.split(b"\x00"):
        if not rec:
            continue
        tab_idx = rec.find(b"\t")
        if tab_idx == -1:
            continue
        meta = rec[:tab_idx].decode("ascii", errors="replace").split()
        if len(meta) < 3:
            continue
        mode, obj_type, oid = meta[0], meta[1], meta[2]
        rel_path = rec[tab_idx + 1 :].decode("utf-8", errors="replace")
        entries.append((mode, obj_type, oid, rel_path))
    return entries, None


def read_blobs_batch(repo: Path, oids: list[str]) -> tuple[dict[str, bytes], str | None]:
    """Reads multiple git blob objects in one `git cat-file --batch` invocation."""
    unique = sorted(set(oids))
    if not unique:
        return {}, None
    payload = ("\n".join(unique) + "\n").encode("ascii")
    rc, out_b, err_b = run_git_bytes(repo, ["cat-file", "--batch"], input_data=payload)
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or "git cat-file --batch failed"
    result: dict[str, bytes] = {}
    pos = 0
    n = len(out_b)
    for oid in unique:
        nl = out_b.find(b"\n", pos)
        if nl == -1:
            return {}, f"truncated git cat-file --batch header for {oid}"
        header = out_b[pos:nl].decode("ascii", errors="replace").split()
        pos = nl + 1
        if len(header) >= 2 and header[1] == "missing":
            return {}, f"missing git blob object `{oid}`"
        if len(header) < 3 or header[1] != "blob":
            return {}, f"malformed or non-blob git cat-file --batch header for `{oid}`: {header!r}"
        size = int(header[2])
        if pos + size > n:
            return {}, f"truncated git cat-file --batch content for {oid}"
        result[oid] = out_b[pos : pos + size]
        pos += size + 1  # trailing newline after content
    return result, None


def read_git_file(repo: Path, rev: str, rel_path: str) -> tuple[str | None, str | None]:
    """Reads regular file `rel_path` at git revision or tree `rev`, returning `(None, None)` if absent."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    rc, out, err = run_git(repo, ["ls-tree", "-z", rev, "--", norm])
    if rc != 0:
        v_rc, _, v_err = run_git(repo, ["rev-parse", "--verify", f"{rev}^{{object}}"])
        if v_rc != 0:
            return None, f"invalid revision `{rev}`: {v_err.strip()}"
        return None, err.strip() or f"git ls-tree failed for {rev}:{norm}"
    recs = [r for r in out.split("\x00") if r]
    if not recs:
        return None, None
    tab_idx = recs[0].find("\t")
    if tab_idx == -1:
        return None, None
    meta = recs[0][:tab_idx].split()
    if len(meta) < 3:
        return None, None
    mode, obj_type, oid = meta[0], meta[1], meta[2]
    if obj_type != "blob" or mode not in ("100644", "100755"):
        return None, f"{norm} at `{rev}` is not a regular file (mode={mode}, type={obj_type})"
    rc2, content_b, err2 = run_git_bytes(repo, ["cat-file", "blob", oid])
    if rc2 != 0:
        return None, err2.decode("utf-8", errors="replace").strip() or f"git cat-file failed for {rev}:{norm}"
    return content_b.decode("utf-8", errors="replace"), None


def git_diff_name_status_z(
    repo: Path,
    rev_a: str,
    rev_b: str | None = None,
    *,
    rename_threshold: int = 90,
) -> tuple[list[tuple[str, str, str]], str | None]:
    """Returns `(status, old_path, new_path)` with `-z -M<threshold>%` between `rev_a` and `rev_b` (or worktree)."""
    args = ["diff", "--name-status", "-z", f"-M{rename_threshold}%", rev_a]
    if rev_b is not None:
        args.append(rev_b)
    rc, out_b, err_b = run_git_bytes(repo, args)
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git diff failed against {rev_a}"
    tokens = out_b.split(b"\x00")
    entries: list[tuple[str, str, str]] = []
    seen_new: set[str] = set()
    i = 0
    while i < len(tokens):
        raw_st = tokens[i].decode("ascii", errors="replace")
        i += 1
        if not raw_st:
            continue
        if raw_st.startswith(("R", "C")):
            if i + 1 >= len(tokens):
                break
            old_p = tokens[i].decode("utf-8", errors="replace")
            new_p = tokens[i + 1].decode("utf-8", errors="replace")
            i += 2
            entries.append((raw_st, old_p, new_p))
            seen_new.add(new_p)
        else:
            if i >= len(tokens):
                break
            path = tokens[i].decode("utf-8", errors="replace")
            i += 1
            entries.append((raw_st, path, path))
            seen_new.add(path)

    if rev_b is None:
        rc_u, out_u, err_u = run_git_bytes(repo, ["ls-files", "-z", "--others", "--exclude-standard"])
        if rc_u != 0:
            return [], err_u.decode("utf-8", errors="replace").strip() or "git ls-files failed"
        for rec in out_u.split(b"\x00"):
            rel = rec.decode("utf-8", errors="replace")
            if rel and rel not in seen_new:
                entries.append(("A", rel, rel))
                seen_new.add(rel)
    return entries, None


def git_added_lines_by_file(
    repo: Path,
    base_rev: str,
    *,
    head_tree: str | None = None,
) -> tuple[dict[str, list[tuple[int, str]]], str | None]:
    """Returns added `(line_no, line_text)` pairs for every modified/added file in `base_rev..head_tree` (or worktree)."""
    args = [
        "-c",
        "core.quotePath=false",
        "diff",
        "--text",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        base_rev,
    ]
    if head_tree is not None:
        args.append(head_tree)
    rc, out_b, err_b = run_git_bytes(repo, args)
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or f"git diff failed against {base_rev}"
    out = out_b.decode("utf-8", errors="replace")
    added: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    rem_old = 0
    rem_new = 0
    for raw_line in out.split("\n"):
        if rem_old > 0 or rem_new > 0:
            if raw_line.startswith("+") and rem_new > 0:
                if cur_file is not None:
                    added.setdefault(cur_file, []).append((cur_line, raw_line[1:]))
                cur_line += 1
                rem_new -= 1
                continue
            if raw_line.startswith("-") and rem_old > 0:
                rem_old -= 1
                continue
            if raw_line.startswith(" ") and rem_old > 0 and rem_new > 0:
                cur_line += 1
                rem_old -= 1
                rem_new -= 1
                continue
            if raw_line.startswith("\\ No newline at end of file"):
                continue
            rem_old = 0
            rem_new = 0

        if raw_line.startswith("diff --git "):
            cur_file = None
            continue
        if raw_line.startswith("Binary files ") and raw_line.endswith(" differ"):
            return {}, f"git diff reported binary difference (cannot inspect added lines): {raw_line}"
        if raw_line.startswith("+++ "):
            rest = raw_line[4:]
            if rest in ("/dev/null", "/dev/null\t"):
                cur_file = None
                continue
            if rest.startswith("b/"):
                cur_file = rest[2:].removesuffix("\t")
                continue
            unquoted = _unquote_git_c_path(rest)
            if unquoted is not None:
                cur_file = unquoted
                continue
            return {}, f"unparseable git diff header: {raw_line!r}"
        if raw_line.startswith("@@ "):
            m = _HUNK_RE.match(raw_line)
            if m is None:
                return {}, f"unparseable hunk header: {raw_line!r}"
            rem_old = int(m.group(2)) if m.group(2) is not None else 1
            cur_line = int(m.group(3))
            rem_new = int(m.group(4)) if m.group(4) is not None else 1
            continue

    if head_tree is None:
        rc_u, out_u, err_u = run_git_bytes(repo, ["ls-files", "-z", "--others", "--exclude-standard"])
        if rc_u != 0:
            return {}, err_u.decode("utf-8", errors="replace").strip() or "git ls-files failed"
        for rec in out_u.split(b"\x00"):
            if not rec:
                continue
            rel = rec.decode("utf-8", errors="replace")
            if rel in added:
                continue
            fpath = repo / os.fsdecode(rec)
            if not fpath.is_file() or fpath.is_symlink():
                continue
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return {}, f"cannot read untracked file `{rel}`: {exc}"
            raw_lines = text.split("\n")
            if raw_lines and raw_lines[-1] == "":
                raw_lines.pop()
            added[rel] = [(idx, ln) for idx, ln in enumerate(raw_lines, start=1)]
    return added, None


def _path_is_excluded(rel: str, excluded_dirs: frozenset[str], skip_globs: tuple[str, ...]) -> bool:
    parts = rel.split("/")
    if any(part in excluded_dirs for part in parts[:-1]):
        return True
    if skip_globs and matches_any_glob(rel, skip_globs):
        return True
    return False


def walk_tree_files(
    repo: Path,
    tree_or_rev: str,
    extensions: frozenset[str],
    *,
    exclude_dirs: tuple[str, ...] | frozenset[str] | None = None,
    generated_globs: tuple[str, ...] = (),
    vendor_globs: tuple[str, ...] = (),
) -> tuple[dict[str, str], str | None]:
    """Reads all regular source files matching `extensions` from git tree `tree_or_rev`, including dot-dirs.

    Only `.git`, `.goodfence`, and explicit `exclude_dirs`/`generated_globs`/`vendor_globs` are skipped.
    """
    entries, err = list_tree_entries(repo, tree_or_rev)
    if err is not None:
        return {}, err
    excluded = (frozenset(exclude_dirs) if exclude_dirs is not None else IGNORED_DIRS) | frozenset({".git", ".goodfence"})
    skip_globs = tuple(generated_globs) + tuple(vendor_globs)

    wanted: list[tuple[str, str]] = []
    for mode, obj_type, oid, rel in entries:
        if obj_type != "blob" or mode not in ("100644", "100755"):
            continue
        ext = posixpath.splitext(rel)[1].lower()
        if ext not in extensions:
            continue
        if _path_is_excluded(rel, excluded, skip_globs):
            continue
        wanted.append((rel, oid))

    blobs, blob_err = read_blobs_batch(repo, [oid for _, oid in wanted])
    if blob_err is not None:
        return {}, blob_err

    sources: dict[str, str] = {}
    for rel, oid in sorted(wanted):
        if oid not in blobs:
            return {}, f"missing git blob `{oid}` for `{rel}`"
        sources[rel] = blobs[oid].decode("utf-8", errors="replace")
    return sources, None


def _has_symlink_component(root: Path, rel: str) -> bool:
    cur = root
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def walk_repo_files(
    repo: Path,
    extensions: frozenset[str],
    *,
    exclude_dirs: tuple[str, ...] | frozenset[str] | None = None,
    generated_globs: tuple[str, ...] = (),
    vendor_globs: tuple[str, ...] = (),
) -> dict[str, str]:
    """Reads all non-ignored source files matching `extensions` relative to `repo`, including dot-dirs.

    Only `.git`, `.goodfence`, and configured `exclude_dirs`/`generated_globs`/`vendor_globs` are excluded.
    """
    sources: dict[str, str] = {}
    root = repo.resolve()
    excluded = (frozenset(exclude_dirs) if exclude_dirs is not None else IGNORED_DIRS) | frozenset({".git", ".goodfence"})
    skip_globs = tuple(generated_globs) + tuple(vendor_globs)

    if is_git_repo(root):
        rc, out_b, _ = run_git_bytes(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        if rc == 0:
            for rec in sorted({r for r in out_b.split(b"\x00") if r}):
                fs_rel = os.fsdecode(rec)
                ext = posixpath.splitext(fs_rel)[1].lower()
                if ext not in extensions:
                    continue
                if _path_is_excluded(fs_rel, excluded, skip_globs):
                    continue
                if _has_symlink_component(root, fs_rel):
                    continue
                fpath = root / fs_rel
                if not fpath.is_file():
                    continue
                try:
                    sources[fs_rel] = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
            return sources

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded and not (Path(dirpath) / d).is_symlink())
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for fname in sorted(filenames):
            ext = posixpath.splitext(fname)[1].lower()
            if ext not in extensions:
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            if _path_is_excluded(rel, excluded, skip_globs):
                continue
            try:
                sources[rel] = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return sources
