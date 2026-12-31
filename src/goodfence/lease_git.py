"""Lightweight Git execution, administrative verification, sessions, and standalone lease CLI."""

from __future__ import annotations

import _signal
import os
import posixpath
import select
import stat
import sys
import time

from goodfence.lease import (
    LeaseInputError, LeaseResult, _jstr, _need, _record, check_not_in_boundaries, classify_base, evaluate_lease,
    invalid_lease_result, open_external_parent, open_leased_output, parse_external_path, parse_lease,
    read_external_lease, serialize_lease_path, verify_external_ancestors, verify_external_leaf,
)
from goodfence import git_records
from goodfence.source_io import _read_at, _DIR_FLAGS, _READ_FLAGS, _identity, file_signature, git_ceiling, sticky_temp

LEASE_DEADLINE_SECONDS, MAX_CONCURRENT_GIT = 2.0, 4
MAX_REGISTERED_WORKTREES, MAX_GIT_POINTER_BYTES = 1_024, 8_192
_MAX_CFG, _MAX_BYTES, _MAX_ENTRIES, _MAX_ERR, _MAX_AUX = 65_536, 128 * 1024**2, 100_000, 65_536, 1024**2
_SEARCH_FLAGS = getattr(os, "O_PATH", getattr(os, "O_SEARCH", os.O_RDONLY)) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_BASE_FLAGS = ("--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "advice.graftFileDeprecated=false")
_POSIX_ISOLATED = (
    ("-c", "core.fileMode=true", "-c", "core.ignoreCase=false", "-c", "core.symlinks=true",
     "-c", "core.checkStat=default", "-c", "core.trustctime=true")
    if os.name == "posix" else ()
)
_ISOLATED_FLAGS = (
    "--no-replace-objects", "--no-lazy-fetch", "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
    "-c", "diff.external=", "-c", "protocol.allow=never", "-c", "merge.default=", "-c", "merge.renormalize=false",
    *_POSIX_ISOLATED,
)
_FALLBACK_PATH = ("/usr/local/bin", "/opt/homebrew/bin", *os.defpath.split(os.pathsep))
_ID_ARGS = ("--path-format=absolute", "--show-toplevel", "--absolute-git-dir", "--git-common-dir", "--show-object-format")
_AMB_BAD_SEC = frozenset({"include", "includeif", "safe"})
_AMB_BAD_KEY = frozenset({("core", "excludesfile")})
_LOC_BAD_SEC = frozenset({"include", "includeif", "filter", "merge", "extensions", "index"})
_LOC_BAD_KEY = frozenset({("core", "sparsecheckout"), ("core", "sparsecheckoutcone"), ("core", "excludesfile"),
                          ("core", "worktree"), ("core", "splitindex"), ("remote", "promisor")})
_LOC_EXACT = {("core", "repositoryformatversion"): "0", ("core", "bare"): "false", ("core", "filemode"): "true",
              ("core", "ignorecase"): "false", ("core", "symlinks"): "true", ("core", "checkstat"): "default",
              ("core", "trustctime"): "true"}
_CUSTODY_REASONS = frozenset({"missing", "in-repository", "symlink", "unsafe-ancestor",
                              "unsafe-file", "unsafe-administration", "changed-during-read"})
_USAGE = "usage: goodfence lease-check --lease PATH [--root REPO] [--json]\n"
RepoAdmin = _record("RepoAdmin", "toplevel toplevel_id toplevel_uid git_dir git_dir_id common_dir common_dir_id "
                    "primary_checkout primary_id wt_dir_id regs index_sig config_sigs forbidden_paths forbidden_ids")

def _is_lower_hex(raw: bytes) -> bool:
    return bool(raw) and not raw.translate(None, b"0123456789abcdef")

def _lstat(name: str, dir_fd: int | None = None) -> os.stat_result:
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)

def _dir_safe(st: os.stat_result | None) -> bool:
    return bool(st and stat.S_ISDIR(st.st_mode) and (not (st.st_mode & 0o002) or st.st_mode & stat.S_ISVTX))

def _owned_admin(st: os.stat_result) -> bool:
    return st.st_uid == os.geteuid() and not st.st_mode & 0o002

def _inside_any(path: str, roots: tuple[str, ...]) -> bool:
    return any(r == "/" or path == r or path.startswith(r + "/") for r in roots)

def _git_cmd(exe: str, cwd: str, flags: list[str] | tuple[str, ...], *args: str) -> list[str]:
    return [exe, *_BASE_FLAGS, "-C", cwd, *flags, *args]

def _opt_stat(path: str) -> os.stat_result | None:
    try: return os.stat(path)
    except OSError: return None

def _trusted_git_dir(path: str) -> bool:
    st = _opt_stat(path)
    return bool(st and stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022)

def _ancestors_safe(path: str) -> bool:
    cur = posixpath.dirname(path)
    while _dir_safe(st := _opt_stat(cur)) and (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX):
        if (parent := posixpath.dirname(cur)) == cur: return True
        cur = parent
    return False

def _close_fds(fds: list[int]) -> None:
    for fd in fds:
        if fd != -1: os.close(fd)

def _pinned_git(forbidden: tuple[str, ...]) -> str:
    euid = os.geteuid()
    for entry in (*(p for p in os.environ.get("PATH", "").split(os.pathsep) if p), *_FALLBACK_PATH):
        if not entry.startswith("/"): continue
        directory = posixpath.normpath(entry)
        try:
            real_dir = os.path.realpath(directory)
            exe = os.path.realpath(posixpath.join(real_dir, "git"))
            st = None if any(_inside_any(p, forbidden) for p in (directory, real_dir, exe)) else os.stat(exe)
            if (st and stat.S_ISREG(st.st_mode) and st.st_uid in (0, euid) and not (st.st_mode & 0o022)
                and os.access(exe, os.X_OK) and _trusted_git_dir(real_dir) and _trusted_git_dir(posixpath.dirname(exe))
                and all(map(_ancestors_safe, (directory, real_dir, exe)))):
                return exe
        except OSError: continue
    raise LeaseInputError("git-failure", "no trusted Git executable found")

def _git_env(*, ambient: bool = False, config_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    dirs = [p for p in os.defpath.split(os.pathsep) if p.startswith("/") and _trusted_git_dir(p)]
    env["PATH"], env["LC_ALL"] = os.pathsep.join(dirs) or os.devnull, "C"
    if not ambient or not git_records.ambient_paths():
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
                   GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="",
                   GIT_GRAFT_FILE=os.devnull, GIT_ATTR_NOSYSTEM="1")
    if config_env:
        env["GIT_CONFIG_COUNT"] = str(len(config_env))
        for idx, (key, val) in enumerate(config_env.items()):
            env[f"GIT_CONFIG_KEY_{idx}"], env[f"GIT_CONFIG_VALUE_{idx}"] = key, val
    return env

def _safe_pipe() -> tuple[int, int]:
    r, w = os.pipe()
    if r > 2 and w > 2: return r, w
    extra: list[int] = []
    try:
        while r <= 2:
            extra.append(r)
            r = os.dup(r)
        while w <= 2:
            extra.append(w)
            w = os.dup(w)
    except BaseException:
        _close_fds(list(dict.fromkeys([r, w, *extra])))
        raise
    _close_fds(extra)
    return r, w

def _spawn_child(cmd: list[str], env: dict[str, str]):
    if hasattr(os, "posix_spawn"):
        out_r = out_w = err_r = err_w = -1
        try:
            out_r, out_w = _safe_pipe()
            err_r, err_w = _safe_pipe()
            actions = ((os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0),
                       (os.POSIX_SPAWN_DUP2, out_w, 1), (os.POSIX_SPAWN_DUP2, err_w, 2))
            try: pid = os.posix_spawn(cmd[0], cmd, env, file_actions=actions, setpgroup=0)
            except OSError as exc: raise LeaseInputError("git-failure", "failed to launch Git subprocess") from exc
        except BaseException:
            _close_fds([out_r, err_r])
            raise
        finally: _close_fds([out_w, err_w])
        return pid, None, out_r, err_r, None, None
    import subprocess
    try:
        proc = subprocess.Popen(cmd, cwd="/", env=env, stdin=subprocess.DEVNULL, bufsize=0,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    except OSError as exc: raise LeaseInputError("git-failure", "failed to launch Git subprocess") from exc
    return proc.pid, proc, proc.stdout.fileno(), proc.stderr.fileno(), proc.stdout, proc.stderr

def _wait_pid(pid: int, proc, deadline: float) -> int:
    if proc is not None:
        import subprocess
        try: return proc.wait(timeout=0.0 if proc.poll() is not None else max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc: raise LeaseInputError("timeout", "lease check deadline exceeded") from exc
    delay = 0.0002
    while True:
        got, st = os.waitpid(pid, os.WNOHANG)
        if got: return os.waitstatus_to_exitcode(st)
        _need((rem := deadline - time.monotonic()) > 0, "timeout", "lease check deadline exceeded")
        time.sleep(min(delay, rem))
        delay = min(0.005, delay * 2.0)

def _reap_live(pid: int, proc) -> None:
    try: os.killpg(pid, _signal.SIGKILL)
    except OSError: pass
    try: proc.wait() if proc is not None else os.waitpid(pid, 0)
    except ChildProcessError: pass

def _run_git_batch(specs: list[tuple[list[str], dict[str, str], int]], deadline: float, *, while_waiting=None):
    _need(len(specs) <= MAX_CONCURRENT_GIT, "git-failure", "exceeded concurrent Git child limit")
    children, rcs, bufs, fd_map, poller = [], [], [], {}, select.poll()
    try:
        for cmd, env, out_lim in specs:
            _need(time.monotonic() < deadline, "timeout", "lease check deadline exceeded")
            env = {**env, **git_ceiling(cmd[cmd.index("-C") + 1])} if "-C" in cmd else env
            pid, proc, out_fd, err_fd, out_s, err_s = _spawn_child(cmd, env)
            pair = (bytearray(), bytearray())
            children.append((pid, proc))
            rcs.append(None)
            bufs.append(pair)
            fd_map[out_fd], fd_map[err_fd] = (out_s, pair[0], out_lim), (err_s, pair[1], _MAX_ERR)
            for fd in (out_fd, err_fd):
                os.set_blocking(fd, False)
                poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
        if while_waiting is not None: while_waiting()
        while fd_map:
            rem = deadline - time.monotonic()
            _need(rem > 0 and ((events := poller.poll(rem * 1000.0)) or time.monotonic() < deadline), "timeout", "lease check deadline exceeded")
            for fd, _ in events:
                stream, buf, lim = fd_map[fd]
                try: chunk = os.read(fd, min(65536, lim - len(buf) + 1))
                except BlockingIOError: continue
                if not chunk:
                    poller.unregister(fd)
                    fd_map.pop(fd)
                    stream.close() if stream is not None else os.close(fd)
                else:
                    buf.extend(chunk)
                    _need(len(buf) <= lim, "git-limit", "Git subprocess output exceeded byte limit")
        for idx, (pid, proc) in enumerate(children):
            rcs[idx] = _wait_pid(pid, proc, deadline)
        return [(rcs[idx], bytes(out_buf), bytes(err_buf)) for idx, (out_buf, err_buf) in enumerate(bufs)]
    finally:
        for fd, (stream, _, _) in list(fd_map.items()):
            stream.close() if stream is not None else os.close(fd)
        for idx, (pid, proc) in enumerate(children):
            if rcs[idx] is None: _reap_live(pid, proc)

def _open_repo_dir(raw_path: str, *, follow_links: bool, readable: bool = False) -> tuple[str, int]:
    _need(raw_path and "\0" not in raw_path, "unsafe-administration", "invalid repository path")
    current = raw_path if raw_path.startswith("/") else posixpath.join(os.getcwd(), raw_path)
    _need(current.startswith("/"), "unsafe-administration", "repository path is not absolute")
    for _ in range(17):
        fd, stack, returned = -1, [], False
        try:
            fd = os.open("/", _SEARCH_FLAGS)
            _need(_dir_safe(os.fstat(fd)), "unsafe-administration", "unsafe root directory")
            parts = [p for p in current.split("/") if p and p != "."]
            for idx, part in enumerate(parts):
                if part == "..":
                    if stack:
                        os.close(fd)
                        _, fd = stack.pop()
                    continue
                if stat.S_ISLNK((lst := _lstat(part, fd)).st_mode):
                    _need(follow_links and lst.st_uid in (0, os.geteuid()), "unsafe-administration", "disallowed symlink")
                    link = posixpath.join("/" + "/".join(n for n, _ in stack), os.readlink(part, dir_fd=fd))
                    current = posixpath.join(link, *parts[idx + 1:])
                    break
                child = os.open(part, _DIR_FLAGS if (readable and idx == len(parts) - 1) else _SEARCH_FLAGS, dir_fd=fd)
                stack.append((part, fd))
                fd = child
                _need(_identity(fst := os.fstat(fd)) == _identity(lst) and _dir_safe(fst), "unsafe-administration", "unsafe repo ancestor")
            else:
                canonical = "/" + "/".join(n for n, _ in stack)
                _need(_identity(os.fstat(fd)) == _identity(_lstat(canonical)), "unsafe-administration", "repo dir changed")
                returned = True
                return canonical, fd
        except OSError as exc:
            raise LeaseInputError("unsafe-administration", "inaccessible repository directory") from exc
        finally:
            _close_fds([old for _, old in stack] + ([] if returned else [fd]))
    raise LeaseInputError("unsafe-administration", "too many symlinks in repository path")

def _read_bounded(name: str, limit: int, *, dir_fd: int | None = None, owned: bool = True, exact: bool = True):
    lst = _lstat(name, dir_fd)
    _need(stat.S_ISREG(lst.st_mode) and (not owned or _owned_admin(lst)) and (not exact or lst.st_size <= limit),
          "unsafe-administration", f"unsafe file `{name}`")
    fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
    try:
        fst = os.fstat(fd)
        sig = file_signature(lst)
        chunks: list[bytes] = []
        rem = limit + int(exact)
        while rem > 0 and (chunk := os.read(fd, rem)):
            chunks.append(chunk)
            rem -= len(chunk)
        data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
        _need(file_signature(fst) == sig and file_signature(os.fstat(fd)) == sig and (not exact or len(data) == lst.st_size),
              "changed-during-read", f"file `{name}` changed during read")
        return data, fst
    finally:
        os.close(fd)

def _read_git_pointer(dir_fd: int, name: str, *, prefix: bytes = b"") -> tuple[str, os.stat_result]:
    data, fst = _read_bounded(name, MAX_GIT_POINTER_BYTES, dir_fd=dir_fd)
    body = data[len(prefix):].removesuffix(b"\n").removesuffix(b"\r")
    _need(data.startswith(prefix) and body and not any(b in body for b in (b"\0", b"\n", b"\r")),
          "unsafe-administration", "malformed Git pointer file")
    return os.fsdecode(body), fst

def _stat_opt(name: str, *, dir_fd: int | None = None, owned: bool = True) -> tuple[int, ...] | None:
    try:
        st = _lstat(name, dir_fd)
    except FileNotFoundError:
        return None
    _need(stat.S_ISREG(st.st_mode) and (not owned or _owned_admin(st)), "unsafe-administration", f"unsafe file `{name}`")
    return file_signature(st)

def _verify_worktrees(common_dir: str, common_fd: int, common_id: tuple[int, int]):
    try:
        wt_fd = os.open("worktrees", _DIR_FLAGS, dir_fd=common_fd)
    except FileNotFoundError:
        return None, ()
    try:
        wt_st = os.fstat(wt_fd)
        names = sorted(os.listdir(wt_fd))
        _need(_owned_admin(wt_st) and len(names) <= MAX_REGISTERED_WORKTREES, "unsafe-administration", "unsafe worktrees dir")
        regs = []
        for name in names:
            entry_path = posixpath.join(common_dir, "worktrees", name)
            entry_fd, co_fd, chk_fd, fwd_fd = os.open(name, _DIR_FLAGS, dir_fd=wt_fd), -1, -1, -1
            try:
                _need(_owned_admin(entry_st := os.fstat(entry_fd)), "unsafe-administration", "untrusted worktree admin dir")
                back_rel, back_st = _read_git_pointer(entry_fd, "gitdir")
                comm_rel, comm_st = _read_git_pointer(entry_fd, "commondir")
                c_canon, chk_fd = _open_repo_dir(posixpath.join(entry_path, comm_rel), follow_links=False)
                back_target = posixpath.join(entry_path, back_rel)
                _need(c_canon == common_dir and _identity(os.fstat(chk_fd)) == common_id
                      and not back_target.endswith("/") and posixpath.basename(back_target) == ".git",
                      "unsafe-administration", "worktree commondir or back-pointer mismatch")
                co_path, co_fd = _open_repo_dir(posixpath.dirname(back_target), follow_links=False)
                fwd_rel, fwd_st = _read_git_pointer(co_fd, ".git", prefix=b"gitdir: ")
                f_canon, fwd_fd = _open_repo_dir(posixpath.join(co_path, fwd_rel), follow_links=False)
                entry_id = _identity(entry_st)
                _need(f_canon == entry_path and _identity(os.fstat(fwd_fd)) == entry_id, "unsafe-administration", "worktree pointer mismatch")
                regs.append((name, entry_path, entry_id, co_path, _identity(os.fstat(co_fd)),
                             file_signature(back_st), file_signature(comm_st), file_signature(fwd_st)))
            finally:
                _close_fds([fwd_fd, co_fd, chk_fd, entry_fd])
        return (_identity(wt_st), tuple(regs))
    finally:
        os.close(wt_fd)

def _inspect_repo_admin(repo_path: str) -> RepoAdmin:
    start_path, top_fd = _open_repo_dir(repo_path, follow_links=True)
    dev, toplevel, git_fd, common_fd, prim_fd, linked_sig = os.fstat(top_fd).st_dev, start_path, -1, -1, -1, None
    try:
        while True:
            try:
                _need(not sticky_temp(os.fstat(top_fd)), "git-failure", "not a Git repository")
                dot_st = _lstat(".git", top_fd)
                break
            except FileNotFoundError:
                _need((parent := posixpath.dirname(toplevel)) != toplevel, "git-failure", "not a Git repository")
                nxt = os.open("..", _SEARCH_FLAGS, dir_fd=top_fd)
                os.close(top_fd)
                top_fd, toplevel = nxt, parent
                _need((pst := os.fstat(top_fd)).st_dev == dev, "git-failure", "not a Git repository")
                _need(_dir_safe(pst), "unsafe-administration", "unsafe repo parent")
        top_st = os.fstat(top_fd)
        top_id = _identity(top_st)
        _need(_owned_admin(dot_st), "unsafe-administration", "untrusted .git entry")
        if stat.S_ISDIR(dot_st.st_mode):
            git_fd = os.open(".git", _DIR_FLAGS, dir_fd=top_fd)
            _need(_identity(os.fstat(git_fd)) == _identity(dot_st) and _owned_admin(os.fstat(git_fd)), "unsafe-administration", "unsafe primary .git")
            git_dir = common_dir = posixpath.join(toplevel, ".git")
            common_fd, primary_co, primary_id = git_fd, toplevel, top_id
        else:
            _need(stat.S_ISREG(dot_st.st_mode), "unsafe-administration", "unsupported .git entry type")
            git_rel, dot_st2 = _read_git_pointer(top_fd, ".git", prefix=b"gitdir: ")
            _need(_identity(dot_st2) == _identity(dot_st), "unsafe-administration", ".git pointer changed")
            linked_sig = file_signature(dot_st2)
            git_dir, git_fd = _open_repo_dir(posixpath.join(toplevel, git_rel), follow_links=False, readable=True)
            comm_rel, _ = _read_git_pointer(git_fd, "commondir")
            common_dir, common_fd = _open_repo_dir(posixpath.join(git_dir, comm_rel), follow_links=False, readable=True)
            common_st = os.fstat(common_fd)
            _need(_owned_admin(os.fstat(git_fd)) and _owned_admin(common_st) and posixpath.basename(common_dir) == ".git", "unsafe-administration", "unsupported linked Git admin")
            primary_co, prim_fd = _open_repo_dir(posixpath.dirname(common_dir), follow_links=False)
            _need(_identity(_lstat(".git", prim_fd)) == _identity(common_st), "unsafe-administration", "primary .git mismatch")
            primary_id = _identity(os.fstat(prim_fd))
        _need(not _inside_any(start_path, (git_dir, common_dir)), "unsafe-administration", "root lies inside Git admin")
        git_id = _identity(os.fstat(git_fd))
        common_id = _identity(os.fstat(common_fd))
        wt_dir_id, regs = _verify_worktrees(common_dir, common_fd, common_id)
        if linked_sig is not None:
            want = (git_dir, git_id, toplevel, top_id)
            ok_wt = wt_dir_id == _identity(_lstat("..", git_fd)) and file_signature(_lstat(".git", top_fd)) == linked_sig
            _need(ok_wt and any(r[1:5] == want and r[7] == linked_sig for r in regs), "unsafe-administration", "linked worktree binding mismatch")
        try:
            _lstat("index.lock", git_fd)
            raise LeaseInputError("unsupported-index", "Git index lock is present")
        except FileNotFoundError:
            index_sig = None
        try:
            hdr, idx_st = _read_bounded("index", 12, dir_fd=git_fd, exact=False)
            ver = int.from_bytes(hdr[4:8], "big") if len(hdr) >= 12 else 0
            _need(hdr[:4] == b"DIRC" and ver in (2, 3, 4), "unsupported-index", "unsupported Git index format")
            index_sig = file_signature(idx_st)
        except FileNotFoundError:
            pass
        except LeaseInputError as exc:
            _need(exc.reason in ("changed-during-read", "unsupported-index"), "unsupported-index", "unsafe Git index")
            raise
        try:
            git_records.audit_git_admin(common_dir, git_dir, _read_at)
        except ValueError as exc:
            raise LeaseInputError("unsafe-administration", str(exc)) from exc
        cfg_sigs = (_stat_opt("config", dir_fd=common_fd), _stat_opt("config.worktree", dir_fd=git_fd))
        wt_paths = [p for r in regs for p in (r[1], r[3])]
        wt_ids = [i for r in regs for i in (r[2], r[4])]
        paths = tuple(dict.fromkeys([toplevel, git_dir, common_dir, primary_co, *wt_paths]))
        ids = frozenset({top_id, git_id, common_id, primary_id, *wt_ids})
        return RepoAdmin(toplevel, top_id, top_st.st_uid, git_dir, git_id, common_dir, common_id,
                         primary_co, primary_id, wt_dir_id, regs, index_sig, cfg_sigs, paths, ids)
    except OSError as exc:
        raise LeaseInputError("unsafe-administration", "failed to verify Git administration") from exc
    finally:
        _close_fds([prim_fd, top_fd, common_fd if common_fd != git_fd else -1, git_fd])

def _scan_config(path: str, bad_sec: frozenset[str], bad_key: frozenset[tuple[str, str]],
                 exact: dict[tuple[str, str], str] | None = None):
    try:
        raw, st = _read_bounded(path, _MAX_CFG, owned=False)
    except FileNotFoundError:
        return None, True
    except (OSError, LeaseInputError):
        return (file_signature(st) if (st := _opt_stat(path)) else None), False
    sig = file_signature(st)
    try:
        for section, _, key, value in git_records.config_rows(raw):
            pair = section, key
            if section in bad_sec or pair in bad_key or (exact and pair in exact and value.lower() != exact[pair]):
                return sig, False
    except ValueError:
        return sig, False
    return sig, True


def _batch_cfg(specs, deadline: float) -> list[bytes]:
    res = _run_git_batch(specs, deadline)
    _need(all(rc in (0, 1) for rc, _, _ in res), "git-failure", "Git config query failed")
    return [data if rc == 0 else b"" for rc, data, _ in res]

def _resolve_git_config(exe: str, admin: RepoAdmin, deadline: float):
    amb_paths = git_records.ambient_paths()
    amb_sigs, amb_clean = [], admin.toplevel_uid == os.geteuid()
    for path in amb_paths:
        sig, ok = _scan_config(path, _AMB_BAD_SEC, _AMB_BAD_KEY)
        amb_sigs.append((path, sig))
        amb_clean = amb_clean and ok
    safe_flags: list[str] = []
    excludes, aux = None, _MAX_AUX
    if not amb_clean:
        env_a, need_safe = _git_env(ambient=True), admin.toplevel_uid != os.geteuid()
        a_specs = [(_git_cmd(exe, "/", (), "config", "--no-includes", "-z", "--type=path", "--get", "core.excludesFile"), env_a, aux)]
        if need_safe:
            a_specs.append((_git_cmd(exe, "/", (), "config", "--no-includes", "-z", "--type=path", "--get-all", "safe.directory"), env_a, aux))
        a_outs = _batch_cfg(a_specs, deadline)
        excludes = os.fsdecode(a_outs[0][:-1]) if a_outs[0].endswith(b"\0") else None
        for val in reversed(a_outs[1].removesuffix(b"\0").split(b"\0")) if (need_safe and a_outs[1]) else ():
            if not val:
                break
            rule = os.fsdecode(val)
            rec = rule.endswith("/*")
            allowed = os.path.realpath(rule[:-1] if rec else rule) if rule.startswith("/") else ""
            if rule == "*" or (allowed and (admin.toplevel != allowed and admin.toplevel.startswith(allowed + "/") if rec else admin.toplevel == allowed)):
                safe_flags = ["-c", f"safe.directory={admin.toplevel}"]
                break
    base_flags = [*_ISOLATED_FLAGS, *safe_flags]
    try:
        values, overrides = git_records.audit_git_admin(admin.common_dir, admin.git_dir, _read_at)
    except (ValueError, OSError) as exc:
        raise LeaseInputError("unsafe-administration", str(exc)) from exc
    for key in ("core.sparsecheckout", "core.sparsecheckoutcone", "core.splitindex", "index.sparse", "core.bare"):
        if values.get(key, "") not in ("false", "0", "no", "off", ""):
            raise LeaseInputError("unsafe-administration" if key == "core.bare" else "unsupported-index", key)
    if excludes is None and "core.excludesfile" in values:
        xdg_ign = posixpath.join(posixpath.dirname(amb_paths[1]), "ignore") if amb_paths else ""
        st_ign = _opt_stat(xdg_ign) if xdg_ign else None
        excludes = xdg_ign if (st_ign and stat.S_ISREG(st_ign.st_mode)) else os.devnull
    return base_flags, overrides, excludes, tuple(amb_sigs)

def _decode_for_each_ref(raw: bytes, candidates: tuple[str, ...], width: int) -> str:
    _need(len(raw) <= _MAX_AUX and raw.count(b"\n") <= _MAX_ENTRIES, "git-limit", "excessive refs")
    _need(raw, "invalid-base", "missing ref")
    _need(raw.endswith(b"\n"), "incomplete-comparison", "truncated refs")
    wanted, matches = set(map(os.fsencode, candidates)), {}
    for line in raw[:-1].split(b"\n"):
        ref, _, tail = line.partition(b"\0")
        oid = tail.removesuffix(b"\0")
        _need(ref and ref not in matches and tail.endswith(b"\0") and len(oid) == width and _is_lower_hex(oid),
              "incomplete-comparison", "invalid Git ref record")
        if ref in wanted:
            matches[ref] = oid.decode("ascii")
    _need(len(matches) == 1, "ambiguous-base" if matches else "invalid-base", "no unique matching ref")
    return next(iter(matches.values()))

def _verify_repo_lines(lines: list[bytes], admin: RepoAdmin) -> int:
    top_s, gdir_s, cdir_s, fmt_s = (os.fsdecode(item) for item in lines[:4])
    _need(fmt_s in ("sha1", "sha256"), "git-failure", "unsupported Git object format")
    try:
        for rep, exp, exp_id in ((top_s, admin.toplevel, admin.toplevel_id), (gdir_s, admin.git_dir, admin.git_dir_id),
                                 (cdir_s, admin.common_dir, admin.common_dir_id)):
            _need(rep == exp and _identity(_lstat(rep)) == exp_id, "unsafe-administration", "Git path mismatch")
    except OSError as exc:
        raise LeaseInputError("unsafe-administration", "cannot verify Git reported path") from exc
    return 40 if fmt_s == "sha1" else 64

def _parse_oid_rev_parse(rc: int, out: bytes, err: bytes, admin: RepoAdmin, kind: str, norm: str) -> tuple[str, int]:
    if err:
        low = err.lower()
        bad_git = any(k in low for k in (b"unknown option", b"dubious ownership", b"not a git repository"))
        raise LeaseInputError("ambiguous-base" if b"ambiguous" in low else ("git-failure" if bad_git else "invalid-base"),
                              "lease base resolution failed")
    lines = out[:-1].split(b"\n") if (rc == 0 and out.endswith(b"\n") and b"\0" not in out) else []
    _need(len(lines) == 5, "invalid-base" if rc else "unsafe-administration", "invalid rev-parse response")
    width, peeled = _verify_repo_lines(lines, admin), lines[4].decode("ascii", "replace")
    _need(len(peeled) == width and _is_lower_hex(lines[4]) and (kind != "oid" or peeled == norm),
          "invalid-base", "resolved base OID does not match commit identity")
    return peeled, width

def _resolve_base_and_identity(exe: str, admin: RepoAdmin, flags: list[str], base_spec: str, deadline: float) -> tuple[str, int]:
    kind, norm = classify_base(base_spec)
    env = _git_env()
    if kind in ("oid", "head"):
        cmd = _git_cmd(exe, admin.toplevel, flags, "rev-parse", *_ID_ARGS, "--verify", "--end-of-options", f"{norm}^{{commit}}")
        return _parse_oid_rev_parse(*_run_git_batch([(cmd, env, _MAX_AUX)], deadline)[0], admin, kind, norm)
    cands = (norm,) if kind == "qualified" else (f"refs/heads/{norm}", f"refs/tags/{norm}", f"refs/remotes/{norm}")
    specs = [(_git_cmd(exe, admin.toplevel, flags, "rev-parse", *_ID_ARGS), env, _MAX_AUX),
             (_git_cmd(exe, "/", flags, "check-ref-format", "--allow-onelevel", norm), env, _MAX_AUX),
             (_git_cmd(exe, admin.toplevel, flags, "for-each-ref", "--format=%(refname)%00%(objectname)%00", "--", *cands), env, _MAX_AUX)]
    (rc_id, out_id, err_id), (rc_fmt, _, err_fmt), (rc_ref, out_ref, err_ref) = _run_git_batch(specs, deadline)
    ok_id = rc_id == 0 and not err_id and out_id.endswith(b"\n") and b"\0" not in out_id
    _need(len(id_lines := out_id[:-1].split(b"\n") if ok_id else []) == 4, "git-failure", "Git identity check failed")
    width = _verify_repo_lines(id_lines, admin)
    _need(rc_fmt == 0 and not err_fmt, "invalid-base", "lease base failed git check-ref-format")
    _need(rc_ref == 0 and not err_ref, "git-failure", "git for-each-ref failed")
    peel = _git_cmd(exe, admin.toplevel, flags, "rev-parse", "--verify", "--end-of-options", f"{_decode_for_each_ref(out_ref, cands, width)}^{{commit}}")
    (rc_p, out_p, err_p), = _run_git_batch([(peel, env, _MAX_AUX)], deadline)
    peel_b = out_p[:-1] if out_p.endswith(b"\n") else b""
    _need(rc_p == 0 and not err_p and len(peel_b) == width and _is_lower_hex(peel_b),
          "invalid-base", "lease base ref does not resolve to a commit")
    return peel_b.decode("ascii"), width

def _map_record_error(exc: ValueError, *, from_index: bool = False, raw: bytes = b"") -> LeaseInputError:
    msg = str(exc)
    if "exceeds" in msg:
        return LeaseInputError("git-limit", msg)
    unmerged = "unsupported Git status" in msg and (raw.startswith(b"U\0") or b"\0U\0" in raw or b" U\0" in raw)
    if (from_index and "unsupported Git index entry" in msg) or unmerged:
        return LeaseInputError("unsupported-index", msg)
    return LeaseInputError("incomplete-comparison", msg)

def _call_records(name: str, *args, from_index: bool = False, raw: bytes = b"", **kw):
    try:
        return getattr(git_records, name)(*args, **kw)
    except git_records.GitRecordError as exc:
        raise _map_record_error(exc, from_index=from_index, raw=raw) from exc

def _decode_diff(rc: int, out: bytes, err: bytes, *, raw_numstat: bool = False):
    _need(rc == 0, "git-failure", "Git diff comparison failed")
    _call_records("check_diagnostics", err)
    fn = "decode_raw_numstat" if raw_numstat else "decode_name_status"
    return _call_records(fn, out, raw=out, max_entries=_MAX_ENTRIES)

def _validate_live_index(admin: RepoAdmin, oid_len: int):
    if admin.index_sig is None:
        return
    _need(admin.index_sig[6] <= _MAX_BYTES, "git-limit", "Git index exceeds byte limit")
    canon, git_fd = _open_repo_dir(admin.git_dir, follow_links=False, readable=True)
    try:
        _need(canon == admin.git_dir and _identity(os.fstat(git_fd)) == admin.git_dir_id, "changed-during-read", "Git admin dir changed")
        data, idx_st = _read_bounded("index", _MAX_BYTES, dir_fd=git_fd, exact=True)
        _need(file_signature(idx_st) == admin.index_sig, "changed-during-read", "Git index changed during check")
    except FileNotFoundError as exc:
        raise LeaseInputError("changed-during-read", "Git index disappeared") from exc
    finally:
        os.close(git_fd)
    return _call_records("validate_git_index", data, from_index=True, oid_len=oid_len, max_entries=_MAX_ENTRIES)

def _audit_attributes(exe, admin, flags, env, paths, base, deadline, *, tree_only=False):
    dirs = {""}
    for path in paths:
        parent = posixpath.dirname(path)
        while parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    if not (any(posixpath.basename(p) == ".gitattributes" for p in paths)
            or os.path.lexists(posixpath.join(admin.common_dir, "info/attributes"))
            or any(os.path.lexists(posixpath.join(admin.toplevel, d, ".gitattributes")) for d in dirs)):
        return
    ordered = sorted(filter(git_records.monitored_path, paths))
    sources = ([f"--source={base}"],) if tree_only else ([], ["--cached"], [f"--source={base}"])
    for start in range(0, len(ordered), 128):
        batch = ordered[start:start + 128]
        specs = [(_git_cmd(exe, admin.toplevel, flags, "check-attr", *src, "-z", "filter",
                           "working-tree-encoding", "--", *batch), env, _MAX_BYTES)
                 for src in sources]
        for rc, raw, err in _run_git_batch(specs, deadline):
            fields = raw.split(b"\0")
            _need(not rc and not err and fields[-1] == b"" and len(fields) == 6 * len(batch) + 1
                  and all(v in (b"unspecified", b"unset") for v in fields[2::3]),
                  "unsafe-administration", "unsupported Git filter or working-tree-encoding")


def _capture_worktree(exe: str, admin: RepoAdmin, flags: list[str], drv_env: dict[str, str],
                      excludes: str | None, base_spec: str, width: int | None, deadline: float,
                      *, defer_oid: bool = False):
    plain_env = _git_env()
    diff_env = _git_env(config_env=drv_env) if drv_env else plain_env
    idx_flags = [*flags, "-c", f"core.excludesFile={excludes}"] if excludes is not None else flags
    wt_flags = [*flags, "-c", "diff.autoRefreshIndex=false"]
    specs = [
        (_git_cmd(exe, admin.toplevel, idx_flags, "ls-files", "-z", "--others", "--exclude-standard", "--"), plain_env, _MAX_BYTES),
        (_git_cmd(exe, admin.toplevel, wt_flags, "diff", "--no-color", "--full-index", "--raw", "--numstat", "-z",
                  "--no-ext-diff", "--no-textconv", "-M90%", "--ignore-submodules=dirty", base_spec, "--"), diff_env, _MAX_BYTES),
        (_git_cmd(exe, admin.toplevel, flags, "diff", "--name-status", "-z", "--no-ext-diff", "--no-textconv",
                  "-M90%", "--cached", "--ignore-submodules=none", base_spec, "--"), diff_env, _MAX_BYTES),
    ]
    if defer_oid:
        specs.append((_git_cmd(exe, admin.toplevel, flags, "rev-parse", *_ID_ARGS, "--verify", "--end-of-options", f"{base_spec}^{{commit}}"), plain_env, _MAX_AUX))
    guess_len = (width // 2) if width is not None else (32 if len(base_spec) == 64 else 20)
    idx_err: LeaseInputError | None = None
    indexed = set()
    def _overlap() -> None:
        nonlocal idx_err
        try:
            indexed.update(map(os.fsdecode, _validate_live_index(admin, guess_len) or ()))
        except LeaseInputError as exc:
            if not defer_oid:
                raise
            idx_err = exc
    base_oid = base_spec
    outs = _run_git_batch(specs, deadline, while_waiting=_overlap)
    if defer_oid:
        base_oid, width = _parse_oid_rev_parse(*outs[3], admin, "oid", base_spec)
        _need(width // 2 == guess_len, "invalid-base", "inconsistent base OID width")
        if idx_err is not None:
            raise idx_err
    staged = _decode_diff(*outs[2])
    tracked = _decode_diff(*outs[1], raw_numstat=True)
    _need(outs[0][0] == 0, "git-failure", "Git untracked listing failed")
    _call_records("check_diagnostics", outs[0][2], from_index=True)
    untracked = _call_records("decode_untracked", outs[0][1], from_index=True, max_entries=_MAX_ENTRIES)
    _need(len(tracked) + len(staged) + len(untracked) <= _MAX_ENTRIES, "git-limit", "changed records exceed limit")
    _call_records("validate_portable_paths", [*sorted(indexed), *sorted(untracked)])
    # The complete staged diff and index reconstruct all base paths without a fifth child.
    removed = {old for status, old, _ in staged if status[0] in "DR"}
    added = {new for status, _, new in staged if status[0] in "ARC"}
    _call_records("validate_portable_paths", (indexed - added) | removed)
    _audit_attributes(exe, admin, flags, diff_env, indexed | untracked | removed, base_oid, deadline)
    return git_records.Comparison(base_oid, None, tracked, staged, untracked), width

class LeaseSession:
    """Invocation-scoped custody session owning external lease, output, and repo verification."""

    __slots__ = (
        "toplevel", "lease", "base_oid", "invalid_reason", "invalid_detail", "output", "comparison",
        "_admin", "_nongit_root", "_lease_fd", "_lease_meta", "_git_ctx", "_deadline", "_time_left", "_closed",
    )

    def __init__(self, repo: str | os.PathLike[str], lease_path: str | os.PathLike[str], *,
                 output_path: str | os.PathLike[str] | None = None, deadline: float | None = None,
                 defer_resolve: bool = False) -> None:
        self.toplevel = self.lease = self.base_oid = self.invalid_reason = self.output = self.comparison = None
        self.invalid_detail, self._admin, self._nongit_root, self._lease_meta, self._git_ctx = "", None, None, None, None
        self._lease_fd, self._closed = -1, False
        self._deadline = (time.monotonic() + LEASE_DEADLINE_SECONDS) if deadline is None else deadline
        try:
            self._initialize(os.fspath(repo), lease_path, output_path, defer_resolve=defer_resolve)
        except BaseException:
            self.close()
            raise
        self._time_left = self._deadline - time.monotonic()

    def _boundaries(self):
        if self._admin is not None:
            return self._admin.forbidden_paths, self._admin.forbidden_ids
        return ((self._nongit_root[0],), frozenset({self._nongit_root[1]})) if self._nongit_root else ((), frozenset())

    def _initialize(self, repo_str: str, lease_path, output_path, *, defer_resolve: bool = False) -> None:
        strict_out, raw_bytes = output_path is not None, None
        try:
            self._admin = _inspect_repo_admin(repo_str)
            self.toplevel = self._admin.toplevel
        except LeaseInputError as exc:
            if exc.reason == "git-failure":
                root_canon, root_fd = _open_repo_dir(repo_str, follow_links=True)
                self._nongit_root = (root_canon, _identity(os.fstat(root_fd)))
                os.close(root_fd)
            elif strict_out:
                raise
            self.invalid_reason, self.invalid_detail = exc.reason, exc.detail
            if self._nongit_root is None:
                return
        fpaths, fids = self._boundaries()
        try:
            canon, ancs, leaf = parse_external_path(lease_path)
            self._lease_fd, trail = open_external_parent(ancs)
            self._lease_meta = (canon, trail, leaf, None)
            check_not_in_boundaries(canon, trail, None, fpaths, fids)
            raw_bytes, sig = read_external_lease(self._lease_fd, leaf)
            self._lease_meta = (canon, trail, leaf, sig)
            check_not_in_boundaries(canon, trail, (sig[0], sig[1]), fpaths, fids)
        except LeaseInputError as exc:
            if strict_out and (exc.reason in _CUSTODY_REASONS or self._lease_fd == -1):
                raise
            if self.invalid_reason is None:
                self.invalid_reason, self.invalid_detail = exc.reason, exc.detail
            raw_bytes = None
        if strict_out:
            _, _, leaf_name, sig = self._lease_meta
            lref = (_identity(os.fstat(self._lease_fd)), leaf_name, (sig[0], sig[1]) if sig else None)
            self.output = open_leased_output(output_path, forbidden_paths=fpaths, forbidden_ids=fids,
                                             lease_ref=lref, check_host=self._host_check)
        if raw_bytes is None or self.invalid_reason is not None:
            return
        try:
            self.lease = parse_lease(raw_bytes)
            exe = _pinned_git(self._admin.forbidden_paths)
            flags, drv_env, excludes, amb_sigs = _resolve_git_config(exe, self._admin, self._deadline)
            kind, _ = classify_base(self.lease.base)
            if defer_resolve and kind == "oid":
                width = None
            else:
                self.base_oid, width = _resolve_base_and_identity(exe, self._admin, flags, self.lease.base, self._deadline)
            self._git_ctx = (exe, flags, drv_env, excludes, amb_sigs, width)
        except LeaseInputError as exc:
            self.invalid_reason, self.invalid_detail = exc.reason, exc.detail

    def _host_check(self):
        self._verify_state(check_index=self.comparison is not None and self.comparison.candidate_tree_oid is None)
        return self._boundaries()

    def _verify_state(self, *, check_index: bool) -> None:
        _need(not self._closed, "changed-during-read", "lease session is closed")
        if self._admin is not None:
            fresh, old = _inspect_repo_admin(self._admin.toplevel), self._admin
            key = lambda a: (a.toplevel_id, a.git_dir_id, a.common_dir_id, a.primary_id, a.wt_dir_id, a.regs, a.config_sigs)
            _need(key(fresh) == key(old) and (not check_index or fresh.index_sig == old.index_sig),
                  "changed-during-read", "repository administration or index changed")
            for path, exp_sig in (self._git_ctx[4] if self._git_ctx is not None else ()):
                _need((file_signature(st) if (st := _opt_stat(path)) else None) == exp_sig,
                      "changed-during-read", "ambient Git config changed")
        elif self._nongit_root is not None:
            canon, fd = _open_repo_dir(self._nongit_root[0], follow_links=True)
            try:
                _need((canon, _identity(os.fstat(fd))) == self._nongit_root, "changed-during-read", "repo root changed")
            finally:
                os.close(fd)
        if self._lease_fd != -1 and self._lease_meta is not None:
            canon, trail, leaf, sig = self._lease_meta
            verify_external_ancestors(self._lease_fd, trail)
            if sig is not None:
                verify_external_leaf(self._lease_fd, leaf, sig)
            check_not_in_boundaries(canon, trail, (sig[0], sig[1]) if sig else None, *self._boundaries())

    def verify(self) -> None:
        self._verify_state(check_index=self.comparison is None or self.comparison.candidate_tree_oid is None)
        if self.output is not None: self.output.verify()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self.output is not None: self.output.close()
            _close_fds([self._lease_fd])
            self._lease_fd = -1

    def __enter__(self) -> LeaseSession: return self
    def __exit__(self, *_a) -> None: self.close()

def open_lease_session(repo: str | os.PathLike[str], lease_path: str | os.PathLike[str],
                       *, output_path: str | os.PathLike[str] | None = None) -> LeaseSession:
    return LeaseSession(repo, lease_path, output_path=output_path)

def check_lease(session: LeaseSession, *, expected_base: str | None = None,
                candidate_tree: str | None = None, comparison=None) -> LeaseResult:
    """Evaluate a lease session against the current worktree or a CI prospective merge tree."""
    if session.invalid_reason is not None:
        return invalid_lease_result(session.invalid_reason, session.invalid_detail)
    if not (session.lease and session._admin and session._git_ctx):
        return invalid_lease_result("invalid-base", "lease session is incomplete")
    exe, flags, drv_env, excludes, amb_sigs, width = session._git_ctx
    session._deadline = time.monotonic() + session._time_left  # What the caller did since it opened the session is not lease work.
    try:
        if session.base_oid is None and (candidate_tree is not None or expected_base is not None or comparison is not None):
            session.base_oid, width = _resolve_base_and_identity(exe, session._admin, flags, session.lease.base, session._deadline)
            session._git_ctx = (exe, flags, drv_env, excludes, amb_sigs, width)
        if expected_base is not None:
            _need(isinstance(expected_base, str) and expected_base.lower() == session.base_oid,
                  "base-mismatch", "lease base does not match expected target commit")
        if candidate_tree is not None:
            _need(isinstance(candidate_tree, str) and len(candidate_tree) == width
                  and _is_lower_hex(candidate_tree.encode("ascii", "replace")),
                  "incomplete-comparison", "invalid candidate tree OID")
            env = _git_env(config_env=drv_env or None)
            reusable_ci = (comparison is not None and comparison.base_oid == session.base_oid
                           and comparison.candidate_tree_oid == candidate_tree and not comparison.staged and not comparison.untracked)
            comp = comparison if reusable_ci else git_records.Comparison(
                session.base_oid, candidate_tree,
                _decode_diff(*_run_git_batch([(
                    _git_cmd(exe, session._admin.toplevel, flags, "diff", "--name-status", "-z", "--no-ext-diff",
                             "--no-textconv", "-M90%", "--ignore-submodules=none", session.base_oid, candidate_tree, "--"),
                    env, _MAX_BYTES,
                )], session._deadline)[0]), (), frozenset(),
            )
        elif (comparison is not None and comparison is session.comparison
              and comparison.base_oid == session.base_oid and comparison.candidate_tree_oid is None):
            comp = comparison
        else:
            defer_oid = session.base_oid is None
            norm = session.lease.base if defer_oid else session.base_oid
            comp, width = _capture_worktree(exe, session._admin, flags, drv_env, excludes, norm, width,
                                            session._deadline, defer_oid=defer_oid)
            session.base_oid, session._git_ctx = comp.base_oid, (exe, flags, drv_env, excludes, amb_sigs, width)
        base_present = (comp.untracked & {old for status, old, _ in comp.staged if status[0] in "DR"}
                        if session.lease.forbid_new_files and candidate_tree is None else frozenset())
        result = evaluate_lease(session.lease, comp, base_present)
        if candidate_tree is not None:
            listing = _git_cmd(exe, session.toplevel, flags, "ls-tree", "-rz", "--full-tree", candidate_tree)
            rc, raw, err = _run_git_batch([(listing, env, _MAX_BYTES)], session._deadline)[0]
            _need(not rc and not err, "git-failure", "cannot list candidate tree")
            try:
                paths = set(map(os.fsdecode, git_records.decode_tree(raw)))
            except git_records.GitRecordError as exc:
                # Keep independent scope violations from the literal diff.
                invalid = invalid_lease_result(_map_record_error(exc).reason, str(exc), path=exc.path)
                return LeaseResult(None, None, invalid.issues + result.issues)
            _audit_attributes(exe, session._admin, flags, env, paths, candidate_tree, session._deadline, tree_only=True)
        session.comparison = comp
        session._verify_state(check_index=candidate_tree is None)
        return result
    except LeaseInputError as exc:
        path = exc.__cause__.path if isinstance(exc.__cause__, git_records.GitRecordError) else "."
        return invalid_lease_result(exc.reason, exc.detail, path=path)

def _parse_lease_args(argv: list[str]) -> tuple[str | None, str | None, bool, bool]:
    if len(argv) > 16: raise ValueError("too many arguments")
    vals, as_json, i = {}, False, 0
    while i < len(argv):
        if (arg := argv[i]) in ("-h", "--help"): return None, None, False, True
        if arg == "--json" and not as_json:
            as_json, i = True, i + 1
            continue
        opt = next((o for o in ("--lease", "--root") if arg == o or arg.startswith(o + "=")), None)
        if opt is None or opt in vals: raise ValueError(f"unsupported or duplicate argument: {arg}")
        val, step = (argv[i + 1] if i + 1 < len(argv) else "", 2) if arg == opt else (arg[len(opt) + 1:], 1)
        if not val: raise ValueError(f"missing or empty value for {opt}")
        vals[opt], i = val, i + step
    if "--lease" not in vals: raise ValueError("missing required option: --lease")
    return vals["--lease"], vals.get("--root"), as_json, False

def _format_lease_output(result: LeaseResult, *, as_json: bool) -> str:
    if as_json:
        items = [
            f'    {{\n      "severity": "HARD FAIL",\n      "rule": {_jstr(iss.rule)},\n'
            f'      "file": {_jstr(serialize_lease_path(iss.file))},\n      "line": 1,\n'
            f'      "symbol": {_jstr(iss.symbol)},\n      "expected": {_jstr(iss.expected)},\n'
            f'      "actual": {_jstr(iss.actual)},\n      "detail": {_jstr(iss.detail)}\n    }}'
            for iss in result.issues
        ]
        f_j = ("[\n" + ",\n".join(items) + "\n  ]") if items else "[]"
        base_j = "null" if result.base is None else _jstr(result.base)
        cnt_j = "null" if result.touched_files is None else str(result.touched_files)
        return (f'{{\n  "ok": {"false" if result.issues else "true"},\n  "mode": "lease",\n  "base": {base_j},\n'
                f'  "touched_files": {cnt_j},\n  "hard_fail": {len(result.issues)},\n  "warn": 0,\n  "findings": {f_j}\n}}\n')
    from goodfence.terminal import safe_display_text
    base_txt, cnt_txt = result.base or "none", "none" if result.touched_files is None else str(result.touched_files)
    lines = [f"goodfence lease-check: {'FAIL' if result.issues else 'OK'} "
             f"(base={base_txt}, touched_files={cnt_txt}, hard_fail={len(result.issues)}, warn=0)"]
    if result.issues:
        lines.append(f"  {'SEVERITY':<10} {'RULE':<34} {'LOCATION':<34} {'SYMBOL':<14} EXPECTED -> ACTUAL")
        for iss in result.issues:
            extra = f" [{safe_display_text(iss.detail)}]" if iss.detail else ""
            lines.append(f"  {'HARD FAIL':<10} {safe_display_text(iss.rule):<34} {safe_display_text(iss.file) + ':1':<34} "
                         f"{safe_display_text(iss.symbol):<14} {safe_display_text(iss.expected)} -> {safe_display_text(iss.actual)}{extra}")
    return "\n".join(lines) + "\n"

def run_lease_check(argv: list[str]) -> int:
    """Standalone `goodfence lease-check` entrypoint (§3.1, §5.5)."""
    try:
        lease_path, root_path, as_json, show_help = _parse_lease_args(argv)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {exc}\n{_USAGE}")
        return 2
    try:
        if show_help:
            sys.stdout.write(_USAGE)
            return 0
        with LeaseSession(os.getcwd() if root_path is None else root_path, lease_path or "", defer_resolve=True) as session:
            result = check_lease(session)
        sys.stdout.write(_format_lease_output(result, as_json=as_json))
        return 1 if result.issues else 0
    except OSError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2
