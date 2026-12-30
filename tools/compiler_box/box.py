"""Fetch pinned compilers, and run one of them over one folder without network, keys or a way to stay behind.

  box.py fetch TOOL             download, compare with the pin, unpack; starts nothing
  box.py digest TOOL            print the digest of an unpacked tool, for its pin
  box.py run ENTRY CORPUS ...   run a pinned entry; the rest goes to the compiler, whose working folder is /work

GF_TOOLS names the folder of the tools, GF_CORPORA the only folder whose subfolders may be read as a corpus.
Exit 125: the box refused or broke, the compiler has no verdict. 124: out of time. Else the exit code of the compiler.
"""

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import posixpath
import pwd
import selectors
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import unicodedata
import urllib.request
import zipfile
from pathlib import Path
from typing import NamedTuple

BWRAP = "/usr/bin/bwrap"
SYSTEMD_RUN = "/usr/bin/systemd-run"
TIMED_OUT, REFUSED = 124, 125
ENVIRONMENT = {
    "PATH": "/usr/bin",
    "HOME": "/scratch",
    "TMPDIR": "/scratch",
    "LANG": "C.UTF-8",
    "CARGO_HOME": "/scratch/cargo",
    "CARGO_NET_OFFLINE": "true",
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_EnableDiagnostics": "0",
    "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
}
# What the compilers were seen to call, and its near relatives. All else answers "no such call", as an old kernel would:
# above all sockets of every family, key rings, io_uring (which opens sockets too), tracing, mounts and namespaces.
CALLS = """
access arch_prctl brk capget chdir chmod clock_getres clock_gettime clock_nanosleep clone close close_range
copy_file_range dup dup2 dup3 epoll_create1 epoll_ctl epoll_pwait epoll_wait eventfd2 execve exit exit_group
faccessat faccessat2 fadvise64 fallocate fchdir fchmod fcntl fdatasync flock fstat fstatfs fsync ftruncate futex
get_mempolicy getcwd getdents64 getegid geteuid getgid getgroups getpgid getpgrp getpid getppid getpriority
getrandom getresgid getresuid getrlimit getrusage getsid gettid gettimeofday getuid ioctl kill link linkat lseek
lstat madvise membarrier mincore mkdir mkdirat mmap mprotect mremap msync munmap nanosleep newfstatat open
openat pause pipe pipe2 poll ppoll prctl pread64 preadv prlimit64 pselect6 pwrite64 pwritev read readahead
readlink readlinkat readv rename renameat renameat2 restart_syscall rmdir rseq rt_sigaction rt_sigpending
rt_sigprocmask rt_sigreturn rt_sigsuspend rt_sigtimedwait sched_get_priority_max sched_get_priority_min
sched_getaffinity sched_getparam sched_getscheduler sched_setaffinity sched_setscheduler sched_yield select
set_robust_list set_tid_address setpgid setrlimit setsid sigaltstack stat statfs statx symlink symlinkat sysinfo
tgkill time times umask uname unlink unlinkat utimensat vfork wait4 waitid write writev
""".split()
NEW_NAMESPACE = 0x7E020080
ALLOW, NO_SUCH_CALL, MASKED_EQUAL = 0x7FFF0000, 0x00050000 | errno.ENOSYS, 7
KEYCTL, JOIN_SESSION_KEYRING = 250, 1
SYSTEM = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/include")
# systemd accepts a memory limit that the kernel does not hold when the controller is not delegated. So read it back.
HOLDS_LIMIT = """
group=$(cut -d: -f3- /proc/self/cgroup) && read -r held < "/sys/fs/cgroup$group/memory.max" || exit 1
[ "$held" = "$1" ] || exit 1
shift
exec "$@"
"""


class Refused(Exception):
    pass


class Entry(NamedTuple):
    kind: str
    path: str
    content: object  # the sealed file, or the target of a link


class Folder:
    """An open folder that closes with its last user, as an open file does."""

    def __init__(self, path):
        self.number = os.open(path, os.O_RDONLY | os.O_DIRECTORY)

    def fileno(self):
        return self.number

    def __del__(self):
        if hasattr(self, "number"):
            os.close(self.number)


class Done(NamedTuple):
    code: int
    out: bytes = b""
    err: bytes = b""


class Compared(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("how", ctypes.c_int), ("mask", ctypes.c_uint64), ("value", ctypes.c_uint64)]


def sealed(content):
    """A copy in memory that nobody can change any more, not even another process of the same user."""
    file = os.fdopen(os.memfd_create("tool", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), "r+b", buffering=0)
    with memoryview(content) as rest:
        while rest:
            rest = rest[file.write(rest) :]
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    fcntl.fcntl(file, fcntl.F_ADD_SEALS, seals)
    file.seek(0)
    return file


def reopened(entry):
    """The sealed bytes, read from the start: bwrap leaves the position at the end, where the next run got nothing."""
    if entry.kind not in ("file", "program"):
        return entry
    return entry._replace(content=open(f"/proc/self/fd/{entry.content.fileno()}", "rb", buffering=0))


def seal(root, parts=("",)):
    """The digest of a tool and its files as sealed copies. The digest is taken from the copies: they are what runs."""
    total, entries = hashlib.sha256(), []
    tops = [root / part for part in parts]
    for path in sorted({*(p for p in tops if p != root), *(p for top in tops for p in top.rglob("*"))}):
        mode = path.lstat().st_mode
        name = str(path.relative_to(root))
        if stat.S_ISLNK(mode):
            entry = Entry("link", name, os.readlink(path))
            digest = hashlib.sha256(os.fsencode(entry.content))
        elif stat.S_ISDIR(mode):
            entry, digest = Entry("folder", name, None), hashlib.sha256()
        elif stat.S_ISREG(mode):
            entry = Entry("program" if mode & 0o100 else "file", name, sealed(path.read_bytes()))
            digest = hashlib.file_digest(entry.content, "sha256")
            entry.content.seek(0)
        else:
            raise Refused(f"{path} is neither file, folder nor link")
        total.update(json.dumps([entry.kind, name, digest.hexdigest()]).encode() + b"\n")
        entries.append(entry)
    return total.hexdigest(), entries


def fetch(name, pin, tools):
    place = tools / name
    if place.exists():
        raise Refused(f"{place} exists already")
    with tempfile.TemporaryDirectory(dir=tools) as folder:
        archive, unpacked = Path(folder, "archive"), Path(folder, "unpacked")
        with urllib.request.urlopen(pin["url"], timeout=60) as answer, archive.open("wb") as file:
            if not answer.geturl().startswith("https://"):
                raise Refused(f"{pin['url']} leads to an address without https")
            shutil.copyfileobj(answer, file)
        with archive.open("rb") as file:
            found = hashlib.file_digest(file, "sha256").hexdigest()
        if found != pin["sha256"]:
            raise Refused(f"{name}: sha256 is {found}, pinned is {pin['sha256']}")
        # A malformed archive raises whatever its reader likes; main answers each of them with a refusal.
        if pin["url"].endswith(".zip"):
            with zipfile.ZipFile(archive) as packed:
                packed.extractall(unpacked)
        else:
            with tarfile.open(archive) as packed:
                packed.extractall(unpacked, filter="data")
        for program in pin.get("programs", []):
            (unpacked / program).chmod(0o755)
        unpacked.rename(place)
    make_read_only(place)


def make_read_only(root):
    for path in [root, *root.rglob("*")]:
        if not path.is_symlink():
            path.chmod(path.stat().st_mode & 0o555)


def scope(megabytes, seconds):
    limits = {"MemoryMax": f"{megabytes}M", "MemorySwapMax": 0, "TasksMax": 512, "OOMPolicy": "kill"}
    # The launcher ends the box on time; this limit is for a launcher that is stopped itself.
    limits |= {"RuntimeMaxSec": seconds + 10, "TimeoutStopSec": 2}
    options = [part for name, value in limits.items() for part in ("-p", f"{name}={value}")]
    return [SYSTEMD_RUN, "--user", "--scope", "--quiet", "--slice-inherit", *options]


def filter_of_calls():
    library = ctypes.CDLL("libseccomp.so.2")
    library.seccomp_init.restype = ctypes.c_void_p
    context = ctypes.c_void_p(library.seccomp_init(ctypes.c_uint32(NO_SUCH_CALL)))
    program = tempfile.TemporaryFile()
    try:
        for name in CALLS:
            same_namespaces = (Compared * 1)(Compared(0, MASKED_EQUAL, NEW_NAMESPACE, 0))
            number, conditions = library.seccomp_syscall_resolve_name(name.encode()), int(name == "clone")
            if number < 0 or library.seccomp_rule_add_array(context, ALLOW, number, conditions, same_namespaces):
                raise Refused(f"no rule for the system call {name}")
        if library.seccomp_export_bpf(context, program.fileno()):
            raise Refused("no filter for system calls")
    finally:
        library.seccomp_release(context)
    program.seek(0)
    return program


def walls(corpus, trees, status, calls):
    command = [BWRAP, "--unshare-user", "--disable-userns", "--unshare-pid", "--unshare-net", "--unshare-ipc"]
    command += ["--unshare-uts", "--unshare-cgroup", "--uid", "1000", "--gid", "1000", "--cap-drop", "ALL"]
    command += ["--new-session", "--die-with-parent", "--json-status-fd", str(status)]
    command += ["--seccomp", str(calls), "--clearenv"]
    for name, value in ENVIRONMENT.items():
        command += ["--setenv", name, value]
    for folder in SYSTEM:
        command += ["--ro-bind", folder, folder]
    for link in ("bin", "lib", "lib64"):
        command += ["--symlink", f"usr/{link}", f"/{link}"]
    for name, entries in trees.items():
        for kind, path, content in entries:
            place = f"/tools/{name}/{path}"
            if kind == "link":
                command += ["--symlink", content, place]
            elif kind == "folder":
                command += ["--dir", place]
            else:
                command += ["--perms", "0555" if kind == "program" else "0444", "--file", str(content.fileno()), place]
    command += ["--ro-bind-fd", str(corpus.fileno()), "/work", "--proc", "/proc", "--dev", "/dev"]
    # They list the keys of the user by name, also to a process that cannot reach a key ring.
    for listing in ("/proc/keys", "/proc/key-users"):
        command += ["--ro-bind", "/dev/null", listing]
    return [*command, "--perms", "0700", "--tmpfs", "/scratch", "--remount-ro", "/", "--chdir", "/work", "--"]


def leave_key_ring():
    """The keys of the login hang on the session, not on a namespace. This process starts an empty key ring session."""
    if ctypes.CDLL(None).syscall(KEYCTL, JOIN_SESSION_KEYRING, None) < 0:
        raise OSError("no key ring session of its own")


def collect(child, end, limit):
    """Both outputs of the child, through pipes: a file or terminal of the caller would be in the hands of the box."""
    kept = {child.stdout: bytearray(), child.stderr: bytearray()}
    with selectors.DefaultSelector() as pipes:
        for pipe in kept:
            pipes.register(pipe, selectors.EVENT_READ)
        while pipes.get_map():
            ready = pipes.select(max(0, end - time.monotonic()))
            if not ready:
                raise subprocess.TimeoutExpired(child.args, 0)
            for key, _ in ready:
                piece = os.read(key.fd, 1 << 16)
                kept[key.fileobj] += piece
                if not piece:
                    pipes.unregister(key.fileobj)
                if sum(map(len, kept.values())) > limit:
                    raise Refused(f"more than {limit} bytes of output")
    child.wait(timeout=max(0, end - time.monotonic()))
    return map(bytes, kept.values())


def run(argv, corpus, trees, megabytes=4096, seconds=120, output=256 << 20):
    """Runs argv over the open folder corpus, with the sealed trees as /tools."""
    end = time.monotonic() + seconds
    calls = filter_of_calls()
    receiver, sender = os.pipe()
    with open(receiver) as report, calls:
        try:
            trees = {name: [reopened(entry) for entry in entries] for name, entries in trees.items()}
            boxed = [*walls(corpus, trees, sender, calls.fileno()), *argv]
            contents = [entry.content for entries in trees.values() for entry in entries]
            files = [content.fileno() for content in contents if hasattr(content, "fileno")]
            child = subprocess.Popen(
                [*scope(megabytes, seconds), "/bin/sh", "-c", HOLDS_LIMIT, "sh", str(megabytes << 20), *boxed],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=[sender, corpus.fileno(), calls.fileno(), *files],
                preexec_fn=leave_key_ring,
            )
        except (OSError, subprocess.SubprocessError) as why:
            return Done(REFUSED, err=f"box: {why}\n".encode())
        finally:
            os.close(sender)
        try:
            out, err = collect(child, end, output)
        except subprocess.TimeoutExpired:
            return Done(TIMED_OUT, err=b"box: out of time\n")
        except Refused as why:
            return Done(REFUSED, err=f"box: {why}\n".encode())
        finally:
            child.kill()
            child.communicate()
        # Only bwrap knows whether the compiler ran: its own failure is exit 1 too, like a compiler with errors.
        ended = [json.loads(line) for line in report if "exit-code" in line]
    return Done(ended[0]["exit-code"], out, err) if ended else Done(REFUSED, err=err)


def allow(args, pin):
    """Only listed options: compilers know abbreviations and new names for "load this program"."""

    # What is not listed counts as an operand, and no operand begins like an option.
    def operand(value):
        if value == "/dev/null":
            return
        inside = posixpath.normpath(posixpath.join("/work", value))
        if not value or value[0] in "-@/" or not f"{inside}/".startswith("/work/"):
            raise Refused(f"{value!r} is neither a listed option nor a path below the corpus")

    rest = iter(args)
    for arg in rest:
        joined = [option for option in pin.get("joined", []) if arg.startswith(option)]
        if arg in pin.get("valued", []):
            operand(next(rest, ""))
        elif arg in pin.get("flags", []):
            continue
        elif joined:
            operand(arg.removeprefix(max(joined, key=len)))
        else:
            operand(arg)


def open_corpus(corpus, corpora):
    """The corpus as an open folder. Its place is asked of the open folder, so that no link can move it afterwards."""
    folder = Folder(corpus)
    place, corpora = Path(os.readlink(f"/proc/self/fd/{folder.fileno()}")), corpora.resolve(strict=True)
    homes = {Path("/home"), Path("/root"), Path.home(), Path(pwd.getpwuid(os.getuid()).pw_dir)}
    in_home = any(corpora in (home, *home.parents) or home in corpora.parents for home in homes)
    if corpora not in place.parents or in_home:
        raise Refused(f"{place} is not below the folder of the corpora, or that folder holds or lies in a home folder")
    return folder


def refuse_unread(why):
    raise Refused(f"{why.filename}: a folder that cannot be read may hide a pipe to the outside ({why.strerror})")


def prepare(pins, entry, corpus, args, tools, corpora):
    if entry not in pins["entry"]:
        raise Refused(f"{entry}: no pinned entry")
    pin = pins["entry"][entry]
    allow(args, pin)
    trees = {}
    for name in pin["mounts"]:
        digest, trees[name] = seal(tools / name, pins["tool"][name].get("parts", [""]))
        if digest != pins["tool"][name]["tree"]:
            raise Refused(f"{tools / name} differs from its pin")
    for path, digest in pin.get("system", {}).items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
            raise Refused(f"{path} differs from its pin")
    folder = open_corpus(corpus, corpora)
    for below, _, names, here in os.fwalk(dir_fd=folder.fileno(), onerror=refuse_unread):
        for name in names:
            mode = os.stat(name, dir_fd=here, follow_symlinks=False).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                raise Refused(f"{below}/{name} is neither file, folder nor link")
    return [*pin["argv"], *args], folder, trees


def shown(out, stream):
    """Bytes for a file or pipe. On a terminal control characters of a foreign program could type or hide things."""
    if stream.isatty():
        text = out.decode("utf-8", "replace")
        out = "".join(c for c in text if c in "\t\n" or unicodedata.category(c) != "Cc").encode()
    stream.buffer.write(out)
    stream.flush()


def main(argv):
    pins = tomllib.loads(Path(__file__).with_name("pins.toml").read_text())
    try:
        tools = Path(os.environ["GF_TOOLS"]).resolve(strict=True)
        match argv:
            case ["fetch", name]:
                fetch(name, pins["tool"][name], tools)
            case ["digest", name]:
                print(seal(tools / name, pins["tool"][name].get("parts", [""]))[0])
            case ["run", entry, corpus, *args]:
                done = run(*prepare(pins, entry, Path(corpus), args, tools, Path(os.environ["GF_CORPORA"])))
                shown(done.out, sys.stdout)
                shown(done.err, sys.stderr)
                return done.code
            case _:
                raise Refused(__doc__)
    except Exception as why:  # an exit code of Python would read like one of the compiler
        print(f"box: {why}" if isinstance(why, Refused) else f"box: {why!r}", file=sys.stderr)
        return REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
