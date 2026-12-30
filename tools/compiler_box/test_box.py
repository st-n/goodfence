"""What the box must refuse. Each probe also runs outside, where it must succeed: a probe that never works proves nothing.

Run: python3 -I -B tools/compiler_box/test_box.py  (Linux with bubblewrap and a systemd user session)
"""

import contextlib
import ctypes
import importlib.util
import io
import os
import pty
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
import tomllib
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("box", HERE / "box.py")
box = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(box)

PYTHON = ["/usr/bin/python3", "-I", "-S", "-c"]
CONNECT = """
import socket, sys
family, address = sys.argv[1], sys.argv[2]
s = socket.socket(getattr(socket, family))
s.settimeout(3)
s.connect(("127.0.0.1", int(address)) if family == "AF_INET" else address.replace("@", chr(0)))
"""
READ = "import sys; sys.exit(open(sys.argv[1]).read() != 'secret')"
LEAVE_BEHIND = """
import subprocess, sys, time
subprocess.Popen(["/usr/bin/python3", "-I", "-S", "-c", "import time; time.sleep(60)", sys.argv[1]], start_new_session=True)
time.sleep(float(sys.argv[2]))
"""
ANY_SOCKET = """
import socket, sys
made = []
for family in range(1, 46):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_RAW, socket.SOCK_SEQPACKET):
        try:
            socket.socket(family, kind).close()
            made.append(family)
        except OSError:
            pass
sys.exit(not made)
"""
# keyctl(KEYCTL_SEARCH, the session's key ring) and add_key into it
FIND_KEY = "import ctypes, sys; sys.exit(ctypes.CDLL(None).syscall(250, 10, -3, b'user', sys.argv[1].encode(), 0) <= 0)"
ADD_KEY = "import ctypes, sys; sys.exit(ctypes.CDLL(None).syscall(248, b'user', sys.argv[1].encode(), b'x', 1, -3) <= 0)"
# A process of its own for the box, because its output is what a caller hands over.
DRIVER = """
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("box", sys.argv[1])
box = importlib.util.module_from_spec(spec)
spec.loader.exec_module(box)
done = box.run(sys.argv[3:], box.Folder(sys.argv[2]), {})
sys.exit(done.code)
"""


def running(marker):
    """The children left behind. Only their command ends with the marker, not that of the launcher or of their parent."""
    found = []
    for entry in Path("/proc").glob("[0-9]*/cmdline"):
        with contextlib.suppress(OSError):
            if entry.read_bytes().endswith(f"\0{marker}\0".encode()):
                found.append(int(entry.parent.name))
    return found


def wait_until(condition):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


class Box(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.corpus = self.root / "corpora" / "one"
        self.corpus.mkdir(parents=True)
        (self.corpus / "seen.txt").write_text("secret")
        self.tool = self.root / "tools" / "probe"
        self.tool.mkdir(parents=True)
        (self.tool / "file").write_text("secret")

    def inside(self, code, *args, **limits):
        return self.boxed([*PYTHON, code, *map(str, args)], **limits).code

    def boxed(self, argv, **limits):
        return box.run(argv, box.Folder(self.corpus), {"probe": box.seal(self.tool)[1]}, **limits)

    def driven(self, code, *args, **streams):
        command = [sys.executable, "-I", "-B", "-c", DRIVER, HERE / "box.py", self.corpus, *PYTHON, code, *args]
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, **streams)

    def outside(self, code, *args):
        return subprocess.run([*PYTHON, code, *map(str, args)], stderr=subprocess.DEVNULL, timeout=20).returncode

    def refused_only_inside(self, code, *args):
        self.assertEqual(self.outside(code, *args), 0, "the probe does not work outside, so it proves nothing")
        self.assertEqual(self.inside(code, *args), 1)

    def test_tool_and_corpus_are_readable_and_exit_codes_pass_through(self):
        self.assertEqual(self.inside(READ, "/work/seen.txt"), 0)
        self.assertEqual(self.inside(READ, "/tools/probe/file"), 0)
        self.assertEqual(self.inside("raise SystemExit(7)"), 7)

    def test_network(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            self.refused_only_inside(CONNECT, "AF_INET", server.getsockname()[1])
        only_loopback = "import sys; sys.exit([x.split(':')[0].strip() for x in open('/proc/net/dev') if ':' in x] != ['lo'])"
        self.assertEqual(self.inside(only_loopback), 0)

    def test_file_and_key_in_the_home_folder(self):
        with tempfile.TemporaryDirectory(prefix=".box-canary-", dir=Path.home()) as folder:
            for name in ("notes.txt", "id_ed25519"):
                path = Path(folder, name)
                path.write_text("secret")
                self.refused_only_inside(READ, path)
        self.assertEqual(self.inside("import os, sys; sys.exit(any(map(os.path.exists, ['/home', '/root', '/run', '/etc/passwd', '/tmp'])))"), 0)

    def test_key_in_the_environment(self):
        os.environ["BOX_CANARY_TOKEN"] = "secret"
        self.addCleanup(os.environ.pop, "BOX_CANARY_TOKEN")
        self.refused_only_inside("import os; os.environ['BOX_CANARY_TOKEN']")
        names = "import os, sys; sys.exit(not set(os.environ) <= set(sys.argv[1].split()) | {'PWD', 'LC_CTYPE'})"
        self.assertEqual(self.inside(names, " ".join(box.ENVIRONMENT)), 0)

    def test_open_file_of_the_caller(self):
        with open(self.root / "held", "w+") as held:
            os.set_inheritable(held.fileno(), True)
            self.assertEqual(self.inside("import os, sys; os.fstat(int(sys.argv[1]))", held.fileno()), 1)

    def test_socket_of_the_user_session(self):
        self.refused_only_inside(CONNECT, "AF_UNIX", f"/run/user/{os.getuid()}/bus")

    def test_socket_without_a_file(self):
        name = f"box-canary-{uuid.uuid4()}"
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(f"\0{name}")
            server.listen()
            self.refused_only_inside(CONNECT, "AF_UNIX", f"@{name}")

    def test_no_socket_of_any_family(self):
        self.refused_only_inside(ANY_SOCKET)
        self.refused_only_inside("import socket; socket.socketpair()")

    def test_key_ring_of_the_login(self):
        libc = ctypes.CDLL(None)
        self.assertGreater(libc.syscall(box.KEYCTL, box.JOIN_SESSION_KEYRING, None), 0)
        kept, left = f"box-canary-{uuid.uuid4()}", f"box-canary-{uuid.uuid4()}"
        self.assertEqual(self.outside(ADD_KEY, kept), 0)
        self.refused_only_inside(FIND_KEY, kept)
        self.assertEqual(self.inside(ADD_KEY, left), 1)
        self.assertEqual(self.outside(FIND_KEY, left), 1)

    def test_key_ring_stays_empty_without_the_filter(self):
        self.assertGreater(ctypes.CDLL(None).syscall(box.KEYCTL, box.JOIN_SESSION_KEYRING, None), 0)
        name = f"box-canary-{uuid.uuid4()}"
        self.assertEqual(self.outside(ADD_KEY, name), 0)
        with mock.patch.object(box, "CALLS", [*box.CALLS, "keyctl"]):
            self.refused_only_inside(FIND_KEY, name)

    def test_names_of_keys(self):
        self.assertGreater(ctypes.CDLL(None).syscall(box.KEYCTL, box.JOIN_SESSION_KEYRING, None), 0)
        name = f"box-canary-{uuid.uuid4()}"
        self.assertEqual(self.outside(ADD_KEY, name), 0)
        self.refused_only_inside("import sys; sys.exit(sys.argv[1] not in open('/proc/keys').read())", name)
        self.refused_only_inside("open('/proc/key-users').read()")

    def test_file_of_the_caller_as_output(self):
        for code in ("import os; os.ftruncate(1, 0)", "import os; os.posix_fallocate(1, 0, 1 << 20)"):
            with self.subTest(code=code), open(self.root / "report", "w+b", buffering=0) as report:
                report.write(b"kept")
                self.assertEqual(self.driven(code, stdout=report, stderr=subprocess.DEVNULL).wait(20), 1)
                self.assertEqual((self.root / "report").read_bytes(), b"kept")
                self.assertEqual(subprocess.run([*PYTHON, code], stdout=report).returncode, 0)

    def test_terminal_of_the_caller(self):
        ours, theirs = pty.openpty()
        self.addCleanup(os.close, ours)
        self.addCleanup(os.close, theirs)
        silence = "import termios; t = termios.tcgetattr(1); t[3] &= ~termios.ECHO; termios.tcsetattr(1, 0, t)"
        self.assertEqual(self.driven(silence, stdout=theirs, stderr=theirs).wait(20), 1)
        self.assertTrue(termios.tcgetattr(theirs)[3] & termios.ECHO)
        console = "import os, sys; sys.exit(os.path.exists('/dev/console'))"
        self.assertEqual(self.driven(console, stdout=theirs, stderr=theirs).wait(20), 0)
        self.assertEqual(subprocess.run([*PYTHON, silence], stdout=theirs).returncode, 0)
        self.assertFalse(termios.tcgetattr(theirs)[3] & termios.ECHO)

    def test_control_characters_stay_off_a_terminal(self):
        raw = b"a\x1b]52;c\x07\tb\xc2\x9d52;c\xc2\x9c \x9b2J \xc3\xa4\n"
        cleaned = "a]52;c\tb52;c \N{REPLACEMENT CHARACTER}2J \N{LATIN SMALL LETTER A WITH DIAERESIS}\n".encode()
        for terminal, expected in ((True, cleaned), (False, raw)):
            stream = io.TextIOWrapper(io.BytesIO())
            stream.isatty = lambda terminal=terminal: terminal
            box.shown(raw, stream)
            self.assertEqual(stream.buffer.getvalue(), expected)

    def test_output_limit(self):
        for descriptor in (1, 2):
            write = f"import os\nfor _ in range(64): os.write({descriptor}, bytes(1 << 15))"
            with self.subTest(descriptor=descriptor):
                self.assertEqual(self.inside(write, output=4 << 20), 0)
                done = self.boxed([*PYTHON, write], output=1 << 20)
                self.assertEqual((done.code, done.out), (box.REFUSED, b""))

    def test_the_checked_bytes_run(self):
        program = self.tool / "program"
        program.write_text("#!/bin/sh\necho checked\n")
        program.chmod(0o755)
        _, entries = box.seal(self.tool)
        program.write_text("#!/bin/sh\necho swapped\n")
        self.assertEqual(subprocess.check_output([program]), b"swapped\n")
        folder = box.Folder(self.corpus)
        self.assertEqual(box.run(["/tools/probe/program"], folder, {"probe": entries}).out, b"checked\n")
        copy = next(e.content for e in entries if e.path == "program")
        with open(f"/proc/self/fd/{copy.fileno()}", "r+b", buffering=0) as again, self.assertRaises(PermissionError):
            again.write(b"x")

    def test_child_that_outlives_its_parent(self):
        marker = f"box-canary-{uuid.uuid4()}"
        self.assertEqual(self.outside(LEAVE_BEHIND, marker, 0), 0)
        left = running(marker)
        self.assertTrue(left, "the probe leaves nothing behind outside, so it proves nothing")
        for pid in left:
            os.kill(pid, signal.SIGKILL)
        self.assertTrue(wait_until(lambda: not running(marker)))
        self.assertEqual(self.inside(LEAVE_BEHIND, marker, 0), 0)
        self.assertEqual(running(marker), [])

    def test_time_limit_takes_the_children_along(self):
        marker = f"box-canary-{uuid.uuid4()}"
        self.assertEqual(self.inside(LEAVE_BEHIND, marker, 60, seconds=2), box.TIMED_OUT)
        self.assertTrue(wait_until(lambda: not running(marker)))

    def test_killed_launcher_takes_the_box_along(self):
        marker = f"box-canary-{uuid.uuid4()}"
        launcher = self.driven(LEAVE_BEHIND, marker, "60")
        self.assertTrue(wait_until(lambda: running(marker)))
        launcher.kill()
        launcher.wait()
        self.assertTrue(wait_until(lambda: not running(marker)))

    def test_memory_limit(self):
        grab = "b = bytearray(600 << 20); print(len(b))"
        self.assertEqual(self.inside(grab, megabytes=1024), 0)
        self.assertEqual(self.inside(grab, megabytes=256), box.REFUSED)

    def test_only_the_scratch_folder_is_writable(self):
        write = "import sys; open(sys.argv[1] + '/new', 'w').write('x')"
        self.assertEqual(self.inside(write, "/scratch"), 0)
        for folder in ("/work", "/tools", "/tools/probe", "/usr/bin", "/"):
            self.assertEqual(self.inside(write, folder), 1, folder)
        self.assertEqual(sorted(p.name for p in self.corpus.iterdir()), ["seen.txt"])

    def test_no_second_user_namespace(self):
        self.assertEqual(self.inside("import os; os.unshare(os.CLONE_NEWUSER)"), 1)

    def test_a_box_that_cannot_be_built_runs_nothing(self):
        for name in ("BWRAP", "SYSTEMD_RUN"):
            with self.subTest(missing=name):
                kept = getattr(box, name)
                setattr(box, name, "/nonexistent/program")
                self.addCleanup(setattr, box, name, kept)
                self.assertEqual(self.inside("print('ran')"), box.REFUSED)
                setattr(box, name, kept)
        self.assertEqual(self.boxed(["/tools/probe/absent"]).code, box.REFUSED)

    def test_a_memory_limit_the_kernel_does_not_hold_runs_nothing(self):
        kept = box.scope
        self.addCleanup(setattr, box, "scope", kept)
        box.scope = lambda megabytes, seconds: [
            "MemoryMax=infinity" if a.startswith("MemoryMax=") else a for a in kept(megabytes, seconds)
        ]
        self.assertEqual(self.inside("print('ran')"), box.REFUSED)


class Command(unittest.TestCase):
    """The command line: what it does not start at all."""

    def setUp(self):
        Box.setUp(self)
        self.tree = box.seal(self.tool)[0]

    def refusal(self, corpus=None, args=(), entry="probe", corpora=None):
        pins = {
            "tool": {"probe": {"tree": self.tree}},
            "entry": {"probe": {"mounts": ["probe"], "argv": ["/usr/bin/true"]}},
        }
        try:
            box.prepare(pins, entry, corpus or self.corpus, list(args), self.root / "tools", corpora or self.root / "corpora")
        except box.Refused as why:
            return str(why)
        return None

    def test_a_prepared_box_runs_again_and_leaves_no_handle(self):
        program = self.tool / "program"
        program.write_text("#!/bin/sh\necho edge\nwc -c < /tools/probe/large\n")
        program.chmod(0o755)
        (self.tool / "large").write_bytes(bytes(32 << 20))
        self.tree = box.seal(self.tool)[0]
        pins = {
            "tool": {"probe": {"tree": self.tree}},
            "entry": {"probe": {"mounts": ["probe"], "argv": ["/tools/probe/program"]}},
        }
        before = len(os.listdir("/proc/self/fd"))
        ready = box.prepare(pins, "probe", self.corpus, [], self.root / "tools", self.root / "corpora")
        expected = box.Done(0, f"edge\n{32 << 20}\n".encode())
        self.assertEqual([box.run(*ready), box.run(*ready)], [expected] * 2)
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(lambda _: box.run(*ready), range(2))), [expected] * 2)
        del ready
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        os.mkfifo(self.corpus / "pipe")
        self.assertIn("neither file", self.refusal())
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_an_unchanged_tool_and_a_corpus_in_its_place_start(self):
        self.assertIsNone(self.refusal())

    def test_changed_tool(self):
        (self.tool / "file").write_text("Secret")
        self.assertIn("differs from its pin", self.refusal())

    def test_added_file_in_a_tool(self):
        (self.tool / "extra").write_text("")
        self.assertIn("differs from its pin", self.refusal())

    def test_tool_without_a_pin(self):
        self.assertIn("no pinned entry", self.refusal(entry="other"))

    def test_corpus_outside_its_place(self):
        (self.root / "corpora" / "link").symlink_to(Path.home())
        for corpus in (Path.home(), Path("/"), self.root, self.root / "corpora", self.root / "corpora" / "link"):
            with self.subTest(corpus=corpus):
                self.assertIn("not below", self.refusal(corpus))

    def test_socket_in_the_corpus(self):
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(self.corpus / "s"))
            self.assertIn("neither file", self.refusal())

    def test_pipe_in_a_folder_that_cannot_be_read(self):
        hidden = self.corpus / "hidden"
        hidden.mkdir()
        os.mkfifo(hidden / "pipe")
        self.addCleanup(hidden.chmod, 0o755)
        self.assertIn("neither file", self.refusal())
        for mode in (0o111, 0o000):
            hidden.chmod(mode)
            with self.subTest(mode=oct(mode)):
                self.assertIn("cannot be read", self.refusal())

    def test_folder_of_the_corpora_in_a_home_folder(self):
        with tempfile.TemporaryDirectory(prefix=".box-canary-", dir=Path.home()) as folder:
            Path(folder, "one").mkdir()
            self.assertIn("home folder", self.refusal(Path(folder, "one"), corpora=Path(folder)))
        self.assertIn("home folder", self.refusal(Path("/usr/lib"), corpora=Path("/")))

    def test_corpus_moved_after_the_check(self):
        folder = box.open_corpus(self.corpus, self.root / "corpora")
        self.corpus.rename(self.root / "corpora" / "two")
        self.corpus.symlink_to(self.root)
        self.assertEqual(box.run([*PYTHON, READ, "/work/seen.txt"], folder, {}).code, 0)

    def test_options_of_the_real_entries(self):
        entries = tomllib.loads((HERE / "pins.toml").read_text())["entry"]
        good = {
            "gcc": ["-Iinc", "-I", "inc", "-isystem", "sys", "-DA=/x", "-std=c++20", "-x", "c++", "a.c", "-o", "/dev/null"],
            "clang": ["-E", "-H", "--target=x86_64-pc-windows-msvc", "sub/a.cpp"],
            "dxc": ["-T", "ps_6_0", "-E", "main", "-I", "inc", "-H", "a.hlsl", "-Fo", "/dev/null"],
            "tsc": ["-p", ".", "--traceResolution", "--libReplacement", "false"],
            "csharp-edges": [".", "-d:DEBUG"],
            "godot-edges": ["."],
            "wgsl-edges": ["shaders"],
        }
        self.assertEqual(set(good), set(entries))
        bad = [["--prefix=/work/"], ["--plugin=x.so"], ["--plug=x.so"], ["-fplugin=x.so"], ["-fuse-ld=x"], ["-B."], ["@args"]]
        bad += [["-wrapper", "x"], ["-specs=x"], ["-Xclang", "-load"], ["-Wp,-load"], ["-external", "x"], ["../../usr"], ["/usr"]]
        for name, entry in entries.items():
            box.allow(good[name], entry)
            for args in bad:
                with self.subTest(entry=name, args=args), self.assertRaises(box.Refused):
                    box.allow(args, entry)
            for option in entry.get("valued", []):
                for value in (["@args"], ["-x"], ["/etc"], []):
                    with self.subTest(entry=name, option=option, value=value), self.assertRaises(box.Refused):
                        box.allow([option, *value], entry)

    def test_malformed_archive(self):
        answer = io.BytesIO(b"garbage")
        answer.geturl = lambda: "https://localhost/bad.tgz"
        pin = f'[tool.bad]\nurl = "https://localhost/bad.tgz"\nsha256 = "{box.hashlib.sha256(b"garbage").hexdigest()}"\n'
        (self.root / "pins.toml").write_text(pin)
        errors = io.StringIO()
        with (
            mock.patch.object(box, "__file__", str(self.root / "box.py")),
            mock.patch.object(box.urllib.request, "urlopen", return_value=answer),
            mock.patch.dict(os.environ, GF_TOOLS=str(self.root / "tools")),
            contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(box.main(["fetch", "bad"]), box.REFUSED)
        self.assertIn("ReadError", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
