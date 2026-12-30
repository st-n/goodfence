#!/usr/bin/env python3
"""Drives an installed goodfence program on a real Mac, as a user, an agent app and Git do.

  python3 -I tests/macos/installed_program.py <goodfence> [scenario ...]

It covers what only the system shows: disks that ignore case and the form of accents, links that macOS itself keeps,
locks of the Finder, a busy machine, and replacing the program. Nothing leaves the machine: the remote is a folder, and
home, state and repositories lie in a temporary folder that is removed. Exit code: 0 all well, 1 a wrong answer, 2 not a Mac.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
from contextlib import suppress
from pathlib import Path
from typing import Callable, NamedTuple

TEST = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(abs(-1), 1)\n"
SKIP = TEST.replace("class T", '@unittest.skip("later")\nclass T')
RULE = "goodfence-test-skip-added"
NOTHING = "0" * 40


class Answer(NamedTuple):
    code: int
    out: str
    err: str


Wanted = Callable[[Answer], bool]


def clean(a: Answer) -> bool:
    return a.code == 0 and "FAIL" not in a.out and '"' not in a.out


def found(a: Answer) -> bool:
    return a.code == 1 and RULE in a.out + a.err


def blocks(a: Answer) -> bool:
    return RULE in a.out and '"block"' in a.out


def refuses(a: Answer) -> bool:
    return a.code != 0


def works(a: Answer) -> bool:
    return a.code == 0


class Place:
    """A home folder and the repositories of one scenario."""

    def __init__(self, program: Path, top: Path) -> None:
        self.program, self.top, self.home = program, top, top / "home"
        self.home.mkdir(parents=True)
        self.wrong = 0

    def run(self, *args: str | Path, at: str | Path, says: str = "", **env: str) -> Answer:
        fixed = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.home), "TMPDIR": tempfile.gettempdir(), "LC_ALL": "en_US.UTF-8",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        done = subprocess.run([str(a) for a in args], cwd=at, env={**fixed, **env}, input=says.encode(), capture_output=True, timeout=60)
        return Answer(done.returncode, done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace"))

    def must(self, *args: str | Path, at: Path, says: str = "", **env: str) -> str:
        answer = self.run(*args, at=at, says=says, **env)
        if answer.code:
            raise RuntimeError(f"{args}: {answer}")
        return answer.out.strip()

    def git(self, repo: Path, *args: str, says: str = "", **env: str) -> str:
        return self.must("git", *args, at=repo, says=says, **env)

    def expect(self, name: str, answer: Answer, wanted: Wanted) -> None:
        good = wanted(answer)
        self.wrong += not good
        print(f"  {'ok ' if good else 'BAD'} {name}" + ("" if good else f"\n      {answer}"), flush=True)

    def repository(self, name: str, base: Path | None = None) -> Path:
        """On the branch `work`, level with `origin/main`, which holds the policy."""
        repo = (base or self.top) / name
        write(repo / "app.py", "def f():\n    return 1\n")
        write(repo / "tests/test_app.py", TEST)
        self.git(repo, "init", "-q", "-b", "main")
        remote = f"{repo}.git"
        self.git(repo, "init", "-q", "--bare", remote)
        self.git(repo, "remote", "add", "origin", remote)
        self.save(repo, "start")
        self.publish(repo)
        self.must(self.program, "init", "--apply", at=repo)
        self.save(repo, "policy")
        self.publish(repo)
        self.git(repo, "switch", "-q", "-c", "work")
        return repo

    def publish(self, repo: Path, branch: str = "main") -> None:
        """The remote fetches the branch as its `main`, so that nothing here ever pushes."""
        self.git(Path(f"{repo}.git"), "fetch", "-q", str(repo), f"{branch}:main")
        self.git(repo, "fetch", "-q", "origin")
        self.git(repo, "branch", "-q", "--set-upstream-to=origin/main", "main")

    def save(self, repo: Path, message: str) -> None:
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", message)

    def check(self, repo: str | Path, **env: str) -> Answer:
        return self.run(self.program, "check", at=repo, **env)

    def stop(self, repo: str | Path, session: str, host: str = "claude-code", **env: str) -> Answer:
        says = json.dumps({"session_id": session, "cwd": str(repo), "hook_event_name": "Stop"})
        return self.run(self.program, "hook", "stop", "--host", host, at=repo, says=says, **env)

    def pre_push(self, repo: Path) -> Answer:
        """What Git says to the hook. Nothing is pushed."""
        head = self.git(repo, "rev-parse", "HEAD")
        says = f"refs/heads/work {head} refs/heads/work {NOTHING}\n"
        return self.run(self.program, "hook", "pre-push", "origin", f"{repo}.git", at=repo, says=says)

    def setup(self, repo: Path, program: Path, action: str = "--apply", **env: str) -> Answer:
        """Shows the plan, then accepts it."""
        args = [program, "setup", "--host", "claude-code"]
        shown = self.run(*args, *([] if action == "--apply" else [action]), at=repo, **env)
        plan = re.search(r"(?:plan-sha256:|accept-plan) ([0-9a-f]{64})", shown.out + shown.err)
        return self.run(*args, action, "--accept-plan", plan[1], at=repo, **env) if plan else shown


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def life(p: Place) -> None:
    """Set up, stop, push, replace the program, remove."""
    repo, settings = p.repository("life"), p.home / ".claude/settings.json"
    write(settings, '{"theme":"dark"}\n')
    program = p.top / "a folder/goodfence"
    program.parent.mkdir()
    shutil.copy(p.program, program)
    p.expect("setup", p.setup(repo, program), works)
    p.expect("hook test", p.run(program, "hook", "test", "--host", "claude-code", at=repo), works)
    p.expect("doctor", p.run(program, "doctor", "--install", at=repo), lambda a: "configured for claude-code" in a.out)
    hook = json.loads(settings.read_text())["hooks"]["Stop"][0]["hooks"][0]["command"]

    def app(session: str) -> Answer:
        return p.run("/bin/sh", "-c", hook, at=repo, says=json.dumps({"session_id": session, "cwd": str(repo)}))

    p.expect("stop, clean", app("a"), clean)
    write(repo / "tests/test_app.py", SKIP)
    p.expect("stop, a finding", app("b"), blocks)
    p.expect("check", p.check(repo), found)
    # The system remembers a signed program by its file, so each way to replace it is another case.
    new = program.with_suffix(".new")
    shutil.copy(p.program, new)
    new.replace(program)
    p.expect("replaced by a rename", app("c"), blocks)
    with program.open("r+b") as file:
        file.write(p.program.read_bytes())
    p.expect("written over", app("d"), blocks)
    p.must("cp", p.program, program, at=repo)
    p.expect("copied over", app("e"), blocks)
    p.save(repo, "skip")
    p.expect("pre-push, a finding", p.pre_push(repo), found)
    p.git(repo, "switch", "-q", "-c", "again", "origin/main")
    p.expect("pre-push, clean", p.pre_push(repo), clean)
    p.expect("remove", p.setup(repo, program, "--remove"), lambda a: a.code == 0 and "goodfence" not in settings.read_text())


def homebrew(p: Place) -> None:
    """An upgrade deletes the folder of the old version."""
    repo, prefix = p.repository("brew"), p.top / "homebrew"

    def install(version: str) -> None:
        folder = prefix / "Cellar/goodfence" / version / "bin"
        folder.mkdir(parents=True)
        shutil.copy(p.program, folder / "goodfence")
        for link, target in ("opt/goodfence", f"../Cellar/goodfence/{version}"), ("bin/goodfence", f"../Cellar/goodfence/{version}/bin/goodfence"):
            (prefix / link).parent.mkdir(exist_ok=True)
            with suppress(FileNotFoundError):
                (prefix / link).unlink()
            (prefix / link).symlink_to(target)

    install("1")
    (p.home / ".claude").mkdir()
    p.expect("setup", p.setup(repo, prefix / "bin/goodfence"), works)
    hook = json.loads((p.home / ".claude/settings.json").read_text())["hooks"]["Stop"][0]["hooks"][0]["command"]
    install("2")
    shutil.rmtree(prefix / "Cellar/goodfence/1")
    write(repo / "tests/test_app.py", SKIP)
    p.expect("stop after the upgrade", p.run("/bin/sh", "-c", hook, at=repo, says=json.dumps({"session_id": "a", "cwd": str(repo)})), blocks)


def system_links(p: Place) -> None:
    """`/tmp` and `/var` are links. An app may name the repository, the home or the state folder through them."""
    for number, base in enumerate((Path(tempfile.mkdtemp(dir="/tmp")), Path(str(p.top).removeprefix("/private")) / "by-link")):
        base.mkdir(exist_ok=True)
        try:
            repo, home = base / "repo", base / "home"
            p.repository("repo", base.resolve())
            (home / ".claude").mkdir(parents=True)
            p.expect(f"{base.parts[1]}: check", p.check(repo), clean)
            p.expect(f"{base.parts[1]}: stop, clean", p.stop(repo, f"a{number}", HOME=str(home)), clean)
            p.expect(f"{base.parts[1]}: setup", p.setup(repo, p.program, HOME=str(home)), works)
            write(repo / "tests/test_app.py", SKIP)
            p.expect(f"{base.parts[1]}: stop, a finding", p.stop(repo, f"b{number}", GOODFENCE_STATE_DIR=str(base / "state")), blocks)
        finally:
            shutil.rmtree(base)


def open_places(p: Place) -> None:
    """Whoever may write to a place must not be able to silence a stop with it, nor to change what is set up there."""
    repo = p.repository("repo")
    write(repo / "tests/test_app.py", SKIP)

    def cursor(session: str, state: Path, turn: int) -> Answer:
        if turn and (repo / ".git").exists():  # Without a change in between the program ends the round, and says so in its log.
            with (repo / "app.py").open("a") as work:
                work.write(f"# {session}\n")
        says = {"conversation_id": session, "workspace_roots": [str(repo)], "status": "completed", "hook_event_name": "stop", "loop_count": turn}
        return p.run(p.program, "hook", "stop", "--host", "cursor", at=repo, says=json.dumps(says), GOODFENCE_STATE_DIR=str(state))

    def told(a: Answer) -> bool:
        return RULE in a.out

    state, marker = Path(tempfile.mkdtemp(dir="/tmp")), Path("/tmp/.git")
    marker.mkdir()
    try:
        first, second = cursor("a", state / "state", 0), cursor("a", state / "state", 1)
    finally:
        marker.rmdir()
        shutil.rmtree(state)
    p.expect("a stranger's .git beside the state, first stop", first, told)
    p.expect("a stranger's .git beside the state, second stop", second, told)

    kept, forged, way = p.top / "kept", p.top / "forged", p.top / "way"
    cursor("b", kept, 0)
    for note in (kept / "hook-conversations").glob("*/*"):
        write(forged / "hook-conversations" / note.parent.name / re.sub(r"^(block-\w+)-1$", r"\1-3", note.name), note.read_text())
    folders = [Path(folder) for folder, _, _ in os.walk(forged)]
    way.symlink_to(forged)
    # Whoever may add a file to a folder can forge a note there. The sticky bit only keeps others from removing ours.
    for rights in (0o777, 0o1777):
        for folder in folders:
            folder.chmod(rights if folder == forged else 0o555)
        p.expect(f"forged notes in a folder {rights:o}", cursor("b", forged, 0), told)
        p.expect(f"forged notes behind a link, {rights:o}", cursor("b", way, 0), told)
        for folder in folders:
            folder.chmod(0o700)

    for rights in (0o777, 0o1777):
        state = p.top / f"notes-{rights:o}"
        cursor("c", state, 0)
        notes = next((state / "hook-conversations").iterdir())
        block = next(notes.glob("block-*-1"))
        block.with_name(block.name[:-1] + "7").touch()
        for folder in (notes, notes.parent):
            folder.chmod(rights)
        p.expect(f"only the notes are {rights:o}, second stop", cursor("c", state, 1), lambda a: told(a) and "private state folder" in a.out)

    state = p.top / "strange"
    cursor("d", state, 0)
    block = next((state / "hook-conversations").glob("*/block-*-1"))
    strange = block.with_name(block.name[:-1] + "7")
    strange.touch()
    strange.chmod(0o666)
    p.expect("a note that others can write, second stop", cursor("d", state, 1), told)

    aside = p.top / "aside"
    aside.mkdir()
    # Another user can make a state folder look like a part of a repository, also before it exists.
    for name, rights, inside, planted in (("shared", 0o1777, "", False), ("open", 0o777, "", True), ("above", 0o777, "state", True)):
        top = p.top / name
        top.mkdir()
        top.chmod(rights)
        cursor(name, top / inside, 0)
        if planted:
            (top / ".git").touch()
        p.expect(f"state folder {name} for others, second stop", cursor(name, top / inside, 1), told)
        for part in (".git", ".goodfence"):
            (repo / part).rename(aside / part)
        p.expect("  the repository and its policy are gone", cursor(name, top / inside, 1), lambda a: "policy" in a.out)
        for part in (".git", ".goodfence"):
            (aside / part).rename(repo / part)

    settings = p.top / "settings"
    settings.mkdir()
    os.chmod(settings, 0o777)
    p.expect("setup in an open folder", p.setup(repo, p.program, CLAUDE_CONFIG_DIR=str(settings)), refuses)
    p.expect("  and nothing is written", p.run("ls", "-A", settings, at=p.top), lambda a: not a.out)
    p.expect("  and without naming the app", p.run(p.program, "setup", at=repo, CLAUDE_CONFIG_DIR=str(settings)), refuses)
    own = p.top / "other" / ".claude"
    own.mkdir(parents=True)
    own.chmod(0o777)
    p.expect("setup with an open .claude", p.setup(repo, p.program, HOME=str(own.parent)), refuses)
    os.chmod(settings, 0o755)
    p.expect("setup in a folder that others only read", p.setup(repo, p.program, CLAUDE_CONFIG_DIR=str(settings)), works)


def letter_case(p: Place) -> None:
    """After a rename in case only, Git goes on with the name in the index. Twins cannot lie on such a disk."""
    repo = p.repository("case")
    test, renamed = repo / "tests/test_app.py", repo / "Tests/Test_App.py"
    test.rename(repo / "tests/Test_App.py")
    (repo / "tests").rename(repo / "Tests")
    p.expect("renamed", p.check(repo), clean)
    write(renamed, SKIP)
    p.expect("renamed, with a skip", p.check(repo), found)
    p.expect("renamed, stop", p.stop(repo, "a"), blocks)
    (repo / "Tests").rename(repo / "tests")
    p.git(repo, "checkout", "-q", ".")
    (repo / ".goodfence").rename(repo / ".GoodFence")
    p.expect("policy folder renamed, stop", p.stop(repo, "b"), lambda a: "goodfence-policy-drift" in a.out)
    for name, text in ("tests/TEST_APP.py", SKIP), (".GOODFENCE/config.toml", "schema = 1\n"):
        repo = p.repository(f"twin of {Path(name).name}")
        blob = p.git(repo, "hash-object", "-w", "--stdin", says=text)
        p.git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        p.expect(f"twin {name}", p.check(repo), refuses)
        p.git(repo, "commit", "-q", "-m", "twin")
        p.expect(f"twin {name}, pre-push", p.pre_push(repo), refuses)


def accents(p: Place) -> None:
    """The disk keeps a letter and its accent apart if somebody writes the name so; Git joins them."""
    apart = unicodedata.normalize("NFD", "tests/\u00fcbung/test_caf\u00e9.py")
    repo = p.repository("accents")
    write(repo / apart, SKIP)
    p.expect("new, with a skip", p.check(repo), found)
    p.save(repo, "an old skip")
    p.publish(repo, "work")
    p.expect("an old skip", p.check(repo), clean)
    write(repo / apart, SKIP + "\n\nMORE = 1\n")
    p.expect("an old skip, the file changed", p.check(repo), clean)
    write(repo / ".gitignore", "\u00fcbung/\n")
    write((repo / apart).with_name("test_new.py"), SKIP)
    p.expect("a new file that the joined name ignores", p.check(repo), clean)


def line_ends(p: Place) -> None:
    repo = p.repository("ends")
    for place in "local", "global", "system":
        for value in "true", "input", "false":
            env = {}
            if place == "local":
                p.git(repo, "config", "core.autocrlf", value)
            else:
                p.run("git", "config", "--unset", "core.autocrlf", at=repo)
                write(p.top / place, f"[core]\n\tautocrlf = {value}\n")
                env = {f"GIT_CONFIG_{place.upper()}": str(p.top / place)}
            answers = []
            for text in TEST, TEST.replace("\n", "\r\n"), SKIP, SKIP.replace("\n", "\r\n"):
                write(repo / "tests/test_app.py", text)
                answers.append(p.check(repo, **env))
            good = [clean(answers[0]), clean(answers[1]), found(answers[2]), found(answers[3])]
            p.expect(f"autocrlf={value}, {place}", answers[good.index(False)] if False in good else answers[0], lambda _, good=good: all(good))


def long_paths(p: Place) -> None:
    """Below the 1,024 bytes of macOS for the part in the repository, at them with the folder in front."""
    repo = p.repository("long")
    room = 1023 - len(f"{repo}/tests/") - len("/test_long.py")
    folders = "/".join(["d" * 200] * (room // 201))
    test = repo / "tests" / folders / ("e" * (room - len(folders) - 1)) / "test_long.py"
    write(test, SKIP)
    p.expect(f"{len(str(test))} bytes, with a skip", p.check(repo), found)
    write(test, TEST)
    p.save(repo, "long")
    p.expect("committed", p.check(repo), clean)
    p.expect("pre-push", p.pre_push(repo), clean)


def locks(p: Place) -> None:
    """Twelve Stops at once on a new state folder, then what the Finder calls locked."""
    repo, test = p.repository("locks"), "tests/test_app.py"
    write(repo / test, SKIP)
    answers: list[Answer] = []
    threads = [threading.Thread(target=lambda i=i: answers.append(p.stop(repo, f"s{i}"))) for i in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    p.expect("twelve stops at once", answers[0], lambda _: len(answers) == 12 and all(map(blocks, answers)))
    p.must("chflags", "uchg", test, at=repo)
    p.expect("a locked file", p.check(repo), found)
    p.must("chflags", "nouchg", test, at=repo)
    state = p.home / ".local/state/goodfence"
    p.must("chflags", "-R", "uchg", state, at=repo)
    p.expect("a locked state folder", p.stop(repo, "locked"), blocks)
    p.must("chflags", "-R", "nouchg", state, at=repo)


def busy(p: Place) -> None:
    """While many programs ask for `/dev/fd/1`, macOS now and then calls an open file closed."""
    repo = p.repository("busy")
    write(repo / "tests/test_app.py", SKIP)
    ask = "import os\nwhile True:\n  try: os.stat('/dev/fd/1')\n  except OSError: pass"
    others = [subprocess.Popen([sys.executable, "-c", ask], stdout=subprocess.PIPE) for _ in range(12)]
    answers: list[Answer] = []

    def many(who: int) -> None:
        for turn in range(25):
            answers.append(p.stop(repo, f"{who}-{turn}"))

    threads = [threading.Thread(target=many, args=(who,)) for who in range(4)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        for other in others:
            other.kill()
            other.communicate()
    blank = [a for a in answers if not a.out.strip()]
    p.expect(f"{len(blank)} of {len(answers)} answers are blank", (blank or answers)[0], lambda _: len(answers) == 100 and not blank)


SCENARIOS = [life, homebrew, system_links, open_places, letter_case, accents, line_ends, long_paths, locks, busy]


def main(program: str, *names: str) -> int:
    if platform.system() != "Darwin":
        print("this needs a Mac", file=sys.stderr)
        return 2
    chosen = [s for s in SCENARIOS if not names or s.__name__ in names]
    if len(chosen) < len(names):
        print("scenarios: " + " ".join(s.__name__ for s in SCENARIOS), file=sys.stderr)
        return 2
    wrong = 0
    for scenario in chosen:
        print(scenario.__name__, flush=True)
        top = Path(tempfile.mkdtemp(prefix="gf-mac-")).resolve()
        try:
            place = Place(Path(program).resolve(), top)
            scenario(place)
            wrong += place.wrong
        finally:
            shutil.rmtree(top)
    print(f"{wrong} wrong answers")
    return int(wrong > 0)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
