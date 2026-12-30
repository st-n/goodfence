"""Bring the recorded repositories from policies of version 1 to version 2, with `goodfence migrate` itself.

    python3 -I tests/golden/convert.py policies <goodfence program> <new folder>
    python3 -I tests/golden/convert.py answers <answers.jsonl> <folder with cases> [<reason>]

The first command writes `cases/`, `shared.txt` and `by_hand.txt` into a folder that must not exist. Nothing here is
changed. `by_hand.txt` names every case that stays as it is, and why: its subject is the old policy, or `migrate` refuses it.

The second takes what the program answers now (`GOLDEN_DUMP`, see README.md) and writes it below the runs that differ,
as decided for the reason. The old lines stay as remarks. It prints every answer that turned, those that no longer block
first, because a person has to accept them.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CONFIG, BASELINE, *_ = OLD = [f".goodfence/{name}.toml" for name in ("config", "baseline", "variants", "waivers")]
REASON = "policy_design_r5.md"
PIN = "goodfence-policy-pin.json"


class ByHand(Exception):
    """Why no program can convert the case."""


def is_content(line):
    return line[:1] in ("|", "*", "~")


def read_shared(text):
    shared, name = {}, None
    for line in text.splitlines():
        if line.startswith("+ "):
            name = line[2:]
            shared[name] = ""
        elif name and is_content(line):
            shared[name] += line[2:] + "\n"
    return shared


class Migration:
    """Asks the program once for every pair of settings and numbers."""

    def __init__(self, program):
        self.program, self.known = str(Path(program).resolve()), {}

    def __call__(self, config, baseline):
        key = config, baseline
        if key not in self.known:
            self.known[key] = self.ask(*key)
        code, text = self.known[key]
        if code:
            raise ByHand(f"migrate refuses it: {text}")
        return text

    def ask(self, config, baseline):
        # `migrate` asks a person before it changes a policy for one clone alone. The text would be the same for a team.
        team = re.sub(r"""(?m)^(mode\s*=\s*["'])local(["'])""", r"\1team\2", config or "")
        if team != (config or ""):
            code, text = self.ask(team, baseline)
            return code, re.sub(r"""(?m)^(mode\s*=\s*["'])team(["'])""", r"\1local\2", text)
        with tempfile.TemporaryDirectory() as top:
            top = Path(top).resolve()
            env = {"PATH": os.environ["PATH"], "HOME": str(top), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
            repo = top / "repo"
            (repo / ".goodfence").mkdir(parents=True)
            for path, text in ((CONFIG, config), (BASELINE, baseline)):
                if text is not None:
                    (repo / path).write_bytes(text.encode())
            for args in (["init", "-q"], ["add", "-A"], ["-c", "user.name=r", "-c", "user.email=r@example.invalid", "commit", "-qm", "x"]):
                subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)
            done = subprocess.run([self.program, "migrate", "--write"], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            if done.returncode:
                return done.returncode, done.stderr.splitlines()[0].removeprefix("goodfence migrate: ")
            return 0, (repo / CONFIG).read_bytes().decode()


class Case:
    """One case, converted from top to bottom. `states` has the settings and the numbers after each commit."""

    def __init__(self, lines, shared, migrate):
        self.lines, self.shared, self.migrate = lines, shared, migrate
        self.states, self.refs, self.now, self.changed = [], {}, {}, False
        self.accepted = None

    def content(self, flags, rows):
        if flags.startswith("shared "):
            return self.shared[flags.removeprefix("shared ")] + "".join(row[2:] + "\n" for row in rows)
        if flags not in ("", "no-newline") or any(row[0] != "|" for row in rows):
            raise ByHand(f"a policy file is written as [{flags or 'repeated lines'}]")
        text = "".join(row[2:] + "\n" for row in rows)
        return text[:-1] if flags else text

    def section(self, header):
        kind, _, rest = header.removeprefix("-- ").partition(" ")
        if kind == "commit":
            place, _, refs = rest.partition(": ")
            number, _, parents = place.partition(" after ")
            parent = 0 if parents == "nothing" else int(parents.split(" ")[0]) if parents else len(self.states)
            self.now = dict(self.states[parent - 1]) if parent else {}
            self.states.append(self.now)
            self.refs.update((ref, int(number)) for ref in refs.split(", ") if ref)
        elif kind == "HEAD":
            number = int(rest.removeprefix("commit ")) if rest.startswith("commit ") else self.refs[rest]
            self.now = dict(self.states[number - 1])
        elif kind in ("inside", "outside"):
            self.states.append(self.now)
            self.now = {}

    def pinned(self, rows):
        """The policy that a pin of version 1 names by its digests, as version 2 has it. None if no state has it."""
        try:
            files = json.loads("".join(row[2:] + "\n" for row in rows))["files"]
            pinned = [files.get(path, {}).get("sha256") for path in OLD]
        except (ValueError, KeyError, TypeError, AttributeError):
            return None
        for state in reversed(self.states):
            texts = [state.get(path) for path in OLD]
            digests = [text if text is None else hashlib.sha256(text.encode()).hexdigest() for text in texts]
            if state.get(CONFIG) and digests == pinned:
                return self.text(state)
        return None

    def text(self, state):
        """The whole policy of a state as version 2 has it."""
        config, baseline = state.get(CONFIG), state.get(BASELINE)
        if config is None and baseline is None:
            return None
        return config if "schema = 2" in (config or "") else self.migrate(config or "", baseline)

    def policy(self, blocks):
        """The blocks of one section, with one text for the whole policy."""
        before, out = dict(self.now), []
        for path, flags, rows in blocks:
            if path == PIN and flags is not None:
                self.accepted, self.changed = self.pinned(rows), True
            elif path not in OLD:
                out += [f"+ {path}{f' [{flags}]' if flags else ''}" if flags is not None else f"- {path}", *rows]
            elif flags is None:
                self.now.pop(path, None)
            else:
                self.now[path] = self.content(flags, rows)
        if before == self.now:
            return out
        self.changed = True
        old, new = self.text(before), self.text(self.now)
        if new is None:
            return [f"- {CONFIG}", *out]
        if new != old:
            rows = [f"| {row}" if row else "|" for row in new.splitlines()]
            return [f"+ {CONFIG}{'' if new.endswith(chr(10)) else ' [no-newline]'}", *rows, *out]
        # `init` wrote its numbers in a commit of their own. Any other change of them is what the case is about.
        if not out and BASELINE in before:
            raise ByHand("only files change that version 2 does not have")
        return out

    def convert(self):
        out, at = [], 0
        while at < len(self.lines):
            line = self.lines[at]
            if line.startswith("-- "):
                self.section(line)
            if not line.startswith(("+ ", "- ")):
                if line.startswith("-- run rekey"):
                    raise ByHand("it asks a command that goes away")
                if line.startswith("-- run") and self.accepted:
                    out += ["-- outside", "+ accepted.toml", *(f"| {row}" if row else "|" for row in self.accepted.splitlines())]
                    self.accepted = None
                out.append(line)
                at += 1
                continue
            blocks = []
            while at < len(self.lines) and self.lines[at].startswith(("+ ", "- ")):
                head, at, rows = self.lines[at], at + 1, []
                while at < len(self.lines) and is_content(self.lines[at]):
                    rows.append(self.lines[at])
                    at += 1
                path, _, flags = head[2:].partition(" [")
                blocks.append((path, None if head[0] == "-" else flags.removesuffix("]"), rows))
            out += self.policy(blocks)
        return out


def split(text):
    """The lines before the first title, then those of each case."""
    parts = [[]]
    for line in text.splitlines():
        if line.startswith("== "):
            parts.append([])
        parts[-1].append(line)
    return parts


def policies(program, target):
    target = Path(target)
    (target / "cases").mkdir(parents=True)
    shared_text = (HERE / "shared.txt").read_text()
    shared, migrate = read_shared(shared_text), Migration(program)
    by_hand, counts, used = [], {"converted": 0, "without a policy": 0, "by hand": 0}, set()
    for path in sorted((HERE / "cases").glob("*.txt")):
        head, *cases = split(path.read_text())
        out, line = list(head), len(head) + 1
        for lines in cases:
            case = Case(lines, shared, migrate)
            try:
                new = case.convert()
                counts["converted" if case.changed else "without a policy"] += 1
            except ByHand as why:
                new = lines
                counts["by hand"] += 1
                by_hand.append(f"{path.name}:{line} {lines[0][3:]}\n    {why}\n")
            out += new
            line += len(lines)
        used.update(row.rsplit(" [shared ", 1)[1][:-1] for row in out if row.startswith("+ ") and " [shared " in row)
        (target / "cases" / path.name).write_text("\n".join(out) + "\n")
    rows, keep = [], True
    for row in shared_text.splitlines():
        keep = row[2:] in used if row.startswith("+ ") else keep
        rows += [row] if keep else []
    (target / "shared.txt").write_text("\n".join(rows) + "\n")
    (target / "by_hand.txt").write_text("".join(by_hand))
    print(", ".join(f"{count} {name}" for name, count in counts.items()))


def answers(dump, folder, reason=REASON):
    now = {}
    for row in map(json.loads, Path(dump).read_text().splitlines()):
        now[row["file"], row["line"]] = row["answer"], row["reason"]
    turned = {}
    for path in sorted(Path(folder).glob("*.txt")):
        lines, out, at = path.read_text().splitlines(), [], 0
        while at < len(lines):
            line = lines[at]
            out.append(line)
            at += 1
            if not line.startswith("label ") or (path.name, at) not in now:
                continue
            answer, why = now[path.name, at]
            place, end = at, at
            while end < len(lines) and lines[end] and not lines[end].startswith(("-- ", "== ")):
                end += 1
            block, at = lines[at:end], end
            old = [row for row in block if not row.startswith(("# ", "decided: "))]
            if answer == old:
                out += block
                continue
            step = f"{old[0][:6]} to {answer[0][:6]}"
            turned.setdefault(step, []).append(f"{path.name}:{place} {why.splitlines()[0] if why else ''}".rstrip())
            remarks = [row for row in block if row.startswith("# v0.18.0: ")]
            gone = remarks or [f"# v0.18.0: {row}" for row in old if row not in answer]
            out[-1] = "label same"
            out += [f"decided: {reason}", *gone, *answer]
        path.write_text("\n".join(out) + "\n")
    order = ["exit 1 to exit 0", "exit 2 to exit 0"]
    for step in sorted(turned, key=lambda step: (step not in order, step)):
        print(f"{step}: {len(turned[step])}")
        print("".join(f"    {row}\n" for row in turned[step]), end="")


if __name__ == "__main__":
    commands = {"policies": policies, "answers": answers}
    if len(sys.argv) not in (4, 5) or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]](*sys.argv[2:])
