"""Show that every case of `cases/rules.txt` notices a program that lost its rule.

For each rule, this script asks a copy of the program that does not have the rule, and expects another answer than the
recorded one. The copy of a native program has other letters in the name of the rule. The Python engine of v0.18.0 runs
with the findings of the rule removed.

A case is open if the program does not give the recorded answer even with the rule. The script fails if a case is open
that has the label `same`, or if more cases are open than `list.txt` says. All cases of the Python engine have to be
closed, because their answers come from it.

    cargo test --manifest-path rust/Cargo.toml --test golden --no-run      prints the path of the test program
    python3 tests/golden/rule_off.py <test program> <goodfence program> [rule ...]
    PYTHONPATH=<v0.18.0>/src python3 tests/golden/rule_off.py <test program> --python [rule ...]
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

RULES = Path(__file__).resolve().parent / "cases/rules.txt"
LIST = RULES.parent.parent / "list.txt"
WITHOUT = '''
import dataclasses, sys
from goodfence import cli, cli_full, lease_git
off = sys.argv.pop(1)

def drop(function, field):
    def filtered(*args, **options):
        result = function(*args, **options)
        kept = type(getattr(result, field))(f for f in getattr(result, field) if f.rule != off)
        if isinstance(result, tuple):
            return type(result)(*(kept if name == field else getattr(result, name) for name in result._fields))
        return dataclasses.replace(result, **{field: kept})
    return filtered

cli_full.evaluate_policy_check = drop(cli_full.evaluate_policy_check, "findings")
lease_git.check_lease = drop(lease_git.check_lease, "issues")
sys.exit(cli.main())
'''


def listed_open() -> int:
    """How many answers of `rules.txt` may be open: all that do not have the label `same`."""
    rows = [line.split() for line in LIST.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    names = rows[0]
    row = next(dict(zip(names, row)) for row in rows if row[0] == "cases/rules.txt")
    return sum(int(row[name]) for name in ("hole", "todo", "dropped"))


def held() -> set[str]:
    """The rules whose case has the label `same`."""
    lines = RULES.read_text(encoding="utf-8").splitlines()
    return {title for number, (title, _) in recorded().items() if lines[number - 1] == "label same"}


def recorded() -> dict[int, tuple[str, list[str]]]:
    """Line of the label -> rule and answer."""
    cases, title, label = {}, "", 0
    for number, line in enumerate(RULES.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("== "):
            title, label = line[3:], 0
        elif line.startswith("label "):
            label = number
            cases[label] = (title, [])
        elif label and line and not line.startswith(("# ", "decided: ")):
            cases[label][1].append(line)
    return cases


def different(test: str, engine: str, folder: Path) -> set[str]:
    """The rules whose case has another answer than the recorded one."""
    env = {**os.environ, "GOLDEN_ENGINE": engine, "GOLDEN_ONLY": RULES.name, "GOLDEN_DUMP": str(folder)}
    result = subprocess.run([test, "golden_repositories"], env=env, capture_output=True, check=False)
    dump = folder / "repositories.jsonl"
    if not dump.exists():
        sys.exit(f"the test program gave no answers:\n{result.stdout.decode(errors='replace')}")
    answers = {row["line"]: row["answer"] for row in map(json.loads, dump.read_text(encoding="utf-8").splitlines())}
    dump.unlink()
    return {title for label, (title, answer) in recorded().items() if answers[label] != answer}


def renamed(program: bytes, title: str) -> bytes | None:
    """The program with other letters in the rule name, or in its last words if the program joins the name."""
    words = title.split("-")
    for start in range(len(words)):
        name = "-".join(words[start:]).encode()
        if name in program:
            return program.replace(name, b"x" * len(name))
    return None


def main() -> int:
    test, program, *wanted = sys.argv[1:]
    failed = 0
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        copy = folder / "without"
        python = program == "--python"
        if python:
            copy.write_text(WITHOUT, encoding="utf-8")
        original = b"" if python else Path(program).read_bytes()
        engine = f"{sys.executable} -P {copy} none" if python else str(Path(program).resolve())
        before = different(test, engine, folder)
        allowed = 0 if python else listed_open()
        lost = before if python else before & held()
        for title in wanted or [title for title, _ in recorded().values()]:
            if title in before:
                print(f"open     {title}: this program does not give the recorded answer yet")
                continue
            if python:
                engine = f"{sys.executable} -P {copy} goodfence-{title}"
            else:
                changed = renamed(original, title)
                if changed is None:
                    print(f"NO NAME  {title}: not found in the program")
                    failed += 1
                    continue
                copy.write_bytes(changed)
                copy.chmod(0o700)
                engine = str(copy)
            noticed = title in different(test, engine, folder)
            failed += not noticed
            print(f"{'noticed ' if noticed else 'MISSED  '} {title}")
    if lost or len(before) > allowed:
        print(f"{len(before)} cases are open, {allowed} may be; wrongly open: {', '.join(sorted(lost)) or '-'}")
        failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
