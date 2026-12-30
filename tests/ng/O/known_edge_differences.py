"""Where both programs judge one damaged gate file differently, file by file, and why.

A row has the seed, the file, the characters that the damage put in, and what only Python and only native finds."""

import sys

ALL = "12 workflow-gate:cargo test, 12 workflow-gate:pytest, 15 workflow-gate:ruff, "
FIRST = "12 workflow-gate:cargo test, 12 workflow-gate:pytest, "
SETTINGS = "1 linter-config-slice"

KNOWN = [
    # YAML does not allow this control character. Both programs block. Native names it, Python the syntax or no line.
    (0, "w69.yml", "\x1e", "14 yaml-syntax", "14 yaml-encoding"),
    (0, "w195.yml", "\0", "1 yaml-encoding", "13 yaml-encoding"),
    (0, "w231.yml", "\v", "11 yaml-syntax", "11 yaml-encoding"),
    (1, "w15.yml", "\u2167\f", "15 yaml-syntax", "15 yaml-encoding"),
    (1, "w33.yml", "\x1e", "12 yaml-syntax", "11 yaml-encoding"),
    (1, "w411.yml", "\0", "1 yaml-encoding", "15 yaml-encoding"),
    (2, "w465.yml", "\u200b\x1d", "12 yaml-syntax", "13 yaml-encoding"),
    (2, "w501.yml", "\x1e$", "14 yaml-syntax", "12 yaml-encoding"),
    (3, "w105.yml", "\x1e}", "11 yaml-syntax", "11 yaml-encoding"),
    (3, "w177.yml", "\x1f\ufeff", "11 yaml-syntax", "10 yaml-encoding"),
    (3, "w339.yml", "\x1e", "12 yaml-syntax", "12 yaml-encoding"),
    (3, "w375.yml", "\u202f\0", "1 yaml-encoding", "15 yaml-encoding"),
    # The same characters, but Python takes them for white space or text and reads on. PyYAML refuses them as well.
    (0, "w447.yml", "\x1d", "", ALL + "1 yaml-encoding"),
    (1, "w213.yml", "\x1c\xb7", "", FIRST + "15 yaml-encoding"),
    (1, "w267.yml", "\x1e\xaa", "", "12 workflow-gate:cargo test, 15 workflow-gate:ruff, 10 yaml-encoding"),
    (1, "w339.yml", "\x1f", "", ALL + "7 yaml-encoding"),
    (1, "w447.yml", "\u212a\x1e", "", FIRST + "15 yaml-encoding"),
    (1, "w465.yml", "\x1d", "", ALL + "10 yaml-encoding"),
    (2, "w33.yml", "\v", "", ALL + "7 yaml-encoding"),
    (2, "w375.yml", "\x1f", "", ALL + "4 yaml-encoding"),
    (3, "w447.yml", "#\x1d", "", "12 workflow-gate:pytest, 15 workflow-gate:ruff, 13 yaml-encoding"),
    # A line end in YAML 1.1 and a character in YAML 1.2, or a byte order mark before the first word of a line. Readers
    # of YAML contradict each other here, so native refuses the file.
    (1, "w159.yml", "\u2029\n", "14 yaml-syntax", "10 yaml-encoding"),
    (2, "w249.yml", "\x85", "", ALL + "4 yaml-encoding"),
    (2, "w357.yml", "\ufeff", "9 yaml-syntax", "9 yaml-encoding"),
    (3, "w33.yml", "\ufeff", "15 yaml-syntax", "15 yaml-encoding"),
    (3, "w195.yml", "\ufeff", "13 yaml-syntax", "13 yaml-encoding"),
    (3, "w213.yml", "\x85", "12 yaml-syntax", "12 yaml-encoding"),
    (3, "w411.yml", "$\x85", "15 yaml-syntax", "15 yaml-encoding"),
    (3, "w519.yml", "\ufeff", "", ALL + "3 yaml-encoding"),
    # No value begins with a backtick, and one line has no second `: `. Python reads on, or names the line after it.
    (1, "w537.yml", "`", "11 yaml-syntax", "10 yaml-syntax"),
    (2, "w321.yml", "`", "", FIRST + "15 yaml-syntax"),
    (3, "w537.yml", "\u202f", "", ALL + "10 yaml-syntax"),
    # A setting got another name or value. Native blocks whatever it cannot show to be as strict as before.
    (0, "d17/tsconfig.json", "\xbd", "", SETTINGS),
    (0, "d359/tsconfig.json", "}", "", SETTINGS),
    (0, "d376/pyproject.toml", "#", "", SETTINGS),
    (0, "d448/pyproject.toml", ":", "", SETTINGS),
    (0, "d467/tsconfig.json", "\u180e", "", SETTINGS),
    (0, "d521/tsconfig.json", "\u200b", "", SETTINGS),
    (1, "d17/tsconfig.json", "\u0345", "", SETTINGS),
    (1, "d214/pyproject.toml", "\xb2", "", SETTINGS),
    (2, "d70/pyproject.toml", "\u180e", "", SETTINGS),
    (2, "d71/tsconfig.json", "\u0130", "", SETTINGS),
    (2, "d143/tsconfig.json", "$", "", SETTINGS),
    (2, "d269/tsconfig.json", "\xa0", "", SETTINGS),
    (2, "d377/tsconfig.json", "\u2167", "", SETTINGS),
    (3, "d35/tsconfig.json", "\ufeff", "", SETTINGS),
    (3, "d53/tsconfig.json", "\u037a\u202f", "", SETTINGS),
    (3, "d503/tsconfig.json", ":", "", SETTINGS),
    # U+2029 is white space for native and an unknown character for Python. JSON5 allows it.
    (1, "d485/tsconfig.json", "\u2029", "1 config-slice-malformed-json", ""),
]


def known(seed: int) -> dict[str, tuple[str, str, str]]:
    folder = {"w": ".github/workflows/", "d": ""}
    return {folder[path[0]] + path: (put, python, native) for number, path, put, python, native in KNOWN if number == seed}


# The Python program reads a damaged file with the tokenizer of its own Python. Native reads as 3.14 does, and so does 3.13.
# The one of 3.11 goes on behind a control character, a backslash or an open quote where the later ones stop. So it still
# sees the assert of a test that is empty for native. A row has the seed (None: a case with a name), the file, line and test.
READS_ON = [
    (None, "test_1.py", 9, "test_b"),
    (0, "test_108.py", 9, "test_b"),
    (0, "test_270.py", 9, "test_b"),
    (2, "test_18.py", 9, "test_b"),
    (2, "test_36.py", 9, "test_b"),
    (3, "test_54.py", 4, "test_a"),
]
# The one of 3.12 breaks down with a SystemError at a NUL inside a class, and the whole check ends with 2.
BREAKS_DOWN = [(1, "test_504.py"), (2, "test_324.py")]


def read_by_older(seed: int | None, version: tuple[int, int] = sys.version_info[:2]) -> tuple[set[tuple], set[str]]:
    """The findings that only native has, and the files that end the Python program, because of its older Python."""
    findings = {(path, "HARD FAIL", "goodfence-test-gutted", line, f"{path}::{test}", "empty")
                for number, path, line, test in READS_ON if (number, version) == (seed, (3, 11))}
    return findings, {path for number, path in BREAKS_DOWN if (number, version) == (seed, (3, 12))}
