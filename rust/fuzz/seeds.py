"""Write a start corpus and a dictionary for every fuzz target.

    python3 seeds.py OUT [REPOSITORY ...]

The seeds come from this repository: recorded cases, the text in its tests, and its own files.
Further local repositories add short real files. Nothing of theirs belongs in a commit.
"""

import ast
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LIMIT = 6000

BY_SUFFIX = {
    ".py": ["python"], ".rs": ["rust"], ".c": ["c"], ".h": ["c", "cpp"], ".cc": ["cpp"], ".cpp": ["cpp"], ".hpp": ["cpp"],
    ".cs": ["csharp"], ".swift": ["swift"], ".kt": ["kotlin"], ".kts": ["kotlin"], ".js": ["javascript"], ".mjs": ["javascript"],
    ".jsx": ["jsx"], ".ts": ["typescript"], ".tsx": ["tsx"], ".wgsl": ["wgsl"], ".sh": ["shell"], ".bash": ["shell"],
    ".ps1": ["powershell"], ".psm1": ["powershell"], ".psd1": ["powershell"], ".toml": ["toml"], ".lock": ["toml"],
    ".yml": ["yaml"], ".yaml": ["yaml"], ".json": ["json"], ".mk": ["makefile"], ".xml": ["junit"],
}
BY_NAME = {"Makefile": ["makefile"], "justfile": ["makefile"], ".gitignore": ["git_rules"], ".gitattributes": ["git_rules"]}
READERS = {
    "python": ["python"], "rust": ["cfamily"], "c": ["cfamily"], "cpp": ["cfamily"], "csharp": ["cfamily"], "swift": ["cfamily"],
    "kotlin": ["cfamily"], "javascript": ["cfamily"], "jsx": ["cfamily"], "typescript": ["cfamily"], "tsx": ["cfamily"],
    "wgsl": ["cfamily"], "shell": ["shell"], "powershell": ["pwsh"], "toml": ["resolvers/cargo.rs", "authority/lockfiles"],
    "yaml": ["gate_configs"], "json": ["gate_configs", "jsonsplice.rs", "hosts.rs"], "makefile": ["gate_configs"],
    "git_config": ["git/admin.rs"], "git_refs": ["git/admin.rs", "prepush/refs.rs"], "git_rules": ["git/status.rs"],
    "hook_payload": ["stop/gate.rs", "stop/adapter.rs"], "policy": ["authority/policy.rs", "authority/local.rs"],
    "junit": ["authority/test_integrity.rs"], "check": ["authority", "check"],
    "layers_rust": ["resolvers/cargo", "resolvers/cargo.rs"], "layers_python": ["resolvers/python_layers.rs"],
    "layers_cpp": ["resolvers/cpp", "authority/layers/cpp.rs"], "layers_csharp": ["resolvers/csharp", "resolvers/unity", "authority/layers/csharp.rs"],
    "layers_jsts": ["resolvers/jsts"], "layers_wgsl": ["resolvers/wgsl_layers.rs", "cfamily/wgsl_ops.rs"],
    "layers_hlsl": ["resolvers/includes", "authority/layers/shaders.rs"], "layers_gdshader": ["resolvers/includes"],
    "unity_change": ["resolvers/unity"], "unity_import": ["resolvers/unity"], "migrate": ["law/policy2.rs", "authority/policy.rs"],
    "cpp_import": ["verbs/cpp_import"], "rules": ["law/policy2.rs", "authority/policy.rs"],
    "request": ["law/request.rs", "law/approval.rs"], "lease": ["lease/engine.rs"], "secrets": ["review/secrets", "review/secrets.rs"],
}
CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tautocrlf = input
[remote "origin"]
\turl = https://example.invalid/a.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin ; c
[url "ssh://x/"]
\tinsteadOf = "a\\tb"
[extensions]
\tobjectFormat = sha1
"""
JUNIT = """<?xml version="1.0"?><!-- c --><testsuites><testsuite name="a" tests="2"><testcase classname="t.a" name="b&lt;&#65;"/>
<testcase classname="t.a" name="c"><skipped/></testcase><testcase name="d"><failure><![CDATA[x]]></failure></testcase></testsuite></testsuites>
"""


LEASE = """schema = 1
base = "HEAD"
allow_globs = ["src/**", "*.toml"]
deny_globs = ["src/b.py"]
max_touched_files = 3
forbid_new_files = true
"""


class Corpus:
    def __init__(self, out: Path):
        self.out = out

    def add(self, target: str, data: bytes | str) -> None:
        raw = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data
        if 0 < len(raw) <= LIMIT:
            path = self.out / "corpus" / target
            path.mkdir(parents=True, exist_ok=True)
            (path / hashlib.sha256(raw).hexdigest()[:16]).write_bytes(raw)

    def file(self, path: Path) -> None:
        for target in BY_NAME.get(path.name, BY_SUFFIX.get(path.suffix, [])):
            raw = path.read_bytes()
            self.add(target, b"\0\0" + raw + b"\0" + raw if target == "git_rules" else raw)

    def text(self, name: str, text: str) -> None:
        for target in BY_NAME.get(Path(name).name, BY_SUFFIX.get(Path(name).suffix, [])):
            self.add(target, text)


def recorded(corpus: Corpus) -> None:
    ng = ROOT / "tests/ng"
    for case in json.loads((ng / "S/shell_cases.json").read_text())["cases"]:
        corpus.add("shell", case["source"])
    strings(json.loads((ng / "S/pwsh_cases.json").read_text()), lambda s: corpus.add("powershell", s))
    strings(json.loads((ng / "S/pwsh_extents.json").read_text()), lambda s: corpus.add("powershell", s))
    splice = json.loads((ng / "T/v017_splice_vectors.json").read_text())
    strings(splice, lambda s: corpus.add("json", s) if s.lstrip().startswith("{") else None)
    for case in (ng / "../parity/contract_vectors.json", ng / "C/oracle.json"):
        strings(json.loads(case.read_text()), lambda s: corpus.add("policy", s + "\0schema=1\ndetector=\"goodfence/2\"\n"))
    policy = [ROOT / ".goodfence" / f"{n}.toml" for n in ("config", "baseline", "variants", "waivers")]
    corpus.add("policy", b"\0".join(p.read_bytes() if p.exists() and p.stat().st_size < 1500 else b"" for p in policy))


def strings(value, use) -> None:
    if isinstance(value, str):
        use(value)
    elif isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            strings(item, use)


def tests(corpus: Corpus) -> None:
    """File names and their text stand beside each other in the tests: as dict entries or arguments."""
    for path in sorted((ROOT / "tests").rglob("*.py")):
        if path.stat().st_size < LIMIT:
            corpus.file(path)
        for node in ast.walk(ast.parse(path.read_text())):
            pairs = []
            if isinstance(node, ast.Dict):
                pairs = zip(node.keys, node.values)
            elif isinstance(node, ast.Call):
                pairs = zip(node.args, node.args[1:])
            elif isinstance(node, ast.Tuple):
                pairs = zip(node.elts, node.elts[1:])
            for name, text in pairs:
                values = [v.value if isinstance(v, ast.Constant) else None for v in (name, text)]
                if isinstance(values[0], str) and isinstance(values[1], str | bytes) and len(values[0]) < 80:
                    data = values[1] if isinstance(values[1], str) else values[1].decode("latin-1")
                    corpus.text(values[0], data)


def git(corpus: Corpus) -> None:
    def run(*args: str, data: bytes | None = None) -> bytes:
        cmd = ["git", "-c", "user.name=a", "-c", "user.email=a@example.invalid", "-c", "core.fsync=none", *args]
        return subprocess.run(cmd, cwd=repo, input=data, check=True, capture_output=True).stdout

    corpus.add("git_config", CONFIG)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        run("init", "-qb", "main")
        for n in range(3):
            (repo / "a.py").write_text("x = 1\n" * 40 + f"y = {n}\n")
            (repo / f"d{n}").mkdir()
            (repo / f"d{n}/b.txt").write_text(f"{n}\n")
            run("add", ".")
            run("commit", "-qm", f"m{n}")
            run("tag", "-am", "t", f"v{n}")
        for version in ("2", "3", "4"):
            run("update-index", "--index-version", version)
            if version == "3":
                run("update-index", "--skip-worktree", "a.py")
            corpus.add("git_index", (repo / ".git/index").read_bytes()[:-20])
            run("update-index", "--no-skip-worktree", "a.py")
        for line in run("cat-file", "--batch-all-objects", "--batch-check").decode().splitlines():
            oid, kind, _ = line.split()
            raw = run("cat-file", kind, oid)
            corpus.add("git_objects", bytes([["blob", "tree", "commit", "tag"].index(kind)]) + raw)
            corpus.add("git_objects", b"x" + (repo / ".git/objects" / oid[:2] / oid[2:]).read_bytes())
        run("repack", "-adfq", "--depth=5")
        run("multi-pack-index", "write")
        index, pack = (next((repo / ".git/objects/pack").glob(f"*.{s}")).read_bytes() for s in ("idx", "pack"))
        index, pack = index[:-40], pack[:-20]
        multi = (repo / ".git/objects/pack/multi-pack-index").read_bytes()[:-20]
        multi = re.sub(rb"pack-[0-9a-f]{40}\.idx\0", b"pack-1.idx\0", multi)
        sizes = len(index).to_bytes(2, "big") + len(pack).to_bytes(2, "big")
        corpus.add("git_pack", b"\1" + sizes + index + pack)
        corpus.add("git_pack", b"\1" + sizes + index + pack + multi)
        run("pack-refs", "--all")
        head = run("rev-parse", "HEAD").strip()
        packed = (repo / ".git/packed-refs").read_bytes()
        line = b"refs/heads/a " + head + b" refs/heads/main " + b"0" * 40 + b"\n"
        corpus.add("git_refs", line)
        corpus.add("git_refs", b"\0".join([b"ref: refs/heads/main\n", packed, head, b"ref: refs/remotes/origin/main\n", b""]))
    base = b"\x00\x00\x28" + b"0123456789" * 4
    # Copy 10 bytes from 5, insert two, copy 30 from 0. Then a delta on that delta.
    delta = bytes([40, 42, 0x91, 5, 10, 2]) + b"zz" + bytes([0x90, 30])
    again = bytes([42, 44, 0x90, 42, 2]) + b"!\n"
    for kinds in ((4, 4), (6, 6), (4, 6)):
        entries = bytes([kinds[0], 0, len(delta)]) + delta + bytes([kinds[1], 1, len(again)]) + again
        corpus.add("git_pack", b"\0" + base + entries)
    corpus.add("git_rules", b"*.tmp\n\0* text=auto\n\0*.log\n!a.log\n/sub/\n[a-c]?.py\n**/x/**\n\0*.py text eol=lf\n*.png binary\n[attr]q -text\na.py q\n\0\0")


def content(note: str, lines: list[str], shared: dict[str, str]) -> str | None:
    """The text of a file in a recorded case, or None for a form that is not worth reading here."""
    if note.startswith("[shared "):
        return shared.get(note[8:-1], "") + "".join(line + "\n" for line in lines)
    if note not in ("", "[no-newline]") or any(line.startswith(("~ ", "*")) for line in lines):
        return None
    return "\n".join(lines) + ("" if note else "\n")


def golden(corpus: Corpus) -> None:
    """The recorded repositories, each state as one input of several files."""
    folder = ROOT / "tests/golden"
    shared: dict[str, str] = {}
    for text in re.split(r"^\+ ", (folder / "shared.txt").read_text(), flags=re.M)[1:]:
        name, *lines = text.split("\n")
        shared[name] = "".join(line[2:] + "\n" for line in lines if line.startswith("|"))
    paths = [*(folder / "cases").glob("*.txt"), *(folder / "sources").glob("*.txt"), ROOT / "rust/tests/proof/bytes-cases.txt"]
    for path in sorted(paths):
        head, *cases = re.split(r"^== .*\n", path.read_text(), flags=re.M)
        for case in cases:
            tree: dict[str, str] = {}
            states: list[dict[str, str]] = []
            # The policy before the first case of a file holds for all of them.
            for block in re.split(r"^(?=[+-] |-- )", (head if head.startswith("+ ") or "\n+ " in head else "") + case, flags=re.M):
                first, *lines = block.split("\n")
                if first.startswith("-- "):
                    states.append(dict(tree))
                elif first.startswith("- "):
                    tree.pop(first[2:], None)
                elif first.startswith("+ "):
                    name, _, note = first[2:].partition(" [")
                    text = content(note and "[" + note, [line[2:] for line in lines if line.startswith("|") or line[:2] in ("~ ", "*")], shared)
                    if text is not None and not name.startswith("."):
                        tree[name] = text
                    elif text is not None and name.endswith("config.toml"):
                        tree[name] = text
                        corpus.add("rules", text)
                        corpus.add("migrate", text)
                        if (old := re.sub(r"(?m)^(\s*schema\s*=\s*)2\b", r"\g<1>1", text, count=1)) != text:
                            corpus.add("migrate", old)
            states.append(tree)
            recorded_trees(corpus, states)


def recorded_trees(corpus: Corpus, states: list[dict[str, str]]) -> None:
    def joined(tree: dict[str, str], mark: str = "") -> str:
        return "\0".join(f"{mark}{name}\n{text}" for name, text in tree.items())

    for tree in states:
        policy = tree.get(".goodfence/config.toml", "")
        for lang in ("rust", "python", "cpp", "csharp", "jsts", "wgsl", "hlsl", "gdshader"):
            if "layers" in policy and f'"{lang}"' in policy:
                corpus.add(f"layers_{lang}", joined(tree))
        if any(name.endswith((".uproject", ".uplugin", ".Build.cs", "commands.json")) for name in tree):
            corpus.add("cpp_import", joined({name: text for name, text in tree.items() if not name.startswith(".")}))
        if any(name.endswith((".asmdef", ".asmref")) for name in tree):
            corpus.add("unity_import", joined({name: text for name, text in tree.items() if not name.startswith(".")}))
    for old, new in zip(states, states[1:]):
        if any(name.endswith((".asmdef", ".asmref")) for name in {**old, **new}):
            corpus.add("unity_change", joined(old) + "\0" + joined(new, ">"))


def rest(corpus: Corpus) -> None:
    corpus.add("junit", JUNIT)
    corpus.add("lease", LEASE)
    for n in range((HERE / "src/known.rs").read_text().count('\n    ("')):
        corpus.add("known", bytes([n]))
    corpus.add("git_merge", "a\nb\nc\nd\n\0a\nB\nc\nd\n\0a\nb\nc\nD\ne\n")
    comment = {"author": "ada", "body": "yes\n", "edited": False, "created": "2026-12-23T21:57:03Z"}
    for body in ("yes\n", *re.findall(r'"(goodfence[^"\\]*\[[0-9a-f]+ x\d+\])"', (ROOT / "rust/src/law/approval.rs").read_text())):
        request = {"repository": 7, "target": "main", "reopened": None, "comments": [comment | {"body": body}]}
        corpus.add("request", json.dumps(request))
    for old in (
        'schema = 1\nmode = "local"\ntarget = "origin/main"\n[size]\ncompression = "warn"\n[tests.integrity]\nper_package_floor = true\n[[layers.forbid]]\nid = "a"\nlangs = ["python"]\nfrom = ["a/**"]\nto = ["b/**"]\nwaivable = false\nreason = "x"\n',
        'schema = 1\ntarget = "main"\nsize = { fail_lines = 2000, compression = "warn" }\ntests = { integrity = { per_package_floor = false, junit_enabled = false } }\n',
        '# old policy\n"schema" = 1\nmode = "team"\ntarget = "origin/main"\n[cycles]\ngate = "all"\n[ci.required]\nrequired_commands = []\n',
    ):
        corpus.add("migrate", old)
    strings(literals(ROOT / "rust/src/review/secrets/tests.rs"), lambda s: corpus.add("secrets", s))
    corpus.add("cpp_import", "build/compile_commands.json\n" + json.dumps([
        {"directory": "/w/build", "file": "../a.cpp", "arguments": ["clang++-18", "-I../inc", "-iquote", "../q", "-std=c++20", "-c", "../a.cpp"]},
        {"directory": "/w", "file": "/w/two.c", "command": "cc -isystem 'inc' -DX=1 -include inc/b.h -o two.o -c two.c", "output": "two.o"},
    ]) + "\0two.c\n#include <b.h>\n")
    for payload in (
        {"session_id": "a", "stop_hook_active": False, "cwd": "/w"},
        {"conversationId": "a", "workspacePaths": ["/w"], "terminationReason": "NO_TOOL_CALL", "continuationActive": True},
        {"conversation_id": "a", "status": "completed", "loop_count": 1, "workspace_roots": ["/w"]},
        {"sessionId": "\ud83d\ude00\u0000", "transcript_path": "/t", "stop_hook_active": True},
    ):
        corpus.add("hook_payload", json.dumps(payload))
    files = {p.as_posix(): p for p in (ROOT / "tests").rglob("*")}
    corpus.add("json", '{"compilerOptions": {/* c */ "strict": true, // d\n "paths": {"a": ["b"],},}}')
    corpus.add("toml", "".join(p.read_text() for n, p in files.items() if n.endswith("closed/Cargo.lock"))[:LIMIT])
    for n in range(48):
        corpus.add("formatting", bytes([n, *((i * 37 + n * 11) % 251 for i in range(60 + n * 4))]))
    # The tree of `check`: one byte for the file, then its text.
    names = re.findall(r'^    \("([^"]+)", "', (HERE / "src/lib.rs").read_text(), re.M)
    assert len(names) > 20, "the list of files in src/lib.rs moved"
    for n, name in enumerate(names):
        for target in BY_NAME.get(Path(name).name, BY_SUFFIX.get(Path(name).suffix, [])):
            seeds = sorted((corpus.out / "corpus" / target).glob("*"))
            for seed in seeds[:: max(1, len(seeds) // 6)]:
                corpus.add("check", bytes([n]) + seed.read_bytes().replace(b"\0", b""))


def literals(path: Path) -> list[str]:
    """The string literals of a Rust file, with the escapes that Python knows too."""
    found = re.findall(r'"((?:[^"\\\n]|\\["\\ntr0])+)"', path.read_text())
    return [re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(m[1], m[1]), text) for text in found]


def dictionaries(out: Path) -> None:
    """The words that a reader compares with are its string and character literals."""
    (out / "dict").mkdir(parents=True, exist_ok=True)
    for target, sources in READERS.items():
        words = set()
        for source in sources:
            path = ROOT / "rust/src" / source
            for file in [path] if path.is_file() else sorted(path.rglob("*.rs")):
                words |= set(re.findall(r'b?"((?:[^"\\\n]|\\["\\ntr0])+)"', file.read_text()))
        rows = []
        for word in sorted(words):
            raw = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(m[1], m[1]), word).encode()
            if len(raw) <= 32:
                rows.append('"' + "".join(chr(b) if 32 <= b < 127 and b not in b'"\\' else f"\\x{b:02x}" for b in raw) + '"')
        (out / "dict" / f"{target}.dict").write_text("\n".join(rows) + "\n")


def real(corpus: Corpus, repository: Path) -> None:
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=repository, check=True, capture_output=True).stdout.decode()
    count: dict[str, int] = {}
    for name in listed.split("\0"):
        path, kind = repository / name, Path(name).suffix or Path(name).name
        if count.get(kind, 0) < 150 and path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT:
            count[kind] = count.get(kind, 0) + 1
            corpus.file(path)


def main() -> None:
    out = Path(sys.argv[1]).resolve()
    corpus = Corpus(out)
    recorded(corpus)
    golden(corpus)
    tests(corpus)
    for repository in [ROOT, *map(Path, sys.argv[2:])]:
        real(corpus, repository)
    git(corpus)
    rest(corpus)
    dictionaries(out)
    targets = [b["name"] for b in tomllib.loads((HERE / "Cargo.toml").read_text())["bin"]]
    for target in targets:
        print(f"{target:14}{len(list((out / 'corpus' / target).glob('*'))):6} seeds")


if __name__ == "__main__":
    main()
