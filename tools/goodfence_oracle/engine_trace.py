"""Independent stdlib collectors for the development engine oracle.

Clang consumes only the trusted, frozen common-subset tree. The WGSL reader
can run without the product scanner. Structural measurements are injected so
a lexical observation can never stand in for a measured clone family.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import tempfile


ORDER = ("language", "variant", "file", "line", "form", "target")
KINDS = {"path", "external", "unresolved", "invalid", "role"}
TOOL_ARGS = {"clang": "-dumpversion", "dxc": "--version", "godot": "--version", "dotnet": "--version"}


def compact(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return sha256(compact(value).encode("ascii")).hexdigest()


def relative(name):
    if (not isinstance(name, str) or not name or name == "." or name.startswith("/")
            or PurePosixPath(name).as_posix() != name or ".." in name.split("/")
            or re.search(r"[\\:\x00-\x1f]", name)):
        raise ValueError(f"expected relative file name, got {name!r}")
    return name


def canonical(rows):
    """Sort by the crossing contract, breaking ties independently of insertion order."""
    def key(row):
        if (set(row) - {*ORDER, "kind", "editor_guard"} or row.get("kind") not in KINDS
                or type(row.get("line")) is not int or row["line"] < 1
                or not all(isinstance(row.get(k), str) and row[k] for k in ORDER if k != "line")
                or ("editor_guard" in row and row["editor_guard"] is not True)):
            raise ValueError(f"invalid observation {row!r}")
        relative(row["file"])
        if row["kind"] == "path":
            relative(row["target"])
        return (*(row[k] for k in ORDER), compact(row))

    return sorted(rows, key=key)


def serialize_observations(rows):
    return compact(canonical(rows))


def probe_tool(name):
    """Absence is distinct from an installed compiler failing its version probe."""
    arg = TOOL_ARGS[name]
    exe = shutil.which(name)
    if not exe:
        return dict(tool=name, status="unavailable")
    try:
        proc = subprocess.run([exe, arg], capture_output=True, text=True, timeout=10, check=True)
        version = (proc.stdout or proc.stderr).strip().splitlines()
    except FileNotFoundError:
        return dict(tool=name, status="unavailable")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return dict(tool=name, status="failed")
    if not version:
        return dict(tool=name, status="failed")
    return dict(tool=name, status="ok", version=version[0])


_MARKER = re.compile(r'^# (\d+) ("(?:[^"\\]|\\.)*")((?: [1-4])*)\s*$')
_TRACE = re.compile(r"^(\.+) (.+)$")
_PSEUDO = {"<built-in>", "<command line>"}


def _trace_path(path, root):
    if path in _PSEUDO:
        return path
    if posixpath.isabs(path) and root is not None:
        path = posixpath.relpath(path, str(root))
    return relative(posixpath.normpath(path))


def _include_line(files, source, resume):
    # The flag-2 marker points just beyond the logical directive. Clang
    # can omit all intervening blank lines and can splice the keyword itself.
    line = resume - 1
    if line < 1:
        raise ValueError("invalid include return line")
    if files is not None:
        lines = files[source].split("\n")
        if line > len(lines):
            raise ValueError("include outside physical source")
        while line > 1 and lines[line - 2].rstrip().endswith("\\"):
            line -= 1
    return line


def parse_clang_trace(stdout, stderr, variant, *, files=None, root=None):
    """Join preprocessor enter/return markers to the independent -H preorder.

    Fail on truncated, remapped or disagreeing traces. The frozen subset has
    no forced headers, precompiled headers, #line or system search paths.
    """
    history = []
    for row in stderr.splitlines():
        match = _TRACE.fullmatch(row)
        if match:
            history.append((len(match[1]), _trace_path(match[2], root)))
    stack, entered, rows = [], [], []
    for row in stdout.splitlines():
        marker = _MARKER.fullmatch(row)
        if not marker:
            if row.startswith("# ") and re.match(r"# \d", row):
                raise ValueError("malformed line marker")
            continue
        number = int(marker[1])
        name = _trace_path(ast.literal_eval(marker[2]), root)
        if name not in _PSEUDO and files is not None and name not in files:
            raise ValueError(f"unknown compiler file {name}")
        flags = set(marker[3].split())
        if "1" in flags and "2" in flags:
            raise ValueError("conflicting line marker flags")
        if "1" in flags:
            if not stack:
                raise ValueError("missing primary source")
            if name not in _PSEUDO:
                if stack[-1] in _PSEUDO:
                    raise ValueError("unexpected forced include")
                entered.append((len(stack), name))
            stack.append(name)
        elif "2" in flags:
            if len(stack) < 2 or name != stack[-2]:
                raise ValueError("unmatched compiler return")
            target = stack.pop()
            if target not in _PSEUDO:
                line = _include_line(files, name, number)
                rows.append(dict(language="hlsl", variant=variant, file=name, line=line,
                                 form="hlsl-include", target=target, kind="path"))
        elif not stack and name not in _PSEUDO:
            stack.append(name)
        elif not stack or name != stack[-1]:
            raise ValueError("unsupported compiler remap")
    if len(stack) != 1 or entered != history:
        raise ValueError("incomplete or inconsistent Clang trace")
    return canonical(rows)


def run_clang(files, entry, feature, include_roots=()):
    """Run a trusted HLSL fixture in a clean tree with no ambient include paths."""
    if type(feature) is not int or feature not in (0, 1) or relative(entry) not in files:
        raise ValueError("invalid Clang variant or entry")
    exe = shutil.which("clang")
    if exe is None:
        return dict(tool="clang", status="unavailable")
    variant = f"FEATURE={feature}"
    args = [str(Path(exe).absolute()), "-E", "-x", "c++", "-nostdinc", "-H", "-D" + variant]
    args.extend("-I" + relative(folder) for folder in include_roots)
    args.extend(["--", entry])
    with tempfile.TemporaryDirectory(prefix="gf-clang-") as scratch:
        for name, text in files.items():
            path = Path(scratch) / relative(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        try:
            proc = subprocess.run(args, cwd=scratch, capture_output=True, text=True, encoding="utf8",
                                  env={"LC_ALL": "C", "TMPDIR": scratch}, timeout=20, check=True)
        except FileNotFoundError:
            return dict(tool="clang", status="unavailable")
        except subprocess.CalledProcessError as exc:
            return dict(tool="clang", status="failed", exit_code=exc.returncode,
                        error=exc.stderr.replace(scratch, ".").strip()[:1024])
        except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
            return dict(tool="clang", status="failed", error=type(exc).__name__)
        rows = parse_clang_trace(proc.stdout, proc.stderr, variant, root=scratch, files=files)
    return dict(tool="clang", status="ok", observations=rows)


@dataclass(frozen=True)
class Concatenation:
    data: bytes
    parts: tuple[tuple[int, int, str], ...]

    def map_span(self, start, end):
        """Map a nonempty half-open Naga byte span to file, line and local byte bounds."""
        if type(start) is not int or type(end) is not int or start >= end:
            raise ValueError("invalid span")
        for lo, hi, name in self.parts:
            if lo <= start < end <= hi:
                self.data[lo:start].decode()
                self.data[start:end].decode()
                return name, self.data.count(b"\n", lo, start) + 1, start - lo, end - lo
        raise ValueError("span crosses a boundary or is outside a physical source")


def concatenate(files, recipe):
    """Preserve raw bytes and only the explicit newline literals in Rust concat!."""
    data = bytearray()
    parts = []
    for name in recipe:
        if name == "\n":
            data.extend(b"\n")
        else:
            start = len(data)
            data.extend(files[name])
            parts.append((start, len(data), name))
    return Concatenation(bytes(data), tuple(parts))


_WGSL = re.compile(r"//[^\n\r\v\f\x85\u2028\u2029]*|/\*|\*/|\w+|\S")
_BLOCK = re.compile(r"/\*|\*/")


def _wgsl_tokens(source):
    """Small lexical oracle for bare WGSL, independent of the product lexer."""
    i = depth = 0
    line = 1
    while match := (_BLOCK if depth else _WGSL).search(source, i):
        line += source.count("\n", i, match.start())
        token = match[0]
        i = match.end()
        if token == "/*":
            depth += 1
        elif token == "*/":
            if not depth:
                raise ValueError("unexpected block comment close")
            depth -= 1
        elif not token.startswith("//"):
            yield token, line
    if depth:
        raise ValueError("unterminated block comment")


def lexical_functions(name, source):
    tokens = iter(_wgsl_tokens(source))
    compute = False
    for token, line in tokens:
        if token == "@":
            attribute, _ = next(tokens, ("", 0))
            compute |= attribute == "compute"
        elif token == "fn":
            identifier, _ = next(tokens, ("", 0))
            if not identifier.isidentifier():
                raise ValueError("missing WGSL function name")
            yield (name + "::" + identifier, line), compute
            compute = False
        elif token in (";", "}"):
            compute = False


def read_wgsl(directory):
    """Read each raw source once for both the independent and product views."""
    root = Path(directory)
    if not root.is_dir():
        raise ValueError("missing WGSL directory")
    fingerprint = sha256()
    sources, functions, entries = {}, [], []
    loc = 0
    for path in sorted(root.glob("*.wgsl")):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"not a regular source {path.name}")
        raw = path.read_bytes()
        fingerprint.update(path.name.encode() + b"\0" + raw)
        source = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        if "\0" in source:
            raise ValueError(f"NUL in {path.name}")
        sources[path.name] = source
        loc += source.count("\n") + int(bool(source) and not source.endswith("\n"))
        for identity, compute in lexical_functions(path.name, source):
            functions.append(identity)
            if compute:
                entries.append(identity)
    if not sources:
        raise ValueError("empty WGSL directory")
    result = dict(corpus_sha256=fingerprint.hexdigest(), files=len(sources), loc=loc,
                  functions=len(functions), entries=len(entries), lexical_digest=digest(functions),
                  entry_digest=digest(entries))
    return sources, result


def structural_digests(functions, families):
    """Preserve extraction order within files and detect_clones return order (§11.1)."""
    functions, families = list(functions), list(families)
    return dict(fn_digest=digest(functions), fam_digest=digest(families),
                measured_functions=len(functions), families=len(families),
                redundant_tokens=sum(row[1] for row in families))


def wgsl_corpus(directory, provider=None):
    """The optional provider receives sorted basenames and returns function and family rows."""
    sources, result = read_wgsl(directory)
    if provider is not None:
        result.update(structural_digests(*provider(sources)))
    return result
