"""Decode Git C-quoted paths and parse zero-context diff hunks."""

from __future__ import annotations

from io import BytesIO
import os
import re

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GIT_C_ESCAPES: dict[str, int] = {
    '"': ord('"'), "\\": ord("\\"), "a": 0x07, "b": 0x08,
    "f": 0x0C, "n": 0x0A, "r": 0x0D, "t": 0x09, "v": 0x0B,
}


def _unquote_git_c_path(raw: str) -> str | None:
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
            buf.extend(os.fsencode(ch))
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
    decoded = os.fsdecode(bytes(buf))
    if not decoded.startswith("b/") or len(decoded) <= 2:
        return None
    return decoded[2:]


def parse_added_lines(out_b: bytes) -> tuple[dict[str, list[tuple[int, str]]], set[str], str | None]:
    """Return added lines and all destination paths, including paths without additions."""
    added: dict[str, list[tuple[int, str]]] = {}
    diff_paths: set[str] = set()
    cur_file: str | None = None
    cur_line = rem_old = rem_new = 0
    for segment in BytesIO(out_b):
        line = segment.removesuffix(b"\n")
        raw_line = os.fsdecode(line)
        if rem_old > 0 or rem_new > 0:
            if raw_line.startswith("+") and rem_new > 0:
                if cur_file is not None:
                    added.setdefault(cur_file, []).append((cur_line, line[1:].decode(errors="replace")))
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
            rem_old = rem_new = 0

        if raw_line.startswith("diff --git "):
            cur_file = None
            continue
        if raw_line.startswith("Binary files ") and raw_line.endswith(" differ"):
            return {}, set(), f"git diff reported binary difference (cannot inspect added lines): {raw_line}"
        if raw_line.startswith("+++ "):
            rest = raw_line[4:]
            if rest in ("/dev/null", "/dev/null\t"):
                cur_file = None
                continue
            cur_file = rest[2:].removesuffix("\t") if rest.startswith("b/") else _unquote_git_c_path(rest)
            if cur_file is not None:
                diff_paths.add(cur_file)
                continue
            return {}, set(), f"unparseable git diff header: {raw_line!r}"
        if raw_line.startswith("@@ "):
            m = _HUNK_RE.match(raw_line)
            if m is None:
                return {}, set(), f"unparseable hunk header: {raw_line!r}"
            rem_old = int(m.group(2)) if m.group(2) is not None else 1
            cur_line = int(m.group(3))
            rem_new = int(m.group(4)) if m.group(4) is not None else 1
            continue
    return added, diff_paths, None


def parse_raw_diff(out_b, max_entries):
    if not out_b:
        return [], None
    tokens = out_b[:-1].split(b"\0")
    if not out_b.endswith(b"\0") or len(tokens) % 2 or len(tokens) > 2 * max_entries:
        return [], "invalid or excessive git diff --raw records"
    entries = []
    for meta, path in zip(tokens[::2], tokens[1::2]):
        parts = meta[1:].decode("ascii", errors="replace").split()
        if not meta.startswith(b":") or len(parts) != 5 or not path:
            return [], f"malformed git diff --raw record: {meta!r}"
        entries.append((*parts, path))
    return sorted(entries, key=lambda item: item[5]), None
