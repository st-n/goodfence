"""Rust token syntax shared by structural and layer resolution."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence
from pathlib import Path

from goodfence.model import RustTokenFact


def _ident(tok: RustTokenFact) -> str:
    return tok.raw[2:] if tok.kind == "RAW_IDENT" else tok.raw


def _expand_use(
    toks: Sequence[RustTokenFact], lo: int, hi: int, pfx: list[str], *, layer: bool = False,
    aliases: list[str | None] | None = None,
) -> list[list[str]]:
    out: list[list[str]] = []
    path = list(pfx)
    lengths = [len(path)]
    alias = has_segment = False
    alias_name = None
    for i in range(lo, hi + 1):
        raw = toks[i].raw if i < hi else ","
        if raw == "{":
            lengths.append(len(path))
            alias = has_segment = False
            alias_name = None
        elif raw in (",", "}"):
            if has_segment:
                end = len(path) - int(len(path) > lengths[-1] and path[-1] == "self")
                full = path[:path.index("$") if layer and "$" in path else end]
                if full and full != ["::"]:
                    out.append(full)
                    if aliases is not None:
                        aliases.append(alias_name or ("$" if "$" in path else None))
            if raw == "}" and len(lengths) > 1:
                lengths.pop()
            del path[lengths[-1]:]
            alias = has_segment = False
            alias_name = None
        else:
            has_segment = True
            if raw == "as":
                alias = True
            elif alias and toks[i].kind in ("IDENT", "RAW_IDENT"):
                alias_name = "$" if (layer and i > lo and toks[i - 1].raw == "$") else _ident(toks[i])
            elif not alias and layer and raw == "$" and i + 1 < hi and _ident(toks[i + 1]) != "crate":
                path.append(raw)
            elif not alias and toks[i].kind in ("IDENT", "RAW_IDENT"):
                path.append(_ident(toks[i]))
            elif layer and raw == "::" and not path:
                path.append("::")
            elif layer and raw == "*":
                path.append(raw)
    return out


def _rust_string(tok: RustTokenFact) -> str | None:
    if tok.kind != "STR":
        return None
    raw = tok.raw
    if raw.startswith("r"):
        prefix, quote, body = raw.partition('"')
        suffix = quote + prefix[1:]
        return body[:-len(suffix)] if quote and body.endswith(suffix) else None
    if len(raw) < 2 or not (raw.startswith('"') and raw.endswith('"')):
        return None
    escapes = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", '"': '"', "'": "'", "\\": "\\"}

    def decode(m: re.Match[str]) -> str:
        if hex_part := (m[1] or m[2]):
            digits = hex_part.replace("_", "")
            if not digits or len(digits.lstrip("0")) > 6 or (code := int(digits, 16)) > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                raise ValueError
            return chr(code)
        if m[3]:
            return ""
        if m[4] is None:
            raise ValueError
        return escapes[m[4]]

    try:
        return re.sub(r"\\(?:u\{([0-9A-Fa-f_]+)\}|x([0-9A-Fa-f]{2})|(\r?\n[ \t\n]*)|([\s\S])|$)", decode, raw[1:-1])
    except (KeyError, ValueError, OverflowError):
        return None


def _path_attributes(toks, start, end, ends):
    """Yield literal path overrides, skipping cfg_attr predicates and unrelated metadata."""
    pending = [(start, end)]
    while pending:
        i, limit = pending.pop()
        if i + 2 >= limit:
            continue
        head = _ident(toks[i])
        if head == "path" and toks[i + 1].raw == "=":
            if (name := _rust_string(toks[i + 2])) is not None:
                yield name
        elif head == "cfg_attr" and toks[i + 1].raw == "(":
            limit = min(limit, ends[i + 1])
            i += 2
            while i < limit:
                if toks[i].raw == ",":
                    pending.append((i + 1, limit))
                i = max(i, ends[i]) + 1


def _add_path_attribute(overrides, toks, start, end, ends):
    """rustc uses the first active path. Only conditional paths can have a fallback."""
    if not overrides or overrides[-1][1]:
        overrides.extend((name, _ident(toks[start]) == "cfg_attr")
                         for name in _path_attributes(toks, start, end, ends))


def _module_dirs(path, root, override, *, inline):
    """Explicit paths start in the file directory. Only conventional children inherit a stem."""
    if inline or override is not None:  # None inside an inline scope means the directory escaped.
        return override, override
    folder = posixpath.dirname(path)
    stem = Path(path).stem
    if path != root and stem != "mod":
        return folder, posixpath.join(folder, stem)
    return folder, folder
