"""Strict fail-closed stdlib-only YAML subset parser for GitHub Actions workflows (rank 0)."""

from __future__ import annotations

from dataclasses import dataclass

MAX_YAML_BYTES = 2 * 1024 * 1024
MAX_YAML_DEPTH = 64


class YamlError(Exception):
    """Fail-closed YAML subset parse error carrying a stable cause and 1-based line."""

    def __init__(self, cause: str, line: int, detail: str = "") -> None:
        super().__init__(detail or cause)
        self.cause = cause
        self.line = max(1, line)
        self.detail = detail or cause


@dataclass(frozen=True, slots=True)
class YamlNode:
    """Parsed YAML node preserving exact 1-based source line numbers."""

    kind: str  # "map" | "seq" | "scalar" | "null"
    line: int
    scalar: str = ""
    quoted: bool = False
    line_map: tuple[int, ...] = ()
    items: tuple[YamlNode, ...] = ()
    entries: tuple[tuple[str, int, YamlNode], ...] = ()

    def get_entry(self, key: str) -> tuple[int, YamlNode] | None:
        if self.kind != "map":
            return None
        for k, kline, val in self.entries:
            if k == key:
                return kline, val
        return None

    def get(self, key: str) -> YamlNode | None:
        hit = self.get_entry(key)
        return hit[1] if hit is not None else None

    def map_line(self, inner_line: int) -> int:
        if self.line_map:
            idx = max(0, min(inner_line - 1, len(self.line_map) - 1))
            return self.line_map[idx]
        return self.line + max(0, inner_line - 1)


def _decode_yaml(raw: bytes) -> tuple[list[str], bool]:
    if len(raw) > MAX_YAML_BYTES:
        raise YamlError("yaml-size-limit", 1, "YAML exceeds 2 MiB limit")
    if b"\x00" in raw:
        raise YamlError("yaml-encoding", 1, "NUL byte in YAML")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise YamlError("yaml-encoding", 1, f"invalid UTF-8: {exc}") from exc
    if "\r" in text:
        stripped = text.replace("\r\n", "\n")
        if "\r" in stripped:
            line = stripped.split("\r", 1)[0].count("\n") + 1
            raise YamlError("yaml-encoding", line, "bare CR in YAML")
        text = stripped
    if not text:
        return [], False
    has_nl = text.endswith("\n")
    return (text[:-1] if has_nl else text).split("\n"), has_nl


def _scan_unquoted(s: str, *, find_colon: bool = False) -> int:
    """Return index of first unquoted `#` comment (or top-level `:` when `find_colon`), else -1."""
    in_sq = in_dq = False
    flow, i, n = 0, 0, len(s)
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_dq = False
        elif ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif find_colon and ch in ("[", "{"):
            flow += 1
        elif find_colon and ch in ("]", "}"):
            flow = max(0, flow - 1)
        elif ch == "#" and (i == 0 or s[i - 1] in (" ", "\t")):
            return -1 if find_colon else i
        elif find_colon and ch == ":" and flow == 0 and (i + 1 == n or s[i + 1] in (" ", "\t")):
            return i
        i += 1
    return -1


def _strip_comment(s: str) -> str:
    """Strip an unquoted YAML `#` comment preceded by start-of-text or space/tab."""
    pos = _scan_unquoted(s)
    return (s[:pos] if pos >= 0 else s).rstrip(" \t")


def _find_mapping_colon(s: str) -> int:
    return _scan_unquoted(s, find_colon=True)


_FORBIDDEN_PREFIX = {"&": "yaml-anchor", "*": "yaml-alias", "!": "yaml-tag"}
_SIMPLE_DQ = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "/": "/", "0": "\0", " ": " ", "b": "\b", "f": "\f"}


def _check_forbidden_prefix(s: str, line: int) -> None:
    """Reject YAML anchors (&), aliases (*), and explicit tags (!) on unquoted values."""
    if s and (cause := _FORBIDDEN_PREFIX.get(s[0])) is not None:
        raise YamlError(cause, line, f"YAML {cause} is forbidden")


def _is_dash(s: str) -> bool:
    return s == "-" or s.startswith(("- ", "-\t"))


def _trailing_bs(s: str, end: int) -> int:
    k = end
    while k > 0 and s[k - 1] == "\\":
        k -= 1
    return end - k


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _unescape_dq(s: str, line: int) -> str:
    out: list[str] = []
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            raise YamlError("yaml-syntax", line, "dangling backslash in double-quoted string")
        esc = s[i]
        if esc in _SIMPLE_DQ:
            out.append(_SIMPLE_DQ[esc])
            i += 1
        elif esc == "\n":
            i += 1
            while i < n and s[i] in (" ", "\t"):
                i += 1
        elif esc in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[esc]
            hex_part = s[i + 1 : i + 1 + width]
            if len(hex_part) != width or any(c not in _HEX_CHARS for c in hex_part):
                raise YamlError("yaml-syntax", line, "invalid unicode escape")
            cp = int(hex_part, 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise YamlError("yaml-syntax", line, "invalid unicode code point")
            out.append(chr(cp))
            i += 1 + width
        else:
            raise YamlError("yaml-syntax", line, f"unsupported escape \\{esc}")
    return "".join(out)


def _parse_key_text(raw: str, line: int) -> str:
    s = raw.strip(" \t")
    if not s:
        raise YamlError("yaml-syntax", line, "empty mapping key")
    _check_forbidden_prefix(s, line)
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise YamlError("yaml-syntax", line, "unterminated single-quoted key")
        return s[1:-1].replace("''", "'")
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"':
            raise YamlError("yaml-syntax", line, "unterminated double-quoted key")
        return _unescape_dq(s[1:-1], line)
    if s == "<<":
        raise YamlError("yaml-merge-key", line, "YAML merge key (<<) is forbidden")
    return s


def _block_header(s: str, line: int) -> tuple[str, str, int | None] | None:
    """Parse block scalar header `|`, `|-`, `|+`, `>`, `>-`, `>+` with optional indent digit."""
    if not s or s[0] not in ("|", ">"):
        return None
    style = s[0]
    rest = _strip_comment(s)[1:]
    chomp, indent = "", None
    for ch in rest:
        if ch in ("-", "+") and not chomp:
            chomp = ch
        elif "1" <= ch <= "9" and indent is None:
            indent = int(ch)
        else:
            raise YamlError("yaml-syntax", line, f"invalid block scalar header `{s}`")
    return style, chomp, indent


class _FlowParser:
    """Strict recursive-descent parser for YAML flow collections `[...]` and `{...}`."""

    def __init__(self, text: str, line_of_offset: list[int]) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.lines = line_of_offset

    def _line(self, idx: int | None = None) -> int:
        p = self.pos if idx is None else idx
        if not self.lines:
            return 1
        return self.lines[min(p, len(self.lines) - 1)]

    def _skip_ws(self) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (" ", "\t", "\n"):
                self.pos += 1
            elif ch == "#" and (self.pos == 0 or self.text[self.pos - 1] in (" ", "\t", "\n")):
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse(self, depth: int) -> YamlNode:
        if depth > MAX_YAML_DEPTH:
            raise YamlError("yaml-nesting", self._line(), "YAML nesting exceeds 64")
        self._skip_ws()
        if self.pos >= self.n:
            raise YamlError("yaml-syntax", self._line(), "unexpected end of flow collection")
        ch = self.text[self.pos]
        line = self._line()
        if ch in ("&", "*", "!"):
            _check_forbidden_prefix(ch, line)
        if ch == "[":
            return self._parse_seq(depth + 1)
        if ch == "{":
            return self._parse_map(depth + 1)
        if ch == "'":
            return self._parse_sq()
        if ch == '"':
            return self._parse_dq()
        return self._parse_plain()

    def _parse_sq(self) -> YamlNode:
        start_line = self._line()
        self.pos += 1
        buf: list[str] = []
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "'":
                if self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                    buf.append("'")
                    self.pos += 2
                    continue
                self.pos += 1
                return YamlNode("scalar", start_line, "".join(buf), True, (start_line,))
            buf.append(ch)
            self.pos += 1
        raise YamlError("yaml-syntax", start_line, "unterminated single-quoted string")

    def _parse_dq(self) -> YamlNode:
        start_line = self._line()
        self.pos += 1
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\\":
                self.pos += 2
                continue
            if ch == '"':
                raw = self.text[start : self.pos]
                self.pos += 1
                val = _unescape_dq(raw, start_line)
                return YamlNode("scalar", start_line, val, True, (start_line,) * (val.count("\n") + 1))
            self.pos += 1
        raise YamlError("yaml-syntax", start_line, "unterminated double-quoted string")

    def _parse_plain(self) -> YamlNode:
        start_line = self._line()
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (",", "]", "}", "\n"):
                break
            if ch == ":" and (self.pos + 1 >= self.n or self.text[self.pos + 1] in (" ", "\t", "\n", ",", "]", "}")):
                break
            if ch == "#" and self.pos > start and self.text[self.pos - 1] in (" ", "\t"):
                break
            self.pos += 1
        val = self.text[start : self.pos].strip(" \t")
        if val in ("", "null", "Null", "NULL", "~"):
            return YamlNode("null", start_line)
        return YamlNode("scalar", start_line, val, False, (start_line,))

    def _parse_seq(self, depth: int) -> YamlNode:
        start_line = self._line()
        self.pos += 1
        items: list[YamlNode] = []
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise YamlError("yaml-syntax", start_line, "unterminated flow sequence")
            if self.text[self.pos] == "]":
                self.pos += 1
                return YamlNode("seq", start_line, items=tuple(items))
            items.append(self.parse(depth))
            if self._consume_sep("]", "sequence"):
                return YamlNode("seq", start_line, items=tuple(items))

    def _consume_sep(self, close: str, kind: str) -> bool:
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == ",":
            self.pos += 1
            return False
        if self.pos < self.n and self.text[self.pos] == close:
            self.pos += 1
            return True
        raise YamlError("yaml-syntax", self._line(), f"expected ',' or '{close}' in flow {kind}")

    def _parse_map(self, depth: int) -> YamlNode:
        start_line = self._line()
        self.pos += 1
        entries: list[tuple[str, int, YamlNode]] = []
        seen: set[str] = set()
        while True:
            self._skip_ws()
            if self.pos >= self.n:
                raise YamlError("yaml-syntax", start_line, "unterminated flow mapping")
            if self.text[self.pos] == "}":
                self.pos += 1
                return YamlNode("map", start_line, entries=tuple(entries))
            kline = self._line()
            knode = self.parse(depth)
            if knode.kind != "scalar":
                raise YamlError("yaml-syntax", kline, "flow mapping key must be a scalar")
            key = knode.scalar
            if key == "<<" and not knode.quoted:
                raise YamlError("yaml-merge-key", kline, "YAML merge key (<<) is forbidden")
            if key in seen:
                raise YamlError("yaml-duplicate-key", kline, f"duplicate mapping key `{key}`")
            seen.add(key)
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise YamlError("yaml-syntax", self._line(), "expected ':' in flow mapping")
            self.pos += 1
            self._skip_ws()
            val = YamlNode("null", kline) if self.pos < self.n and self.text[self.pos] in (",", "}") else self.parse(depth)
            entries.append((key, kline, val))
            if self._consume_sep("}", "mapping"):
                return YamlNode("map", start_line, entries=tuple(entries))


class _Parser:
    def __init__(self, lines: list[str], has_trailing_nl: bool) -> None:
        self.lines = lines
        self.n = len(lines)
        self.has_trailing_nl = has_trailing_nl
        self.idx = 0
        self.saw_content = False
        self.saw_doc_start = False

    def _indent_of(self, idx: int) -> int:
        ln = self.lines[idx]
        i = len(ln) - len(ln.lstrip(" "))
        if i < len(ln) and ln[i] == "\t" and ln.strip(" \t") and not ln.lstrip(" \t").startswith("#"):
            raise YamlError("yaml-tab-indent", idx + 1, "tab indentation is forbidden")
        return i

    def _is_blank_or_comment(self, idx: int) -> bool:
        stripped = self.lines[idx].lstrip(" \t")
        return not stripped or stripped.startswith("#")

    def _skip_ignorable(self) -> None:
        while self.idx < self.n:
            self._indent_of(self.idx)
            s = self.lines[self.idx].strip(" \t")
            if not s or s.startswith("#"):
                self.idx += 1
                continue
            if s == "---" or s.startswith(("--- ", "---\t")):
                if self.saw_content or self.saw_doc_start:
                    raise YamlError("yaml-multi-doc", self.idx + 1, "multi-document YAML is forbidden")
                if _strip_comment(s[3:]).strip(" \t"):
                    raise YamlError("yaml-syntax", self.idx + 1, "inline content on document start marker is forbidden")
                self.saw_doc_start = True
                self.idx += 1
                continue
            if s == "..." or s.startswith(("... ", "...\t")):
                if _strip_comment(s[3:]).strip(" \t"):
                    raise YamlError("yaml-syntax", self.idx + 1, "inline content on document end marker is forbidden")
                self.idx += 1
                while self.idx < self.n:
                    if not self._is_blank_or_comment(self.idx):
                        raise YamlError("yaml-multi-doc", self.idx + 1, "content after document end marker is forbidden")
                    self.idx += 1
                continue
            break

    def parse_root(self) -> YamlNode:
        self._skip_ignorable()
        if self.idx >= self.n:
            return YamlNode("null", 1)
        self.saw_content = True
        node = self._parse_block(self._indent_of(self.idx), 0)
        self._skip_ignorable()
        if self.idx < self.n:
            raise YamlError("yaml-syntax", self.idx + 1, "unexpected trailing YAML content")
        return node

    def _parse_block(self, min_indent: int, depth: int) -> YamlNode:
        if depth > MAX_YAML_DEPTH:
            raise YamlError("yaml-nesting", self.idx + 1, "YAML nesting exceeds 64")
        self._skip_ignorable()
        if self.idx >= self.n:
            return YamlNode("null", max(1, self.n))
        indent = self._indent_of(self.idx)
        if indent < min_indent:
            return YamlNode("null", self.idx + 1)
        content = self.lines[self.idx][indent:]
        line_no = self.idx + 1
        _check_forbidden_prefix(content, line_no)
        if _is_dash(content):
            return self._parse_seq(indent, depth)
        if content[0] in ("[", "{"):
            return self._parse_flow_starting_at(content, line_no, depth)
        if _find_mapping_colon(content) >= 0:
            return self._parse_map(indent, depth)
        return self._parse_scalar_value(content, line_no, indent)

    def _parse_at_col(self, text: str, col: int, line_no: int, depth: int, is_map: bool) -> YamlNode:
        if depth > MAX_YAML_DEPTH:
            raise YamlError("yaml-nesting", line_no, "YAML nesting exceeds 64")
        start_idx = self.idx
        saved = self.lines[start_idx]
        self.lines[start_idx] = (" " * col) + text
        try:
            return self._parse_map(col, depth) if is_map else self._parse_seq(col, depth)
        finally:
            self.lines[start_idx] = saved

    def _parse_seq(self, seq_indent: int, depth: int) -> YamlNode:
        start_line = self.idx + 1
        items: list[YamlNode] = []
        while True:
            self._skip_ignorable()
            if self.idx >= self.n:
                break
            indent = self._indent_of(self.idx)
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise YamlError("yaml-syntax", self.idx + 1, "unexpected indentation in sequence")
            content = self.lines[self.idx][indent:]
            if not _is_dash(content):
                break
            line_no = self.idx + 1
            after_dash = content[1:]
            ws_len = len(after_dash) - len(after_dash.lstrip(" "))
            if ws_len < len(after_dash) and after_dash[ws_len] == "\t" and after_dash.strip(" \t") and not after_dash.lstrip(" \t").startswith("#"):
                raise YamlError("yaml-tab-indent", line_no, "tab indentation after '-' is forbidden")
            rest, rest_col = after_dash[ws_len:], indent + 1 + ws_len
            if not rest or rest.startswith("#"):
                self.idx += 1
                self._skip_ignorable()
                if self.idx < self.n and self._indent_of(self.idx) > seq_indent:
                    items.append(self._parse_block(self._indent_of(self.idx), depth + 1))
                else:
                    items.append(YamlNode("null", line_no))
                continue
            _check_forbidden_prefix(rest, line_no)
            if _is_dash(rest):
                items.append(self._parse_at_col(rest, rest_col, line_no, depth + 1, False))
            elif _block_header(rest, line_no) is not None:
                items.append(self._parse_block_scalar(rest, seq_indent, line_no))
            elif rest[0] in ("[", "{"):
                items.append(self._parse_flow_starting_at(rest, line_no, depth + 1))
            elif _find_mapping_colon(rest) >= 0:
                items.append(self._parse_at_col(rest, rest_col, line_no, depth + 1, True))
            else:
                items.append(self._parse_scalar_value(rest, line_no, seq_indent))
        return YamlNode("seq", start_line, items=tuple(items))

    def _parse_map(self, map_indent: int, depth: int) -> YamlNode:
        start_line = self.idx + 1
        entries: list[tuple[str, int, YamlNode]] = []
        seen: set[str] = set()
        while True:
            self._skip_ignorable()
            if self.idx >= self.n:
                break
            indent = self._indent_of(self.idx)
            if indent < map_indent:
                break
            if indent > map_indent:
                raise YamlError("yaml-syntax", self.idx + 1, "unexpected indentation in mapping")
            content = self.lines[self.idx][indent:]
            line_no = self.idx + 1
            if _is_dash(content):
                break
            _check_forbidden_prefix(content, line_no)
            colon = _find_mapping_colon(content)
            if colon < 0:
                raise YamlError("yaml-syntax", line_no, "expected ':' in mapping entry")
            key = _parse_key_text(content[:colon], line_no)
            if key in seen:
                raise YamlError("yaml-duplicate-key", line_no, f"duplicate mapping key `{key}`")
            seen.add(key)
            rest = content[colon + 1 :].lstrip(" \t")
            if not rest or rest.startswith("#"):
                self.idx += 1
                self._skip_ignorable()
                val = YamlNode("null", line_no)
                if self.idx < self.n:
                    nxt_ind = self._indent_of(self.idx)
                    if nxt_ind > map_indent or (nxt_ind == map_indent and _is_dash(self.lines[self.idx][nxt_ind:])):
                        val = self._parse_block(nxt_ind, depth + 1)
                entries.append((key, line_no, val))
                continue
            _check_forbidden_prefix(rest, line_no)
            if _block_header(rest, line_no) is not None:
                val = self._parse_block_scalar(rest, map_indent, line_no)
            elif rest[0] in ("[", "{"):
                val = self._parse_flow_starting_at(rest, line_no, depth + 1)
            else:
                val = self._parse_scalar_value(rest, line_no, map_indent)
            entries.append((key, line_no, val))
        return YamlNode("map", start_line, entries=tuple(entries))

    def _parse_block_scalar(self, header: str, parent_indent: int, header_line: int) -> YamlNode:
        parsed = _block_header(header, header_line)
        assert parsed is not None
        style, chomp, explicit = parsed
        self.idx += 1
        raw_lines: list[tuple[int, str]] = []
        block_indent = (parent_indent + explicit) if explicit is not None else None
        while self.idx < self.n:
            ln = self.lines[self.idx]
            if not ln.strip(" \t"):
                if block_indent is not None and len(ln) > block_indent:
                    raw_lines.append((self.idx + 1, ln[block_indent:]))
                else:
                    raw_lines.append((self.idx + 1, ""))
                self.idx += 1
                continue
            sp = 0
            while sp < len(ln) and ln[sp] == " ":
                sp += 1
            if block_indent is None:
                if sp <= parent_indent:
                    if sp < len(ln) and ln[sp] == "\t":
                        raise YamlError("yaml-tab-indent", self.idx + 1, "tab indentation in block scalar")
                    break
                block_indent = sp
            elif sp < block_indent:
                break
            raw_lines.append((self.idx + 1, ln[block_indent:]))
            self.idx += 1
        trail = 0
        while raw_lines and raw_lines[-1][1] == "":
            raw_lines.pop()
            trail += 1
        ended_with_nl = (self.idx < self.n) or (trail > 0) or self.has_trailing_nl
        if not raw_lines:
            text = "\n" * trail if (chomp == "+" and (self.idx < self.n or self.has_trailing_nl)) else ""
            return YamlNode("scalar", header_line, text, True, (header_line,))
        if style == "|":
            lmap = [ln for ln, _ in raw_lines]
            body = "\n".join(s for _, s in raw_lines)
        else:
            body_lines, lmap, prev_kind, i, m = [], [], None, 0, len(raw_lines)
            while i < m:
                ln, s = raw_lines[i]
                if not s:
                    j = i
                    while j < m and not raw_lines[j][1]:
                        j += 1
                    nxt_more = j < m and raw_lines[j][1][0] in (" ", "\t")
                    emit_n = (j - i - 1) if (prev_kind == "norm" and j < m and not nxt_more) else (j - i)
                    body_lines.extend([""] * emit_n)
                    lmap.extend(raw_lines[i + k][0] for k in range(emit_n))
                    i = j
                elif s[0] in (" ", "\t"):
                    body_lines.append(s)
                    lmap.append(ln)
                    prev_kind, i = "more", i + 1
                else:
                    parts, first_ln, i = [s], ln, i + 1
                    while i < m and raw_lines[i][1] and raw_lines[i][1][0] not in (" ", "\t"):
                        parts.append(raw_lines[i][1])
                        i += 1
                    body_lines.append(" ".join(parts))
                    lmap.append(first_ln)
                    prev_kind = "norm"
            body = "\n".join(body_lines)
        if chomp != "-" and ended_with_nl:
            body += "\n" * (1 + trail) if chomp == "+" else "\n"
        return YamlNode("scalar", lmap[0], body, True, tuple(lmap))

    def _parse_flow_starting_at(self, first_fragment: str, start_line: int, depth: int) -> YamlNode:
        chunks = [first_fragment]
        line_of: list[int] = [start_line] * len(first_fragment)
        state = [False, False, False, 0, False]  # in_sq, in_dq, esc, depth, done
        self._scan_flow_chunk(first_fragment, state)
        self.idx += 1
        while not state[4]:
            if self.idx >= self.n:
                raise YamlError("yaml-syntax", start_line, "unterminated flow collection")
            self._indent_of(self.idx)
            ln = self.lines[self.idx]
            chunks.append("\n")
            line_of.append(self.idx + 1)
            chunks.append(ln)
            line_of.extend([self.idx + 1] * len(ln))
            self._scan_flow_chunk("\n", state)
            self._scan_flow_chunk(ln, state)
            self.idx += 1
        joined = "".join(chunks)
        fp = _FlowParser(joined, line_of)
        node = fp.parse(depth)
        fp._skip_ws()
        if fp.pos < fp.n:
            raise YamlError("yaml-syntax", fp._line(), "unexpected trailing content after flow collection")
        return node

    @staticmethod
    def _scan_flow_chunk(s: str, state: list[object]) -> None:
        in_sq, in_dq, esc, depth, done = bool(state[0]), bool(state[1]), bool(state[2]), int(state[3]), bool(state[4])
        i, n = 0, len(s)
        while i < n and not done:
            ch = s[i]
            if in_sq:
                if ch == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        i += 2
                        continue
                    in_sq = False
            elif in_dq:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
            else:
                if ch == "'":
                    in_sq = True
                elif ch == '"':
                    in_dq = True
                elif ch == "#" and (i == 0 or s[i - 1] in (" ", "\t", "\n")):
                    while i < n and s[i] != "\n":
                        i += 1
                    continue
                elif ch in ("[", "{"):
                    depth += 1
                elif ch in ("]", "}"):
                    depth -= 1
                    if depth <= 0:
                        done = depth == 0
                        break
            i += 1
        state[:] = [in_sq, in_dq, esc, depth, done]

    def _parse_scalar_value(self, raw: str, line_no: int, parent_indent: int) -> YamlNode:
        if raw[0] in ("'", '"'):
            return self._parse_quoted_scalar(raw, line_no)
        first = _strip_comment(raw)
        if not first:
            self.idx += 1
            return YamlNode("null", line_no)
        self.idx += 1
        parts = [first]
        while self.idx < self.n:
            if self._is_blank_or_comment(self.idx):
                break
            nxt_ind = self._indent_of(self.idx)
            if nxt_ind <= parent_indent:
                break
            nxt = self.lines[self.idx][nxt_ind:]
            if nxt == "-" or nxt.startswith("- ") or _find_mapping_colon(nxt) >= 0:
                break
            parts.append(_strip_comment(nxt))
            self.idx += 1
        val = " ".join(parts)
        if val in ("null", "Null", "NULL", "~"):
            return YamlNode("null", line_no)
        return YamlNode("scalar", line_no, val, False, (line_no,))

    def _parse_quoted_scalar(self, raw: str, line_no: int) -> YamlNode:
        quote = raw[0]
        segs: list[tuple[int, str]] = []
        esc = False
        cur_line, cur_text, start_pos = line_no, raw, 1
        self.idx += 1
        while True:
            end, esc = self._scan_quote_line(cur_text, start_pos, quote, esc)
            if end >= 0:
                tail = _strip_comment(cur_text[end + 1 :]).strip(" \t")
                if tail:
                    raise YamlError("yaml-syntax", cur_line, "trailing text after quoted scalar")
                segs.append((cur_line, cur_text[start_pos:end]))
                break
            segs.append((cur_line, cur_text[start_pos:]))
            if self.idx >= self.n:
                raise YamlError("yaml-syntax", line_no, "unterminated quoted scalar")
            self._indent_of(self.idx)
            cur_line, cur_text, start_pos = self.idx + 1, self.lines[self.idx], 0
            self.idx += 1
        val, lmap = self._fold_quoted_segs(segs, quote)
        return YamlNode("scalar", line_no, val, True, tuple(lmap))

    @staticmethod
    def _scan_quote_line(s: str, start: int, quote: str, esc: bool) -> tuple[int, bool]:
        i, n = start, len(s)
        while i < n:
            ch = s[i]
            if quote == '"':
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    return i, False
            else:
                if ch == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        i += 2
                        continue
                    return i, False
            i += 1
        return -1, esc

    @staticmethod
    def _fold_quoted_segs(segs: list[tuple[int, str]], quote: str) -> tuple[str, list[int]]:
        if len(segs) == 1:
            lno, inner = segs[0]
            val = inner.replace("''", "'") if quote == "'" else _unescape_dq(inner, lno)
            return val, [lno] * (val.count("\n") + 1)
        out: list[str] = []
        lmap: list[int] = [segs[0][0]]
        i, m = 0, len(segs)
        while i < m:
            lno, raw = segs[i]
            text = raw.lstrip(" \t") if i > 0 else raw
            is_last = i == m - 1
            bs_cont = False
            if not is_last:
                if quote == '"' and _trailing_bs(text, len(text)) % 2 == 1:
                    bs_cont, text = True, text[:-1]
                else:
                    k = len(text.rstrip(" \t"))
                    if quote == '"' and _trailing_bs(text, k) % 2 == 1 and k < len(text):
                        k += 1
                    text = text[:k]
            piece = text.replace("''", "'") if quote == "'" else _unescape_dq(text, lno)
            out.append(piece)
            lmap.extend([lno] * piece.count("\n"))
            if is_last:
                break
            if bs_cont:
                i += 1
                continue
            j = i + 1
            while j < m - 1 and not segs[j][1].strip(" \t"):
                j += 1
            blanks = j - (i + 1)
            if blanks == 0:
                out.append(" ")
            else:
                out.append("\n" * blanks)
                lmap.extend([segs[j][0]] * blanks)
            i = j
        return "".join(out), lmap


def parse_yaml_subset(raw: bytes) -> YamlNode:
    """Parse strict fail-closed YAML subset from raw bytes, preserving 1-based line numbers."""
    lines, has_nl = _decode_yaml(raw)
    return _Parser(lines, has_nl).parse_root()
