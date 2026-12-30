"""Strict JSON edits. Spans are byte offsets, and only new values are serialized."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import shlex
from typing import Any

from goodfence.agent.hosts import CONFIG_HOST_IDS, HOST_BY_ID, HostSpec

LIMIT = 1024**2
_SHELL_META = re.compile(r"[;&|<>$`()]")
_SPACE = re.compile(rb"[ \r\n\t]*")
_SCALAR = re.compile(rb'true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?')
_STRING = re.compile(rb'"(?:[^"\\]++|\\.)*+"')


def _words(command: str) -> list[str]:
    if any(c in command for c in "\0\r\n"):
        return []
    if command.lstrip().startswith("&"):
        ps = re.fullmatch(r"\s*&\s*'((?:[^']|'')+)'(\s+[^'&|;]+)", command)
        return [ps[1].replace("''", "'"), *ps[2].split()] if ps else []
    # Double-quoted Windows paths preserve backslashes before ordinary characters.
    return shlex.split(command)


def _goodfence_prefix(words: list[str]) -> bool:
    def program(word):
        return word.replace("\\", "/").split("/")[-1].lower().removesuffix(".exe")

    i = int(bool(words) and program(words[0]) == "env")
    while i < len(words) and re.match(r"[A-Za-z_]\w*=", words[i]):
        if _SHELL_META.search(words[i]):
            return False
        i += 1
    cmd = words[i:]
    if not cmd or any(c in cmd[0] for c in ";&|<>"):
        return False
    exe = program(cmd[0])
    if len(cmd) == 1:
        return exe in ("goodfence", "goodfence-native")
    if exe == "uvx":
        return cmd[1:] == ["goodfence"]
    return (re.fullmatch(r"py|python(?:[0-9]+(?:\.[0-9]+)?)?", exe) is not None
            and cmd[-2:] == ["-m", "goodfence"]
            and all(re.fullmatch("-[BISEsuOq]+", arg) for arg in cmd[1:-2]))


def runs_goodfence_stop(command: Any, host: str) -> bool:
    """Recognize only a complete invocation for this host. Never execute these tokens."""
    if host not in CONFIG_HOST_IDS or not isinstance(command, str):
        return False
    try:
        words = _words(command)
        end = words.index("hook")
    except ValueError:
        return False
    if words[end:end + 2] != ["hook", "stop"] or not _goodfence_prefix(words[:end]):
        return False
    args = iter(words[end + 2:])
    explicit_host = False
    for arg in args:
        if arg == "--no-cache":
            continue
        flag, equals, value = arg.partition("=")
        if flag not in ("--host", "--timeout", "--repo", "--root", "--deadline-ms"):
            return False
        if not equals:
            value = next(args, "")
        if not value or value.startswith("--") or _SHELL_META.search(value):
            return False
        if flag == "--host":
            if explicit_host or value != host:
                return False
            explicit_host = True
        elif flag in ("--timeout", "--deadline-ms") and not re.fullmatch(r"0*[1-9][0-9]*", value):
            return False
    return explicit_host or host in ("claude-code", "codex")


@dataclass(slots=True)
class _Node:
    start: int
    end: int
    value: Any

    def require(self, kind):
        if not isinstance(self.value, kind):
            raise ValueError("wrong-type")
        return self.value

    def plain(self):
        if isinstance(self.value, dict):
            return {k: v.plain() for k, v in self.value.items()}
        if isinstance(self.value, list):
            return [v.plain() for v in self.value]
        return self.value


class _Parser:
    """Parse once, keeping numbers as lexemes even outside the runtime's numeric range."""

    def __init__(self, raw: bytes):
        if len(raw) > LIMIT:
            raise ValueError("size-limit")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise ValueError("bom")
        self.raw = raw
        self.pos = 0

    def space(self):
        self.pos = _SPACE.match(self.raw, self.pos).end()

    def take(self, token: bytes) -> bool:
        self.space()
        if self.raw.startswith(token, self.pos):
            self.pos += 1
            return True
        return False

    def string(self) -> str:
        match = _STRING.match(self.raw, self.pos)
        if not match:
            raise ValueError("invalid-json")
        self.pos = match.end()
        try:
            value = json.loads(match[0].decode("utf-8"))
            value.encode("utf-8")  # Reject lone surrogate escapes.
            return value
        except (UnicodeError, json.JSONDecodeError):
            raise ValueError("invalid-json") from None

    def parse(self) -> _Node:
        root = self.node(0)
        self.space()
        if self.pos != len(self.raw):
            raise ValueError("invalid-json")
        root.require(dict)
        return root

    def node(self, depth: int) -> _Node:
        self.space()
        start = self.pos
        if self.raw.startswith(b'"', start):
            value = self.string()
            return _Node(start, self.pos, value)
        if match := _SCALAR.match(self.raw, start):
            self.pos = match.end()
            return _Node(start, self.pos, match[0])
        if depth >= 64:
            raise ValueError("depth-limit")
        obj = self.take(b"{")
        if not obj and not self.take(b"["):
            raise ValueError("invalid-json")
        result = {} if obj else []
        close = b"}" if obj else b"]"
        if not self.take(close):
            while True:
                if obj:
                    self.space()
                    key = self.string()
                    if key in result:
                        raise ValueError("duplicate-key")
                    if not self.take(b":"):
                        raise ValueError("invalid-json")
                    result[key] = self.node(depth + 1)
                else:
                    result.append(self.node(depth + 1))
                if self.take(close):
                    break
                if not self.take(b","):
                    raise ValueError("invalid-json")
        return _Node(start, self.pos, result)


def _key(spec: HostSpec) -> str:
    return "goodfence-stop" if spec.config_shape == "named_flat_stop" else "hooks"


def _nested(spec: HostSpec) -> bool:
    return spec.config_shape.startswith("nested_hooks_")


def stop_document(host: str, command: str, command_windows: str | None = None) -> dict:
    if host not in CONFIG_HOST_IDS:
        raise ValueError("unsupported Stop host")
    spec = HOST_BY_ID[host]
    handler = {}
    if spec.config_shape not in ("versioned_flat_stop", "cascade_post_response"):
        handler["type"] = "command"
    handler["command"] = command
    if command_windows is not None:
        if not spec.supports_command_windows:
            raise ValueError("unsupported commandWindows")
        handler["commandWindows"] = command_windows
    if spec.timeout_unit != "none":
        handler["timeoutSec" if spec.config_shape == "versioned_agent_stop" else "timeout"] = spec.timeout_value
    group = {"hooks": [handler]} if _nested(spec) else handler
    doc = {"version": 1} if spec.config_shape.startswith("versioned_") else {}
    doc[_key(spec)] = {spec.event_name: [group]}
    return doc


@dataclass
class _Target:
    parent: _Node
    owned: _Node | None = None
    handler: _Node | None = None


def _disabled(fields: dict) -> bool:
    return (("enabled" in fields and fields["enabled"].value != b"true")
            or ("disabled" in fields and fields["disabled"].value != b"false"))


def _matches(event, spec):
    for group in event.require(list):
        fields = group.require(dict)
        if _nested(spec):
            if "hooks" not in fields:
                raise ValueError("wrong-type")
            handlers = fields["hooks"].require(list)
        else:
            handlers = [group]
        for handler in handlers:
            values = handler.require(dict)
            commands = [values[k].value for k in ("command", "commandWindows") if k in values]
            matches = [runs_goodfence_stop(c, spec.id) for c in commands]
            if any(matches):
                yield group, handler, all(matches)


def _locate(raw: bytes, spec: HostSpec) -> _Target:
    root = _Parser(raw).parse()
    if spec.config_shape.startswith("versioned_") and (
        "version" not in root.value or root.value["version"].value != b"1"
    ):
        raise ValueError("wrong-type")
    section = root.value.get(_key(spec))
    event = section.require(dict).get(spec.event_name) if section else None
    # Antigravity accepts arbitrary hook names. Count all matches before classifying a mixed group.
    sections = [section] if section else []
    if spec.config_shape == "named_flat_stop":
        if section and _disabled(section.value):
            raise ValueError("disabled-owned")
        sections.extend(value for key, value in root.value.items()
                        if key != _key(spec) and isinstance(value.value, dict) and spec.event_name in value.value)
    match = None
    for parent in sections:
        entries = parent.value.get(spec.event_name)
        if entries is None:
            continue
        for group, handler, complete in _matches(entries, spec):
            if match is not None:
                raise ValueError("ambiguous-owned")
            match = parent, entries, group, handler, complete
    if match is None:
        return _Target(event or section or root)
    parent, entries, group, handler, complete = match
    if any(_disabled(node.value) for node in (root, parent, group, handler)):
        raise ValueError("disabled-owned")
    values = handler.value
    timeout_key = "timeoutSec" if spec.id == "vscode-copilot" else "timeout"
    allowed = {"type", "command", timeout_key}
    if timeout_key in values:
        # Only JSON numbers and the three literal tokens are stored as raw bytes.
        timeout = values[timeout_key].value
        if not isinstance(timeout, bytes) or timeout in (b"true", b"false", b"null"):
            raise ValueError("extra-fields")
    if spec.supports_command_windows:
        allowed.add("commandWindows")
    if (not complete or "command" not in values or values.keys() - allowed
            or ("type" in values and values["type"].value != "command")
            or (_nested(spec) and (set(group.value) != {"hooks"} or len(group.value["hooks"].value) != 1))):
        raise ValueError("extra-fields")
    return _Target(entries, group, handler)


def owned_command(raw: bytes, host: str, *, windows: bool = False) -> str | None:
    handler = _locate(raw, HOST_BY_ID[host]).handler
    if handler is None:
        return None
    command = handler.value.get("commandWindows" if windows else "command")
    return command.value if command else None


def _compact(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def _publish(raw: bytes, start: int, end: int, insert: bytes) -> bytes:
    if len(raw) + len(insert) - (end - start) > LIMIT:
        raise ValueError("size-limit")
    return raw[:start] + insert + raw[end:]


def splice_apply(raw: bytes | None, host: str, command: str, command_windows: str | None = None) -> bytes:
    spec = HOST_BY_ID[host]
    if not spec.auto_splice_user:
        raise ValueError("print-only host")
    doc = stop_document(host, command, command_windows)
    if raw is None:
        return _publish(b"", 0, 0, _compact(doc) + b"\n")
    target = _locate(raw, spec)
    parent = target.parent
    group = doc[_key(spec)][spec.event_name][0]
    if old := target.handler:
        if _nested(spec):
            group = group["hooks"][0]
        entry = _compact(group)
        if old.plain() == _Parser(entry).parse().plain():
            return raw
        return _publish(raw, old.start, old.end, entry)
    if isinstance(parent.value, list):
        insert = _compact(group)
    else:
        root = raw[:parent.start].strip() == b""
        insert = _compact(doc if root else doc[_key(spec)])[1:-1]
    comma = b"," if parent.value else b""
    position = len(raw[:parent.end - 1].rstrip())
    return _publish(raw, position, position, comma + insert)


def splice_remove(raw: bytes | None, host: str) -> bytes | None:
    if not HOST_BY_ID[host].auto_splice_user:
        raise ValueError("print-only host")
    if raw is None:
        return None
    target = _locate(raw, HOST_BY_ID[host])
    old = target.owned
    if old is None:
        return raw
    items = target.parent.value
    index = items.index(old)
    start, end = old.start, old.end
    if index + 1 < len(items):
        comma = raw.index(b",", end, items[index + 1].start)
    elif index:
        comma = raw.index(b",", items[index - 1].end, start)
    else:
        return _publish(raw, start, end, b"")
    # Preserve whitespace even between the removed value and its separator.
    if comma < start:
        return _publish(raw, comma, end, raw[comma + 1:start])
    return _publish(raw, start, comma + 1, raw[end:comma])
