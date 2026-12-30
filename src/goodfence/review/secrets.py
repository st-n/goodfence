"""Whole-buffer secret scanner, immutable clearance, and fd-checked user config I/O."""

from __future__ import annotations

import base64
import binascii
from collections import Counter, deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import hmac
import json
from math import log2
import os
from pathlib import Path
import re
import stat

SCANNER_ID = "secrets/4"
SCANNER_VERSION = SCANNER_ID
MAX_SCAN_BYTES = 8 << 20
MAX_USER_CONFIG_BYTES = 1 << 20
_MAX_HITS_PER_RULE = 16
_CLEAR_TOKEN = object()
_SCAN_KEY: ContextVar[bytes | None] = ContextVar("scan_key", default=None)
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}\Z")

_ALNUM = rb"[A-Za-z0-9]"
_TOKEN = rb"[A-Za-z0-9_-]"
_BASE64 = rb"[A-Za-z0-9+/]"
_VENDOR_RULES = (
    ("aws", (b"AKIA", b"ASIA"), rb"(?:AKIA|ASIA)[0-9A-Z]{16,}+"),
    ("google", (b"AIza",), rb"AIza" + _TOKEN + rb"{35,}+"),
    ("oauth", (b"ya29.",), rb"ya29\." + _TOKEN + rb"{16,}+"),
    ("age", (b"AGE-SECRET-KEY-1",), rb"AGE-SECRET-KEY-1[0-9A-Z]{58,}+"),
    ("github", (b"gh", b"github_pat_"), rb"gh[pousr]_" + _ALNUM + rb"{36,}+|github_pat_[A-Za-z0-9_]{22,}+"),
    ("anthropic", (b"sk-ant-",), rb"sk-ant-" + _TOKEN + rb"{20,}+"),
    ("openai", (b"sk-",), rb"sk-(?:proj|svcacct|admin)-" + _TOKEN + rb"{20,}+|(?<![A-Za-z0-9_-])sk-" + _ALNUM + rb"{32,}+"),
    ("stripe", (b"k_live_", b"k_test_"), rb"[sr]k_(?:live|test)_" + _ALNUM + rb"{16,}+"),
    ("stripe-hook", (b"whsec_",), rb"whsec_" + _TOKEN + rb"{16,}+"),
    ("slack", (b"xox", b"xapp-"), rb"(?:xox[aboprs]-|xoxe-|xapp-)" + _TOKEN + rb"{10,}+"),
    ("gitlab", (b"glpat-",), rb"glpat-" + _TOKEN + rb"{20,}+"),
    ("npm", (b"npm_",), rb"npm_" + _ALNUM + rb"{36,}+"),
    ("hf", (b"hf_",), rb"hf_" + _ALNUM + rb"{20,}+"),
    ("openrouter", (b"sk-or-v1-",), rb"sk-or-v1-" + _TOKEN + rb"{32,}+"),
)
_VENDOR_PATTERNS = tuple((rule, seeds, re.compile(pattern)) for rule, seeds, pattern in _VENDOR_RULES)

_FIELD_SEP = rb"""['"]?[ \t]*+[:=,][ \t]*+['"]?+[ \t]*+"""
_REFRESH = rb"1//0" + _TOKEN + rb"{40,}+"
_FIELD_RULES = (
    ("oauth", (b"1//0",), rb"(?<![A-Za-z0-9+/:-])" + _REFRESH
     + rb"|\brefresh_token" + _FIELD_SEP + rb"(" + _REFRESH + rb")"),
    ("auth", (b"authorization",), rb"\bauthorization" + _FIELD_SEP
     + rb"(bearer[ \t]++" + rb"[A-Za-z0-9._~+/=-]{8,}+|basic[ \t]++" + _BASE64 + rb"{4,}+=*+)"),
    ("aws-secret", (b"aws_secret_access_key",), rb"\baws_secret_access_key" + _FIELD_SEP + rb"(" + _BASE64 + rb"{40,}+=*+)"),
    ("aws-session", (b"aws_session_token",), rb"\baws_session_token" + _FIELD_SEP + rb"(" + _BASE64 + rb"{16,}+=*+)"),
    ("oauth-secret", (b"client_secret",), rb"\bclient_secret" + _FIELD_SEP + rb"([A-Za-z0-9_~+/-]{16,}+=*+)"),
    ("azure", (b"accountkey",), rb"\baccountkey" + _FIELD_SEP + rb"(" + _BASE64 + rb"{16,}+=*+)"),
    ("npm-auth", (b"_authtoken",), rb"\b_authtoken" + _FIELD_SEP + rb"([A-Za-z0-9._~+/=-]{8,}+)"),
    ("hook", (b"hooks.slack.com/services/",),
     rb"https?://hooks\.slack\.com/services/" + _TOKEN + rb"{2,}+/" + _TOKEN + rb"{2,}+/" + _TOKEN + rb"{12,}+"),
)
_FIELD_PATTERNS = tuple((rule, seeds, re.compile(pattern)) for rule, seeds, pattern in _FIELD_RULES)
_JWT = re.compile(rb"(?<![A-Za-z0-9_])eyJ" + _TOKEN + rb"{8,}+\.eyJ" + _TOKEN + rb"*+(?:\." + _TOKEN + rb"*+)++")
_B64_ATOM = re.compile(rb"(?<![A-Za-z0-9+/])" + _BASE64 + rb"{48,}+={0,2}+")
_URL = re.compile(
    rb"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*+:\\?/\\?/"
    rb"""([^\s/?:#@"'\\]++(?::[^\s/?#@"'\\]++)?)@"""
    rb"(\[[A-Fa-f0-9:.]++\]|(?:[A-Za-z0-9._\x80-\xff-]|%[A-Fa-f0-9]{2})++)"
)
_URL_TEMPLATE = re.compile(rb"\$\{[^}]*\}|\{[^}]*\}|\$[A-Za-z_]\w*|%s|<[^>]*>|\[[^\]]*\]")
_LOOPBACK = frozenset({b"localhost", b"127.0.0.1", b"[::1]"})

_PEM_LABEL = rb"(?:[A-Z0-9]+ ){0,8}PRIVATE KEY(?: BLOCK)?"
_PEM_MARKER = rb"-----(BEGIN|END) (" + _PEM_LABEL + rb")-----"
_PEM_BREAK = rb"(?:\r?\n|(?:\\r)?\\n)"
_PCT_SPACE = rb"(?:%20|\+)"
_PCT_BREAK = rb"(?:(?:%0[Dd])?%0[Aa]|" + _PEM_BREAK + rb")"
_ARMOR = rb"[A-Za-z0-9+/]++={0,2}+"
_PCT_ARMOR = rb"(?:[A-Za-z0-9+/]|%2[BbFf])++(?:=|%3[Dd]){0,2}+"
_HSPACE = rb"[ \t]*+"
_PEM_HEADERS = rb"(?:Proc-Type|DEK-Info):[ \t]*+[A-Za-z0-9,-]++"
_MISS_CACHE_CAP = 8192


def _wide(pattern: bytes) -> bytes:
    """Encodes regex literals and character classes for ASCII armor in UTF-16LE."""
    return re.sub(rb"(\[[^\]]+\]|\\[rn]|[A-Z -])([+?]?)",
                  lambda m: rb"(?:" + m[1] + rb"\x00)" + m[2], pattern)


def _armor_line(line_break: bytes, armor: bytes, *, space: bytes = _HSPACE) -> re.Pattern[bytes]:
    return re.compile(
        space + line_break + rb"(?:" + space + line_break + rb")*+" + space
        + armor + space + rb"(?=" + line_break + rb"""|["']|\Z)"""
    )


_PEMS = (
    ("pem", b"-----BEGIN ", re.compile(_PEM_MARKER),
     _armor_line(_PEM_BREAK, rb"(?:" + _ARMOR + rb"|" + _PEM_HEADERS + rb")")),
    ("pct-pem", b"-----BEGIN", re.compile(_PEM_MARKER.replace(b" ", _PCT_SPACE)),
     _armor_line(_PCT_BREAK, _PCT_ARMOR, space=rb"(?:[ \t]|%20|%09|\+)*+")),
    ("wide-pem", "-----BEGIN ".encode("utf-16-le"),
     re.compile(rb"(?:-\x00){5}(B\x00E\x00G\x00I\x00N\x00|E\x00N\x00D\x00) \x00("
                + _wide(_PEM_LABEL) + rb")(?:-\x00){5}"),
     _armor_line(rb"(?:\r\x00)?\n\x00", _wide(_ARMOR.replace(b"={0,2}+", rb"(?:=\x00){0,2}+")),
                 space=rb"(?:[ \t]\x00)*+")),
)
_PEM_MARKERS = {rule: markers for rule, _, markers, _ in _PEMS}
_PCT_LABEL_SPACE = re.compile(_PCT_SPACE)
_PPK_MARKER = re.compile(rb"(?m)^PuTTY-User-Key-File-[0-9]{1,3}:|^Private-Lines:[ \t]*+([0-9]++)[ \t]*+(?=\r?$)")

_ASSIGNMENT = re.compile(
    rb"""(?m)^[ \t]*+\[([^\]\r\n]++)\][ \t]*+\r?$|"""
    rb"""(?<![\w.-])(?:[a-z0-9]++[_.-])*(?:password|passwd|secret|api[_-]?key|token)(?:[_-]key)?"""
    rb"""['"]?[ \t]*+([=:])[ \t]*+"""
)
_QUOTED = re.compile(rb"""(?:"((?:[^"\\\r\n]++|\\[^\r\n])*+)"|'((?:[^'\\\r\n]++|\\[^\r\n])*+)')""")
_SCALAR = re.compile(rb"[^\s'\"]++(?:[ \t]++[^\s'\"]++)*+(?=\r?$)", re.M)
_SCALAR_ATOM = re.compile(rb"[^\s'\"]++[ \t]*+(?=\r?$)", re.M)
_PYPI_SECTIONS = frozenset({b"pypi", b"testpypi", b"distutils", b"server-login"})
_UUID = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_CODE_CHAIN = re.compile(rb"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)++")
_DIGIT = re.compile(rb"[0-9]")
_ASSIGNMENT_HEX = re.compile(rb"[0-9a-fA-F]{16,}+")
_RULE_NAMES = frozenset(rule for rule, _, _ in (*_VENDOR_PATTERNS, *_FIELD_PATTERNS)) | {
    "jwt", "url-cred", "pem", "pct-pem", "wide-pem", "ppk", "b64-gh", "b64-pem", "assignment", "pypirc",
}


def _entropy_candidate(value: bytes) -> bool:
    size = len(value)
    # With half the bytes equal, even 32 bytes have at most 3 bits/byte.
    if size <= 32 and value.count(value[size // 2:size // 2 + 1]) >= (size + 1) // 2:
        return False
    if len(set(value)) < 6:
        return False
    digit = _DIGIT.search(value) is not None
    if not digit and (value.islower() or value.isupper()):
        return False
    counts = Counter(value)
    if not digit and not (any(65 <= b <= 90 for b in counts) and any(97 <= b <= 122 for b in counts)):
        return False
    entropy = -sum((n / size) * log2(n / size) for n in counts.values())
    return entropy >= (3.75 if digit else 4.1)


def _encoded_vendor_spans(data: bytes) -> Iterator[tuple[str, int, int]]:
    misses: set[bytes] = set()
    for atom in _B64_ATOM.finditer(data):
        raw = atom[0]
        if len(raw) % 4 == 1 or raw in misses:
            continue
        try:
            decoded = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=True)
        except binascii.Error:
            continue
        decoded = decoded.replace(b"\r", b"").replace(b"\n", b"")
        if b"PRIVATE KEY-----" in decoded:
            yield "b64-pem", *atom.span()
        elif any(any(seed in decoded for seed in seeds) and pattern.search(decoded)
                 for _, seeds, pattern in _VENDOR_PATTERNS):
            yield "b64-gh", *atom.span()
        elif len(raw) <= 128 and len(misses) < _MISS_CACHE_CAP:
            misses.add(raw)


def _url_spans(
    data: bytes, vendor_patterns: Sequence[re.Pattern[bytes]],
) -> Iterator[tuple[str, int, int]]:
    misses: set[bytes] = set()
    for match in _URL.finditer(data):
        userinfo, host = match.groups()
        if userinfo in misses:
            continue
        user, colon, password = userinfo.partition(b":")
        literal_password = colon and not _URL_TEMPLATE.fullmatch(password)
        if literal_password or (
            len(user) >= 16
            and not (user[0] in b"{[%<$" and _URL_TEMPLATE.fullmatch(user))
            and (
                _entropy_candidate(user)
                or (vendor_patterns and any(pattern.fullmatch(user) for pattern in vendor_patterns))
            )
        ):
            if host.lower() not in _LOOPBACK:
                yield "url-cred", *match.span()
        elif len(userinfo) <= 128 and len(misses) < _MISS_CACHE_CAP:
            misses.add(userinfo)


def _pem_spans(data: bytes) -> Iterator[tuple[str, int, int]]:
    for rule, seed, markers, armor in _PEMS:
        if seed not in data or (rule == "pct-pem" and b"-----BEGIN%" not in data and b"-----BEGIN+" not in data):
            continue
        pending = None
        for marker in markers.finditer(data):
            kind, label = marker.groups()
            if rule == "wide-pem":
                kind, label = kind.replace(b"\x00", b""), label.replace(b"\x00", b"")
            if rule == "pct-pem":
                label = _PCT_LABEL_SPACE.sub(b" ", label)
            if kind == b"BEGIN":
                if pending is not None:
                    yield rule, pending[0], _armor_end(data, pending[1], armor)
                pending = (marker.start(), marker.end(), label)
            elif pending is not None and label == pending[2]:
                yield rule, pending[0], marker.end()
                pending = None
        if pending is not None:
            yield rule, pending[0], _armor_end(data, pending[1], armor)


def _armor_end(data: bytes, end: int, armor: re.Pattern[bytes], count: int = MAX_SCAN_BYTES) -> int:
    for _ in range(count):
        line = armor.match(data, end)
        if line is None:
            break
        end = line.end()
    return end


def _ppk_spans(data: bytes) -> Iterator[tuple[str, int, int]]:
    in_key = False
    armor = _armor_line(rb"\r?\n", _ARMOR)
    for marker in _PPK_MARKER.finditer(data):
        count = marker[1]
        if count is None:
            in_key = True
        elif in_key:
            lines = int(count) if len(count) <= 7 else MAX_SCAN_BYTES
            if lines:
                yield "ppk", marker.start(), _armor_end(data, marker.end(), armor, lines)
            in_key = False


def _assignment_spans(data: bytes, folded: bytes) -> Iterator[tuple[str, int, int]]:
    section = b""
    cursor = line_start = previous_end = 0
    low_entropy: set[bytes] = set()
    for field in _ASSIGNMENT.finditer(folded):
        if field.start() < cursor:
            continue
        newline = data.rfind(b"\n", previous_end, field.start())
        if newline >= 0:
            line_start = newline + 1
        elif previous_end:
            line_start = -1
        previous_end = field.end()
        if field[1] is not None:
            section = field[1].strip()
            continue
        key = field[0]
        pypirc = section in _PYPI_SECTIONS and key.startswith(b"password") and field[2] == b"="
        value = _QUOTED.match(data, field.end())
        if value is None:
            if line_start >= 0 and folded[line_start:field.start()].strip() in (b"", b"export", b"-"):
                value = (_SCALAR if pypirc else _SCALAR_ATOM).match(data, field.end())
        if value is None:
            continue
        cursor = value.end()
        start, end = value.span(value.lastindex or 0)
        raw = data[start:end] if value.lastindex else data[start:end].rstrip()
        if pypirc and raw:
            yield "pypirc", start, start + len(raw)
            continue
        if (len(raw) >= 16 and raw not in low_entropy
            and not raw[:8].lower().startswith((b"/", b"http://", b"https://", b"arn:"))
            and not any(char in raw for char in (b"(", b"[", b"{", b"<", b"$"))
            and not _UUID.fullmatch(raw) and not (value.lastindex is None and _CODE_CHAIN.fullmatch(raw))
        ):
            if _entropy_candidate(raw) or (_ASSIGNMENT_HEX.fullmatch(raw) and len(set(raw.lower())) >= 8):
                yield "assignment", start, start + len(raw)
            elif len(raw) <= 128 and len(low_entropy) < _MISS_CACHE_CAP:
                low_entropy.add(raw)


def _spans(data: bytes) -> Iterator[tuple[str, int, int]]:
    if type(data) is not bytes:
        raise TypeError(f"secret scan requires bytes, got {type(data).__name__}")
    if len(data) > MAX_SCAN_BYTES:
        raise SecretRefusal(f"secret scan refused: buffer exceeds {MAX_SCAN_BYTES} byte limit ({len(data)} bytes)")

    present_vendors = []
    for rule, seeds, pattern in _VENDOR_PATTERNS:
        if any(seed in data for seed in seeds):
            present_vendors.append(pattern)
            for match in pattern.finditer(data):
                yield rule, *match.span()
    folded = data.lower()
    for rule, seeds, pattern in _FIELD_PATTERNS:
        if any(seed in folded for seed in seeds):
            for match in pattern.finditer(folded):
                yield rule, *match.span(match.lastindex or 0)
    if b"eyJ" in data:
        for match in _JWT.finditer(data):
            yield "jwt", *match.span()
    if b"://" in data or rb":\/" in data:
        yield from _url_spans(data, present_vendors)
    yield from _pem_spans(data)
    if b"PuTTY-User-Key-File-" in data and b"Private-Lines:" in data:
        yield from _ppk_spans(data)
    if any(seed in folded for seed in (b"password", b"passwd", b"secret", b"api", b"token")):
        yield from _assignment_spans(data, folded)
    yield from _encoded_vendor_spans(data)


class UserConfigError(PermissionError):
    """Raised when a user-local `~/.config/goodfence/` file fails ownership, mode, symlink, or schema checks."""


@dataclass(frozen=True)
class SecretHit:
    """Redacted secret match record (never retains matched secret bytes)."""

    rule: str
    where: str
    line: int
    sha256: str

    def format_redacted(self) -> str:
        return f"{self.rule} in {self.where}:{self.line} (sha256={self.sha256})"


class SecretRefusal(Exception):
    """Raised when a buffer exceeds 8 MiB or matches a secret or env-value leak rule."""

    def __init__(self, message: str, hits: tuple[SecretHit, ...] = ()) -> None:
        super().__init__(message)
        self.hits = hits


class Cleared:
    """Opaque wrapper proving `data` passed `secrets.clear()` with zero unallowlisted hits."""

    __slots__ = ("_data", "_where", "_sha256")

    def __init__(self, data: bytes, where: str, *, _token: object = None) -> None:
        if _token is not _CLEAR_TOKEN or type(data) is not bytes:
            raise TypeError("Cleared instances must be created via goodfence.review.secrets.clear()")
        object.__setattr__(self, "_data", data)
        object.__setattr__(self, "_where", where)
        object.__setattr__(self, "_sha256", hashlib.sha256(data).hexdigest())

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Cleared is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("Cleared is immutable")

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def sha256(self) -> str:
        return self._sha256

    def __len__(self) -> int:
        return len(self._data)

    def __repr__(self) -> str:
        return f"Cleared(where={self._where!r}, bytes={len(self._data)}, sha256={self._sha256[:12]})"


def user_config_dir() -> Path:
    """Returns `~/.config/goodfence` for the active HOME (never reads repo `.goodfence/`)."""
    return Path.home() / ".config" / "goodfence"


@contextmanager
def _private_parent(path: Path, euid: int) -> Iterator[int]:
    """Walks trusted ancestors with directory FDs and resolves only trusted intermediate links."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = path.parent if path.is_absolute() else Path.cwd() / path.parent
    parts = deque(parent.parts[1:])
    dirs = [os.open("/", flags)]
    links = 0
    try:
        while parts:
            part = parts.popleft()
            if part == "..":
                if len(dirs) > 1:
                    os.close(dirs.pop())
                continue
            if parts:
                st = os.stat(part, dir_fd=dirs[-1], follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    links += 1
                    if links > 16 or st.st_uid not in (0, euid):
                        raise UserConfigError(f"untrusted config ancestor symlink: {path.parent}")
                    target = Path(os.readlink(part, dir_fd=dirs[-1]))
                    if target.is_absolute():
                        while len(dirs) > 1:
                            os.close(dirs.pop())
                    parts.extendleft(reversed(target.parts[1:] if target.is_absolute() else target.parts))
                    continue
            dirs.append(os.open(part, flags, dir_fd=dirs[-1]))
            st = os.fstat(dirs[-1])
            bad_mode = st.st_mode & (0o002 if parts else 0o022)
            if st.st_uid not in (0, euid) or (bad_mode and not (st.st_uid == 0 and st.st_mode & stat.S_ISVTX)):
                raise UserConfigError(f"untrusted or writable config ancestor: {path.parent}")
        st = os.fstat(dirs[-1])
        if st.st_uid != euid or st.st_mode & 0o022:
            raise UserConfigError(f"config parent must be owned by current user and must not be group- or world-writable: {path.parent}")
        yield dirs[-1]
    finally:
        for fd in reversed(dirs):
            os.close(fd)


def read_private_user_file(
    path: Path,
    *,
    required: bool,
    max_bytes: int = MAX_USER_CONFIG_BYTES,
) -> bytes | None:
    """Reads an owner-only regular file via directory FDs without following parent or leaf symlinks."""
    euid = os.geteuid()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        with _private_parent(path, euid) as dir_fd:
            with os.fdopen(os.open(path.name, flags, dir_fd=dir_fd), "rb") as file:
                st = os.fstat(file.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
                    raise UserConfigError(f"config file must be a regular file owned by current user: {path}")
                if stat.S_IMODE(st.st_mode) not in (0o400, 0o600):
                    raise UserConfigError(f"config file requires 0600 or 0400: {path}")
                if st.st_size <= max_bytes:
                    data = file.read(max_bytes + 1)
                    if len(data) <= max_bytes:
                        return data
                raise UserConfigError(f"config file exceeds {max_bytes} bytes: {path}")
    except FileNotFoundError:
        if not required:
            return None
        raise UserConfigError(f"missing config file: {path}") from None
    except UserConfigError:
        raise
    except OSError as exc:
        raise UserConfigError(f"refused config file `{path}`: {exc.strerror}") from exc


@contextmanager
def scan_run() -> Iterator[None]:
    """Binds a fresh per-run diagnostic HMAC key in the current context."""
    token = _SCAN_KEY.set(os.urandom(32))
    try:
        yield
    finally:
        _SCAN_KEY.reset(token)


def _identity(rule: str, span: bytes) -> str | None:
    markers = _PEM_MARKERS.get(rule)
    if markers is not None and markers.fullmatch(span):
        return None  # A bare BEGIN marker has no key body to bind the exemption to.
    return f"{rule}:{hashlib.sha256(span).hexdigest()}"


def fixture_allowlist(data: bytes) -> list[str]:
    """Returns sorted unique allowlist entries for complete spans in fixture bytes."""
    return sorted({identity for rule, start, end in _spans(data) if (identity := _identity(rule, data[start:end]))})


def load_allowlist(path: Path | None = None) -> frozenset[str]:
    """Loads the optional rule-qualified SHA-256 fixture allowlist."""
    target = path if path is not None else (user_config_dir() / "review-allowlist.txt")
    raw = read_private_user_file(target, required=False, max_bytes=256 * 1024)
    if raw is None:
        return frozenset()
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise UserConfigError(f"allowlist `{target}` is not valid UTF-8") from None
    entries: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue
        rule, _, digest = entry.partition(":")
        if rule not in _RULE_NAMES or not _HEX64_RE.fullmatch(digest):
            raise UserConfigError(
                f"invalid {SCANNER_ID} allowlist entry at `{target}:{lineno}`: expected a known rule:64-hex SHA-256. "
                "Regenerate legacy entries from the original fixture bytes."
            )
        entries.add(f"{rule}:{digest.lower()}")
    return frozenset(entries)


def _diagnostic_key() -> bytes:
    return _SCAN_KEY.get() or os.urandom(32)


def _diagnostic_digest(key: bytes, rule: str, span: bytes) -> str:
    return hmac.digest(key, rule.encode("ascii") + b"\x00" + span, "sha256").hex()


def clear(
    data: bytes,
    where: str,
    allowlist: frozenset[str] = frozenset(),
) -> Cleared:
    """Clears an eligible buffer or raises with redacted HMAC diagnostics."""
    matches: list[tuple[int, str, str]] = []
    counts: Counter[str] = Counter()
    key = _diagnostic_key()
    for rule, start, end in _spans(data):
        if counts[rule] >= _MAX_HITS_PER_RULE:
            continue
        span = data[start:end]
        if allowlist and _identity(rule, span) in allowlist:
            continue
        matches.append((start, rule, _diagnostic_digest(key, rule, span)))
        counts[rule] += 1
    if matches:
        hits = []
        prev, line = 0, 1
        for start, rule, digest in sorted(matches):
            line += data.count(b"\n", prev, start)
            hits.append(SecretHit(rule, where, line, digest))
            prev = start
        hits.sort(key=lambda hit: (hit.line, hit.rule, hit.sha256))
        details = "; ".join(hit.format_redacted() for hit in hits)
        raise SecretRefusal(f"secret detected: {details}", hits=tuple(hits))
    return Cleared(data, where, _token=_CLEAR_TOKEN)


def _env_leak_variants(raw_val: bytes | str, min_len: int) -> list[bytes]:
    """Returns distinct raw, trimmed, and JSON-escaped byte variants of `raw_val` with length >= `min_len`."""
    val = raw_val.encode("utf-8", errors="strict") if isinstance(raw_val, str) else bytes(raw_val)
    seen: set[bytes] = set()
    variants: list[bytes] = []

    def _add(cand: bytes) -> None:
        if len(cand) >= min_len and cand not in seen:
            seen.add(cand)
            variants.append(cand)

    _add(val)
    stripped = val.strip()
    _add(stripped)
    for base in (val, stripped):
        if len(base) < min_len:
            continue
        try:
            text = base.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        for esc_ascii in (False, True):
            _add(json.dumps(text, ensure_ascii=esc_ascii)[1:-1].encode("utf-8"))
    return variants


def check_no_env_leak(
    data: bytes,
    env_values: Sequence[bytes | str],
    *,
    where: str = "report",
    min_len: int = 8,
) -> None:
    """Rejects `data` if it contains any configured environment value (raw, trimmed, or JSON-escaped) >= `min_len` bytes."""
    if not isinstance(data, bytes):
        raise TypeError(f"check_no_env_leak() requires bytes, got {type(data).__name__}")
    for raw_val in env_values:
        for cand in _env_leak_variants(raw_val, min_len):
            pos = data.find(cand)
            if pos != -1:
                line = data.count(b"\n", 0, pos) + 1
                digest = _diagnostic_digest(_diagnostic_key(), "env-leak", cand)
                hit = SecretHit(rule="env-leak", where=where, line=line, sha256=digest)
                raise SecretRefusal(f"secret detected: {hit.format_redacted()}", hits=(hit,))
