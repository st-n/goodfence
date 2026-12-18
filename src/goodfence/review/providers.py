"""Provider config loader (`providers.toml` schema=2) and bounded CLI/HTTP execution."""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

from goodfence.agent.launch import build_safe_cmd
from goodfence.agent.safeio import state_dir_path
from goodfence.review.contract import MAX_REPORT_BYTES
from goodfence.review.egress_policy import ReviewEgressPolicy, open_storage_dir, read_ca_file
from goodfence.review.http_child import HTTP_API_KEY_ENV, MAX_HTTP_RESPONSE_BYTES, _build_tls_context, validate_endpoint_url
from goodfence.review.pack import EvidencePack, compute_pack_digest, materialize_pack
from goodfence.review.secrets import (
    Cleared, SecretRefusal, UserConfigError, clear, read_private_user_file, user_config_dir,
)

PROVIDERS_SCHEMA = 2
_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_CLI_BASE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TERM")
_HTTP_BASE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "PYTHONDONTWRITEBYTECODE")
_CLI_CLIENTS = ("claude", "codex", "gemini", "custom")
_CLI_KEYS = frozenset({"kind", "model", "client", "env_pass", "require_env"})
_CUSTOM_CLI_KEYS = _CLI_KEYS | {"argv"}
_HTTP_KEYS = frozenset({"kind", "model", "base_url", "api_key_env", "allow_http_loopback", "ca_file"})
_ROUTE_SUFFIXES = ("_BASE_URL", "_API_BASE")
_REQUIRED_ROUTE = {
    "claude": {"ANTHROPIC_BASE_URL"},
    "codex": {"OPENAI_BASE_URL"},
    "gemini": {"GOOGLE_GEMINI_BASE_URL", "GEMINI_API_BASE"},
}
_RESERVED_ENV = {
    "NODE_OPTIONS", "BASH_ENV", "ENV", "CLAUDECODE", "TMPDIR", "TEMP", "TMP",
    "PATH", "HOME", "GEMINI_CLI_TRUST_WORKSPACE",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "GCONV_PATH",
}
_RESERVED_ENV_PREFIXES = (
    "LD_", "DYLD_", "PYTHON", "AWS_ENDPOINT_URL", "CLAUDE_CODE_USE_", "GOOGLE_GENAI_USE_",
    "OPENSSL_", "NODE_TLS_", "SSLKEYLOG",
)
_SECRET_ENV_NAME = re.compile(r"KEY|TOKEN|SECRET|PASS|CRED|AUTH")
_PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")
_ALLOWED_PLACEHOLDERS = frozenset({"model", "pack_dir", "out_file"})
_HTTP_CHILD_STDOUT_CAP = MAX_HTTP_RESPONSE_BYTES + 65536


class FrameNonceCollisionError(RuntimeError):
    """Raised when a pack blob contains the derived HTTP framing nonce (exit 3, nothing sent)."""


@dataclass(frozen=True)
class ProviderSpec:
    """Validated provider definition from `~/.config/goodfence/providers.toml`."""

    name: str
    kind: str  # "cli" | "openai-compat"
    model: str
    client: str | None = None  # "claude" | "codex" | "gemini" | "custom" | None
    env_pass: tuple[str, ...] = ()
    base_url: str | None = None
    api_key_env: str | None = None
    allow_http_loopback: bool = False
    origin: str | None = None
    isolation: str = "none"  # "client" | "none" | "api"
    argv: tuple[str, ...] = ()
    uses_out_file: bool = False
    require_env: tuple[str, ...] = ()
    ca_file: Path | None = None


@dataclass(frozen=True)
class ProviderRunResult:
    """Raw provider run outcome before final secret/env-leak clearing and contract validation."""

    spec: ProviderSpec
    status: str
    raw_report: bytes | None
    secret_env_values: tuple[bytes, ...]


@dataclass(frozen=True)
class ProviderSettings:
    declared_origin: str | None = None
    gateway_missing: bool = False
    ca_pem_latin1: str | None = None


def _validate_custom_argv(name: str, raw_argv: Any) -> tuple[tuple[str, ...], bool]:
    if not isinstance(raw_argv, list) or not raw_argv:
        raise UserConfigError(f"provider `{name}` custom client requires non-empty list `argv`")
    validated: list[str] = []
    uses_out_file = False
    for idx, item in enumerate(raw_argv):
        if not isinstance(item, str) or not item or "\x00" in item:
            raise UserConfigError(f"provider `{name}` `argv[{idx}]` must be a non-empty string without NUL bytes")
        if idx == 0:
            if not item.strip():
                raise UserConfigError(f"provider `{name}` `argv[0]` executable must not be blank")
            if "{" in item or "}" in item:
                raise UserConfigError(f"provider `{name}` `argv[0]` executable must not contain placeholders")
        else:
            for match in _PLACEHOLDER_RE.finditer(item):
                key = match.group(1)
                if key not in _ALLOWED_PLACEHOLDERS:
                    raise UserConfigError(
                        f"provider `{name}` `argv[{idx}]` unknown placeholder `{{{key}}}` "
                        "(allowed: {model}, {pack_dir}, {out_file})"
                    )
                if key == "out_file":
                    uses_out_file = True
            stripped = _PLACEHOLDER_RE.sub("", item)
            if "{" in stripped or "}" in stripped:
                raise UserConfigError(f"provider `{name}` `argv[{idx}]` contains unmatched brace")
        validated.append(item)
    return tuple(validated), uses_out_file


def _clear_config_value(value: str, where: str, allowlist: frozenset[str]) -> None:
    try:
        clear(value.encode("utf-8"), where, allowlist=allowlist)
    except SecretRefusal as exc:
        raise UserConfigError(
            f"providers.toml contains a secret (use env var names, not literal keys): {exc}"
        ) from exc


def _validate_env_names(name: str, raw: Any, key: str) -> tuple[str, ...]:
    if not isinstance(raw, list):
        raise UserConfigError(f"provider `{name}` invalid `{key}` list")
    for var in raw:
        if not isinstance(var, str) or not _ENV_NAME_RE.fullmatch(var):
            raise UserConfigError(f"provider `{name}` invalid `{key}` variable name")
        upper = var.upper()
        if (
            upper in _RESERVED_ENV or "PROXY" in upper
            or upper.startswith(_RESERVED_ENV_PREFIXES)
            or (key == "env_pass" and upper.endswith(_ROUTE_SUFFIXES))
            or (key == "require_env" and _SECRET_ENV_NAME.search(upper))
        ):
            raise UserConfigError(f"provider `{name}` forbids `{var}` in `{key}`")
    if len(set(raw)) != len(raw):
        raise UserConfigError(f"provider `{name}` duplicate variable in `{key}`")
    return tuple(raw)


def _parse_provider_entry(name: str, raw: Any, *, allowlist: frozenset[str] = frozenset()) -> ProviderSpec:
    if not _PROVIDER_NAME_RE.match(name):
        raise UserConfigError(f"invalid provider name `{name}` (must match [a-z0-9-]{{1,32}})")
    if not isinstance(raw, dict):
        raise UserConfigError(f"provider `{name}` must be a TOML table")
    kind, model = raw.get("kind"), raw.get("model")
    if kind not in ("cli", "openai-compat"):
        raise UserConfigError(f"provider `{name}` invalid kind `{kind!r}`")
    if (
        not isinstance(model, str)
        or not model
        or model.startswith("-")
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in model)
    ):
        raise UserConfigError(
            f"provider `{name}` requires non-empty string `model` without leading `-`, whitespace, or control characters"
        )
    _clear_config_value(model, f"providers.toml:{name}.model", allowlist)

    if kind == "cli":
        client = raw.get("client")
        if client not in _CLI_CLIENTS:
            raise UserConfigError(
                f"provider `{name}` invalid client `{client!r}` (expected 'claude', 'codex', 'gemini', or 'custom')"
            )
        allowed_keys = _CUSTOM_CLI_KEYS if client == "custom" else _CLI_KEYS
        if unknown := (set(raw) - allowed_keys):
            raise UserConfigError(f"provider `{name}` unknown keys: {', '.join(sorted(unknown))}")
        env_pass = _validate_env_names(name, raw.get("env_pass", []), "env_pass")
        require_env = _validate_env_names(name, raw.get("require_env", []), "require_env")
        if set(env_pass).intersection(require_env):
            raise UserConfigError(f"provider `{name}` has overlapping `env_pass` and `require_env`")
        argv_tuple, uses_out_file = _validate_custom_argv(name, raw.get("argv")) if client == "custom" else ((), False)
        for idx, item in enumerate(argv_tuple):
            _clear_config_value(item, f"providers.toml:{name}.argv[{idx}]", allowlist)
        return ProviderSpec(
            name, "cli", model, client=client, env_pass=env_pass, require_env=require_env,
            isolation="client" if client == "claude" else "none",
            argv=argv_tuple, uses_out_file=uses_out_file,
        )

    if unknown := (set(raw) - _HTTP_KEYS):
        raise UserConfigError(f"provider `{name}` unknown keys: {', '.join(sorted(unknown))}")
    base_url, api_key_env, allow_loopback = raw.get("base_url"), raw.get("api_key_env"), raw.get("allow_http_loopback", False)
    if not isinstance(allow_loopback, bool):
        raise UserConfigError(f"provider `{name}` `allow_http_loopback` must be boolean")
    if (
        not isinstance(api_key_env, str) or not _ENV_NAME_RE.fullmatch(api_key_env)
        or api_key_env == "CLAUDECODE" or api_key_env.startswith("PYTHON")
    ):
        raise UserConfigError(f"provider `{name}` requires valid env var name `api_key_env`")
    if not isinstance(base_url, str):
        raise UserConfigError(f"provider `{name}` requires string `base_url`")
    _clear_config_value(base_url, f"providers.toml:{name}.base_url", allowlist)
    try:
        ep = validate_endpoint_url(base_url, allow_http_loopback=allow_loopback)
    except ValueError as exc:
        raise UserConfigError(f"provider `{name}` invalid base_url: {exc}") from exc
    ca_file = raw.get("ca_file")
    if ca_file is not None and (
        not isinstance(ca_file, str) or "\x00" in ca_file or not Path(ca_file).is_absolute() or ep.scheme != "https"
    ):
        raise UserConfigError(f"provider `{name}` requires an absolute `ca_file` path and HTTPS")
    return ProviderSpec(
        name, "openai-compat", model, base_url=base_url, api_key_env=api_key_env,
        allow_http_loopback=allow_loopback, origin=ep.origin, isolation="api",
        ca_file=Path(ca_file) if ca_file is not None else None,
    )


def load_providers_config(path: Path | None = None, *, allowlist: frozenset[str] = frozenset()) -> dict[str, ProviderSpec]:
    """Loads `~/.config/goodfence/providers.toml` (schema=2) via fd-checked private I/O and `secrets.clear()`."""
    target = path if path is not None else (user_config_dir() / "providers.toml")
    raw = read_private_user_file(target, required=True)
    assert raw is not None
    try:
        cleared = clear(raw, "providers.toml", allowlist=allowlist)
    except SecretRefusal as exc:
        raise UserConfigError(f"providers.toml contains a secret (use env var names, not literal keys): {exc}") from exc
    try:
        doc = tomllib.loads(cleared.data.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise UserConfigError(f"invalid TOML in `{target}`: {exc}") from exc
    if not isinstance(doc, dict):
        raise UserConfigError(f"`{target}` root must be a TOML table")
    if unknown_top := (set(doc) - {"schema", "providers"}):
        raise UserConfigError(f"`{target}` unknown top-level keys: {', '.join(sorted(unknown_top))}")
    schema = doc.get("schema")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != PROVIDERS_SCHEMA:
        raise UserConfigError(f"`{target}` requires `schema = {PROVIDERS_SCHEMA}`")
    provs = doc.get("providers")
    if not isinstance(provs, dict) or not provs:
        raise UserConfigError(f"`{target}` requires non-empty `[providers.<name>]` table")
    return {name: _parse_provider_entry(name, tbl, allowlist=allowlist) for name, tbl in sorted(provs.items())}


def build_cli_argv(
    spec: ProviderSpec,
    *,
    pack_dir: Path,
    out_path: Path | None = None,
    codex_base_url: str | None = None,
) -> list[str]:
    """Returns locked CLI argv for `claude`, `codex`, `gemini`, or validated `custom`."""
    if spec.client == "claude":
        return [
            "claude", "-p", "--model", spec.model, "--restricted", "--tools", "Read,Grep,Glob",
            "--strict-mcp-config", "--permission-prompts", "none", "--no-session-persistence",
        ]
    if spec.client == "codex":
        if out_path is None:
            raise ValueError("codex requires out_path")
        # Codex can ignore OPENAI_BASE_URL when user configuration is disabled.
        gateway = ["-c", f"openai_base_url={json.dumps(codex_base_url)}"] if codex_base_url else []
        return [
            "codex", "exec", *gateway, "-m", spec.model, "-s", "read-only", "-C", str(pack_dir),
            "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules",
            "--ephemeral", "--color", "never", "-o", str(out_path), "-",
        ]
    if spec.client == "gemini":
        return ["gemini", "-m", spec.model, "--approval-mode=plan", "--output-format", "text", "-p", ""]
    if spec.client == "custom":
        if not spec.argv:
            raise ValueError("custom client requires non-empty argv")
        if "{" in spec.argv[0] or "}" in spec.argv[0]:
            raise ValueError("custom argv[0] must not contain placeholders")
        replacements: dict[str, str] = {"model": spec.model, "pack_dir": str(pack_dir)}
        if out_path is not None:
            replacements["out_file"] = str(out_path)

        def _replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key == "out_file" and "out_file" not in replacements:
                raise ValueError("custom client with {out_file} requires out_path")
            if key not in replacements:
                raise ValueError(f"unsupported custom placeholder: {{{key}}}")
            return replacements[key]

        return [spec.argv[0], *(_PLACEHOLDER_RE.sub(_replace, arg) for arg in spec.argv[1:])]
    raise ValueError(f"unsupported CLI client: {spec.client!r}")


def build_cli_env(spec: ProviderSpec, base_env: Mapping[str, str] | None = None) -> tuple[dict[str, str], tuple[bytes, ...]]:
    """Build a minimal CLI environment and track the explicitly passed secrets."""
    src = os.environ if base_env is None else base_env
    env = {key: src[key] for key in (*_CLI_BASE_ENV_KEYS, *spec.require_env, *spec.env_pass) if key in src}
    env.pop("CLAUDECODE", None)
    if spec.client == "gemini":
        env["GEMINI_CLI_TRUST_WORKSPACE"] = "true"
        if "GEMINI_API_BASE" in env:
            env.setdefault("GOOGLE_GEMINI_BASE_URL", env["GEMINI_API_BASE"])
    return env, tuple(os.fsencode(src[key]) for key in spec.env_pass if key in env)


def build_http_child_env(
    spec: ProviderSpec, base_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], tuple[bytes, ...]] | None:
    """Copy the credential into a fixed slot without forwarding its source name."""
    src = os.environ if base_env is None else base_env
    key_val = src.get(spec.api_key_env, "") if spec.api_key_env else ""
    if not key_val or spec.api_key_env == "CLAUDECODE" or spec.api_key_env.startswith("PYTHON"):
        return None
    env = {key: src[key] for key in _HTTP_BASE_ENV_KEYS if key in src and key != spec.api_key_env}
    env[HTTP_API_KEY_ENV] = key_val
    return env, (os.fsencode(key_val),)


def prepare_provider(
    spec: ProviderSpec, base_env: Mapping[str, str], allowlist: frozenset[str],
    *, policy: ReviewEgressPolicy | None = None, forbidden_roots: Sequence[Path] = (),
) -> ProviderSettings:
    """Validate selected routes and snapshot any additional TLS trust."""
    if policy is not None:
        policy.authorize(spec.name, spec.kind, spec.client, spec.origin, loopback_opt_in=spec.allow_http_loopback)
    if spec.kind == "openai-compat":
        if spec.ca_file is None:
            return ProviderSettings()
        if spec.origin is None or not spec.origin.startswith("https://"):
            raise UserConfigError(f"provider `{spec.name}` requires HTTPS for ca_file")
        ca = read_ca_file(spec.ca_file, forbidden_roots, managed=policy is not None)
        try:
            ca_pem = clear(ca, f"ca_file:{spec.name}").data.decode("latin1")
            _build_tls_context(ca_pem)
        except (SecretRefusal, OSError, TypeError, ValueError) as exc:
            raise UserConfigError(f"provider `{spec.name}` invalid or unsafe ca_file") from exc
        return ProviderSettings(ca_pem_latin1=ca_pem)

    routes = {key for key in spec.require_env if key.upper().endswith(_ROUTE_SUFFIXES)}
    if policy is not None:
        accepted = _REQUIRED_ROUTE.get(spec.client)
        if accepted is not None and (unexpected := set(spec.require_env) - accepted):
            variables = ", ".join(sorted(unexpected))
            raise UserConfigError(f"review policy forbids require_env variables for provider `{spec.name}`: {variables}")
        if not routes:
            raise UserConfigError(f"provider `{spec.name}` requires a gateway variable in require_env")
    origins: set[str] = set()
    missing = False
    missing_route = False
    for key in spec.require_env:
        value = base_env.get(key, "")
        if not value.strip():
            missing = True
            missing_route |= key in routes
            continue
        try:
            clear(os.fsencode(value), f"require_env:{key}", allowlist=allowlist)
            if key in routes:
                endpoint = validate_endpoint_url(value, allow_http_loopback=bool(policy and policy.allow_http_loopback))
                origins.add(endpoint.origin)
                if policy is not None:
                    policy.authorize(spec.name, spec.kind, spec.client, endpoint.origin)
        except (SecretRefusal, ValueError) as exc:
            raise UserConfigError(f"provider `{spec.name}` invalid or unsafe require_env variable `{key}`") from exc
    if len(origins) > 1:
        raise UserConfigError(f"provider `{spec.name}` declares conflicting gateway origins")
    origin = None if missing_route else next(iter(origins), None)
    return ProviderSettings(declared_origin=origin, gateway_missing=missing)


def frame_nonce_for_pack(pack_digest: str) -> str:
    """Derives the deterministic 32-hex framing nonce `sha256(pack_digest + 'frame')[:32]`."""
    return hashlib.sha256((pack_digest + "frame").encode("utf-8")).hexdigest()[:32]


def render_pack_blocks(pack: EvidencePack, nonce: str) -> list[str]:
    """Frames every pack blob under `nonce`; refuses if any blob contains it."""
    nonce_b = nonce.encode("ascii")
    blocks = []
    for rel in sorted(pack.files):
        cleared = pack.files[rel]
        if not isinstance(cleared, Cleared):
            raise TypeError(f"pack file `{rel}` must be Cleared")
        if nonce_b in cleared.data:
            raise FrameNonceCollisionError(f"pack file `{rel}` contains framing nonce")
        if rel == "MANIFEST.json":
            fid, side = "MANIFEST", "manifest"
        elif rel == "patch":
            fid, side = "PATCH", "patch"
        else:
            stem, side = rel.removeprefix("b/").split(".", 1)
            fid = f"E{stem}"
        body = cleared.data.decode("utf-8", errors="strict")
        if body and not body.endswith("\n"):
            body += "\n"
        blocks.append(f"<<<DATA {fid} {side} {cleared.sha256} {nonce}\n{body}>>>END {nonce}\n")
    return blocks


def render_http_user_message(pack: EvidencePack) -> str:
    """Renders nonce-framed pack blobs for `openai-compat` user message; refuses if any blob contains nonce."""
    intro = f"Review sealed pack {pack.digest}. Respond strictly with `REVIEW goodfence-review/1 pack={pack.digest}`.\n"
    return "\n".join([intro, *render_pack_blocks(pack, frame_nonce_for_pack(pack.digest))])


def _kill_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run_bounded_subprocess(
    cmd: list[str], *, cwd: Path, env: dict[str, str], stdin_bytes: bytes,
    deadline: float, max_stdout_bytes: int, capture_stdout: bool = True,
    cancelled: Callable[[], bool],
) -> tuple[str, bytes, int]:
    """Feed stdin and cap stdout, polling for cancellation through child exit."""
    if cancelled():
        return "cancelled", b"", -1
    if time.monotonic() >= deadline:
        return "timeout", b"", -9
    group_signalled = False
    try:
        proc = subprocess.Popen(
            cmd, cwd=str(cwd), env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, shell=False,
        )
    except FileNotFoundError:
        return "client-not-found", b"", -1
    except OSError:
        return "error", b"", -1

    try:
        if cancelled():
            return "cancelled", b"", -1
        out = bytearray()
        view, written = memoryview(stdin_bytes), 0

        def _read_output(fd: int) -> bool:
            chunk = os.read(fd, min(16384, max_stdout_bytes - len(out)))
            out.extend(chunk)
            return not chunk or len(out) >= max_stdout_bytes

        with selectors.DefaultSelector() as selector:
            assert proc.stdin is not None
            if stdin_bytes:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
            if proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                selector.register(proc.stdout, selectors.EVENT_READ)

            while not cancelled():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "timeout", b"", -9
                if hasattr(os, "waitid"):
                    if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                        # The unreaped leader still pins the process group ID.
                        _kill_group(proc.pid)
                        group_signalled = True
                        if proc.stdout is not None and not proc.stdout.closed:
                            try:
                                while not _read_output(proc.stdout.fileno()):
                                    pass
                            except BlockingIOError:
                                pass
                        return "ok", bytes(out), proc.wait()
                elif not selector.get_map():
                    try:
                        return "ok", bytes(out), proc.wait(timeout=min(remaining, 0.05))
                    except subprocess.TimeoutExpired:
                        continue
                for key, event in selector.select(timeout=min(remaining, 0.05)):
                    pipe = key.fileobj
                    try:
                        if event == selectors.EVENT_WRITE:
                            written += os.write(pipe.fileno(), view[written : written + 16384])
                            done = written == len(view)
                        else:
                            done = _read_output(pipe.fileno())
                    except (BlockingIOError, InterruptedError):
                        continue
                    except BrokenPipeError:
                        done = True
                    if done:
                        selector.unregister(pipe)
                        pipe.close()

        return "cancelled", b"", -1
    finally:
        try:
            try:
                if not group_signalled:
                    _kill_group(proc.pid)
            finally:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired as exc:
                    raise OSError("could not reap provider process") from exc
        finally:
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    pipe.close()


def _read_regular_capped(path: Path, max_bytes: int) -> bytes | None:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        os.set_blocking(fd, True)
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            chunk = os.read(fd, min(16384, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


_SCRATCH_PREFIXES = ("goodfence-prov-", "goodfence-http-")
_SCRATCH_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextmanager
def _scratch_root(path: Path, roots: Sequence[Path] = ()):
    with open_storage_dir(path, roots, create=True) as (fd, real):
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise UserConfigError(f"review scratch directory `{path}` requires caller ownership and mode 0700")
        yield fd, real


def _lock_ex(fd: int, deadline: float, cancelled: Callable[[], bool]) -> str | None:
    while not cancelled():
        if time.monotonic() >= deadline:
            return "timeout"
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return None
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(remaining, random.uniform(0.002, 0.010)))
    return "cancelled"


def _remove_scratch(parent: int, name: str, worker_fd: int) -> None:
    os.fchmod(worker_fd, 0o700)
    pending = deque(os.listdir(worker_fd))
    serial = 0
    while pending:
        leaf = pending.popleft()
        if not stat.S_ISDIR(os.stat(leaf, dir_fd=worker_fd, follow_symlinks=False).st_mode):
            os.unlink(leaf, dir_fd=worker_fd)
            continue
        os.chmod(leaf, 0o700, dir_fd=worker_fd, follow_symlinks=False)
        child = os.open(leaf, _SCRATCH_DIR_FLAGS, dir_fd=worker_fd)
        try:
            for entry in os.listdir(child):
                if not stat.S_ISDIR(os.stat(entry, dir_fd=child, follow_symlinks=False).st_mode):
                    os.unlink(entry, dir_fd=child)
                    continue
                os.chmod(entry, 0o700, dir_fd=child, follow_symlinks=False)
                # Reserve an empty destination so rename cannot replace another entry.
                while True:
                    serial += 1
                    flat = f".gf-flat-{serial}"
                    try:
                        os.mkdir(flat, 0o700, dir_fd=worker_fd)
                        break
                    except FileExistsError:
                        continue
                os.rename(entry, flat, src_dir_fd=child, dst_dir_fd=worker_fd)
                pending.append(flat)
        finally:
            os.close(child)
        os.rmdir(leaf, dir_fd=worker_fd)
    os.rmdir(name, dir_fd=parent)


def sweep_scratch(path: Path, roots: Sequence[Path], cancelled: Callable[[], bool] = lambda: False) -> Path:
    """Remove orphaned worker directories while leaving locked workers alone."""
    with _scratch_root(path, roots) as (parent, real):
        if (status := _lock_ex(parent, time.monotonic() + 5.0, cancelled)) is not None:
            print(f"WARNING: skipped review scratch sweep ({status})", file=sys.stderr)
            return real
        for name in os.listdir(parent):
            if cancelled():
                print("WARNING: skipped remaining review scratch sweep (cancelled)", file=sys.stderr)
                break
            if not name.startswith(_SCRATCH_PREFIXES):
                continue
            try:
                fd = os.open(name, _SCRATCH_DIR_FLAGS, dir_fd=parent)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue
                    if os.fstat(fd).st_uid != os.geteuid():
                        print(f"WARNING: skipping foreign-owned review scratch entry {name!r}", file=sys.stderr)
                        continue
                    _remove_scratch(parent, name, fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                print(f"WARNING: could not sweep review scratch entry {name!r} (errno={exc.errno})", file=sys.stderr)
        return real


@contextmanager
def _provider_scratch(path: Path, prefix: str, deadline: float, cancelled: Callable[[], bool]):
    # Hold the root lock across allocation and the worker lock acquisition.
    with _scratch_root(path) as (parent, real):
        if (status := _lock_ex(parent, deadline, cancelled)) is not None:
            yield status
            return
        try:
            work = Path(tempfile.mkdtemp(prefix=prefix, dir=real))
            try:
                fd = os.open(work.name, _SCRATCH_DIR_FLAGS, dir_fd=parent)
            except OSError:
                os.rmdir(work.name, dir_fd=parent)
                raise
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                os.close(fd)
                os.rmdir(work.name, dir_fd=parent)
                raise
        finally:
            fcntl.flock(parent, fcntl.LOCK_UN)
        try:
            yield work
        finally:
            try:
                if (status := _lock_ex(parent, time.monotonic() + 2.0, lambda: False)) is None:
                    _remove_scratch(parent, work.name, fd)
                else:
                    print(f"WARNING: deferred review scratch cleanup ({status})", file=sys.stderr)
            except OSError as exc:
                print(f"WARNING: could not clean review scratch entry (errno={exc.errno})", file=sys.stderr)
            finally:
                os.close(fd)


def prepare_http_body(
    spec: ProviderSpec, pack: EvidencePack, prompt: Cleared, allowlist: frozenset[str],
) -> bytes:
    payload = json.dumps(
        {
            "model": spec.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": prompt.data.decode("utf-8")},
                {"role": "user", "content": render_http_user_message(pack)},
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    return clear(payload, f"http-body:{spec.name}", allowlist=allowlist).data


def _http_result(
    spec: ProviderSpec, stdout: bytes, env_secrets: tuple[bytes, ...],
) -> ProviderRunResult:
    try:
        doc = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        doc = None
    if not isinstance(doc, dict):
        return ProviderRunResult(spec, "bad-json", None, env_secrets)
    status = str(doc.get("status") or "error")
    if status != "ok":
        return ProviderRunResult(spec, status, None, env_secrets)
    content = doc.get("content")
    if not isinstance(content, str) or not content:
        return ProviderRunResult(spec, "bad-json", None, env_secrets)
    return ProviderRunResult(spec, "ok", content.encode("utf-8"), env_secrets)


def run_provider(
    spec: ProviderSpec, pack: EvidencePack, cleared_prompt: Cleared, *,
    settings: ProviderSettings,
    timeout_s: float = 120.0, allowlist: frozenset[str] = frozenset(),
    base_env: Mapping[str, str] | None = None, python_exe: str | None = None,
    scratch_root: Path | None = None, cancelled: Callable[[], bool] = lambda: False,
    http_body: bytes | None = None, max_report_bytes: int = MAX_REPORT_BYTES,
) -> ProviderRunResult:
    """Execute one provider against a verified sealed pack and cleared prompt; reports stop at `max_report_bytes + 1`."""
    if not isinstance(cleared_prompt, Cleared) or not all(isinstance(v, Cleared) for v in pack.files.values()):
        raise TypeError("providers require a Cleared prompt and pack files")
    if compute_pack_digest(pack.files) != pack.digest:
        raise SecretRefusal("pack digest changed before dispatch")
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a finite number > 0")
    if cancelled():
        return ProviderRunResult(spec, "cancelled", None, ())

    src = dict(os.environ) if base_env is None else base_env
    if settings.gateway_missing:
        return ProviderRunResult(spec, "gateway-env-missing", None, ())
    is_cli = spec.kind == "cli"
    env_pair = build_cli_env(spec, src) if is_cli else build_http_child_env(spec, src)
    if env_pair is None:
        return ProviderRunResult(spec, "error", None, ())
    env, env_secrets = env_pair
    deadline = time.monotonic() + timeout_s
    path = scratch_root if scratch_root is not None else state_dir_path("review-scratch")
    prefix = _SCRATCH_PREFIXES[0] if is_cli else _SCRATCH_PREFIXES[1]
    with _provider_scratch(path, f"{prefix}{spec.name}-", deadline, cancelled) as work:
        if isinstance(work, str):
            return ProviderRunResult(spec, work, None, env_secrets)
        env.update({"TMPDIR": str(work), "TEMP": str(work), "TMP": str(work)})
        out_file = None
        if is_cli:
            cwd = work / "pack"
            materialize_pack(pack, cwd)
            if spec.client == "codex" or spec.uses_out_file:
                out_file = work / f"{spec.client}_report.md"
            cmd = build_cli_argv(spec, pack_dir=cwd, out_path=out_file, codex_base_url=env.get("OPENAI_BASE_URL"))
            stdin = cleared_prompt.data
            cap = max_report_bytes + 1
        else:
            cwd = work
            cmd = build_safe_cmd((), python_exe=python_exe, module="goodfence.review.http_child")
            if http_body is None:
                http_body = prepare_http_body(spec, pack, cleared_prompt, allowlist)
            stdin = json.dumps(
                {
                    "base_url": spec.base_url,
                    "allow_http_loopback": spec.allow_http_loopback,
                    "ca_pem_latin1": settings.ca_pem_latin1,
                    "body_b64": base64.b64encode(http_body).decode("ascii"),
                },
            ).encode("utf-8")
            cap = _HTTP_CHILD_STDOUT_CAP

        status, stdout, rc = _run_bounded_subprocess(
            cmd, cwd=cwd, env=env, stdin_bytes=stdin, deadline=deadline,
            max_stdout_bytes=cap, capture_stdout=out_file is None, cancelled=cancelled,
        )
        if status != "ok" or rc != 0:
            return ProviderRunResult(spec, status if status != "ok" else "error", None, env_secrets)
        if not is_cli:
            return _http_result(spec, stdout, env_secrets)
        report = stdout if out_file is None else _read_regular_capped(out_file, max_report_bytes + 1)
        return ProviderRunResult(spec, "ok" if report is not None else "error", report, env_secrets)
