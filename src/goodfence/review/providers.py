"""Provider config loader (`providers.toml` schema=2) and bounded CLI/HTTP execution."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import tomllib
from typing import Any

from goodfence.agent.launch import build_safe_cmd, build_safe_python_env
from goodfence.review.contract import MAX_REPORT_BYTES
from goodfence.review.http_child import MAX_HTTP_RESPONSE_BYTES, validate_endpoint_url
from goodfence.review.pack import EvidencePack, materialize_pack
from goodfence.review.secrets import (
    Cleared, SecretRefusal, UserConfigError, clear, read_private_user_file, user_config_dir,
)

PROVIDERS_SCHEMA = 2
_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_CLI_BASE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR")
_HTTP_BASE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "PYTHONDONTWRITEBYTECODE")
_CLI_CLIENTS = ("claude", "codex", "gemini", "custom")
_CLI_KEYS = frozenset({"kind", "model", "client", "env_pass"})
_CUSTOM_CLI_KEYS = frozenset({"kind", "model", "client", "argv", "env_pass"})
_HTTP_KEYS = frozenset({"kind", "model", "base_url", "api_key_env", "allow_http_loopback"})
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


@dataclass(frozen=True)
class ProviderRunResult:
    """Raw provider run outcome before final secret/env-leak clearing and contract validation."""

    spec: ProviderSpec
    status: str
    raw_report: bytes | None
    secret_env_values: tuple[bytes, ...]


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
        env_pass = raw.get("env_pass", [])
        if not isinstance(env_pass, list) or not all(isinstance(v, str) and _ENV_NAME_RE.match(v) and v != "CLAUDECODE" for v in env_pass):
            raise UserConfigError(f"provider `{name}` invalid `env_pass` list")
        argv_tuple, uses_out_file = _validate_custom_argv(name, raw.get("argv")) if client == "custom" else ((), False)
        for idx, item in enumerate(argv_tuple):
            _clear_config_value(item, f"providers.toml:{name}.argv[{idx}]", allowlist)
        return ProviderSpec(
            name, "cli", model, client=client, env_pass=tuple(env_pass),
            isolation="client" if client == "claude" else "none",
            argv=argv_tuple, uses_out_file=uses_out_file,
        )

    if unknown := (set(raw) - _HTTP_KEYS):
        raise UserConfigError(f"provider `{name}` unknown keys: {', '.join(sorted(unknown))}")
    base_url, api_key_env, allow_loopback = raw.get("base_url"), raw.get("api_key_env"), raw.get("allow_http_loopback", False)
    if not isinstance(allow_loopback, bool):
        raise UserConfigError(f"provider `{name}` `allow_http_loopback` must be boolean")
    if (
        not isinstance(api_key_env, str)
        or not _ENV_NAME_RE.match(api_key_env)
        or api_key_env == "CLAUDECODE"
        or api_key_env.startswith("PYTHON")
    ):
        raise UserConfigError(f"provider `{name}` requires valid env var name `api_key_env`")
    if not isinstance(base_url, str):
        raise UserConfigError(f"provider `{name}` requires string `base_url`")
    _clear_config_value(base_url, f"providers.toml:{name}.base_url", allowlist)
    try:
        ep = validate_endpoint_url(base_url, allow_http_loopback=allow_loopback)
    except ValueError as exc:
        raise UserConfigError(f"provider `{name}` invalid base_url: {exc}") from exc
    return ProviderSpec(
        name, "openai-compat", model, base_url=base_url, api_key_env=api_key_env,
        allow_http_loopback=allow_loopback, origin=ep.origin, isolation="api",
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
        return [
            "codex", "exec", "-m", spec.model, "-s", "read-only", "-C", str(pack_dir),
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
    """Builds minimal CLI env (`PATH HOME LANG LC_ALL TERM TMPDIR` + `env_pass`, never `CLAUDECODE`; trusts temp pack dir for `gemini`)."""
    src = os.environ if base_env is None else base_env
    env = {k: src[k] for k in _CLI_BASE_ENV_KEYS if k in src}
    secrets_seen: list[bytes] = []
    for k in spec.env_pass:
        if k != "CLAUDECODE" and k in src:
            env[k] = src[k]
            secrets_seen.append(src[k].encode("utf-8", errors="ignore"))
    if spec.client == "gemini":
        env["GEMINI_CLI_TRUST_WORKSPACE"] = "true"
    env.pop("CLAUDECODE", None)
    return env, tuple(secrets_seen)


def build_http_child_env(
    spec: ProviderSpec, base_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], tuple[bytes, ...]] | None:
    """Builds safe `python -P -m` env for `http_child` adding ONLY `spec.api_key_env`."""
    src = os.environ if base_env is None else base_env
    key_val = src.get(spec.api_key_env, "") if spec.api_key_env else ""
    if (
        not spec.api_key_env
        or spec.api_key_env == "CLAUDECODE"
        or spec.api_key_env.startswith("PYTHON")
        or not key_val
    ):
        return None
    env = build_safe_python_env({k: src[k] for k in _HTTP_BASE_ENV_KEYS if k in src})
    env[spec.api_key_env] = key_val
    return env, (key_val.encode("utf-8", errors="ignore"),)


def frame_nonce_for_pack(pack_digest: str) -> str:
    """Derives the deterministic 32-hex framing nonce `sha256(pack_digest + 'frame')[:32]`."""
    return hashlib.sha256((pack_digest + "frame").encode("utf-8")).hexdigest()[:32]


def render_http_user_message(pack: EvidencePack) -> str:
    """Renders nonce-framed pack blobs for `openai-compat` user message; refuses if any blob contains nonce."""
    nonce = frame_nonce_for_pack(pack.digest)
    nonce_b = nonce.encode("ascii")
    blocks = [f"Review sealed pack {pack.digest}. Respond strictly with `REVIEW goodfence-review/1 pack={pack.digest}`.\n"]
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
    return "\n".join(blocks)


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def _run_bounded_subprocess(
    cmd: list[str], *, cwd: Path, env: dict[str, str], stdin_bytes: bytes,
    deadline: float, max_stdout_bytes: int, capture_stdout: bool = True,
) -> tuple[str, bytes, int]:
    """Spawns child in its own session, feeds stdin, caps stdout, and kills process group at `deadline`."""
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

    sel = selectors.DefaultSelector()
    out_buf = bytearray()
    view, written, timed_out = memoryview(stdin_bytes), 0, False

    try:
        if proc.stdin is not None:
            if not stdin_bytes:
                proc.stdin.close()
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        if capture_stdout and proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")

        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            for key, _mask in sel.select(timeout=min(rem, 0.05)):
                fobj = key.fileobj
                if key.data == "stdin":
                    try:
                        written += os.write(fobj.fileno(), view[written : written + 16384])
                        if written >= len(stdin_bytes):
                            sel.unregister(fobj)
                            fobj.close()
                    except (BlockingIOError, InterruptedError):
                        pass
                    except OSError:
                        sel.unregister(fobj)
                        fobj.close()
                else:
                    room = max_stdout_bytes - len(out_buf)
                    try:
                        chunk = os.read(fobj.fileno(), min(16384, max(room, 1)))
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(fobj)
                        fobj.close()
                    else:
                        out_buf.extend(chunk[:room])
                        if len(out_buf) >= max_stdout_bytes:
                            sel.unregister(fobj)
                            fobj.close()

        rem = deadline - time.monotonic()
        if timed_out or rem <= 0:
            _kill_and_reap(proc)
            return "timeout", b"", -9
        try:
            rc = proc.wait(timeout=rem)
        except subprocess.TimeoutExpired:
            _kill_and_reap(proc)
            return "timeout", b"", -9
        return "ok", bytes(out_buf), rc
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except Exception:
                pass
            close_fn = getattr(key.fileobj, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
        sel.close()
        _kill_and_reap(proc)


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


def _force_rmtree(root: Path) -> None:
    """Recursively restores owner write bits on non-symlink entries before removing a temp tree."""
    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            st = os.lstat(cur)
        except OSError:
            continue
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            continue
        if stat.S_ISDIR(mode):
            try:
                os.chmod(cur, 0o700)
            except OSError:
                pass
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISLNK(est.st_mode):
                            continue
                        if stat.S_ISDIR(est.st_mode):
                            stack.append(Path(entry.path))
                        elif stat.S_ISREG(est.st_mode):
                            try:
                                os.chmod(entry.path, 0o600)
                            except OSError:
                                pass
            except OSError:
                pass
        elif stat.S_ISREG(mode):
            try:
                os.chmod(cur, 0o600)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


def run_provider(
    spec: ProviderSpec, pack: EvidencePack, cleared_prompt: Cleared, *,
    timeout_s: float = 120.0, allowlist: frozenset[str] = frozenset(),
    base_env: Mapping[str, str] | None = None, python_exe: str | None = None,
) -> ProviderRunResult:
    """Executes one provider (CLI or HTTP child) against a sealed `EvidencePack` and `Cleared` prompt."""
    if not isinstance(cleared_prompt, Cleared):
        raise TypeError("providers require a Cleared prompt")
    if not all(isinstance(v, Cleared) for v in pack.files.values()):
        raise TypeError("providers require all pack files to be Cleared")
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a finite number > 0")

    deadline = time.monotonic() + timeout_s

    if spec.kind == "cli":
        env, env_secrets = build_cli_env(spec, base_env=base_env)
        work_root = Path(tempfile.mkdtemp(prefix=f"goodfence-prov-{spec.name}-")).resolve()
        os.chmod(work_root, 0o700)
        try:
            pack_dir = work_root / "pack"
            materialize_pack(pack, pack_dir)
            out_file: Path | None = None
            if spec.client == "codex":
                out_file = work_root / "codex_report.md"
            elif spec.client == "custom" and spec.uses_out_file:
                out_file = work_root / "custom_report.md"
            capture_stdout = out_file is None
            argv = build_cli_argv(spec, pack_dir=pack_dir, out_path=out_file)
            status, stdout_b, rc = _run_bounded_subprocess(
                argv, cwd=pack_dir, env=env, stdin_bytes=cleared_prompt.data,
                deadline=deadline, max_stdout_bytes=MAX_REPORT_BYTES + 1,
                capture_stdout=capture_stdout,
            )
            if status != "ok":
                return ProviderRunResult(spec, status, None, env_secrets)
            if rc != 0:
                return ProviderRunResult(spec, "error", None, env_secrets)
            if out_file is not None:
                report_b = _read_regular_capped(out_file, MAX_REPORT_BYTES + 1)
                return ProviderRunResult(spec, "ok" if report_b is not None else "error", report_b, env_secrets)
            return ProviderRunResult(spec, "ok", stdout_b, env_secrets)
        finally:
            _force_rmtree(work_root)

    env_pair = build_http_child_env(spec, base_env=base_env)
    if env_pair is None:
        return ProviderRunResult(spec, "error", None, ())
    child_env, env_secrets = env_pair

    payload_bytes = json.dumps(
        {
            "model": spec.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": cleared_prompt.data.decode("utf-8", errors="strict")},
                {"role": "user", "content": render_http_user_message(pack)},
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    cleared_body = clear(payload_bytes, f"http-body:{spec.name}", allowlist=allowlist)
    child_req = json.dumps(
        {
            "base_url": spec.base_url,
            "allow_http_loopback": spec.allow_http_loopback,
            "api_key_env": spec.api_key_env,
            "body_b64": base64.b64encode(cleared_body.data).decode("ascii"),
        },
        ensure_ascii=True,
    ).encode("utf-8")

    neutral_dir = Path(tempfile.mkdtemp(prefix=f"goodfence-http-{spec.name}-"))
    os.chmod(neutral_dir, 0o700)
    try:
        cmd = build_safe_cmd((), python_exe=python_exe, module="goodfence.review.http_child")
        status, stdout_b, rc = _run_bounded_subprocess(
            cmd, cwd=neutral_dir, env=child_env, stdin_bytes=child_req,
            deadline=deadline, max_stdout_bytes=_HTTP_CHILD_STDOUT_CAP, capture_stdout=True,
        )
        if status != "ok":
            return ProviderRunResult(spec, status, None, env_secrets)
        if rc != 0:
            return ProviderRunResult(spec, "error", None, env_secrets)
        try:
            resp_doc = json.loads(stdout_b.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ProviderRunResult(spec, "bad-json", None, env_secrets)
        if not isinstance(resp_doc, dict):
            return ProviderRunResult(spec, "bad-json", None, env_secrets)
        child_status = str(resp_doc.get("status") or "error")
        if child_status != "ok":
            return ProviderRunResult(spec, child_status, None, env_secrets)
        content = resp_doc.get("content")
        if not isinstance(content, str) or not content:
            return ProviderRunResult(spec, "bad-json", None, env_secrets)
        return ProviderRunResult(spec, "ok", content.encode("utf-8"), env_secrets)
    finally:
        _force_rmtree(neutral_dir)
