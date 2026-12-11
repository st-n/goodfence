"""Regression controls for review egress and subprocess isolation."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import replace
import errno
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import MappingProxyType, SimpleNamespace

import pytest

from goodfence import git_io
from goodfence.agent.safeio import state_dir_path
from goodfence.review import egress_policy, http_child, providers, runner
from goodfence.review.contract import CONTRACT_VERSION, build_review_prompt
from goodfence.review.http_child import ValidatedEndpoint, validate_endpoint_url
from goodfence.review.pack import EvidencePack, PackScopeRefusal, compute_pack_digest
from goodfence.review.providers import (
    FrameNonceCollisionError, ProviderRunResult, ProviderSettings, ProviderSpec,
    build_cli_argv, build_cli_env, build_http_child_env, frame_nonce_for_pack,
    render_http_user_message, run_provider,
)
from goodfence.review.secrets import SecretRefusal, clear
from tests.test_review_providers import _dummy_pack, _assert_pid_reaped, _start_test_server


def test_cli_argv_env_allowlist_missing_binary_and_nonce_collision(tmp_path: Path) -> None:
    """Exact CLI argv, env allowlist (`CLAUDECODE`/`PYTHONPATH` stripped), `client-not-found`, and nonce collision."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")

    c_spec = ProviderSpec("cl", "cli", "claude-sonnet-4-6", client="claude", env_pass=("MY_KEY",), isolation="client")
    with pytest.raises(TypeError, match="settings"):
        run_provider(c_spec, pack, prompt)
    x_spec = ProviderSpec("cx", "cli", "gpt-5", client="codex", env_pass=("MY_KEY",), isolation="none")
    h_spec = ProviderSpec("hp", "openai-compat", "m", base_url="https://api.example.com/v1", api_key_env="API_KEY", origin="https://api.example.com", isolation="api")
    c_argv = build_cli_argv(c_spec, pack_dir=tmp_path / "p")
    assert c_argv == [
        "claude", "-p", "--model", "claude-sonnet-4-6",
        "--restricted", "--tools", "Read,Grep,Glob",
        "--strict-mcp-config", "--permission-prompts", "none", "--no-session-persistence",
    ]
    x_argv = build_cli_argv(x_spec, pack_dir=tmp_path / "p", out_path=tmp_path / "out.md")
    assert x_argv == [
        "codex", "exec", "-m", "gpt-5", "-s", "read-only", "-C", str(tmp_path / "p"),
        "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules",
        "--ephemeral", "--color", "never", "-o", str(tmp_path / "out.md"), "-",
    ]
    dirty_env = {
        "PATH": "/usr/bin",
        "HOME": str(tmp_path),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "CLAUDECODE": "1",
        "PYTHONPATH": "/tmp/evil",
        "MY_KEY": "my-secret-value-1234",
        "API_KEY": "api-secret-value-5678",
        "UNRELATED_SECRET": "do-not-leak",
    }
    cli_env, cli_secs = build_cli_env(c_spec, dirty_env)
    assert "CLAUDECODE" not in cli_env
    assert "PYTHONPATH" not in cli_env
    assert "UNRELATED_SECRET" not in cli_env
    assert cli_env["MY_KEY"] == "my-secret-value-1234"
    assert cli_secs == (b"my-secret-value-1234",)
    http_pair = build_http_child_env(h_spec, dirty_env)
    assert http_pair is not None
    http_env, http_secs = http_pair
    assert "CLAUDECODE" not in http_env
    assert "PYTHONPATH" not in http_env
    assert "MY_KEY" not in http_env
    assert "UNRELATED_SECRET" not in http_env
    assert http_env["GOODFENCE_HTTP_API_KEY"] == "api-secret-value-5678"
    assert http_secs == (b"api-secret-value-5678",)
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    res_nf = run_provider(c_spec, pack, prompt, settings=ProviderSettings(), timeout_s=5.0,
                          base_env={"PATH": str(empty_bin), "HOME": str(tmp_path)})
    assert res_nf.status == "client-not-found"
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    claude_stub = fake_bin / "claude"
    claude_stub.write_text(
        "#!/bin/sh\n"
        'test -z "$CLAUDECODE" || exit 9\n'
        'test -z "$UNRELATED_SECRET" || exit 10\n'
        'test -f MANIFEST.json || exit 11\n'
        'cat >/dev/null\n'
        f'printf "REVIEW {CONTRACT_VERSION} pack={pack.digest}\\nRESULT: NO_FINDINGS\\nCHECKED E0001\\n"\n',
        encoding="utf-8",
    )
    os.chmod(claude_stub, 0o700)
    res_stub = run_provider(
        c_spec,
        pack,
        prompt,
        settings=ProviderSettings(),
        timeout_s=5.0,
        base_env={**dirty_env, "PATH": f"{fake_bin}:/usr/bin:/bin"},
    )
    assert res_stub.status == "ok" and res_stub.raw_report is not None
    assert f"pack={pack.digest}".encode("ascii") in res_stub.raw_report
    codex_stub = fake_bin / "codex"
    codex_stub.write_text(
        "#!/bin/sh\n"
        'test -z "$CLAUDECODE" || exit 9\n'
        'test -z "$UNRELATED_SECRET" || exit 10\n'
        'out=""\n'
        'while [ $# -gt 0 ]; do\n'
        '  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi\n'
        'done\n'
        'cat >/dev/null\n'
        f'printf "REVIEW {CONTRACT_VERSION} pack={pack.digest}\\nRESULT: NO_FINDINGS\\nCHECKED E0001\\n" > "$out"\n',
        encoding="utf-8",
    )
    os.chmod(codex_stub, 0o700)
    res_codex = run_provider(
        x_spec,
        pack,
        prompt,
        settings=ProviderSettings(),
        timeout_s=5.0,
        base_env={**dirty_env, "PATH": f"{fake_bin}:/usr/bin:/bin"},
    )
    assert res_codex.status == "ok" and res_codex.raw_report is not None
    assert f"pack={pack.digest}".encode("ascii") in res_codex.raw_report
    bad_pack = _dummy_pack(b"placeholder\n")
    nonce = frame_nonce_for_pack(bad_pack.digest)
    colliding = EvidencePack(
        bad_pack.base, bad_pack.head, bad_pack.digest, bad_pack.manifest,
        {**bad_pack.files, "b/0001.head": clear(f"contains {nonce} here\n".encode("utf-8"), "E0001:head")},
        True, (), (),
    )
    with pytest.raises(FrameNonceCollisionError):
        render_http_user_message(colliding)
    assert "is_literal_ip" not in ValidatedEndpoint.__dataclass_fields__


def test_cli_provider_resolves_symlinked_state_parent_so_pack_dir_matches_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (macOS /var -> /private/var): `{pack_dir}` resolves symlinks to match child `os.getcwd()`."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    valid_report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nRESULT: NO_FINDINGS\nCHECKED E0001\n"
    real_tmp, sym_tmp, cap_path, tool = tmp_path / "real_tmp", tmp_path / "sym_tmp", tmp_path / "cap.json", tmp_path / "check_dir"
    real_tmp.mkdir()
    sym_tmp.symlink_to(real_tmp)
    tool.write_text(
        f"#!{sys.executable}\nimport json, os, sys\nsys.stdin.buffer.read()\n"
        f"open({str(cap_path)!r}, 'w', encoding='utf-8').write(json.dumps({{'arg': sys.argv[1], 'cwd': os.getcwd()}}))\n"
        f"sys.stdout.write({valid_report!r})\n",
        encoding="utf-8",
    )
    os.chmod(tool, 0o700)
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(sym_tmp / "state"))
    monkeypatch.setattr(tempfile, "tempdir", None)
    spec = ProviderSpec("sym", "cli", "m", client="custom", argv=(str(tool), "{pack_dir}"), isolation="none")
    res = run_provider(spec, pack, prompt, settings=ProviderSettings(), timeout_s=5.0,
                       base_env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
    assert res.status == "ok" and res.raw_report == valid_report.encode("utf-8")
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    assert cap["arg"] == cap["cwd"] and cap["arg"].startswith(str(real_tmp.resolve()))


_GATEWAY = "https://gw.example.test:8443"
_CANARY = "inert-review-canary-012345"
_RECEIPT = "review-receipt.json"


def _write(path, data):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(0o600)
    return path


def _policy(path, *, origins=(_GATEWAY,), kinds=("openai-compat", "cli"),
            clients=("claude", "codex", "gemini", "custom"), cli=True, loopback=False):
    return _write(
        path, 'schema = 1\n# exact authority bytes\n'
        f'allowed_origins = {json.dumps(origins)}\nallowed_kinds = {json.dumps(kinds)}\n'
        f'allowed_clients = {json.dumps(clients)}\nallow_unsandboxed_cli = {json.dumps(cli)}\n'
        f'allow_http_loopback = {json.dumps(loopback)}\n',
    )


def _config(path, **entries):
    parts = ["schema = 2"]
    for name, entry in entries.items():
        parts.append(f"[providers.{name}]")
        parts.extend(f"{key} = {json.dumps(value)}" for key, value in entry.items())
    return _write(path, "\n".join(parts) + "\n")


def _cli(client="custom", **opts):
    argv = {"argv": ["/usr/bin/true"]} if client == "custom" else {}
    return dict(kind="cli", client=client, model="local", **argv) | opts


def _http(url=_GATEWAY, **opts):
    return dict(kind="openai-compat", model="local", base_url=url, api_key_env="API_KEY") | opts


@pytest.fixture
def review_case(tmp_path, monkeypatch):
    from tests.test_review_runner import _make_demo_repo

    repo = tmp_path / "repo"
    _make_demo_repo(repo)
    starts = []

    def invoke(spec, pack, *_args, **_kwargs):
        starts.append(spec.name)
        report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nRESULT: NO_FINDINGS\nCHECKED E0001\n"
        return ProviderRunResult(spec, "ok", report.encode(), ())

    monkeypatch.setattr(runner, "run_provider", invoke)
    options = dict(target_ref="main", out_dir=tmp_path / "out", providers_path=tmp_path / "providers.toml")
    return SimpleNamespace(
        repo=repo, starts=starts, options=options, out=options["out_dir"],
        config=lambda **entries: _config(options["providers_path"], **entries),
        run=lambda names="a,b", **kw: runner.run_review_cli(repo, with_providers=names, **(options | kw)),
    )


def _trust_fixture_paths(monkeypatch, path, *, system=False):
    """Map fixture ancestors to secure modes and fixture inodes to root where needed."""
    check = egress_policy._check_trust

    def trusted_stat(st, current, uids, **kw):
        fields = list(st)
        if current != path and current in path.parents:
            fields[0] &= ~0o022  # The real /tmp ancestor must remain sticky and writable.
        if system and (current.is_relative_to(path) or current in path.parents):
            fields[4] = 0
        return check(os.stat_result(fields), current, uids, **kw)

    monkeypatch.setattr(egress_policy, "_check_trust", trusted_stat)


def test_policy_authority(tmp_path, monkeypatch, review_case):
    case = review_case
    case.config(a=_cli())
    deny = _policy(case.repo / "review-policy.toml", kinds=())
    monkeypatch.setenv("GOODFENCE_REVIEW_POLICY", str(deny))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(case.repo))
    assert case.run("a") == 0
    assert json.loads((case.out / _RECEIPT).read_bytes())["review_policy_sha256"] is None

    fake_etc = tmp_path / "private" / "etc"
    (fake_etc / "goodfence").mkdir(parents=True)
    for d in (tmp_path / "private", fake_etc, fake_etc / "goodfence"):
        d.chmod(0o755)
    anchor = tmp_path / "etc"
    anchor.symlink_to("private/etc", target_is_directory=True)
    monkeypatch.setattr(egress_policy, "DEFAULT_POLICY_ROOT", anchor)
    _trust_fixture_paths(monkeypatch, tmp_path, system=True)
    leaf = _policy(fake_etc / "goodfence" / "review-policy.toml")
    leaf.chmod(0o644)
    other = tmp_path / "allowed-out"
    case.config(a=_cli(require_env=["APP_BASE_URL"]))
    assert case.run("a", out_dir=other, base_env={"APP_BASE_URL": _GATEWAY}) == 0
    digest = hashlib.sha256(leaf.read_bytes()).hexdigest()
    assert json.loads((other / _RECEIPT).read_bytes())["review_policy_sha256"] == digest

    original = leaf.read_bytes()
    case.starts.clear()

    def rejects():
        assert case.run("a", out_dir=tmp_path / "refused", dry_run=True) == 2
        assert not case.starts and not (tmp_path / "refused").exists()

    for bad in (
        b"\xff", b"[unfinished", b"x" * ((1 << 20) + 1),
        original.replace(b"schema = 1", b"schema = true"),
        original.replace(b"allowed_clients = [", b"allowed_clients = true #"),
        original.replace(b"allow_unsandboxed_cli = true", b"allow_unsandboxed_cli = 1"),
        original + b"require_cli_sandbox = false\n",
    ):
        _write(leaf, bad)
        rejects()
    _write(leaf, original)
    for unsafe in (leaf, leaf.parent):
        mode = unsafe.stat().st_mode
        unsafe.chmod(mode | 0o022)
        rejects()
        unsafe.chmod(mode)
    leaf.unlink()
    for target in (deny, tmp_path / "absent"):
        leaf.symlink_to(target)
        rejects()
        leaf.unlink()
    os.mkfifo(leaf)
    rejects()
    leaf.unlink()
    _write(leaf, original)

    check_trust = egress_policy._check_trust
    with monkeypatch.context() as patch:
        def wrong_owner(st, path, uids, **kw):
            fields = list(st)
            fields[4] = 42424
            if path == leaf:
                return _actual_policy_trust(os.stat_result(fields), path, uids, **kw)
            return check_trust(st, path, uids, **kw)

        patch.setattr(egress_policy, "_check_trust", wrong_owner)
        rejects()
    with monkeypatch.context() as patch:
        real_open = os.open
        def unreadable(path, *args, **kwargs):
            if path == leaf.name:
                raise PermissionError(errno.EACCES, "denied")
            return real_open(path, *args, **kwargs)

        patch.setattr(egress_policy.os, "open", unreadable)
        rejects()


_actual_policy_trust = egress_policy._check_trust


@pytest.mark.parametrize("url", [
    "https://gw。example.test", "https://K.example.test", "https://gw.example.test/v1/café",
    "https://gw.example.test/a\\b", "https://bad_label.test", "https://-bad.example",
    "https://[::1]junk", "https://[::ffff:127.0.0.1]", "https://*.example.test",
    "https://example.test:", "https://example.test:65536", "https://123.012",
])
def test_invalid_endpoint(url):
    with pytest.raises(ValueError):
        validate_endpoint_url(url)


def test_exact_origin_and_loopback(tmp_path, review_case):
    case = review_case
    authority = tmp_path / "policy.toml"
    assert validate_endpoint_url("HTTPS://GW.example.TEST:08443/v1").origin == _GATEWAY
    assert validate_endpoint_url("https://[2001:0db8::1]:443/v1").origin == "https://[2001:db8::1]"
    for origin in (_GATEWAY + "/", "https://GW.example.test:8443", "https://gw.example.test:443"):
        _policy(authority, origins=(origin,))
        assert case.run(None, policy_path=authority, dry_run=True) == 2
    _policy(authority)
    for origin in ("https://other.example.test:8443", "https://gw.example.test:8444"):
        case.config(a=_http(), b=_http(origin))
        assert case.run(policy_path=authority) == 2
    assert not case.starts and not case.out.exists()

    loopback = "http://127.0.0.1:9876"
    for policy_loopback, listed, provider_loopback, expected in (
        (False, True, True, 2), (True, False, True, 2), (True, True, False, 2), (True, True, True, 0),
    ):
        _policy(authority, origins=(loopback,) if listed else (), loopback=policy_loopback)
        case.config(a=_http(loopback, allow_http_loopback=provider_loopback))
        assert case.run("a", policy_path=authority, dry_run=True) == expected
        case.config(a=_cli(require_env=["APP_BASE_URL"]))
        assert case.run("a", policy_path=authority, dry_run=True, base_env={"APP_BASE_URL": loopback}) == (
            0 if policy_loopback and listed else 2
        )
    assert case.run("a", dry_run=True, base_env={"APP_BASE_URL": loopback}) == 2
    assert not case.starts


@pytest.mark.parametrize(("client", "var"), [
    ("claude", "ANTHROPIC_BASE_URL"), ("codex", "OPENAI_BASE_URL"),
    ("gemini", "GOOGLE_GEMINI_BASE_URL"), ("gemini", "GEMINI_API_BASE"), ("custom", "APP_API_BASE"),
])
def test_managed_cli_matrix(tmp_path, capsys, review_case, client, var):
    case = review_case
    authority = tmp_path / "policy.toml"
    case.config(a=_http(), b=_cli(client, require_env=[var]))
    env = {var: _GATEWAY + "/api", "CONTROL": "enabled"}
    for options in (dict(kinds=("cli",)), dict(kinds=("openai-compat",)), dict(clients=()), dict(cli=False)):
        _policy(authority, **options)
        assert case.run(policy_path=authority, base_env=env) == 2
    _policy(authority)
    case.config(a=_http(), b=_cli(client, require_env=["CONTROL"]))
    assert case.run(policy_path=authority, base_env=env) == 2
    assert not case.starts and not case.out.exists()
    case.config(a=_http(), b=_cli(client, require_env=[var]))
    assert case.run(policy_path=authority, base_env=env) == 0
    assert sorted(case.starts) == ["a", "b"]
    receipt = json.loads((case.out / _RECEIPT).read_bytes())
    http, cli = receipt["providers"]
    assert receipt["schema"] == "goodfence-review-receipt/2"
    assert (http["origin"], http["declared_origin"], http["os_sandbox"]) == (_GATEWAY, None, None)
    assert (cli["origin"], cli["declared_origin"], cli["os_sandbox"]) == (None, _GATEWAY, False)
    assert "origin_source" not in cli and "/api" not in json.dumps(receipt)
    assert "can read outside the pack" in capsys.readouterr().err


@pytest.mark.parametrize(("client", "route", "env_var"), [
    ("claude", "ANTHROPIC_BASE_URL", "AWS_REGION"),
    ("claude", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK"),
    ("claude", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_VERTEX"),
    ("codex", "OPENAI_BASE_URL", "ALT_API_BASE"),
    ("codex", "OPENAI_BASE_URL", "CODEX_HOME"),
    ("gemini", "GEMINI_API_BASE", "GOOGLE_GENAI_USE_VERTEXAI"),
    ("gemini", "GEMINI_API_BASE", "CUSTOM_FLAG"),
])
def test_managed_named_cli_accepts_only_declared_route(client, route, env_var, tmp_path, review_case):
    policy = _policy(tmp_path / "policy.toml")
    review_case.config(a=_cli(client, require_env=[route, env_var]))
    assert review_case.run("a", policy_path=policy, base_env={route: _GATEWAY}) == 2
    assert not review_case.starts and not review_case.out.exists()


def test_required_route(tmp_path, monkeypatch, review_case):
    case = review_case
    route = _GATEWAY + "/v1"
    case.config(a=_http(), b=_cli("codex", require_env=["OPENAI_BASE_URL", "ALT_API_BASE"]))
    for missing in (None, "", " \t"):
        env = {"OPENAI_BASE_URL": route}
        if missing is not None:
            env["ALT_API_BASE"] = missing
        out = tmp_path / f"missing-{len(list(tmp_path.glob('missing-*')))}"
        assert case.run(out_dir=out, base_env=env) == 3
        assert [p["status"] for p in json.loads((out / _RECEIPT).read_bytes())["providers"]] == [
            "not-dispatched", "gateway-env-missing",
        ]
    for bad in ("https://other.example.test", "https://169.254.169.254", "https://gw.example.test/v1/café"):
        assert case.run(base_env={"OPENAI_BASE_URL": route, "ALT_API_BASE": bad}) == 2
    assert not case.starts and not case.out.exists()

    def launch(cmd, *, env, cwd, **kwargs):
        assert "--ignore-user-config" in cmd and env["OPENAI_BASE_URL"] == env["ALT_API_BASE"] == route
        assert cmd[cmd.index("-c") + 1] == f"openai_base_url={json.dumps(route)}"
        digest = compute_pack_digest({
            str(path.relative_to(cwd)): clear(path.read_bytes(), "fixture")
            for path in cwd.rglob("*") if path.is_file()
        })
        Path(cmd[cmd.index("-o") + 1]).write_text(
            f"REVIEW {CONTRACT_VERSION} pack={digest}\nFINDING NIT E0001 head 1-1 Gateway\n"
            f"Uses {route}\nEND_FINDING\nRESULT: FINDINGS 1\nCHECKED E0001\n",
        )
        return "ok", b"", 0

    monkeypatch.setattr(runner, "run_provider", run_provider)
    monkeypatch.setattr(providers, "_run_bounded_subprocess", launch)
    assert case.run("b", base_env={"OPENAI_BASE_URL": route, "ALT_API_BASE": route}) == 0
    assert route in (case.out / "b.report.txt").read_text()


@pytest.mark.parametrize("var", [
    "GOOGLE_GEMINI_BASE_URL", "ALT_API_BASE", "HTTPS_PROXY", "proxy_setting", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
    "PYTHONPATH", "NODE_OPTIONS", "BASH_ENV", "ENV", "AWS_ENDPOINT_URL_S3", "CLAUDECODE",
    "TMPDIR", "TEMP", "TMP", "PATH", "HOME", "GEMINI_CLI_TRUST_WORKSPACE", "SESSION_AUTH", "ACCESS_TOKEN",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "GCONV_PATH",
    "OPENSSL_CONF", "NODE_TLS_REJECT_UNAUTHORIZED", "SSLKEYLOGFILE",
    "CLAUDE_CODE_USE_BEDROCK", "claude_code_use_vertex", "GOOGLE_GENAI_USE_VERTEXAI",
])
def test_env_smuggling(var, review_case):
    case = review_case
    for key in ("env_pass", "require_env"):
        if key == "require_env" and var.endswith(("_BASE_URL", "_API_BASE")):
            continue
        if key == "env_pass" and var in {"SESSION_AUTH", "ACCESS_TOKEN"}:
            continue
        case.config(a=_http(), b=_cli(**{key: [var]}))
        assert case.run() == 2
    assert not case.starts and not case.out.exists()


def test_require_env_screening_and_uniqueness(review_case):
    for opts in (
        {"env_pass": ["MODE", "MODE"]}, {"require_env": ["MODE", "MODE"]},
        {"env_pass": ["MODE"], "require_env": ["MODE"]}, {"require_env": ["MODE"]},
    ):
        review_case.config(a=_http(), b=_cli(**opts))
        assert review_case.run(base_env={"MODE": "ghp_" + "a" * 36}) == 2
    assert not review_case.starts and not review_case.out.exists()


def _capture_http(seen):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.headers["Authorization"], self.rfile.read(int(self.headers["Content-Length"]))))
            body = b'{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return Handler


@pytest.mark.parametrize("key", ["SSL_CERT_FILE", "LD_PRELOAD"])
def test_http_key_slot(monkeypatch, key):
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode(), "prompt")
    seen = []
    server, url, _ = _start_test_server(_capture_http(seen))
    spec = ProviderSpec("http", "openai-compat", "m", base_url=url, api_key_env=key, allow_http_loopback=True)
    launch = providers._run_bounded_subprocess

    def inspect(cmd, *, env, stdin_bytes, cwd, **kwargs):
        assert ("LD_PRELOAD" not in env and "SSL_CERT_FILE" not in env and "SSL_CERT_DIR" not in env)
        assert env[http_child.HTTP_API_KEY_ENV] == _CANARY
        req = json.loads(stdin_bytes)
        assert "api_key_env" not in req and _CANARY not in stdin_bytes.decode()
        assert Path(env["TMPDIR"]) == Path(env["TMP"]) == Path(env["TEMP"]) == cwd
        return launch(cmd, env=env, stdin_bytes=stdin_bytes, cwd=cwd, **kwargs)

    monkeypatch.setattr(providers, "_run_bounded_subprocess", inspect)
    try:
        res = run_provider(spec, pack, prompt, settings=ProviderSettings(),
                           base_env={key: _CANARY, "SSL_CERT_DIR": "/untrusted"})
        assert res.status == "ok"
        assert seen[0][0] == f"Bearer {_CANARY}"
    finally:
        server.shutdown()
        server.server_close()


def test_ca_and_tls(tmp_path, monkeypatch, review_case):
    _trust_fixture_paths(monkeypatch, tmp_path)
    cert, key, cfg = (tmp_path / name for name in ("cert.pem", "key.pem", "openssl.conf"))
    cfg.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                   "[dn]\nCN=fixture\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-config", str(cfg), "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True,
    )
    pem = cert.read_bytes()
    cert.chmod(0o644)
    link = tmp_path / "bundle.pem"
    link.symlink_to(cert.name)
    case = review_case
    for file, url in (
        (key, _GATEWAY), (tmp_path / "missing", _GATEWAY), (link, "http://127.0.0.1"),
        (_write(tmp_path / "invalid", b"bad PEM"), _GATEWAY),
        (_write(tmp_path / "large", b"a" * ((4 << 20) + 1)), _GATEWAY),
    ):
        case.config(a=_http(), b=_http(url, ca_file=str(file), allow_http_loopback=url.startswith("http:")))
        assert case.run(dry_run=True) == 2
    cert.chmod(0o666)
    case.config(a=_http(), b=_http(ca_file=str(link)))
    assert case.run() == 2
    cert.chmod(0o644)
    forbidden = case.repo / "bundle.pem"
    forbidden.write_bytes(pem)
    case.config(a=_http(), b=_http(ca_file=str(tmp_path / "via-repo")))
    (tmp_path / "via-repo").symlink_to(forbidden)
    assert case.run() == 2 and not case.starts

    seen = []
    with ThreadingHTTPServer(("127.0.0.1", 0), _capture_http(seen)) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        pack = _dummy_pack()
        url = f"https://127.0.0.1:{server.server_port}"
        spec = ProviderSpec("a", "openai-compat", "m", base_url=url, origin=url, api_key_env="API_KEY", ca_file=link)
        settings = providers.prepare_provider(spec, {}, frozenset())
        cert.write_bytes(b"swapped")
        prompt = clear(build_review_prompt(pack.digest).encode(), "prompt")
        env = {"API_KEY": _CANARY}
        try:
            assert run_provider(replace(spec, ca_file=None), pack, prompt,
                                settings=ProviderSettings(), base_env=env).status == "tls-error"
            assert not seen
            wrong_host = url.replace("127.0.0.1", "127.0.0.2")
            req = {"base_url": wrong_host, "body_b64": "e30=", "ca_pem_latin1": settings.ca_pem_latin1}
            real_connect = http_child.socket.create_connection
            monkeypatch.setenv(http_child.HTTP_API_KEY_ENV, _CANARY)
            with monkeypatch.context() as patch:
                patch.setattr(http_child.socket, "create_connection",
                              lambda address, *a, **kw: real_connect(("127.0.0.1", address[1]), *a, **kw))
                assert http_child.execute_http_request(req)["status"] == "tls-error"
            assert not seen
            assert run_provider(spec, pack, prompt, settings=settings, base_env=env).status == "ok"
            assert len(seen) == 1
        finally:
            server.shutdown()

    for floor in (ssl.TLSVersion.MINIMUM_SUPPORTED, ssl.TLSVersion.TLSv1_3):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = floor
        monkeypatch.setattr(http_child.ssl, "create_default_context", lambda: context)
        assert http_child._build_tls_context(None).minimum_version == max(floor, ssl.TLSVersion.TLSv1_2)


def test_peer_checked_before_tls(monkeypatch):
    sent = []
    class Peer:
        def setsockopt(self, *_args):
            pass

        def getpeername(self):
            return "169.254.169.254", 443

        def close(self):
            pass

    monkeypatch.setenv(http_child.HTTP_API_KEY_ENV, _CANARY)
    monkeypatch.setattr(http_child.socket, "create_connection", lambda *_a, **_kw: Peer())
    monkeypatch.setattr(http_child, "_build_tls_context", lambda _: SimpleNamespace(wrap_socket=lambda *a, **kw: sent.append(a)))
    assert http_child.execute_http_request({"base_url": _GATEWAY, "body_b64": "e30="})["status"] == "bad-peer"
    assert not sent


@pytest.mark.parametrize("location", ["MANIFEST.json", "patch", "b/0001.base", "b/0001.head", "prompt", "json", "escaped", "missing"])
def test_outbound_union(monkeypatch, review_case, location):
    case = review_case
    case.config(a=_http(), b=_cli(env_pass=["SIBLING_KEY"], require_env=["APP_BASE_URL"] if location == "missing" else []))
    pack = _dummy_pack()
    files = dict(pack.files)
    secret = _CANARY
    if location == "prompt":
        monkeypatch.setattr(runner, "build_review_prompt", lambda digest: secret)
    elif location == "json":
        secret = 'local", "stream"'  # Matches across a JSON delimiter, only on the wire.
    elif location == "escaped":
        secret = "group-canary\tquoted"
        files["patch"] = clear(json.dumps(secret)[1:-1].encode(), "member")
    else:
        files["patch" if location == "missing" else location] = clear(secret.encode(), "member")
    monkeypatch.setattr(runner, "build_evidence_pack", lambda *a, **kw: replace(pack, files=files, digest=compute_pack_digest(files)))
    assert case.run(base_env={"SIBLING_KEY": secret}) == 3
    assert not case.starts and not case.out.exists()


@pytest.mark.parametrize(("name", "value"), [("API_KEY", "a1b2c3d"), ("SIBLING_KEY", " \t"), ("API_KEY", ""), ("SIBLING_KEY", " ééé ")])
def test_short_configured_secret(monkeypatch, capsys, review_case, name, value):
    review_case.config(a=_http(), b=_cli(env_pass=["SIBLING_KEY"]))
    monkeypatch.setattr(runner, "build_evidence_pack", lambda *a, **kw: pytest.fail("built pack before preflight"))
    assert review_case.run(base_env={name: value}) == 2
    diagnostic = capsys.readouterr().err
    assert name in diagnostic and "require_env" in diagnostic and (not value.strip() or value.strip() not in diagnostic)
    assert not review_case.starts and not review_case.out.exists()


def test_cross_slice_seams(monkeypatch, capsys, review_case):
    marker = ContextVar("active", default=False)
    pack = _dummy_pack()
    budget = MappingProxyType(dict(used_bytes=1, max_bytes=2, used_files=1, max_files=2))
    pack = replace(pack, manifest=MappingProxyType({**pack.manifest, "budget": budget}))
    case = review_case
    case.config(a=_cli())
    real_worker = runner.run_provider

    def build(*_args, include_context, **_kw):
        assert include_context is True
        return pack

    def worker(*args, **kw):
        assert marker.get()
        return real_worker(*args, **kw)

    monkeypatch.setattr(runner, "build_evidence_pack", build)
    monkeypatch.setattr(runner, "run_provider", worker)
    token = marker.set(True)
    try:
        assert case.run("a", include_context=True) == 0
    finally:
        marker.reset(token)
    assert case.starts == ["a"]
    pack = replace(pack, omitted=({"reason": "budget"},))
    assert case.run("a", include_context=True, dry_run=True) == 3
    assert "MANIFEST.json member pack" in capsys.readouterr().out
    with pytest.raises(SecretRefusal, match="digest"):
        run_provider(ProviderSpec("a", "cli", "m"), replace(pack, digest="0" * 64), clear(b"prompt", "prompt"),
                     settings=ProviderSettings())
    msg = "scope \x1b\u202e"
    monkeypatch.setattr(runner, "build_evidence_pack", lambda *a, **kw: (_ for _ in ()).throw(PackScopeRefusal(msg)))
    out = case.repo.parent / "scope"
    assert case.run("a", out_dir=out) == 3 and not out.exists()
    assert r"REFUSED: scope \x1b\u202e" in capsys.readouterr().err


def test_unselected_provider_secrets_screened_in_both_directions(monkeypatch, review_case):
    case = review_case
    case.config(a=_cli(), b=_http(), c=_cli(env_pass=["UNUSED_KEY"]))
    env = {"API_KEY": _CANARY, "UNUSED_KEY": "short"}
    pack = _dummy_pack(_CANARY.encode())
    with monkeypatch.context() as patch:
        patch.setattr(runner, "build_evidence_pack", lambda *a, **kw: pack)
        assert case.run("a", base_env=env) == 3 and not case.starts and not case.out.exists()

    def report(spec, pack, *_args, **_kwargs):
        report = (f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nFINDING NIT E0001 head 1-1 Note\n"
                  f"{_CANARY}\nEND_FINDING\nRESULT: FINDINGS 1\nCHECKED E0001\n")
        return ProviderRunResult(spec, "ok", report.encode(), ())

    monkeypatch.setattr(runner, "run_provider", report)
    assert case.run("a", base_env=env) == 3
    assert not (case.out / "a.report.txt").exists()
    assert json.loads((case.out / _RECEIPT).read_bytes())["providers"][0]["status"] == "report-refused"


def test_relative_output_and_terminal_display(monkeypatch, capsys, review_case):
    case = review_case
    case.config(a=_cli())
    monkeypatch.chdir(case.repo)
    name = "review-\x1b\u202e"
    out = Path("..") / name
    assert case.run("a", out_dir=out) == 0
    assert (out / _RECEIPT).is_file()
    assert r"out=../review-\x1b\u202e" in capsys.readouterr().out
    assert case.run("a", out_dir=Path(name)) == 2
    stderr = capsys.readouterr().err
    assert r"review-\x1b\u202e" in stderr and "\x1b" not in stderr and "\u202e" not in stderr

    link = case.repo.parent / "alias"
    target = case.repo.parent / "real"
    (target / "child").mkdir(parents=True)
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(egress_policy.UserConfigError, match="refusing symlink"):
        with egress_policy.open_storage_dir(link / "child" / "..", (), create=False):
            pytest.fail("followed a storage leaf symlink")


def test_trusted_ca_ancestors_and_policy_symlink_boundary(tmp_path):
    real = tmp_path / "private" / "var" / "tester" / "goodfence"
    real.mkdir(parents=True)
    for directory in (real, *real.parents[:3]):
        directory.chmod(0o755)
    ca = _write(real / "ca.pem", b"fixture trust anchor")
    policy = _policy(real / "review-policy.toml")
    alias = tmp_path / "var"
    alias.symlink_to(real.parents[1], target_is_directory=True)
    assert egress_policy.load_policy(alias / "tester" / "goodfence" / policy.name) is not None
    final_parent_alias = tmp_path / "policies"
    final_parent_alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(egress_policy.UserConfigError, match="refusing symlink"):
        egress_policy.load_policy(final_parent_alias / policy.name)

    real.parent.chmod(0o775)
    assert egress_policy.read_ca_file(ca, (), managed=False) == b"fixture trust anchor"
    with pytest.raises(egress_policy.UserConfigError, match="untrusted owner or permissions"):
        egress_policy.read_ca_file(ca, (), managed=True)
    ca.chmod(0o660)
    with pytest.raises(egress_policy.UserConfigError, match="untrusted owner or permissions"):
        egress_policy.read_ca_file(ca, (), managed=False)


def test_external_scratch(tmp_path, monkeypatch, review_case):
    from tests._kit import git_run

    case = review_case
    case.config(a=_cli())
    scratch = state_dir_path("review-scratch")
    scratch.mkdir(mode=0o700, parents=True)
    stale, busy = (scratch / f"goodfence-prov-{name}" for name in ("stale", "busy"))
    stale.mkdir()
    busy.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(case.repo))
    monkeypatch.setenv("TMPDIR", str(case.repo))
    fd = os.open(busy, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert case.run("a") == 0
        assert list(scratch.iterdir()) == [busy]
    finally:
        os.close(fd)
    sibling = tmp_path / "sibling"
    git_run(case.repo, "worktree", "add", "--detach", str(sibling))
    for root in (sibling, case.repo / ".git"):
        monkeypatch.setenv("GOODFENCE_STATE_DIR", str(root / "state"))
        assert case.run("a", out_dir=tmp_path / "again") == 2
        assert not (root / "state").exists()
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(scratch.parent))
    real_git = git_io.run_git_bytes

    def list_fails(repo, args, **kwargs):
        if args[:2] == ["worktree", "list"]:
            return 1, b"", b"failed"
        return real_git(repo, args, **kwargs)

    monkeypatch.setattr(git_io, "run_git_bytes", list_fails)
    assert case.run("a", out_dir=tmp_path / "again") == 2


def test_scratch_lock_budgets(tmp_path, monkeypatch, capsys):
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    fd = os.open(scratch, os.O_RDONLY)
    original = providers._lock_ex
    budgets = []

    def shorten(fd, deadline, cancelled):
        budgets.append(deadline - time.monotonic())
        return original(fd, min(deadline, time.monotonic() + 0.05), cancelled)

    monkeypatch.setattr(providers, "_lock_ex", shorten)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert providers.sweep_scratch(scratch, ()) == scratch.resolve()
        assert providers.sweep_scratch(scratch, (), lambda: True) == scratch.resolve()
        assert "sweep (timeout)" in capsys.readouterr().err
        pack = _dummy_pack()
        spec = ProviderSpec("local", "cli", "local", client="custom", argv=("/bin/true",))
        def run(**kwargs):
            return run_provider(
                spec, pack, clear(b"prompt", "fixture"), settings=ProviderSettings(), scratch_root=scratch,
                timeout_s=0.05, base_env={"PATH": os.defpath}, **kwargs,
            )

        assert run().status == "timeout"
        cancel_on_allocation = iter((False, True))
        assert run(cancelled=lambda: next(cancel_on_allocation, True)).status == "cancelled"
        fcntl.flock(fd, fcntl.LOCK_UN)
        cancel = threading.Event()
        with providers._provider_scratch(scratch, "goodfence-prov-", time.monotonic() + 1, cancel.is_set) as work:
            assert isinstance(work, Path)
            fcntl.flock(fd, fcntl.LOCK_EX)
            cancel.set()
        assert work.exists() and "cleanup (timeout)" in capsys.readouterr().err
        assert budgets[:2] == pytest.approx([5.0, 5.0], abs=0.02)
        assert budgets[-1] == pytest.approx(2.0, abs=0.02)
    finally:
        os.close(fd)
    providers.sweep_scratch(scratch, ())
    assert not list(scratch.iterdir())


def test_signal_thread_and_ignored(review_case):
    review_case.config(a=_cli())
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(review_case.run, "a").result() == 0
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with runner._review_signals():
            assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, previous)


@pytest.mark.parametrize(
    ("signum", "mode"),
    [(signal.SIGTERM, "after"), (signal.SIGHUP, "during"), (signal.SIGHUP, "worker"), (signal.SIGTERM, "worker")],
)
def test_signal_cleanup(tmp_path, review_case, signum, mode):
    marker = tmp_path / "pids"
    cmd = "import os,sys,time; sys.stdin.read(); sys.stdout.close(); os.close(1); time.sleep(30)"
    review_case.config(a=_cli(argv=[sys.executable, "-c", cmd]), b=_cli(argv=[sys.executable, "-c", cmd]))
    script = """
import os, signal, sys, threading
from goodfence.review import providers, runner
from pathlib import Path
root, config, out, pids, sig, mode = sys.argv[1:]
spawn, seen, lock = providers.subprocess.Popen, [], threading.Lock()
before = signal.getsignal(int(sig))
def track(*a, **kw):
    proc = spawn(*a, **kw)
    if kw.get("start_new_session"):
        with lock:
            seen.append(proc.pid)
            count = len(seen)
        if mode == "during" and count == 1:
            os.kill(os.getpid(), int(sig))
        elif mode == "worker" and count == 1:
            tid = threading.get_ident()
            threading.Timer(0.15, signal.pthread_kill, (tid, int(sig))).start()
        elif mode == "after" and count == 2:
            threading.Timer(0.2, os.kill, (os.getpid(), int(sig))).start()
    return proc
providers.subprocess.Popen = track
rc = runner.run_review_cli(Path(root), with_providers="a,b", target_ref="main",
                           providers_path=Path(config), out_dir=Path(out))
assert signal.getsignal(int(sig)) == before
Path(pids).write_text(" ".join(map(str, seen)))
raise SystemExit(rc)
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(review_case.repo), str(review_case.options["providers_path"]),
         str(review_case.out), str(marker), str(int(signum)), mode], capture_output=True, timeout=5,
    )
    assert proc.returncode == 128 + signum, proc.stderr
    for pid in marker.read_text().split():
        _assert_pid_reaped(int(pid))
    assert not review_case.out.exists() and not list(state_dir_path("review-scratch").iterdir())


@pytest.mark.parametrize("failure", ["selector", "stage", "write", "file-sync", "link-2", "receipt", "dir-sync", "signal", "sigint"])
def test_acquire_and_publish_rollback(monkeypatch, review_case, failure):
    case = review_case
    case.config(a=_cli(), b=_cli())
    out = case.out
    def fail(*a, **kw):
        raise OSError(errno.EIO, "fixture failure")

    with monkeypatch.context() as patch:
        if failure == "selector":
            patch.setattr(runner, "run_provider", run_provider)
            case.config(a=_cli(argv=["/bin/sleep", "30"]), b=_cli(argv=["/bin/sleep", "30"]))
            patch.setattr(providers.selectors, "DefaultSelector", fail)
        elif failure == "stage":
            patch.setattr(runner, "_write_temp_in_dir_fd", fail)
        elif failure == "write":
            patch.setattr(os, "write", fail)
        elif failure.endswith("sync"):
            import stat
            sync = os.fsync
            patch.setattr(os, "fsync", lambda fd: fail() if stat.S_ISDIR(os.fstat(fd).st_mode) == (failure == "dir-sync") else sync(fd))
        else:
            link = os.link
            def exclusive(src, name, **kw):
                if name == ("b.report.txt" if failure == "link-2" else _RECEIPT):
                    assert (out / "a.report.txt").exists() and not (out / _RECEIPT).exists()
                    if failure == "link-2":
                        (out / name).write_bytes(b"competitor")
                    elif failure == "signal":
                        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                    elif failure == "receipt":
                        fail()
                link(src, name, **kw)
                if failure == "sigint" and name == _RECEIPT:
                    signal.raise_signal(signal.SIGINT)
            patch.setattr(os, "link", exclusive)
        if failure == "sigint":
            with pytest.raises(KeyboardInterrupt):
                case.run(timeout_s=2.0)
        else:
            assert case.run(timeout_s=2.0) == (128 + signal.SIGTERM if failure == "signal" else 2)
    if failure == "link-2":
        competing = out / "b.report.txt"
        assert competing.read_bytes() == b"competitor"
        competing.unlink()
    assert not out.exists() or not list(out.iterdir())
    assert case.run() == 0


def test_interrupted_submit_cancels_started_provider(monkeypatch, review_case):
    review_case.config(a=_cli(), b=_cli())
    submit = ThreadPoolExecutor.submit
    started, cancelled = threading.Event(), threading.Event()

    def invoke(spec, *_args, **kwargs):
        started.set()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if kwargs["cancelled"]():
                cancelled.set()
                return ProviderRunResult(spec, "cancelled", None, ())
            time.sleep(0.005)

    def interrupt(pool, fn, context_fn, spec):
        if spec.name == "b":
            assert started.wait(1)
            raise KeyboardInterrupt
        return submit(pool, fn, context_fn, spec)

    monkeypatch.setattr(runner, "run_provider", invoke)
    monkeypatch.setattr(runner.ThreadPoolExecutor, "submit", interrupt)
    with pytest.raises(KeyboardInterrupt):
        review_case.run()
    assert cancelled.is_set() and not review_case.out.exists()


def test_published_receipt_survives_closed_stdout(review_case):
    case = review_case
    case.config(a=_cli())
    script = """
import sys
from pathlib import Path
from goodfence.review import runner
from goodfence.review.contract import CONTRACT_VERSION
def run(spec, pack, *args, **kwargs):
    report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\\nRESULT: NO_FINDINGS\\nCHECKED E0001\\n"
    return runner.ProviderRunResult(spec, "ok", report.encode(), ())
runner.run_provider = run
repo, config, out = map(Path, sys.argv[1:])
raise SystemExit(runner.run_review_cli(repo, with_providers="a", target_ref="main", providers_path=config, out_dir=out))
"""
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        result = subprocess.run(
            [sys.executable, "-c", script, str(case.repo), str(case.options["providers_path"]), str(case.out)],
            stdout=write_fd, stderr=subprocess.PIPE, timeout=5,
        )
    finally:
        os.close(write_fd)
    assert result.returncode == json.loads((case.out / _RECEIPT).read_bytes())["exit_code"] == 0, result.stderr
