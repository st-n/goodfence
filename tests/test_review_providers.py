"""Kill tests for `goodfence.review.providers` and `goodfence.review.http_child` using real loopback sockets."""

from __future__ import annotations

import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time

import pytest

from goodfence.review.contract import CONTRACT_VERSION, MAX_REPORT_BYTES, build_review_prompt
from goodfence.review.http_child import MAX_HTTP_RESPONSE_BYTES, ValidatedEndpoint, check_peer_ip, validate_endpoint_url
from goodfence.review.pack import EvidencePack, compute_pack_digest
from goodfence.review.providers import (
    FrameNonceCollisionError,
    ProviderSpec,
    _read_regular_capped,
    build_cli_argv,
    build_cli_env,
    build_http_child_env,
    frame_nonce_for_pack,
    load_providers_config,
    render_http_user_message,
    run_provider,
)
from goodfence.review.secrets import UserConfigError, clear


def _dummy_pack(extra_body: bytes = b"x = 1\n") -> EvidencePack:
    manifest = {
        "schema": "goodfence-pack/2",
        "base": "1" * 40,
        "head": "2" * 40,
        "budget": {},
        "patch": None,
        "entries": [
            {
                "id": "E0001",
                "path": "a.py",
                "status": "A",
                "required": True,
                "same_blob": False,
                "kind_base": "absent",
                "kind_head": "text",
                "lines_base": None,
                "lines_head": 1,
            }
        ],
        "non_text": [],
        "omitted": [],
        "context_dropped_symbols": [],
    }
    files = {
        "MANIFEST.json": clear((json.dumps(manifest) + "\n").encode("utf-8"), "MANIFEST.json"),
        "b/0001.head": clear(extra_body, "E0001:head"),
    }
    digest = compute_pack_digest(files)
    return EvidencePack("1" * 40, "2" * 40, digest, manifest, files, True, (), ())


def _start_test_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str, threading.Thread]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/v1", t


def test_http_child_real_loopback_slowloris_redirect_gzip_html_oversize_truncated_and_ok() -> None:
    """Real loopback HTTP kill tests: Slowloris SIGKILL, 302 no-follow, gzip, HTML, >256 KiB, truncated, valid 200."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    valid_report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nRESULT: NO_FINDINGS\nCHECKED E0001\n"

    captured: dict[str, object] = {"redirect_hits": 0, "last_headers": {}, "last_body": b""}
    mode_box = {"mode": "ok"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            if self.path == "/stolen":
                captured["redirect_hits"] = int(captured["redirect_hits"]) + 1
                self.send_response(200)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            captured["last_headers"] = {k.lower(): v for k, v in self.headers.items()}
            captured["last_body"] = body
            m = mode_box["mode"]

            if m == "slowloris":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2048")
                self.end_headers()
                try:
                    for _ in range(400):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.05)
                except OSError:
                    return
                return

            if m == "redirect":
                self.send_response(302)
                self.send_header("Location", "/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if m == "gzip":
                payload = gzip.compress(json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": valid_report}}]}).encode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if m == "html":
                payload = b"<html><body>gateway error</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if m == "oversize":
                # Stream > 256 KiB without Content-Length header to exercise read1() cap!
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                chunk = b" " * 16384
                try:
                    for _ in range((MAX_HTTP_RESPONSE_BYTES // 16384) + 2):
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except OSError:
                    return
                return

            if m == "truncated":
                payload = json.dumps({"choices": [{"finish_reason": "length", "message": {"content": valid_report}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            payload = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": valid_report}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv, base_url, _thr = _start_test_server(Handler)
    try:
        spec = ProviderSpec(
            name="loopback",
            kind="openai-compat",
            model="test-model",
            base_url=base_url,
            api_key_env="TEST_LOOPBACK_KEY",
            allow_http_loopback=True,
            origin=base_url.removesuffix("/v1"),
            isolation="api",
        )
        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
            "TEST_LOOPBACK_KEY": "tok-loopback-987654321",
            "OTHER_SECRET": "never-pass",
        }

        # 1. Valid 200 -> ok + verify headers & nonce-framed JSON body
        mode_box["mode"] = "ok"
        res_ok = run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env)
        assert res_ok.status == "ok" and res_ok.raw_report == valid_report.encode("utf-8")
        hdrs = captured["last_headers"]
        assert isinstance(hdrs, dict)
        assert hdrs["authorization"] == "Bearer tok-loopback-987654321"
        assert hdrs["accept-encoding"] == "identity"
        assert hdrs["content-type"] == "application/json"
        req_doc = json.loads(bytes(captured["last_body"]).decode("utf-8"))
        assert req_doc["model"] == "test-model" and req_doc["stream"] is False
        assert len(req_doc["messages"]) == 2
        nonce = frame_nonce_for_pack(pack.digest)
        assert f"<<<DATA E0001 head " in req_doc["messages"][1]["content"]
        assert f">>>END {nonce}" in req_doc["messages"][1]["content"]

        # 2. Probe d: Slowloris 1B/50ms drip killed at 0.50s deadline by SIGKILL!
        mode_box["mode"] = "slowloris"
        t0 = time.monotonic()
        res_slow = run_provider(spec, pack, prompt, timeout_s=0.50, base_env=env)
        dt = time.monotonic() - t0
        assert res_slow.status == "timeout"
        assert 0.40 <= dt < 2.0, f"Slowloris deadline missed: dt={dt:.3f}s"

        # 3. 302 redirect -> http-302 and 0 hits at redirect target!
        mode_box["mode"] = "redirect"
        res_302 = run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env)
        assert res_302.status == "http-302"
        assert captured["redirect_hits"] == 0

        # 4. Gzip -> bad-encoding
        mode_box["mode"] = "gzip"
        assert run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env).status == "bad-encoding"

        # 5. HTML -> bad-media-type
        mode_box["mode"] = "html"
        assert run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env).status == "bad-media-type"

        # 6. > 256 KiB -> response-too-large
        mode_box["mode"] = "oversize"
        assert run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env).status == "response-too-large"

        # 7. finish_reason="length" -> truncated
        mode_box["mode"] = "truncated"
        assert run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env).status == "truncated"
    finally:
        srv.shutdown()
        srv.server_close()


def test_providers_toml_fd_mode_symlink_unknown_key_literal_key_and_url_rules(tmp_path: Path) -> None:
    """`0644`, symlink, unknown key, literal key, and unsafe URLs all fail closed with `UserConfigError`."""
    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700)
    os.chmod(cfg_dir, 0o700)
    pfile = cfg_dir / "providers.toml"

    valid_toml = (
        "schema = 2\n\n"
        "[providers.claude-main]\n"
        'kind = "cli"\n'
        'client = "claude"\n'
        'model = "claude-sonnet-4-6"\n'
        'env_pass = ["ANTHROPIC_API_KEY"]\n\n'
        "[providers.codex-main]\n"
        'kind = "cli"\n'
        'client = "codex"\n'
        'model = "gpt-5"\n\n'
        "[providers.api-main]\n"
        'kind = "openai-compat"\n'
        'model = "model-x"\n'
        'base_url = "https://api.example.com/v1"\n'
        'api_key_env = "OPENAI_API_KEY"\n'
    )
    pfile.write_text(valid_toml, encoding="utf-8")
    os.chmod(pfile, 0o600)

    loaded = load_providers_config()
    assert set(loaded) == {"api-main", "claude-main", "codex-main"}
    assert loaded["claude-main"].isolation == "client"
    assert loaded["codex-main"].isolation == "none"
    assert loaded["api-main"].origin == "https://api.example.com"

    # 0644 refused
    os.chmod(pfile, 0o644)
    with pytest.raises(UserConfigError, match="0600"):
        load_providers_config()
    os.chmod(pfile, 0o600)

    # Symlink refused
    real_f = tmp_path / "real_providers.toml"
    real_f.write_text(valid_toml, encoding="utf-8")
    os.chmod(real_f, 0o600)
    pfile.unlink()
    pfile.symlink_to(real_f)
    with pytest.raises(UserConfigError):
        load_providers_config()
    pfile.unlink()

    # Unknown key (`header_env`) refused
    bad_key_toml = valid_toml + 'header_env = { X = "Y" }\n'
    pfile.write_text(bad_key_toml, encoding="utf-8")
    os.chmod(pfile, 0o600)
    with pytest.raises(UserConfigError, match="unknown"):
        load_providers_config()

    # Literal secret key in providers.toml refused!
    synth_key = "sk-" + "ant-" + ("A1b2C3d4E5f6G7h8I9j0K1l2")
    pfile.write_text(valid_toml + f'# {synth_key}\n', encoding="utf-8")
    os.chmod(pfile, 0o600)
    with pytest.raises(UserConfigError, match="secret") as exc_info:
        load_providers_config()
    assert synth_key not in str(exc_info.value)

    # URL validation kills
    bad_urls = [
        ("http://127.0.0.1:8080/v1", False),
        ("http://localhost:8080/v1", True),
        ("https://localhost/v1", False),
        ("https://user:pass@api.example.com/v1", False),
        ("https://api.example.com/v1?foo=bar", False),
        ("https://api.example.com/v1#frag", False),
        ("https://0.0.0.0/v1", False),
        ("https://169.254.169.254/v1", False),
        ("https://224.0.0.1/v1", False),
        ("https://2130706433/v1", False),
        ("https://0177.0.0.1/v1", False),
        ("http://192.168.1.5/v1", True),
    ]
    for url, allow_lb in bad_urls:
        with pytest.raises(ValueError):
            validate_endpoint_url(url, allow_http_loopback=allow_lb)

    assert check_peer_ip("127.0.0.1", scheme="http", allow_http_loopback=True) is True
    assert check_peer_ip("10.0.0.1", scheme="http", allow_http_loopback=True) is False
    assert check_peer_ip("169.254.169.254", scheme="https", allow_http_loopback=False) is False
    assert check_peer_ip("0.0.0.0", scheme="https", allow_http_loopback=False) is False
    assert check_peer_ip("fe80::1", scheme="https", allow_http_loopback=False) is False


def test_cli_argv_env_allowlist_missing_binary_and_nonce_collision(tmp_path: Path) -> None:
    """Exact CLI argv, env allowlist (`CLAUDECODE`/`PYTHONPATH` stripped), `client-not-found`, and nonce collision."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")

    c_spec = ProviderSpec("cl", "cli", "claude-sonnet-4-6", client="claude", env_pass=("MY_KEY",), isolation="client")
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
    assert http_env["API_KEY"] == "api-secret-value-5678"
    assert http_secs == (b"api-secret-value-5678",)

    # Missing binary returns clean `client-not-found` without traceback
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    res_nf = run_provider(c_spec, pack, prompt, timeout_s=5.0, base_env={"PATH": str(empty_bin), "HOME": str(tmp_path)})
    assert res_nf.status == "client-not-found"

    # Fake `claude` stub verifies private 0700 pack cwd and clean env at runtime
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
        timeout_s=5.0,
        base_env={**dirty_env, "PATH": f"{fake_bin}:/usr/bin:/bin"},
    )
    assert res_stub.status == "ok" and res_stub.raw_report is not None
    assert f"pack={pack.digest}".encode("ascii") in res_stub.raw_report

    # Fake `codex` stub verifies `-o <report>` reading and clean env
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
        timeout_s=5.0,
        base_env={**dirty_env, "PATH": f"{fake_bin}:/usr/bin:/bin"},
    )
    assert res_codex.status == "ok" and res_codex.raw_report is not None
    assert f"pack={pack.digest}".encode("ascii") in res_codex.raw_report

    # Nonce collision in pack blob raises FrameNonceCollisionError
    bad_pack = _dummy_pack(b"placeholder\n")
    nonce = frame_nonce_for_pack(bad_pack.digest)
    # Build a pack whose blob contains the exact nonce for its digest (override digest to simulate collision)
    colliding = EvidencePack(
        bad_pack.base, bad_pack.head, bad_pack.digest, bad_pack.manifest,
        {**bad_pack.files, "b/0001.head": clear(f"contains {nonce} here\n".encode("utf-8"), "E0001:head")},
        True, (), (),
    )
    with pytest.raises(FrameNonceCollisionError):
        render_http_user_message(colliding)
    # Unused ValidatedEndpoint.is_literal_ip field stays absent
    assert "is_literal_ip" not in ValidatedEndpoint.__dataclass_fields__


def _assert_pid_reaped(pid: int) -> None:
    import signal

    dead = False
    try:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                dead = True
                break
            time.sleep(0.02)
        assert dead, f"Background grandchild pid={pid} survived provider exit!"
    finally:
        if not dead:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_background_grandchild_reaped_even_on_normal_rc0_exit(tmp_path: Path) -> None:
    """Backgrounded same-session grandchild spawned by a CLI provider is reaped by `os.killpg` on normal exit."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    c_spec = ProviderSpec("cl", "cli", "claude-sonnet-4-6", client="claude", isolation="client")
    fake_bin = tmp_path / "gc_bin"
    fake_bin.mkdir()
    pidfile = tmp_path / "grandchild.pid"
    claude_stub = fake_bin / "claude"
    claude_stub.write_text(
        "#!/bin/sh\n"
        "sleep 300 </dev/null >/dev/null 2>&1 &\n"
        f'echo $! > "{pidfile}"\n'
        "cat >/dev/null\n"
        f'printf "REVIEW {CONTRACT_VERSION} pack={pack.digest}\\nRESULT: NO_FINDINGS\\nCHECKED E0001\\n"\n',
        encoding="utf-8",
    )
    os.chmod(claude_stub, 0o700)

    res = run_provider(
        c_spec, pack, prompt, timeout_s=5.0,
        base_env={"PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert res.status == "ok" and res.raw_report is not None
    _assert_pid_reaped(int(pidfile.read_text(encoding="utf-8").strip()))


def _write_cfg_file(body: str) -> Path:
    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    pfile = cfg_dir / "providers.toml"
    pfile.write_text(body, encoding="utf-8")
    os.chmod(pfile, 0o600)
    return pfile


def test_gemini_and_custom_config_validation_and_locked_argv(tmp_path: Path) -> None:
    """Validates `gemini` locked argv, `argv` key rejection on built-ins, NUL rejection, and `custom` placeholder rules."""
    valid_toml = (
        "schema = 2\n\n"
        "[providers.gem-main]\n"
        'kind = "cli"\n'
        'client = "gemini"\n'
        'model = "gemini-2.5-pro"\n'
        'env_pass = ["GEMINI_API_KEY"]\n\n'
        "[providers.cust-stdout]\n"
        'kind = "cli"\n'
        'client = "custom"\n'
        'model = "m-custom"\n'
        'argv = ["my-rev", "--model={model}", "--pack", "{pack_dir}"]\n'
        'env_pass = ["CUSTOM_TOKEN"]\n\n'
        "[providers.cust-file]\n"
        'kind = "cli"\n'
        'client = "custom"\n'
        'model = "m-file"\n'
        'argv = ["my-rev", "-m", "{model}", "-C", "{pack_dir}", "-o", "{out_file}"]\n'
    )
    _write_cfg_file(valid_toml)
    loaded = load_providers_config()
    gem = loaded["gem-main"]
    assert gem.isolation == "none" and gem.argv == () and gem.uses_out_file is False
    assert build_cli_argv(gem, pack_dir=tmp_path / "pack") == [
        "gemini", "-m", "gemini-2.5-pro", "--approval-mode=plan", "--output-format", "text", "-p", "",
    ]

    cust_s = loaded["cust-stdout"]
    assert cust_s.isolation == "none" and cust_s.uses_out_file is False
    gem_env, gem_secs = build_cli_env(gem, {"PATH": "/usr/bin", "HOME": str(tmp_path), "GEMINI_API_KEY": "gem-secret-val"})
    assert gem_env["GEMINI_CLI_TRUST_WORKSPACE"] == "true"
    assert gem_secs == (b"gem-secret-val",)
    assert b"true" not in gem_secs
    assert "GEMINI_CLI_TRUST_WORKSPACE" not in build_cli_env(cust_s, {"PATH": "/usr/bin"})[0]
    assert "GEMINI_CLI_TRUST_WORKSPACE" not in build_cli_env(
        ProviderSpec("cl", "cli", "claude-sonnet-4-5", client="claude"), {"PATH": "/usr/bin"}
    )[0]
    assert build_cli_argv(cust_s, pack_dir=tmp_path / "pack") == [
        "my-rev", "--model=m-custom", "--pack", str(tmp_path / "pack"),
    ]

    cust_f = loaded["cust-file"]
    assert cust_f.isolation == "none" and cust_f.uses_out_file is True
    assert build_cli_argv(cust_f, pack_dir=tmp_path / "pack", out_path=tmp_path / "r.md") == [
        "my-rev", "-m", "m-file", "-C", str(tmp_path / "pack"), "-o", str(tmp_path / "r.md"),
    ]
    with pytest.raises(ValueError, match="out_path"):
        build_cli_argv(cust_f, pack_dir=tmp_path / "pack")

    # Built-in CLI clients (`claude`, `codex`, `gemini`) reject `argv` as an unknown key
    for builtin_client in ("claude", "codex", "gemini"):
        _write_cfg_file(
            f'schema = 2\n[providers.bad]\nkind = "cli"\nclient = "{builtin_client}"\n'
            'model = "m"\nargv = ["tool"]\n'
        )
        with pytest.raises(UserConfigError, match="unknown keys: argv"):
            load_providers_config()

    # Invalid custom `argv` shapes, NUL bytes, placeholders in argv[0], unknown/format/unmatched braces
    bad_configs = [
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = []\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", 42]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", ""]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["", "--x"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["   ", "--x"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "a\\u0000b"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["to\\u0000ol"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "bad\\u0000m"\nargv = ["tool"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "gemini"\nmodel = "bad\\u0000m"\n',
        (
            'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "bad\\u0000m"\n'
            'base_url = "https://api.example.com/v1"\napi_key_env = "K"\n'
        ),
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["{model}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["{pack_dir}/bin"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["{out_file}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{foo}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{modle}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{model.__class__}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{model"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "model}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{{model}}"]\n',
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["tool", "{}"]\n',
    ]
    for cfg in bad_configs:
        _write_cfg_file(cfg)
        with pytest.raises(UserConfigError):
            load_providers_config()

    # Literal API secret embedded inside custom `argv` fails closed via secrets/2 without echoing secret
    synth_secret = "sk-" + "ant-" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
    _write_cfg_file(
        'schema = 2\n[providers.c]\nkind = "cli"\nclient = "custom"\nmodel = "m"\n'
        f'argv = ["tool", "--api-key", "{synth_secret}"]\n'
    )
    with pytest.raises(UserConfigError, match="secret") as exc_info:
        load_providers_config()
    assert synth_secret not in str(exc_info.value)


def test_gemini_and_custom_execution_stdout_outfile_shell_safety_and_reaping(tmp_path: Path) -> None:
    """Live stub tests for `gemini` and `custom` (stdout, `{out_file}`, no-shell metacharacters, symlink, reaping)."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    valid_report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nRESULT: NO_FINDINGS\nCHECKED E0001\n"

    # 1. Missing `gemini` binary -> clean `client-not-found`
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    gem_spec = ProviderSpec("gm", "cli", "gemini-2.5-pro", client="gemini", env_pass=("GEM_TOK",), isolation="none")
    res_nf = run_provider(gem_spec, pack, prompt, timeout_s=5.0, base_env={"PATH": str(empty_bin), "HOME": str(tmp_path)})
    assert res_nf.status == "client-not-found"

    # 2. Live `gemini` stub verifies locked argv, pack cwd, stdin prompt, env strip, and oversize stdout
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    gem_capture = tmp_path / "gem_capture.json"
    gem_stub = fake_bin / "gemini"
    gem_stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "data = sys.stdin.buffer.read()\n"
        f"open({str(gem_capture)!r}, 'w', encoding='utf-8').write(json.dumps({{\n"
        "  'argv': sys.argv[1:], 'cwd': os.getcwd(), 'has_manifest': os.path.isfile('MANIFEST.json'),\n"
        "  'stdin_len': len(data), 'claudecode': 'CLAUDECODE' in os.environ, 'gem_tok': os.environ.get('GEM_TOK'),\n"
        "  'unrelated': 'UNRELATED_SECRET' in os.environ,\n"
        "  'trust_workspace': os.environ.get('GEMINI_CLI_TRUST_WORKSPACE'),\n"
        "}))\n"
        "if os.environ.get('GEM_TOK') == 'oversize-mode':\n"
        f"    sys.stdout.buffer.write(b'X' * ({MAX_REPORT_BYTES} + 200))\n"
        "else:\n"
        f"    sys.stdout.write({valid_report!r})\n",
        encoding="utf-8",
    )
    os.chmod(gem_stub, 0o700)

    base_env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "CLAUDECODE": "1",
        "UNRELATED_SECRET": "do-not-leak",
        "GEM_TOK": "gem-canary-token-1234",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    res_gem = run_provider(gem_spec, pack, prompt, timeout_s=5.0, base_env=base_env)
    assert res_gem.status == "ok" and res_gem.raw_report == valid_report.encode("utf-8")
    assert res_gem.secret_env_values == (b"gem-canary-token-1234",)
    cap_gem = json.loads(gem_capture.read_text(encoding="utf-8"))
    assert cap_gem["argv"] == ["-m", "gemini-2.5-pro", "--approval-mode=plan", "--output-format", "text", "-p", ""]
    assert cap_gem["has_manifest"] is True
    assert cap_gem["stdin_len"] == len(prompt.data)
    assert cap_gem["claudecode"] is False and cap_gem["unrelated"] is False
    assert cap_gem["gem_tok"] == "gem-canary-token-1234"
    assert cap_gem["trust_workspace"] == "true"

    # Gemini oversize stdout returns raw_report > MAX_REPORT_BYTES so contract verifier marks `contract-invalid`
    res_gem_big = run_provider(gem_spec, pack, prompt, timeout_s=5.0, base_env={**base_env, "GEM_TOK": "oversize-mode"})
    assert res_gem_big.status == "ok" and res_gem_big.raw_report is not None
    assert len(res_gem_big.raw_report) == MAX_REPORT_BYTES + 1

    # 3. `custom` stdout mode: shell metacharacters & placeholder-like strings in `model` passed literally (`shell=False`),
    #    env_pass passed, CLAUDECODE stripped, background grandchild reaped by killpg, oversize capped
    custom_capture = tmp_path / "custom_capture.json"
    custom_pidfile = tmp_path / "custom_gc.pid"
    custom_tool = fake_bin / "custom-tool"
    custom_tool.write_text(
        f"#!{sys.executable}\n"
        "import json, os, subprocess, sys\n"
        "mode = os.environ.get('CUSTOM_MODE', 'stdout')\n"
        "stdin_b = sys.stdin.buffer.read()\n"
        "if mode == 'reap':\n"
        "    gc = subprocess.Popen(['sleep', '300'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        f"    open({str(custom_pidfile)!r}, 'w', encoding='utf-8').write(str(gc.pid))\n"
        f"open({str(custom_capture)!r}, 'w', encoding='utf-8').write(json.dumps({{\n"
        "  'argv': sys.argv[1:], 'cwd': os.getcwd(), 'has_manifest': os.path.isfile('MANIFEST.json'),\n"
        "  'stdin_hex': stdin_b.hex(), 'claudecode': 'CLAUDECODE' in os.environ,\n"
        "  'custom_tok': os.environ.get('CUSTOM_TOK'), 'unrelated': 'UNRELATED_SECRET' in os.environ,\n"
        "}))\n"
        "if mode == 'oversize':\n"
        f"    sys.stdout.buffer.write(b'Y' * ({MAX_REPORT_BYTES} + 200))\n"
        "elif mode == 'outfile':\n"
        "    out_idx = sys.argv.index('--out') + 1\n"
        f"    open(sys.argv[out_idx], 'w', encoding='utf-8').write({valid_report!r})\n"
        "elif mode == 'symlink':\n"
        "    out_idx = sys.argv.index('--out') + 1\n"
        "    target = os.path.join(os.path.dirname(sys.argv[out_idx]), 'real.md')\n"
        f"    open(target, 'w', encoding='utf-8').write({valid_report!r})\n"
        "    os.symlink(target, sys.argv[out_idx])\n"
        "elif mode == 'missing':\n"
        "    pass\n"
        "else:\n"
        f"    sys.stdout.write({valid_report!r})\n",
        encoding="utf-8",
    )
    os.chmod(custom_tool, 0o700)

    evil_model = "m;id|$(echo)`uname`{pack_dir}"
    cust_stdout_spec = ProviderSpec(
        "cs", "cli", evil_model, client="custom",
        env_pass=("CUSTOM_TOK", "CUSTOM_MODE"), isolation="none",
        argv=(str(custom_tool), "--flag=$(id)", "--semi=a; touch /tmp/x", "--model", "{model}", "--dir={pack_dir}"),
        uses_out_file=False,
    )
    c_env = {
        **base_env,
        "CUSTOM_TOK": "custom-canary-secret-5555",
        "CUSTOM_MODE": "reap",
    }
    res_cs = run_provider(cust_stdout_spec, pack, prompt, timeout_s=5.0, base_env=c_env)
    assert res_cs.status == "ok" and res_cs.raw_report == valid_report.encode("utf-8")
    cap_c = json.loads(custom_capture.read_text(encoding="utf-8"))
    assert cap_c["argv"] == ["--flag=$(id)", "--semi=a; touch /tmp/x", "--model", evil_model, f"--dir={cap_c['cwd']}"]
    assert cap_c["has_manifest"] is True
    assert bytes.fromhex(cap_c["stdin_hex"]) == prompt.data
    assert cap_c["claudecode"] is False and cap_c["unrelated"] is False
    assert cap_c["custom_tok"] == "custom-canary-secret-5555"

    # Verify background grandchild spawned by custom CLI was reaped by killpg
    _assert_pid_reaped(int(custom_pidfile.read_text(encoding="utf-8").strip()))

    # Custom stdout oversize -> capped at MAX_REPORT_BYTES + 1 for contract-invalid
    res_cs_big = run_provider(cust_stdout_spec, pack, prompt, timeout_s=5.0, base_env={**c_env, "CUSTOM_MODE": "oversize"})
    assert res_cs_big.status == "ok" and res_cs_big.raw_report is not None
    assert len(res_cs_big.raw_report) == MAX_REPORT_BYTES + 1

    # 4. `custom` `{out_file}` mode: valid file accepted; symlink refused; missing file -> error
    cust_file_spec = ProviderSpec(
        "cf", "cli", "m-out", client="custom",
        env_pass=("CUSTOM_MODE",), isolation="none",
        argv=(str(custom_tool), "--out", "{out_file}", "--dir", "{pack_dir}"),
        uses_out_file=True,
    )
    res_cf_ok = run_provider(cust_file_spec, pack, prompt, timeout_s=5.0, base_env={**c_env, "CUSTOM_MODE": "outfile"})
    assert res_cf_ok.status == "ok" and res_cf_ok.raw_report == valid_report.encode("utf-8")

    res_cf_sym = run_provider(cust_file_spec, pack, prompt, timeout_s=5.0, base_env={**c_env, "CUSTOM_MODE": "symlink"})
    assert res_cf_sym.status == "error" and res_cf_sym.raw_report is None

    res_cf_miss = run_provider(cust_file_spec, pack, prompt, timeout_s=5.0, base_env={**c_env, "CUSTOM_MODE": "missing"})
    assert res_cf_miss.status == "error" and res_cf_miss.raw_report is None


def test_build_cli_argv_direct_defense_in_depth_guards(tmp_path: Path) -> None:
    """Pins direct `build_cli_argv` guards when `ProviderSpec` is constructed without `load_providers_config`."""
    pack_dir = tmp_path / "pack"
    out_file = tmp_path / "out.md"

    # Invalid placeholder braces in custom argv[0]
    for bad_exe in ("{model}", "{pack_dir}/tool", "tool}", "t{o}ol"):
        spec = ProviderSpec("c0", "cli", "m", client="custom", argv=(bad_exe, "--flag"))
        with pytest.raises(ValueError, match=r"argv\[0\]"):
            build_cli_argv(spec, pack_dir=pack_dir, out_path=out_file)

    # Unknown placeholder in custom argv[1:]
    bad_ph = ProviderSpec("c1", "cli", "m", client="custom", argv=("my-rev", "--arg", "{foo}"))
    with pytest.raises(ValueError, match="unsupported custom placeholder"):
        build_cli_argv(bad_ph, pack_dir=pack_dir, out_path=out_file)

    # Empty custom argv
    empty_custom = ProviderSpec("c2", "cli", "m", client="custom", argv=())
    with pytest.raises(ValueError, match="non-empty argv"):
        build_cli_argv(empty_custom, pack_dir=pack_dir, out_path=out_file)

    # Codex without out_path and legacy keyword rejection
    codex_spec = ProviderSpec("cx", "cli", "m", client="codex")
    with pytest.raises(ValueError, match="out_path"):
        build_cli_argv(codex_spec, pack_dir=pack_dir)
    with pytest.raises(TypeError):
        build_cli_argv(codex_spec, pack_dir=pack_dir, codex_out_path=out_file)  # type: ignore[call-arg]

    # Unsupported CLI client
    bad_client = ProviderSpec("bad", "cli", "m", client="unknown")
    with pytest.raises(ValueError, match="unsupported CLI client"):
        build_cli_argv(bad_client, pack_dir=pack_dir, out_path=out_file)


def test_read_regular_capped_and_run_provider_reject_fifo_without_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIFOs at `_read_regular_capped`, custom `{out_file}`, and codex `-o` fail closed immediately and clean up TMPDIR."""
    # Direct unit test on `_read_regular_capped`
    reg = tmp_path / "regular.txt"
    reg.write_bytes(b"hello world")
    assert _read_regular_capped(reg, 64) == b"hello world"
    assert _read_regular_capped(reg, 5) == b"hello"

    sym = tmp_path / "regular.sym"
    sym.symlink_to(reg)
    assert _read_regular_capped(sym, 64) is None
    assert _read_regular_capped(tmp_path, 64) is None

    fifo = tmp_path / "output.fifo"
    os.mkfifo(fifo)
    fifo_box: dict[str, object] = {}

    def _probe_fifo() -> None:
        try:
            fifo_box["result"] = _read_regular_capped(fifo, 1024)
        except BaseException as exc:
            fifo_box["exc"] = exc

    probe_thr = threading.Thread(target=_probe_fifo, daemon=True)
    t0 = time.monotonic()
    probe_thr.start()
    probe_thr.join(timeout=2.0)
    assert not probe_thr.is_alive(), "_read_regular_capped blocked on FIFO"
    assert "exc" not in fifo_box
    assert fifo_box["result"] is None
    assert time.monotonic() - t0 < 1.0

    # `run_provider` with FIFO created by both `custom` (`{out_file}`) and `codex` (`-o`)
    isolated_tmp = tmp_path / "isolated_tmp"
    isolated_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(isolated_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)
    assert tempfile.gettempdir() == str(isolated_tmp)

    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    fake_bin = tmp_path / "fifo_bin"
    fake_bin.mkdir()
    recorded = tmp_path / "recorded_fifo_paths.txt"

    fifo_stub = fake_bin / "codex"
    fifo_stub.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "sys.stdin.buffer.read()\n"
        "flag = '-o' if '-o' in sys.argv else '--out'\n"
        "out_p = sys.argv[sys.argv.index(flag) + 1]\n"
        "os.mkfifo(out_p)\n"
        f"with open({str(recorded)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(out_p + '\\n')\n",
        encoding="utf-8",
    )
    os.chmod(fifo_stub, 0o700)

    env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "TMPDIR": str(isolated_tmp),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    specs = (
        ProviderSpec(
            "cf-fifo", "cli", "m-out", client="custom", isolation="none",
            argv=(str(fifo_stub), "--out", "{out_file}", "--dir", "{pack_dir}"),
            uses_out_file=True,
        ),
        ProviderSpec("cx-fifo", "cli", "gpt-5", client="codex", isolation="none"),
    )
    for spec in specs:
        t_start = time.monotonic()
        res = run_provider(spec, pack, prompt, timeout_s=5.0, base_env=env)
        elapsed = time.monotonic() - t_start
        assert res.status == "error" and res.raw_report is None
        assert elapsed < 3.0, f"FIFO output blocked provider {spec.name} for {elapsed:.3f}s"

    created_paths = [Path(line) for line in recorded.read_text(encoding="utf-8").splitlines() if line]
    assert len(created_paths) == 2
    for created in created_paths:
        assert created.parent.parent == isolated_tmp
        assert created.parent.name.startswith("goodfence-prov-")
        assert not created.parent.exists()
    assert list(isolated_tmp.glob("goodfence-prov-*")) == []


def test_readonly_teardown_short_timeout_and_nonzero_oversize_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pins read-only pack teardown without symlink chmod, sub-50ms timeout enforcement, and rc!=0 over oversize stdout."""
    pack = _dummy_pack()
    prompt = clear(build_review_prompt(pack.digest).encode("utf-8"), "prompt")
    valid_report = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\nRESULT: NO_FINDINGS\nCHECKED E0001\n"

    # 1. Read-only `pack_dir` (chmod 0500) + symlink to external 0444 file cleans TMPDIR and never chmods symlink target
    ro_tmp = tmp_path / "ro_tmp"
    ro_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(ro_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)

    outside_target = tmp_path / "outside_readonly.txt"
    outside_target.write_text("immutable", encoding="utf-8")
    os.chmod(outside_target, 0o444)

    fake_bin = tmp_path / "teardown_bin"
    fake_bin.mkdir()
    ro_stub = fake_bin / "ro-stub"
    ro_stub.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "sys.stdin.buffer.read()\n"
        "cwd = os.getcwd()\n"
        "sub = os.path.join(cwd, 'nested')\n"
        "os.mkdir(sub)\n"
        "f = os.path.join(sub, 'ro.txt')\n"
        "open(f, 'w', encoding='utf-8').write('x')\n"
        f"os.symlink({str(outside_target)!r}, os.path.join(cwd, 'ext_link'))\n"
        "os.chmod(f, 0o400)\n"
        "os.chmod(sub, 0o500)\n"
        "os.chmod(cwd, 0o500)\n"
        f"sys.stdout.write({valid_report!r})\n",
        encoding="utf-8",
    )
    os.chmod(ro_stub, 0o700)

    base_env = {"PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(ro_tmp), "PYTHONDONTWRITEBYTECODE": "1"}
    ro_spec = ProviderSpec("ro", "cli", "m", client="custom", argv=(str(ro_stub),), isolation="none")
    res_ro = run_provider(ro_spec, pack, prompt, timeout_s=5.0, base_env=base_env)
    assert res_ro.status == "ok" and res_ro.raw_report == valid_report.encode("utf-8")
    assert list(ro_tmp.glob("goodfence-prov-*")) == []
    assert stat.S_IMODE(os.stat(outside_target).st_mode) == 0o444
    os.chmod(outside_target, 0o600)

    # 2. Invalid timeouts raise ValueError; timeout_s=0.001 times out a 20 ms child (no 50 ms floor)
    for bad_timeout in (0.0, -0.1, float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="timeout_s"):
            run_provider(ro_spec, pack, prompt, timeout_s=bad_timeout, base_env=base_env)

    sleep_stub = fake_bin / "sleep-20ms"
    sleep_stub.write_text(
        "#!/bin/sh\n"
        "sleep 0.02\n"
        f'printf "REVIEW {CONTRACT_VERSION} pack={pack.digest}\\nRESULT: NO_FINDINGS\\nCHECKED E0001\\n"\n',
        encoding="utf-8",
    )
    os.chmod(sleep_stub, 0o700)
    sleep_spec = ProviderSpec("sl", "cli", "m", client="custom", argv=(str(sleep_stub),), isolation="none")
    assert run_provider(sleep_spec, pack, prompt, timeout_s=0.001, base_env=base_env).status == "timeout"
    assert run_provider(sleep_spec, pack, prompt, timeout_s=2.0, base_env=base_env).status == "ok"

    # 3. Nonzero exit + >64 KiB stdout records `error` (not `ok` / `contract-invalid`)
    fail_big_stub = fake_bin / "fail-big"
    fail_big_stub.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stdin.buffer.read()\n"
        "try:\n"
        f"    sys.stdout.buffer.write(b'E' * ({MAX_REPORT_BYTES} + 200))\n"
        "    sys.stdout.buffer.flush()\n"
        "except BrokenPipeError:\n"
        "    pass\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    os.chmod(fail_big_stub, 0o700)
    fail_big_spec = ProviderSpec("fb", "cli", "m", client="custom", argv=(str(fail_big_stub),), isolation="none")
    res_fb = run_provider(fail_big_spec, pack, prompt, timeout_s=5.0, base_env=base_env)
    assert res_fb.status == "error" and res_fb.raw_report is None


def test_cli_provider_resolves_symlinked_tmpdir_so_pack_dir_matches_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (macOS /var -> /private/var): `{pack_dir}` resolves symlinks to match child `os.getcwd()`."""
    import tempfile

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
    monkeypatch.setenv("TMPDIR", str(sym_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)
    spec = ProviderSpec("sym", "cli", "m", client="custom", argv=(str(tool), "{pack_dir}"), isolation="none")
    res = run_provider(spec, pack, prompt, timeout_s=5.0, base_env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
    assert res.status == "ok" and res.raw_report == valid_report.encode("utf-8")
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    assert cap["arg"] == cap["cwd"] and cap["arg"].startswith(str(real_tmp.resolve()))
