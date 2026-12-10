"""Kill tests for `goodfence.review.secrets` (`secrets/2`)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import threading
import time

import pytest

from goodfence.review.secrets import (
    _HEX64_RE,
    MAX_SCAN_BYTES,
    Cleared,
    SecretRefusal,
    UserConfigError,
    check_no_env_leak,
    clear,
    load_allowlist,
    read_private_user_file,
)


def _positives() -> list[tuple[str, bytes]]:
    """20 synthetic positive samples across all 11 rules (constructed dynamically to avoid static literal leaks)."""
    return [
        ("aws", b"key=" + b"AKIA" + b"IOSFODNN7EXAMPLE"),
        ("aws", b"key=" + b"ASIA" + b"1234567890ABCDEF"),
        ("github", b"tok=" + b"ghp_" + (b"A1b2C3d4E" * 4)),
        ("github", b"tok=" + b"gho_" + (b"Z9y8X7w6V" * 4)),
        ("github", b"tok=" + b"ghr_" + (b"M1n2O3p4Q5" * 4)),
        ("github", b"tok=" + b"github_pat_" + (b"ab12CD34_ef56GH78_ij90KL")),
        ("anthropic", b"k=" + b"sk-" + b"ant-" + (b"api03-AbCdEfGhIjKlMnOpQrStUvWx")),
        ("openai", b"k=" + b"sk-" + b"proj-" + (b"AbCdEfGhIjKlMnOpQrStUvWxYz01")),
        ("openai", b"k=" + b"sk-" + b"svcacct-" + (b"0123456789abcdefghijKLMN")),
        ("openai", b"k=" + b"sk-" + b"admin-" + (b"aB1cD2eF3gH4iJ5kL6mN7oP8")),
        ("openai", b"k=" + b"sk-" + (b"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")),
        ("google", b"k=" + b"AIza" + (b"SyD1234567890abcdefghijklmnopqrstuv")),
        ("stripe", b"k=" + b"sk_live_" + (b"51AbCdEfGhIjKlMnOpQrSt")),
        ("stripe", b"k=" + b"rk_live_" + (b"99ZzYyXxWwVvUuTtSsRrQq")),
        ("slack", b"k=" + b"xoxb-" + b"1234567890-abcdef123456"),
        ("pem", b"-----BEGIN " + b"PRIVATE KEY-----\nMIIE\n"),
        ("pem", b"-----BEGIN " + b"PGP PRIVATE KEY BLOCK-----\nbody\n"),
        ("age", b"k=" + b"AGE-SECRET-KEY-1" + (b"Q" * 58)),
        ("jwt", b"tok=" + b"eyJhbGciOiJIUzI1NiJ9" + b"." + b"eyJzdWIiOiIxMjM0NTY3ODkwIn0" + b".sig"),
        ("url-cred", b"dsn=postgres://svcuser:" + b"R3alS3cr3t99@db.internal:5432/prod"),
        ("url-cred", rb'{"url":"https:\/\/apiuser:' + rb'N0tPl4ceh0ld3r@api.example.com/v1"}'),
    ]


def _negatives() -> list[bytes]:
    """11+ negative control inputs that must pass `clear()` cleanly."""
    return [
        b"not_aws=X" + b"AKIA" + b"IOSFODNN7EXAMPLE short=" + b"AKIA" + b"123456789012345",
        b"short_gh=" + b"ghp_" + (b"a" * 35) + b" prefixed=my_" + b"ghp_" + (b"a" * 36),
        b"short_ant=" + b"sk-" + b"ant-" + (b"a" * 19) + b" prefixed=x_" + b"sk-" + b"ant-" + (b"a" * 24),
        b"short_oai=" + b"sk-" + (b"a" * 31) + b" prefixed=x_" + b"sk-" + (b"a" * 36),
        b"short_gcp=" + b"AIza" + (b"a" * 34),
        b"stripe_test=" + b"sk_test_" + (b"A" * 24),
        b"slack_bad=" + b"xoxz-12345678901234 " + b"xoxb-short",
        b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n",
        b"age_pub=age1" + (b"q" * 58) + b" short=" + b"AGE-SECRET-KEY-1" + (b"Q" * 57),
        b"short_jwt=eyJ1234567.eyJ12345678 no_second=eyJ12345678.abc12345678",
        (
            b"postgres://postgres:postgres@localhost/db\n"
            b"redis://Admin:ADMIN@cache.local:6379\n"
            b"https://user:password@example.com\n"
            b"https://user:PASSWD@example.com\n"
            b"https://user:pass@example.com\n"
            b"https://user:pwd@example.com\n"
            b"https://user:pw@example.com\n"
            b"https://user:secret@example.com\n"
            b"https://user:changeme@example.com\n"
            b"https://user:example@example.com\n"
            b"https://user:xxxx@example.com\n"
            b"https://user:****@example.com\n"
            b"https://user:<password>@example.com\n"
            b"https://user:$DB_PASS@example.com\n"
            b"https://user:${DB_PASS}@example.com\n"
            b"https://user:{password}@example.com\n"
            b"https://user:%s@example.com\n"
        ),
    ]


def test_probe_a_all_20_positives_caught_and_redacted_and_11_negatives_pass() -> None:
    """All 20+ positives refuse with redacted rule/entry/line/sha256 (never secret bytes); 11 negatives pass."""
    positives = _positives()
    assert len(positives) >= 20
    for idx, (expected_rule, sample) in enumerate(positives):
        payload = b"header line\n" + sample + b"\ntrailer\n"
        with pytest.raises(SecretRefusal) as exc_info:
            clear(payload, f"entry:{idx}")
        err = exc_info.value
        assert any(h.rule == expected_rule and h.line == 2 and h.where == f"entry:{idx}" for h in err.hits), (
            expected_rule,
            err.hits,
        )
        msg = str(err)
        assert expected_rule in msg
        assert f"entry:{idx}:2" in msg
        assert "sha256=" in msg
        # Matched secret substring must NEVER appear in the refusal message
        secret_core = sample.split(b"=", 1)[-1].strip()
        assert secret_core.decode("ascii") not in msg, f"Secret bytes leaked into refusal message: {msg}"

    negatives = _negatives()
    assert len(negatives) >= 11
    for idx, sample in enumerate(negatives):
        cleared = clear(sample, f"neg:{idx}")
        assert isinstance(cleared, Cleared)
        assert cleared.data == sample
        assert len(cleared) == len(sample)
        assert cleared.sha256 == hashlib.sha256(sample).hexdigest()


def test_unchunked_2mib_boundary_over_8mib_refusal_and_cleared_opacity() -> None:
    """Unchunked 2 MiB scan catches secret across 64 KiB boundary; >8 MiB refuses; Cleared cannot be forged."""
    buf = bytearray(b"a" * (2 << 20))
    decoy = b"AKIA" + b"SHORT123"
    buf[61438 : 61438 + len(decoy)] = decoy
    overlong_aws = b"AKIA" + b"0123456789ABCDEF9999"
    buf[65516 : 65516 + len(overlong_aws)] = overlong_aws

    with pytest.raises(SecretRefusal) as exc_info:
        clear(bytes(buf), "boundary.txt")
    assert [h.rule for h in exc_info.value.hits] == ["aws"]

    with pytest.raises(SecretRefusal, match="exceeds"):
        clear(b"x" * (MAX_SCAN_BYTES + 1), "too-big.bin")

    with pytest.raises(TypeError):
        Cleared(b"unscanned", "forge")

    c = clear(b"hello-world-secret-free", "ok.txt")
    assert "hello-world-secret-free" not in repr(c)


def test_adversarial_2mib_inputs_no_backtracking_blowup() -> None:
    """10 adversarial 2 MiB inputs covering all rule prefixes scan cleanly in < 1.0s each."""
    size = 2 << 20
    patterns = [
        b"AKIA" + b"a" * 16,
        b"ghp_" + b"a" * 35 + b"!",
        b"sk-ant-" + b"a" * 19 + b"!",
        b"sk-proj-" + b"a" * 19 + b"!",
        b"AIza" + b"a" * 34 + b"!",
        b"sk_live_" + b"a" * 15 + b"!",
        b"xoxb-" + b"a" * 9 + b"!",
        b"-----BEGIN " + b"A" * 41 + b"PRIVATE KEY-----",
        b"eyJ" + b"a" * 256 + b".!",
        b"https://" + b"u" * 120 + b":" + b"p" * 250 + b" ",
    ]
    worst = 0.0
    for idx, atom in enumerate(patterns):
        reps = (size // len(atom)) + 1
        buf = (atom * reps)[:size]
        t0 = time.monotonic()
        cleared = clear(buf, f"adv:{idx}")
        dt = time.monotonic() - t0
        assert len(cleared) == size
        worst = max(worst, dt)
        assert dt < 1.0, f"Adversarial pattern {idx} took {dt:.3f}s (>= 1.0s)"


def test_allowlist_skips_matching_sha256_and_enforces_private_config_fd_checks(tmp_path: Path) -> None:
    """Doc key allowlisted by SHA-256 in 0600 `~/.config/goodfence/review-allowlist.txt`; insecure files rejected."""
    doc_key = b"AKIA" + b"IOSFODNN7EXAMPLE"
    doc_sha = hashlib.sha256(doc_key).hexdigest()

    # Without allowlist -> refused
    with pytest.raises(SecretRefusal) as exc_info:
        clear(b"example = " + doc_key + b"\n", "README.md")
    assert exc_info.value.hits[0].sha256 == doc_sha

    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700)
    os.chmod(cfg_dir, 0o700)
    al_path = cfg_dir / "review-allowlist.txt"
    al_path.write_text(f"# AWS official doc example key\n{doc_sha}  # allowed\n", encoding="utf-8")
    os.chmod(al_path, 0o600)

    allowlist = load_allowlist()
    assert doc_sha in allowlist
    cleared = clear(b"example = " + doc_key + b"\n", "README.md", allowlist=allowlist)
    assert len(cleared) > 0

    # Other unallowlisted key still refused
    other_key = b"ASIA" + b"9999888877776666"
    with pytest.raises(SecretRefusal):
        clear(other_key, "README.md", allowlist=allowlist)

    # 0644 mode rejected
    os.chmod(al_path, 0o644)
    with pytest.raises(UserConfigError, match="0600"):
        load_allowlist()
    # 0700 executable mode rejected; 0400 read-only owner mode accepted
    os.chmod(al_path, 0o700)
    with pytest.raises(UserConfigError, match="0600"):
        load_allowlist()
    os.chmod(al_path, 0o400)
    assert doc_sha in load_allowlist()
    os.chmod(al_path, 0o600)

    # FIFO at review-allowlist.txt fails closed immediately without blocking
    al_path.unlink()
    os.mkfifo(al_path)
    fifo_box: dict[str, object] = {}

    def _read_fifo_allowlist() -> None:
        try:
            fifo_box["res"] = load_allowlist()
        except BaseException as exc:
            fifo_box["exc"] = exc

    thr = threading.Thread(target=_read_fifo_allowlist, daemon=True)
    thr.start()
    thr.join(timeout=2.0)
    assert not thr.is_alive(), "load_allowlist blocked on FIFO"
    assert isinstance(fifo_box.get("exc"), UserConfigError)
    al_path.unlink()
    al_path.write_text(f"{doc_sha}\n", encoding="utf-8")
    os.chmod(al_path, 0o600)

    # _HEX64_RE rejects trailing newline
    assert _HEX64_RE.match("a" * 64) is not None
    assert _HEX64_RE.match(("a" * 64) + "\n") is None

    # Group-writable parent dir rejected
    os.chmod(cfg_dir, 0o770)
    with pytest.raises(UserConfigError, match="writable"):
        load_allowlist()
    os.chmod(cfg_dir, 0o700)

    # Symlink leaf rejected (even when optional)
    real_target = tmp_path / "real-allowlist.txt"
    real_target.write_text(doc_sha + "\n", encoding="utf-8")
    os.chmod(real_target, 0o600)
    al_path.unlink()
    al_path.symlink_to(real_target)
    with pytest.raises(UserConfigError):
        load_allowlist()
    al_path.unlink()

    # Invalid hex entry rejected
    al_path.write_text("not-a-sha256\n", encoding="utf-8")
    os.chmod(al_path, 0o600)
    with pytest.raises(UserConfigError, match="SHA-256"):
        load_allowlist()

    # Missing required file rejected; missing optional returns None
    al_path.unlink()
    assert load_allowlist() == frozenset()
    assert read_private_user_file(al_path, required=False) is None
    with pytest.raises(UserConfigError, match="missing"):
        read_private_user_file(al_path, required=True)


def test_check_no_env_leak_rejects_canary_without_echoing_it() -> None:
    """`check_no_env_leak` rejects >= 8-byte configured env values and never prints them; ignores < 8 bytes."""
    canary = b"CANARY-TOKEN-9f8e7d6c5b"
    short_val = b"1234567"

    # Short env value (< 8 bytes) ignored
    check_no_env_leak(b"report mentions 1234567 safely", [short_val, canary])

    # Canary >= 8 bytes rejected without echoing canary bytes
    with pytest.raises(SecretRefusal) as exc_info:
        check_no_env_leak(b"line1\nleaked: " + canary + b"\n", [canary], where="provider-a.report.md")
    msg = str(exc_info.value)
    assert "env-leak" in msg
    assert "provider-a.report.md:2" in msg
    assert hashlib.sha256(canary).hexdigest() in msg
    assert canary.decode("ascii") not in msg

    # Trimmed and JSON-escaped env canaries >= 8 bytes are also refused without echoing
    ws_canary = "  CANARY-TRIM-987654  \n"
    with pytest.raises(SecretRefusal) as ws_exc:
        check_no_env_leak(b"leaked CANARY-TRIM-987654 here\n", [ws_canary], where="p.report.md")
    assert "CANARY-TRIM-987654" not in str(ws_exc.value)

    esc_canary = 'CANARY-"QUOTE"\\BACK'
    with pytest.raises(SecretRefusal) as esc_exc:
        check_no_env_leak(b'{"leak":"CANARY-\\"QUOTE\\"\\\\BACK"}\n', [esc_canary], where="p.report.md")
    assert esc_canary not in str(esc_exc.value)

    # Negative control: trimmed core < 8 bytes does NOT trigger false positive on short substring
    check_no_env_leak(b"mentions abc safely\n", ["   abc   "])
    # Unused Cleared.where attribute stays absent
    assert not hasattr(Cleared, "where")


def test_providers_config_hardening_escapes_model_env_modes_and_fifo() -> None:
    """Pins decoded-field secret scan, model/env/name validation, 0700 vs 0400 modes, and non-blocking FIFO config."""
    from goodfence.review.providers import ProviderSpec, build_http_child_env, load_providers_config

    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    pfile = cfg_dir / "providers.toml"

    def _put(body: str) -> None:
        pfile.write_text(body, encoding="utf-8")
        os.chmod(pfile, 0o600)

    # 1. Legitimate model names and 0400/0600 modes succeed; 0700 executable config fails closed
    _put(
        "schema = 2\n\n"
        '[providers.p-cl]\nkind = "cli"\nclient = "claude"\nmodel = "claude-sonnet-4-5"\n\n'
        '[providers.p-cx]\nkind = "cli"\nclient = "codex"\nmodel = "gpt-5"\n\n'
        '[providers.p-gm]\nkind = "cli"\nclient = "gemini"\nmodel = "gemini-2.5-pro"\n\n'
        '[providers.p-cu]\nkind = "cli"\nclient = "custom"\nmodel = "org/model:tag"\n'
        'argv = ["rev", "--model={model}"]\n'
    )
    assert set(load_providers_config()) == {"p-cl", "p-cx", "p-gm", "p-cu"}

    os.chmod(pfile, 0o400)
    assert set(load_providers_config()) == {"p-cl", "p-cx", "p-gm", "p-cu"}

    os.chmod(pfile, 0o700)
    with pytest.raises(UserConfigError, match="0600"):
        load_providers_config()
    os.chmod(pfile, 0o600)

    # 2. TOML unicode-escaped and multiline-split secrets in decoded `model`, `argv`, and `base_url` are caught
    decoded_secret = "sk-" + "ant-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    escaped_secret = "\\u0073k-" + "ant-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    split_secret = '"""\\\n' + "sk-\\\n" + "ant-A1b2C3d4E5f6G7h8I9j0K1l2" + '"""'
    url_secret_esc = "https://u:\\u00523alS3cr3t99@api.example.com/v1"
    for bad_secret_toml in (
        f'schema = 2\n[providers.m]\nkind = "cli"\nclient = "claude"\nmodel = "{escaped_secret}"\n',
        f'schema = 2\n[providers.a]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["rev", "--key={escaped_secret}"]\n',
        f'schema = 2\n[providers.s]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["rev", {split_secret}]\n',
        (
            'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "m"\n'
            f'base_url = "{url_secret_esc}"\napi_key_env = "OPENAI_API_KEY"\n'
        ),
    ):
        _put(bad_secret_toml)
        with pytest.raises(UserConfigError, match="secret") as exc_info:
            load_providers_config()
        assert decoded_secret not in str(exc_info.value)

    # Allowlist SHA-256 passes cleanly through decoded-field checks too
    allow_sha = hashlib.sha256(decoded_secret.encode("ascii")).hexdigest()
    _put(
        f'schema = 2\n[providers.a]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["rev", "{escaped_secret}"]\n'
    )
    assert "a" in load_providers_config(allowlist=frozenset({allow_sha}))

    # 3. Option-like, whitespace, newline, and control-character `model` values rejected
    for bad_model in (
        '"--version"',
        '"-x"',
        '"gpt 5"',
        '"gpt\\t5"',
        '"gpt\\n5"',
        '"gpt\\u001f5"',
        '"gpt\\u007f5"',
        '" gpt-5"',
        '"gpt-5 "',
    ):
        _put(f'schema = 2\n[providers.b]\nkind = "cli"\nclient = "claude"\nmodel = {bad_model}\n')
        with pytest.raises(UserConfigError):
            load_providers_config()

    # 4. Forbidden `api_key_env` (`PYTHON*`, `CLAUDECODE`) and trailing `\n` in names/env vars rejected
    for bad_cfg in (
        'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "m"\nbase_url = "https://api.example.com/v1"\napi_key_env = "PYTHONUNBUFFERED"\n',
        'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "m"\nbase_url = "https://api.example.com/v1"\napi_key_env = "PYTHONPATH"\n',
        'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "m"\nbase_url = "https://api.example.com/v1"\napi_key_env = "CLAUDECODE"\n',
        'schema = 2\n[providers."bad\\n"]\nkind = "cli"\nclient = "claude"\nmodel = "m"\n',
        'schema = 2\n[providers.p]\nkind = "cli"\nclient = "claude"\nmodel = "m"\nenv_pass = ["OK_VAR\\n"]\n',
        'schema = 2\n[providers.h]\nkind = "openai-compat"\nmodel = "m"\nbase_url = "https://api.example.com/v1"\napi_key_env = "OK_VAR\\n"\n',
    ):
        _put(bad_cfg)
        with pytest.raises(UserConfigError):
            load_providers_config()

    for forbidden_var in ("PYTHONUNBUFFERED", "PYTHONPATH", "CLAUDECODE"):
        h_bad = ProviderSpec(
            "hb", "openai-compat", "m",
            base_url="https://api.example.com/v1", api_key_env=forbidden_var, origin="https://api.example.com",
        )
        assert build_http_child_env(h_bad, {forbidden_var: "1", "PATH": "/usr/bin"}) is None

    # 5. FIFO at providers.toml fails closed immediately inside a bounded daemon thread
    pfile.unlink()
    os.mkfifo(pfile)
    cfg_box: dict[str, object] = {}

    def _load_fifo_cfg() -> None:
        try:
            cfg_box["res"] = load_providers_config()
        except BaseException as exc:
            cfg_box["exc"] = exc

    cfg_thr = threading.Thread(target=_load_fifo_cfg, daemon=True)
    cfg_thr.start()
    cfg_thr.join(timeout=2.0)
    assert not cfg_thr.is_alive(), "load_providers_config blocked on FIFO"
    assert isinstance(cfg_box.get("exc"), UserConfigError)
    pfile.unlink()
