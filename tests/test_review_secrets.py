"""Kill tests for `goodfence.review.secrets` (`secrets/4`)."""

from __future__ import annotations

import base64
import gc
import hashlib
from itertools import islice, product
import os
from pathlib import Path
import random
import string
import subprocess
import threading
import time

import pytest

from goodfence.review.secrets import (
    _HEX64_RE,
    MAX_SCAN_BYTES,
    SCANNER_ID,
    SCANNER_VERSION,
    Cleared,
    SecretRefusal,
    UserConfigError,
    check_no_env_leak,
    clear,
    fixture_allowlist,
    load_allowlist,
    read_private_user_file,
)


@pytest.mark.parametrize("userinfo", [
    b"$" + b"{DB_USER}:" + b"Tr0ub4dor&3-ProdSecret99",
    b"q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQrTuVw:" + b"$EMPTY",
])
def test_url_templates_exempt_only_their_own_field(userinfo: bytes) -> None:
    with pytest.raises(SecretRefusal, match="url-cred"):
        clear(b"postgresql://" + userinfo + b"@db.internal:5432/prod", "url")
    for template in (b"$" + b"{DB_USER}", b"$" + b"{DB_USER}:$EMPTY", b"shortuser:$EMPTY"):
        clear(b"postgresql://" + template + b"@db.internal:5432/prod", "template")


@pytest.mark.parametrize("header", [b"PRIVATE KEY", b"RSA PRIVATE KEY"])
def test_unclosed_pem_allowlist_requires_full_body(header: bytes) -> None:
    begin = b"-----BEGIN " + header + b"-----"
    bare_identity = "pem:" + hashlib.sha256(begin).hexdigest()
    assert not fixture_allowlist(b'DOC = "' + begin + b'"\n')
    with pytest.raises(SecretRefusal, match="pem"):
        clear(begin, "bare", frozenset({bare_identity}))

    headers = b"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n" if header.startswith(b"RSA") else b""
    pem = begin + b" \t\n" + headers + b"\tQUJDREVGRw== \t\n  SElaS0w= \n"
    assert fixture_allowlist(pem) == ["pem:" + hashlib.sha256(pem.rstrip(b"\n")).hexdigest()]
    with pytest.raises(SecretRefusal, match="pem"):
        clear(pem, "private key", frozenset({bare_identity}))


def test_unclosed_openssl_generated_private_key(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
                   check=True, capture_output=True)
    begin, *body, end = key.read_bytes().splitlines()
    unclosed = begin + b" \n" + b"\n".join(body) + b"\n"
    subprocess.run(["openssl", "pkey", "-check", "-noout"], input=unclosed + end + b"\n", check=True, capture_output=True)
    allowed = frozenset({"pem:" + hashlib.sha256(begin).hexdigest()})
    with pytest.raises(SecretRefusal, match="pem"):
        clear(unclosed, "generated private key", allowed)


def test_distinct_low_entropy_url_scan_cost() -> None:
    alphabet = b"abcdefghijklmnopqrstuvwxyz"
    suffixes = islice(product(alphabet, repeat=6), MAX_SCAN_BYTES // 23 + 1)
    data = b"".join(b"a://1aaaaaaaaa%s@b\n" % bytes(suffix[::-1]) for suffix in suffixes)[:MAX_SCAN_BYTES]
    quarter = data[: MAX_SCAN_BYTES // 4]
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        start_q = time.process_time()
        assert len(clear(quarter, "near-miss-2m")) == len(quarter)
        elapsed_q = time.process_time() - start_q
        start = time.process_time()
        assert len(clear(data, "near-miss")) == MAX_SCAN_BYTES
        elapsed = time.process_time() - start
    finally:
        if was_enabled:
            gc.enable()
    assert elapsed < 5.0, f"8 MiB near-miss took {elapsed:.3f}s"
    assert elapsed <= max(elapsed_q * 6.5, 0.25), (
        f"url-cred scaled super-linearly: 2 MiB={elapsed_q:.3f}s, 8 MiB={elapsed:.3f}s"
    )


def _positives() -> list[tuple[str, bytes]]:
    """Synthetic positive samples constructed without unbroken credential literals."""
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
    """Clean scanner controls."""
    return [
        b"short_aws=" + b"AKIA" + b"123456789012345",
        b"short_gh=" + b"ghp_" + (b"a" * 35),
        b"short_ant=" + b"sk-" + b"ant-" + (b"a" * 19),
        b"short_oai=" + b"sk-" + (b"a" * 31) + b" prefixed=x_" + b"sk-" + (b"a" * 36),
        b"short_gcp=" + b"AIza" + (b"a" * 34),
        b"short_stripe_test=" + b"sk_test_" + (b"A" * 15),
        b"slack_bad=" + b"xoxz-12345678901234 " + b"xoxb-short",
        b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n",
        b"age_pub=age1" + (b"q" * 58) + b" short=" + b"AGE-SECRET-KEY-1" + (b"Q" * 57),
        b"short_jwt=eyJ1234567.eyJ12345678 no_second=eyJ12345678.abc12345678",
        (
            b"postgres://postgres:postgres@localhost/db\n"
            b"redis://Admin:ADMIN@127.0.0.1:6379\n"
            b"http://user:password@[::1]/\n"
            b"https://user:<password>@example.com\n"
            b"https://user:$DB_PASS@example.com\n"
            b"https://user:${DB_PASS}@example.com\n"
            b"https://user:{password}@example.com\n"
            b"https://user:%s@example.com\n"
        ),
    ]


def test_probe_a_all_20_positives_caught_and_redacted_and_11_negatives_pass() -> None:
    """All 20+ positives refuse with redacted rule/entry/line/sha256 (never secret bytes); 11 negatives pass."""
    assert SCANNER_ID == SCANNER_VERSION == "secrets/4"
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
    assert negatives
    for idx, sample in enumerate(negatives):
        cleared = clear(sample, f"neg:{idx}")
        assert isinstance(cleared, Cleared)
        assert cleared.data == sample
        assert len(cleared) == len(sample)
        assert cleared.sha256 == hashlib.sha256(sample).hexdigest()


def test_generated_assignment_credentials(tmp_path: Path) -> None:
    rng = random.Random(452)
    syntaxes = (
        "%s=%s", "  %s = %s", "export %s=%s", "EXPORT %s = %s", "%s: %s", "  - %s: %s",
        "%s='%s'", '%s = "%s"', '{"%s":"%s"}', "%s: '%s'",
    )
    hex_digits = "0123456789abcdef"
    pem = b"-----BEGIN " + b"PRIVATE KEY-----\n" + b"synthetic\n" + b"-----END " + b"PRIVATE KEY-----\n"
    encoded = base64.b64encode(pem).decode()
    for stem, syntax in product(("password", "passwd", "secret", "apikey", "api_key", "api-key", "token"), syntaxes):
        segments = ["".join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randint(1, 8)))
                    + rng.choice("_.-") for _ in range(rng.randrange(4))]
        key = "".join(segments) + stem + rng.choice(("", "_key", "-key"))
        key = rng.choice((str.upper, str.lower, str.title))(key)
        for alphabet, random_size, distinct in ((hex_digits, rng.randint(8, 56), 8), (string.ascii_letters, 8, 24)):
            chars = rng.sample(alphabet, distinct)
            chars.extend(rng.choices(hex_digits if distinct == 8 else string.digits, k=random_size))
            rng.shuffle(chars)
            value = "".join(chars)
            sample = (syntax % (key, value)).encode()
            with pytest.raises(SecretRefusal, match="assignment"):
                clear(sample, "generated")
            assert f"assignment:{hashlib.sha256(value.encode()).hexdigest()}" in fixture_allowlist(sample)
        assert any(item.startswith("b64-pem:") for item in fixture_allowlist((syntax % (key, encoded)).encode()))

    sample = encoded.encode()
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text(f"b64-pem:{hashlib.sha256(sample).hexdigest()}\n")
    allowlist.chmod(0o600)
    assert clear(sample, "fixture", allowlist=load_allowlist(allowlist)).data == sample


def test_assignment_negative_corpus() -> None:
    rng = random.Random(453)
    for key, length in product((b"sha256", b"password_hash", b"token_sha256", b"content_id"), (32, 40, 64)):
        for _ in range(8):
            value = "".join(rng.choices("0123456789abcdef", k=length)).encode()
            sample = key + b"=" + value
            assert clear(sample, "hash").data == sample
    lines = (
        b"cache_token = current_token", b"getpass = fallback_getpass", b"_token=_CLEAR_TOKEN",
        b'api_key = os.environ["APPLICATION_API_KEY"]', b"token = settings.SECRET_KEY",
        b"password=${VAR}", b"token=123e4567-e89b-12d3-a456-426614174000",
        b"https://" + b"0011223344556677" + b"@example.com/repo",
    )
    sample = b"\n".join(lines)
    assert clear(sample, "references").data == sample


@pytest.mark.parametrize("separator", [b"_", b".", b"-"])
def test_assignment_prefix_scan_scales_to_eight_mib(separator: bytes) -> None:
    durations = []
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        for size in (MAX_SCAN_BYTES // 4, MAX_SCAN_BYTES):
            prefix = b"password\n"
            sample = prefix + (b"a" + separator) * ((size - len(prefix)) // 2) + b"z"
            started = time.process_time()
            assert len(clear(sample, "long-key").data) == size
            durations.append(time.process_time() - started)
    finally:
        if was_enabled:
            gc.enable()
    small, large = durations
    assert large < 3.0 and large <= 6 * small + 0.25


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
    identity, = fixture_allowlist(doc_key)

    # Without allowlist -> refused
    with pytest.raises(SecretRefusal) as exc_info:
        clear(b"example = " + doc_key + b"\n", "README.md")
    assert exc_info.value.hits[0].sha256 != identity.split(":")[1]

    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700)
    os.chmod(cfg_dir, 0o700)
    al_path = cfg_dir / "review-allowlist.txt"
    al_path.write_text(f"# AWS official doc example key\n{identity}  # allowed\n", encoding="utf-8")
    os.chmod(al_path, 0o600)

    allowlist = load_allowlist()
    assert identity in allowlist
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
    assert identity in load_allowlist()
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
    al_path.write_text(f"{identity}\n", encoding="utf-8")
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
    real_target.write_text(identity + "\n", encoding="utf-8")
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
        check_no_env_leak(b"line1\nleaked: " + canary + b"\n", [canary], where="provider-a.report.txt")
    msg = str(exc_info.value)
    assert "env-leak" in msg
    assert "provider-a.report.txt:2" in msg
    assert hashlib.sha256(canary).hexdigest() not in msg
    assert canary.decode("ascii") not in msg

    # Trimmed and JSON-escaped env canaries >= 8 bytes are also refused without echoing
    ws_canary = "  CANARY-TRIM-987654  \n"
    with pytest.raises(SecretRefusal) as ws_exc:
        check_no_env_leak(b"leaked CANARY-TRIM-987654 here\n", [ws_canary], where="p.report.txt")
    assert "CANARY-TRIM-987654" not in str(ws_exc.value)

    esc_canary = 'CANARY-"QUOTE"\\BACK'
    with pytest.raises(SecretRefusal) as esc_exc:
        check_no_env_leak(b'{"leak":"CANARY-\\"QUOTE\\"\\\\BACK"}\n', [esc_canary], where="p.report.txt")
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

    # Full fixture identities also apply to decoded fields.
    identities = fixture_allowlist(decoded_secret.encode("ascii"))
    _put(
        f'schema = 2\n[providers.a]\nkind = "cli"\nclient = "custom"\nmodel = "m"\nargv = ["rev", "{escaped_secret}"]\n'
    )
    assert "a" in load_providers_config(allowlist=frozenset(identities))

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
