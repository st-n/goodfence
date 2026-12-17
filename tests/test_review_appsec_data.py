"""Regression tests for the outbound review data boundary."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import hashlib
import hmac
from itertools import product
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
from time import perf_counter, process_time
from types import MappingProxyType
import unicodedata
from urllib.parse import quote_from_bytes, quote_plus

import pytest

from goodfence.agent.safeio import state_dir_path
from goodfence.cli import main
from goodfence.config import CONFIG_REL
from goodfence.review import pack as packs, providers, secrets
from goodfence.review.contract import CONTRACT_VERSION, build_review_prompt, verify_report
from goodfence.review.pack import EvidencePack, PackGitError, PackScopeRefusal, build_evidence_pack, pack_inventory
from goodfence.review.providers import ProviderSettings, ProviderSpec, _read_regular_capped, run_provider
from goodfence.review.secrets import SecretRefusal, UserConfigError, clear, fixture_allowlist
from tests._kit import git_commit_all, git_init_and_commit, git_run
from tests.test_review_providers import _dummy_pack

FILL = b"q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQrTuVw"
PAT = b"ghp_" + FILL[:36]
ANT = b"sk-ant-api03-" + FILL
PEM_START = b"-----BEGIN " + b"RSA PRIVATE KEY-----"
PEM_END = b"-----END " + b"RSA PRIVATE KEY-----"
PEM = b"\n".join((PEM_START, b"MIIEsynthetic" + FILL, PEM_END))
PPK = b"PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + FILL


def _jwt(header: bytes = b'{"alg":"HS256","typ":"JWT"}') -> bytes:
    payload = b'{"sub":"1234567890","admin":true}'
    encoded = [base64.urlsafe_b64encode(part).rstrip(b"=") for part in (header, payload)]
    return b".".join((*encoded, b"sig" + FILL))


JWT = _jwt()
FABLE = [
    ("github", PAT),
    ("pem", PEM.replace(b"\n", b"\r\n")),
    ("pem", b'{"private_key": "' + PEM.replace(b"\n", rb"\n") + b'"}'),
    ("anthropic", b"\xef\xbb\xbf" + ANT),
    ("jwt", JWT),
    ("url-cred", b"postgresql://svc:" + FILL[:20] + b"@db.internal/x"),
    ("github", b"export KEY_" + PAT),
    ("anthropic", b"hdr: x-" + ANT),
    ("b64-gh", base64.b64encode(PAT)),
    ("pct-pem", quote_from_bytes(PEM).encode()),
    ("jwt", _jwt(b'{"alg":"RS256","typ":"JWT","kid":"' + b"k" * 266 + b'"}')),
    ("url-cred", b"https://svc:" + (FILL * 8)[:300] + b"@host/x"),
    ("url-cred", b"https://" + FILL + b"@git.internal/r.git"),
    ("aws-secret", b"aws_secret_access_key = " + FILL),
    ("assignment", b'DB_' + b'PASSWORD' + b' = "Tr0ub4dor&3-synthetic"'),
    ("auth", b"Authorization: Bearer " + FILL),
    ("auth", b"Authorization: Basic " + base64.b64encode(b"admin:" + FILL[:16])),
    ("gitlab", b"glpat-" + FILL[:20]),
    ("npm", b"//registry.npmjs.org/:_authToken=npm_" + FILL[:36]),
    ("slack", b"xoxe-1-" + FILL),
    ("hook", b"https://hooks.slack.com/services/T00000000/B00000000/" + FILL[:24]),
    ("openrouter", b"sk-or-v1-" + (FILL * 2)[:64].lower()),
    ("azure", b"AccountKey=" + base64.b64encode((FILL * 2)[:64]) + b";"),
    ("hf", b"hf_" + FILL[:34]),
    ("stripe", b"sk_test_" + FILL[:24]),
    ("ppk", PPK),
    ("wide-pem", PEM.decode().encode("utf-16-le")),
]
EXTRA = [
    (rule, b"left_" + prefix + value)
    for rule, prefix, value in (
        *(("github", b"gh" + bytes([kind]) + b"_", FILL) for kind in b"pousr"),
        ("github", b"github_pat_", FILL), ("anthropic", b"sk-ant-", FILL),
        *(("openai", b"sk-" + name + b"-", FILL) for name in (b"proj", b"svcacct", b"admin")),
        ("google", b"AIza", FILL), ("aws", b"AKIA", FILL.upper()), ("aws", b"ASIA", FILL.upper()),
        ("stripe", b"sk_live_", FILL), ("stripe", b"rk_live_", FILL), ("stripe", b"rk_test_", FILL),
        ("age", b"AGE-SECRET-KEY-1", b"X" * 58),
        *(("slack", b"xox" + bytes([kind]) + b"-", FILL) for kind in b"aboprs"),
        ("slack", b"xapp-", FILL), ("slack", b"xoxe-", FILL), ("gitlab", b"glpat-", FILL),
        ("npm", b"npm_", FILL), ("hf", b"hf_", FILL), ("openrouter", b"sk-or-v1-", FILL),
        ("stripe-hook", b"whsec_", FILL), ("oauth", b"ya29.", FILL),
    )
] + [
    ("oauth", b"1//0" + FILL + b"x"),
    ("oauth", b'refresh_token="1//0' + FILL + b'x"'),
    ("openai", b"sk-" + FILL),
    ("npm-auth", b"//r/:_authToken=" + FILL),
    *(("pypirc", b"[" + section + b"]\npassword = plain value")
      for section in (b"pypi", b"testpypi", b"distutils", b"server-login")),
    ("oauth-secret", b"CLIENT_SECRET=" + FILL),
    ("aws-session", b"AWS_SESSION_TOKEN=" + FILL),
    ("url-cred", rb"https:\/\/user:" + b"password@host/x"),
    ("url-cred", b"https://same:" + b"same@host"),
    *(("url-cred", b"https://user:" + value + b"@example.com") for value in (b"secret", b"changeme")),
    *(("assignment", key + b"='" + FILL + b"'")
      for key in (b"password", b"secret", b"api_key", b"api-key", b"apikey", b"token")),
    ("assignment", b"password: " + FILL),
    ("assignment", b"[service]\ntoken = " + FILL),
    ("b64-gh", base64.b64encode(PAT + b"\n")),
    ("b64-gh", base64.b64encode(PAT[:18] + b"\r\n" + PAT[18:])),
    ("b64-gh", base64.b64encode(b"x-access-token:" + PAT)),
    ("b64-gh", base64.b64encode(b"xx" + ANT)),
    ("pct-pem", quote_plus(PEM).encode()),
    ("auth", b'.header("Authorization", "Bearer ' + FILL + b'")'),
    ("jwt", JWT + b".extra"),
    ("jwt", _jwt(b'{"alg":"none"}').rsplit(b".", 1)[0] + b"."),
]


@pytest.mark.parametrize(("rule", "data"), FABLE + EXTRA,
                         ids=[f"Fable-{n:02d}" for n in range(1, 28)] + [r for r, _ in EXTRA])
def test_rule_corpus(rule: str, data: bytes) -> None:
    with pytest.raises(SecretRefusal) as refused:
        clear(data, "fixture")
    assert rule in {hit.rule for hit in refused.value.hits}
    identities = fixture_allowlist(data)
    assert identities == sorted(set(identities))
    assert any(identity.startswith(rule + ":") for identity in identities)
    assert clear(data, "fixture", frozenset(identities)).data == data


CLEAN = (
    b'token = os.getenv("API_TOKEN_V2")',
    b'password = os.environ["DB_PASS_1"]',
    b'token = hashlib.sha256(x).hexdigest()',
    b'token: Uint8Array<ArrayBuffer>',
    b'token: function.value',
    b'token = "550e8400-e29b-41d4-a716-446655440000"',
    b'token = "https://oauth2.googleapis.com/token"',
    b'token = "arn:aws:secretsmanager:us-east-1:123456789012:secret:Test"',
    b'keyJsonSchema.properties.id',
    b'surveyJobConfig.retry.maxAttempts',
    b'ssh://claude-agent-deploy@host/repo',
    b"[arbitrary]\npassword = plain value",
    b'1//' + b'0' * 39,
    b'1//' + b'a' * 80,
    b'v1//0' + FILL + b'x',
    b'PuTTY-User-Key-File-' + b'3: ssh-ed25519',
    *(b"https://user:" + val + b"@host/repo"
      for val in (b"{PASS}", b"${PASS}", b"$VAR", b"%s", b"<password>", b"[password]")),
    *(b"https://user:" + FILL + b"@" + host + b"/repo" for host in (b"localhost", b"127.0.0.1", b"[::1]")),
    b"x_sk-" + FILL,
)


def test_clean_source_and_snippets() -> None:
    root = Path(__file__).resolve().parents[1]
    source = [*sorted((root / "src/goodfence").rglob("*.py")), *sorted((root / "tests").glob("*.py"))]
    # Two explicit credential literals in the provider test intentionally trip these rules.
    provider_fixtures = (b"https://user:" + b"pass@api.example.com", b"api-" + b"secret-value-" + b"5678")
    runner_fixtures = (b"valid-mock-key-123456", b"STAGING-CLI-SECRET-77665544", b"STAGING-HTTP-SECRET-33221100")
    for path in source:
        data = path.read_bytes()
        if path.name in ("test_review_providers.py", "test_review_appsec_egress.py"):
            for fixture in provider_fixtures:
                data = data.replace(fixture, b"fixture")
        if path.name == "test_review_runner.py":
            for fixture in runner_fixtures:
                data = data.replace(fixture, b"fixture")
        assert fixture_allowlist(data) == [], path.name

    assert fixture_allowlist(b"\n".join(CLEAN)) == []
    rng = random.Random(130)
    lock = b"\n".join(b'"integrity": "sha512-' + base64.b64encode(rng.randbytes(64)) + b'"' for _ in range(12000))
    assert fixture_allowlist(lock) == []


NEAR_MISSES = {
    "aws": b"AKIA" + b"a" * 16 + b" ASIA" + b"z" * 16 + b" ",
    "github": b"ghp_" + b"a" * 35 + b"!github_pat_" + b"a" * 21 + b"!",
    "anthropic": b"sk-ant-" + b"a" * 19 + b"!",
    "openai": b"sk-admin-" + b"a" * 19 + b"!sk-" + b"a" * 31 + b"!",
    "google": b"AIza" + b"a" * 34 + b"!",
    "stripe": b"rk_live_" + b"a" * 15 + b"!sk_test_" + b"a" * 15 + b"!",
    "slack": b"xoxe-" + b"a" * 9 + b"!xapp-" + b"a" * 9 + b"!xoxb-" + b"a" * 9 + b"!",
    "age": b"AGE-SECRET-KEY-1" + b"A" * 57 + b"!",
    "vendor": b"glpat-" + b"a" * 19 + b"!npm_" + b"a" * 35 + b"!hf_" + b"a" * 19 + b"!sk-or-v1-" + b"a" * 31 + b"!",
    "oauth-hook": b"whsec_" + b"a" * 15 + b"!ya29." + b"a" * 15 + b"!1//0" + b"a" * 39 + b"!",
    "webhook": b"HTTPS://HOOKS.SLACK.COM/services/T0/B0/" + b"z" * 11 + b"!",
    "ppk": b"PuTTY-User-Key-File-3333:\nPrivate-Lines: invalid\n",
    "jwt": b"eyJ" + b"a" * 300 + b".abc!",
    "jwt-dense": b"eyJeyJ",
    "url": b"https://" + b"u" * 120 + b":" + b"p" * 300 + b" #@ ",
    "json-url": rb"https:\/\/" + b"a" * 24 + b" #@ ",
    "invalid-scheme": b" ://a:b@c ",
    "ssh": b"ssh://claude-agent-deploy@host/repo\n",
    "pem": b"-----BEGIN " + b"A" * 41 + b" PRIVATE KEYXX-----",
    "pct": b"-----BEGIN%20" + b"A" * 41 + b"%20PRIVATE%20KEYXX-----",
    "wide": ("-----BEGIN " + "A" * 41 + " PRIVATE KEYXX-----").encode("utf-16le"),
    "base64": b"Z2hw" + b"a" * 45 + b"!",
    "decoded": base64.b64encode(PAT[:-1]) + b"!",
    "auth": b"AUTHORIZATION: Basic ! Authorization: Bearer {key}\n",
    "aws-azure": b"AWS_SECRET_ACCESS_KEY=" + b"a" * 39 + b"; AccountKey=" + b"a" * 15 + b";",
    "session-client": b"AWS_SESSION_TOKEN=x; CLIENT_SECRET=y; _authToken=$\n",
    "fields": b"password=x secret=x api_key=x api-key=x apikey=x token=x\n",
    "entropy": b'token="' + b"A1aaaaaa" * 2 + b'"\n',
    "ini": b"[pypi]\npassword= \n",
    "entropy-mixed": b"".join(b'token="A1aaaaaaaaaaaa%02x"\n' % x for x in range(256)),
    "all-alpha": b"A" * 1024 + b"@",
    "hash": b"0" * 63 + b"g",
    "mixed": b"-----BEGIN SECRET----- eyJeyJ:// ! Authorization AccountKey " + b"password api_key token ghp_ AKIA npm_ sk- HF_\n",
    "seeds": b" ".join(
        (b"AKIA ASIA AIza AGE-SECRET-KEY-1 ghp_ github_pat_ sk-ant- sk-proj- sk_test_ xoxb- xapp-",
         b"glpat- npm_ hf_ sk-or-v1- whsec_ ya29. 1//0 eyJ https:// -----BEGIN",
         b"Authorization AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AccountKey client_secret _authToken ",
         b"hooks.slack.com/services/ PuTTY-User-Key-File- Private-Lines: password api_key token", b"a" * 4096)
    ) + b"\n",
    "long-assignment": b'token="' + b"1" * 8190 + b'"\n',
    "minified": b"a",
}


@pytest.mark.parametrize("case", NEAR_MISSES)
def test_rule_cost(case: str) -> None:
    atom = NEAR_MISSES[case]
    size = secrets.MAX_SCAN_BYTES
    data = (atom * (size // len(atom) + 1))[:size]
    quarter = data[: size // 4]
    start_q = process_time()
    clear(quarter, "near-miss-2m")
    elapsed_q = process_time() - start_q
    start = process_time()
    clear(data, "near-miss")
    elapsed = process_time() - start
    assert elapsed < 5.0, f"{case} took {elapsed:.3f}s on {size} bytes"
    assert elapsed <= max(elapsed_q * 6.5, 0.25), (
        f"{case} scaled super-linearly: 2 MiB={elapsed_q:.3f}s, 8 MiB={elapsed:.3f}s"
    )


@pytest.mark.parametrize(("rule", "first", "second"), [
    ("pem", PEM, PEM.replace(b"synthetic", b"alternate")),
    ("pem", PEM, PEM.replace(PEM_END, b"-----END " + b"EC PRIVATE KEY-----")),
    ("pem", PEM.rsplit(b"\n", 1)[0], PEM.rsplit(b"\n", 1)[0] + b"\n" + FILL),
    ("pct-pem", quote_plus(PEM).encode(), quote_plus(PEM.replace(FILL, FILL[::-1])).encode()),
    ("wide-pem", PEM.decode().encode("utf-16le"), PEM.replace(FILL, FILL[::-1]).decode().encode("utf-16le")),
    ("ppk", PPK, PPK.replace(FILL, FILL[::-1])),
    ("jwt", JWT, JWT + b".extra"),
    ("jwt", JWT, JWT.rsplit(b".", 1)[0] + b".different"),
    ("jwt", JWT, JWT.split(b".", 1)[0] + b".eyJ0eXAiOiJ0ZXN0In0.signature"),
    ("url-cred", b"https://user:" + b"z" * 300 + b"@host", b"https://user:" + b"z" * 299 + b"Q@host"),
    ("url-cred", b"https://user:" + FILL + b"@host", b"https://user:" + FILL + b"@otherhost"),
    ("github", b"ghp_" + b"z" * 300, b"ghp_" + b"z" * 299 + b"Z"),
])
def test_complete_identity(rule: str, first: bytes, second: bytes) -> None:
    allowed = frozenset(fixture_allowlist(first))
    clear(first, "first", allowed)
    with pytest.raises(SecretRefusal) as refused:
        clear(second, "second", allowed)
    assert rule in {hit.rule for hit in refused.value.hits}


def test_exact_spans_and_allowlist_migration(tmp_path: Path) -> None:
    url = b"ssh://user:" + FILL + b"@host"
    assert fixture_allowlist(url + b":8080/one") == ["url-cred:" + hashlib.sha256(url).hexdigest()]
    clear(url + b"/two?id=2", "tail", frozenset(fixture_allowlist(url)))
    assert fixture_allowlist(PEM + b"\r\n") == ["pem:" + hashlib.sha256(PEM).hexdigest()]
    truncated = (PEM_START + b"\r\n" + FILL).decode().encode("utf-16le")
    assert fixture_allowlist(truncated + b"\r\x00\n\x00") == ["wide-pem:" + hashlib.sha256(truncated).hexdigest()]
    assert fixture_allowlist(PPK) == ["ppk:" + hashlib.sha256(PPK.split(b"\n", 1)[1]).hexdigest()]
    allow = tmp_path / "allow"
    digest = hashlib.sha256(PAT).hexdigest()
    for rejected in (digest, f"typo:{digest}"):
        allow.write_text("# test\n\n" + rejected)
        allow.chmod(0o600)
        with pytest.raises(UserConfigError, match=r":3.*rule:64-hex.*Regenerate"):
            secrets.load_allowlist(allow)
    allow.write_text(f"# entry\ngithub:{digest.upper()} # trailing comment\n")
    assert secrets.load_allowlist(allow) == frozenset({f"github:{digest}"})
    with pytest.raises(SecretRefusal):
        clear(PAT, "wrong rule", frozenset({f"aws:{digest}"}))


def test_hmac_scope_and_hit_order(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    keys = (bytes([1]) * 32, bytes([2]) * 32)
    sequence = iter(keys)

    def _trigger() -> tuple[str, str]:
        url = b"https://user:" + FILL + b"@host"
        with pytest.raises(SecretRefusal) as url_err:
            clear(url + b"/one", "entry")
        with pytest.raises(SecretRefusal) as env_err:
            secrets.check_no_env_leak(FILL, [FILL], where="report")
        for result in (url_err, env_err):
            print(result.value, file=sys.stderr)
        return url_err.value.hits[0].sha256, env_err.value.hits[0].sha256

    with monkeypatch.context() as patch:
        patch.setattr(secrets.os, "urandom", lambda n: next(sequence))
        with ThreadPoolExecutor(max_workers=2) as workers:
            for key in keys:
                with secrets.scan_run():
                    futures = [workers.submit(copy_context().run, _trigger) for _ in range(2)]
                    expected = (
                        hmac.digest(key, b"url-cred\x00https://user:" + FILL + b"@host", "sha256").hex(),
                        hmac.digest(key, b"env-leak\x00" + FILL, "sha256").hex(),
                    )
                    assert [future.result() for future in futures] == [expected, expected]

    assert _trigger() != _trigger()
    diagnostic = capsys.readouterr().err
    assert FILL.decode() not in diagnostic
    assert hashlib.sha256(FILL).hexdigest() not in diagnostic
    assert "url-cred in entry:1" in diagnostic and "env-leak in report:1" in diagnostic
    with pytest.raises(SecretRefusal) as many:
        clear((PAT + b"\n") * 20 + ANT, "multiple")
    assert [hit.line for hit in many.value.hits if hit.rule == "github"] == list(range(1, 17))
    assert any(hit.rule == "anthropic" and hit.line == 21 for hit in many.value.hits)


@pytest.mark.parametrize("mode", (0o400, 0o600, 0o000, 0o200, 0o1400, 0o2600, 0o4600))
def test_exact_private_file_mode(tmp_path: Path, mode: int) -> None:
    config = tmp_path / "allow"
    config.write_bytes(b"fixture")
    config.chmod(mode)
    if mode in (0o400, 0o600):
        assert secrets.read_private_user_file(config, required=True) == b"fixture"
    else:
        with pytest.raises(UserConfigError):
            secrets.read_private_user_file(config, required=True)


def test_owner_ancestor_links_and_clearance(tmp_path: Path) -> None:
    parent = tmp_path / "target" / "parent"
    parent.mkdir(parents=True, mode=0o700)
    config = parent / "allow"
    config.write_bytes(b"content")
    config.chmod(0o600)
    ancestor = tmp_path / "ancestor"
    ancestor.symlink_to("target", target_is_directory=True)
    assert secrets.read_private_user_file(ancestor / "parent" / "allow", required=True) == b"content"
    direct = tmp_path / "direct"
    direct.symlink_to(parent, target_is_directory=True)
    leaf = parent / "leaf"
    leaf.symlink_to(config)
    for refused in (direct / "allow", leaf):
        with pytest.raises(UserConfigError):
            secrets.read_private_user_file(refused, required=False)
    parent.parent.chmod(0o777)
    with pytest.raises(UserConfigError, match="writable"):
        secrets.read_private_user_file(config, required=True)
    cleared = clear(b"payload", "entry")
    for slot in ("_data", "_where", "_sha256"):
        with pytest.raises(AttributeError):
            setattr(cleared, slot, b"replacement")
        with pytest.raises(AttributeError):
            delattr(cleared, slot)


def _review_repo(root: Path, files: dict[str, str]) -> str:
    base = git_init_and_commit(root, files)
    git_run(root, "checkout", "-b", "review")
    return base


DENIED = (
    ".env", ".env.production", "dev.ENV", "a.pem", "a.key", "a.p12", "a.pfx", "a.kdbx",
    "a.tfvars", "a.tfvars.json", "a.tfstate", "a.tfstate.backup", "a.ppk", "a.jks", "a.keystore",
    ".npmrc", ".pypirc", ".netrc", "_netrc", ".pgpass", ".git-credentials",
    "id_RSA.pub", "id_ed25519", "id_ecdsa", "id_dsa.key",
    "secret-store.yaml", "mycredentials.yml", "credentials.json", "secret.toml", "credential.ini",
    "secret.cfg", "credentials.conf", "secret.properties", "credentials.txt", "secret.env",
    ".aws/credentials", ".kube/config", ".docker/config.json", ".dockercfg",
    "nested/.AWS/CREDENTIALS", "nested/.KUBE/CONFIG", "nested/.DOCKER/CONFIG.JSON",
)


@pytest.mark.parametrize("name", DENIED)
@pytest.mark.parametrize("change", ("add", "delete", "rename-from", "rename-to"))
def test_changed_denial_precedes_body_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, change: str) -> None:
    repo = tmp_path / "repo"
    denied, safe = "cfg/" + name, "cfg/settings"
    old = denied if change in ("delete", "rename-from") else safe
    _review_repo(repo, {old: "data\n"})
    (repo / denied).parent.mkdir(parents=True, exist_ok=True)
    if change == "add":
        (repo / denied).write_text("added\n")
    elif change == "delete":
        (repo / denied).unlink()
    else:
        (repo / old).rename(repo / (safe if old == denied else denied))
    git_commit_all(repo, "update")

    def _no_read(*args: object) -> None:
        pytest.fail("Denied paths must be refused before Git blob inspection")

    monkeypatch.setattr(packs, "read_blobs_batch", _no_read)
    monkeypatch.setattr(packs, "cat_file_batch_check", _no_read)
    with pytest.raises(PackScopeRefusal, match="^changed path matches the review denylist$"):
        build_evidence_pack(repo, target_ref="main", include_context=True)


def test_safe_source_templates_and_state_denial(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    paths = (
        "src/goodfence/review/secrets.py", "auth/credentials.ts", "pkg/secrets/app.py", "docs/secrets.md",
        ".env.example", ".env.sample", ".env.template", ".env.schema", "vendor/dependency.py",
        "other.kube/config", ".docker/config.json.example",
    )
    _review_repo(repo, {path: "x = 1\n" for path in paths})
    for path in paths:
        (repo / path).write_text("x = 2\n")
    git_commit_all(repo, "edit sources")
    export = build_evidence_pack(repo, target_ref="main")
    assert {entry["path"] for entry in export.manifest["entries"]} == set(paths)

    (repo / "terraform.tfstate").write_text("data\n")
    git_commit_all(repo, "add state")
    assert main(["review", "--root", str(repo), "--target", "main", "--dry-run"]) == 3
    stderr = capsys.readouterr().err
    assert "changed path matches the review denylist" in stderr and "terraform.tfstate" not in stderr


@pytest.mark.parametrize("base_config", (
    "valid", "unknown-key", "malformed", "symlink", "absent", "oversize", "bad-utf8", "directory", "git-error", "read-error",
))
def test_merge_base_context_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base_config: str) -> None:
    repo = tmp_path / "repo"
    base_policy = 'exclude_dirs = ["ignored"]\ngenerated_globs = ["**/generated.py"]\nvendor_globs = ["third/**"]\n'
    call_paths = (
        "pkg/caller.py", "ignored/caller.py", "pkg/generated.py", "third/caller.py", "vendor/caller.py",
        "pkg/schema_pb2.py", "SecretStuff/caller.py", "pkg/credential_helper.py",
    )
    base = git_init_and_commit(repo, {
        "pkg/core.py": "def export_symbol():\n    return 0\n",
        "base-policy.txt": base_policy,
        **{path: f"export_symbol()  # {path}\n" for path in call_paths},
    })
    cfg = repo / CONFIG_REL
    cfg.parent.mkdir()
    if base_config == "symlink":
        cfg.symlink_to("../base-policy.txt")
    elif base_config == "directory":
        cfg.mkdir()
        (cfg / "file").write_text("fixture\n")
    elif base_config == "oversize":
        cfg.write_bytes(b"#" * (packs.MAX_USER_CONFIG_BYTES + 1))
    elif base_config == "bad-utf8":
        cfg.write_bytes(b"# \xff\n")
    elif base_config != "absent":
        cfg.write_text({
            "valid": base_policy, "unknown-key": base_policy + "unknown = true\n", "malformed": "exclude_dirs = [",
        }.get(base_config, base_policy))
    if base_config != "absent":
        base = git_commit_all(repo, "base context policy")
    git_run(repo, "checkout", "-b", "review")
    if cfg.is_symlink():
        cfg.unlink()
    elif cfg.is_dir():
        (cfg / "file").unlink()
        cfg.rmdir()
    cfg.write_text('vendor_globs = ["**"]\n')
    (repo / "pkg/core.py").write_text("def export_symbol():\n    return 1\n")
    git_commit_all(repo, "head config and code")
    cfg.write_text('exclude_dirs = ["pkg"]\n')
    git_run(repo, "checkout", "main", "--force")
    cfg.parent.mkdir(exist_ok=True)
    if cfg.is_symlink():
        cfg.unlink()
    elif cfg.is_dir():
        (cfg / "file").unlink()
        cfg.rmdir()
    cfg.write_text('vendor_globs = ["**"]\nmode = "local"\n')
    git_commit_all(repo, "target policy")
    git_run(repo, "checkout", "review")
    cfg.write_text('exclude_dirs = ["pkg"]\n')

    real_git, real_grep, real_blobs = packs.run_git_bytes, packs.git_grep_literal_word_z, packs.read_blobs_batch
    config_calls, greps, reads = [], [], []

    def _git(root: Path, args: list[str]):
        if CONFIG_REL in args:
            config_calls.append(args)
            if base_config == "git-error":
                return 2, b"", b"tree read failed"
        return real_git(root, args)

    def _grep(root: Path, rev: str, symbol: str):
        greps.append(symbol)
        return real_grep(root, rev, symbol)

    def _blobs(root: Path, oids: list[str]):
        reads.extend(oids)
        if base_config == "read-error" and config_calls:
            return {}, "blob read failed"
        return real_blobs(root, oids)

    monkeypatch.setattr(packs, "run_git_bytes", _git)
    monkeypatch.setattr(packs, "git_grep_literal_word_z", _grep)
    monkeypatch.setattr(packs, "read_blobs_batch", _blobs)
    basic = build_evidence_pack(repo, target_ref="main")
    assert not config_calls and not greps
    assert {"pkg/core.py", CONFIG_REL} <= {entry["path"] for entry in basic.manifest["entries"]}

    if base_config == "bad-utf8":
        scoped = build_evidence_pack(repo, target_ref="main", include_context=True)
        assert scoped.omitted[0]["reason"] == "non-utf8" and not config_calls and not greps
        with pytest.raises(PackGitError, match="merge-base config is not valid UTF-8"):
            packs._merge_base_config(repo, base)
        return
    if base_config not in ("valid", "absent"):
        with pytest.raises(PackGitError, match="merge-base config"):
            build_evidence_pack(repo, target_ref="main", include_context=True)
        assert len(config_calls) == 1 and not greps
        return
    scoped = build_evidence_pack(repo, target_ref="main", include_context=True)
    assert scoped.base == base
    assert len(config_calls) == 1 and base in config_calls[0]
    assert greps == ["export_symbol"]
    expected = {"pkg/caller.py"}
    if base_config == "absent":
        # The first three text hits are selected when the configured exclusions fall back.
        expected = {"ignored/caller.py", "pkg/caller.py", "pkg/generated.py"}
    assert {e["path"] for e in scoped.manifest["entries"] if e["status"] == "context"} == expected
    skipped = set(call_paths) - expected
    if base_config == "absent":
        skipped.remove("third/caller.py")  # eligible during inspection, but past the per-symbol selection cap
    for path in skipped:
        assert git_run(repo, "rev-parse", f"HEAD:{path}").stdout.strip() not in reads


@pytest.mark.parametrize(("path", "body", "base_text", "reason"), (
    ("logo.png", b"\x89PNG\x00\xff", False, None),
    ("deploy.sh", b"# caf\xe9\n", True, "non-utf8"),
    ("tool.py", b"# caf\xe9\n", False, "non-utf8"),
    ("notes.dat", b"\x00\xff", True, "text-binary"),
    ("build.ps1", "Write-Host test".encode("utf-16"), False, "non-utf8"),
    ("script", b"#!/bin/sh\n\x00", False, "non-utf8"),
))
def test_review_asset_and_uninspectable_controls(tmp_path, capsys, path, body, base_text, reason):
    repo = tmp_path / "repo"
    _review_repo(repo, {path if base_text else "README.md": "first version\n"})
    (repo / path).write_bytes(body)
    git_commit_all(repo, "change file")
    assert main(["review", "--root", str(repo), "--target", "main", "--dry-run"]) == (3 if reason else 0)
    if reason:
        assert f"omitted ({reason})" in capsys.readouterr().err


def test_gitlink_remains_reviewable(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base = _review_repo(repo, {"README.md": "initial\n"})
    git_run(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},deps/submodule")
    git_run(repo, "commit", "-m", "add gitlink")
    assert main(["review", "--root", str(repo), "--target", "main", "--dry-run"]) == 0


def test_seeded_pack_side_coverage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random(509)
    text, link = b"source text\n", b"target"
    asset = b"\x89\x00" + rng.randbytes(8192)
    samples = (text, asset, b"\xff", b"\xff\xfeA\x00", b"#!\x00", b"x" * 8192 + b"\x00")
    modes = ("100644", "100755", "120000")
    bases = (None, ("100644", text), ("120000", link), ("100644", asset), ("100755", asset))
    monkeypatch.setattr(packs, "_resolve_base_head", lambda *a: ("base", "head"))
    monkeypatch.setattr(packs, "git_diff_literal_patch", lambda *a: (b"", None))
    for path, mode, body, base in product((b"image.bin", b"code.py"), modes, samples, bases):
        sides = {"head": (mode, body)}
        if base is not None:
            sides["base"] = base
        by_oid = {hashlib.sha256(raw).hexdigest(): raw for _, raw in sides.values()}
        base_mode, base_oid = ("000000", "0" * 64) if base is None else (base[0], hashlib.sha256(base[1]).hexdigest())
        head_oid = hashlib.sha256(body).hexdigest()
        monkeypatch.setattr(packs, "git_diff_raw_z", lambda *a: ([(base_mode, mode, base_oid, head_oid, "M", path)], None))
        monkeypatch.setattr(packs, "cat_file_batch_check", lambda r, oids: ({o: ("blob", len(by_oid[o])) for o in oids}, None))
        monkeypatch.setattr(packs, "read_blobs_batch", lambda r, oids: ({o: by_oid[o] for o in oids}, None))
        monkeypatch.setattr(packs, "peek_blob_prefix", lambda r, oid, limit: (by_oid[oid][:limit], None))

        pack = build_evidence_pack(tmp_path, max_bytes=rng.choice((2048, 32768)))
        entry = pack.manifest["entries"][0]
        valid_assets = {side for side, (m, raw) in sides.items() if raw == asset and m == "100644" and path == b"image.bin"}
        inspectable = {side for side, (_, raw) in sides.items() if raw in (text, link)}
        assert bool(pack.omitted) == (set(sides) != inspectable | valid_assets or bool(inspectable and valid_assets))
        if not pack.omitted:
            for side, (_, raw) in sides.items():
                if side in inspectable:
                    member = "head" if entry["same_blob"] else side
                    assert pack.files[f"b/0001.{member}"].data == raw
                else:
                    assert side in valid_assets and entry[f"kind_{side}"] == "binary"


def test_read_regular_capped_and_run_provider_reject_fifo_without_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIFOs at `_read_regular_capped`, custom `{out_file}`, and codex `-o` fail closed immediately and clean up TMPDIR."""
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
    fifo_results = []
    probe_thr = threading.Thread(target=lambda: fifo_results.append(_read_regular_capped(fifo, 1024)), daemon=True)
    t0 = time.monotonic()
    probe_thr.start()
    probe_thr.join(timeout=2.0)
    assert not probe_thr.is_alive(), "_read_regular_capped blocked on FIFO"
    assert fifo_results == [None]
    assert time.monotonic() - t0 < 1.0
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
        res = run_provider(spec, pack, prompt, settings=ProviderSettings(), timeout_s=5.0, base_env=env)
        elapsed = time.monotonic() - t_start
        assert res.status == "error" and res.raw_report is None
        assert elapsed < 3.0, f"FIFO output blocked provider {spec.name} for {elapsed:.3f}s"
    created_paths = [Path(line) for line in recorded.read_text(encoding="utf-8").splitlines() if line]
    assert len(created_paths) == 2
    for created in created_paths:
        worker = created.parent
        assert worker.parent == state_dir_path("review-scratch").resolve()
        assert worker.name.startswith("goodfence-prov-") and not worker.exists()
    assert not list(state_dir_path("review-scratch").iterdir())
    assert not list(isolated_tmp.iterdir())


def test_waitid_drains_stdout_before_reap(tmp_path, monkeypatch):
    spawn, kill_group = subprocess.Popen, os.killpg
    read_fd, write_fd = os.pipe()
    children = []

    def start(*args, **kwargs):
        proc = spawn(*args, **(kwargs | {"stdout": write_fd}))
        proc.stdout = os.fdopen(read_fd, "rb")
        children.append(proc)
        if not hasattr(os, "waitid"):
            os.close(write_fd)
        return proc

    def kill(pid, sig):
        if hasattr(os, "waitid"):
            assert children[0].returncode is None
            assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        kill_group(pid, sig)

    monkeypatch.setattr(providers.subprocess, "Popen", start)
    monkeypatch.setattr(providers.os, "killpg", kill)
    count = 3 << 20
    try:
        result = providers._run_bounded_subprocess(
            [sys.executable, "-c", f"import sys; sys.stdout.buffer.write(b'X' * {count})"],
            cwd=tmp_path, env={}, stdin_bytes=b"", max_stdout_bytes=count + 1,
            deadline=time.monotonic() + 4, cancelled=lambda: False,
        )
    finally:
        if hasattr(os, "waitid"):
            os.close(write_fd)
    assert result == ("ok", b"X" * count, 0)
    assert children[0].returncode == 0


@pytest.mark.parametrize("depth", (400, 1100))
def test_sweep_deep_scratch_at_low_fd_limit(tmp_path: Path, depth: int) -> None:
    script = """
import os, resource, sys
from pathlib import Path
from goodfence.review import providers

root, depth = Path(sys.argv[1]), int(sys.argv[2])
root.mkdir(mode=0o700)
sentinel = root.parent / "sentinel"
sentinel.write_text("keep")
worker = root / "goodfence-prov-stale"
worker.mkdir(mode=0o700)
(root / "goodfence-prov-regular").write_text("also keep")
fd = os.open(worker, os.O_RDONLY)
for i in range(depth):
    os.mkdir("d", mode=0o700, dir_fd=fd)
    child = os.open("d", os.O_RDONLY, dir_fd=fd)
    if i:
        os.fchmod(fd, 0o500 if depth == 400 else 0o700)
    os.close(fd)
    fd = child
os.symlink(sentinel, "link", dir_fd=fd)
os.close(fd)
_, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (32, hard))
opened, removed = os.open, providers._remove_scratch
def fd_count():
    count = 0
    for fd in range(32):
        try:
            os.fstat(fd)
        except OSError:
            continue
        count += 1
    return count
baseline, peak_extra = fd_count(), 0
def measure(parent, name, worker_fd):
    floor = fd_count() - 2  # Scratch root and worker are already open.
    def track(*args, **kwargs):
        global peak_extra
        fd = opened(*args, **kwargs)
        peak_extra = max(peak_extra, fd_count() - floor)
        return fd
    os.open = track
    try:
        removed(parent, name, worker_fd)
    finally:
        os.open = opened
providers._remove_scratch = measure
providers.sweep_scratch(root, ())
assert 0 < peak_extra <= 3 and fd_count() == baseline
assert not worker.exists() and sentinel.read_text() == "keep"
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "scratch"), str(depth)],
        capture_output=True, timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert b"could not sweep review scratch entry" in proc.stderr


def test_context_language_families(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    changes = {
        "widget.h": "int widget_method(int val);\n",
        "menu.ts": "export function render_menu() {}\n",
        "main.swift": "func swift_entry() {}\n",
        "main.kt": "fun kotlin_entry() {}\n",
        "readme.txt": "def prose_definition():\n",
        "side.py": "a = 1\n",
    }
    callers = {
        "widget.cpp": "auto n = widget_method(0);\n",
        "widget.py": "widget_method(0)\n",
        "panel.tsx": "render_menu();\n",
        "panel.jsx": "render_menu();\n",
        "kotlin.kts": "kotlin_entry()\nswift_entry()\n",
        "swift.swift": "swift_entry()\n",
        "foreign.swift": "kotlin_entry()\n",
        "wrong.kt": "swift_entry()\n",
        "prose.py": "prose_definition()\n",
    }
    _review_repo(repo, changes | callers)
    for path, body in changes.items():
        (repo / path).write_text(body + "\n")
    git_commit_all(repo, "change definitions")
    pack = build_evidence_pack(repo, target_ref="main", include_context=True)
    assert {e["path"] for e in pack.manifest["entries"] if e["status"] == "context"} == {
        "widget.cpp", "panel.tsx", "panel.jsx", "kotlin.kts", "swift.swift",
    }


def test_inventory_and_pack_freeze(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"run.sh": "echo ok\n", "edit.py": "x = 1\n"})
    (repo / "run.sh").chmod(0o755)
    (repo / "edit.py").write_text("x = 2\n")
    (repo / "bin.dat").write_bytes(b"\0bin")
    (repo / "empty file").touch()
    git_commit_all(repo, "changes")
    pack = build_evidence_pack(repo, target_ref="main")
    rows = pack_inventory(pack)
    assert rows == pack_inventory(pack) == sorted(rows)
    assert ("run.sh", "M:same_blob", "base", 0) in rows
    assert ("run.sh", "M", "head", 8) in rows
    assert ("bin.dat", "A:binary", "head", 0) in rows
    assert ("empty%20file", "A", "head", 0) in rows
    assert ("patch", "member", "pack", len(pack.files["patch"])) in rows
    assert ("MANIFEST.json", "member", "pack", len(pack.files["MANIFEST.json"])) in rows
    assert sum(size for _, _, _, size in rows) == sum(map(len, pack.files.values())) == pack.manifest["budget"]["used_bytes"]
    assert packs.compute_pack_digest(pack.files) == pack.digest

    original = {"entries": [{"metadata": [{"label": "retained"}]}]}
    files = dict(pack.files)
    records = [{"side": "base"}]
    frozen = EvidencePack(pack.base, pack.head, pack.digest, original, files, True, records, records)
    original["entries"][0]["metadata"][0]["label"] = "mutated"
    files.clear()
    records[0]["side"] = "head"
    assert isinstance(frozen.files, MappingProxyType) and frozen.files == pack.files
    assert isinstance(frozen.manifest["entries"], tuple)
    assert frozen.manifest["entries"][0]["metadata"][0]["label"] == "retained"
    for mapping in (frozen.manifest, frozen.files, frozen.manifest["entries"][0], frozen.omitted[0], frozen.non_text[0]):
        with pytest.raises(TypeError):
            mapping["side"] = "invalid"
    assert frozen.omitted[0]["side"] == frozen.non_text[0]["side"] == "base"


@pytest.mark.parametrize(("old", "new"), (("a", "a/b.bin"), ("a/b.bin", "a"), ("a", "ab/b.bin")))
def test_patch_file_directory_boundary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, old: str, new: str) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"init": "init\n"})
    old_file = repo / old
    old_file.parent.mkdir(exist_ok=True)
    old_file.write_bytes(b"\x00binary" if old.endswith(".bin") else b"changed\n")
    git_commit_all(repo, "base shape")
    git_run(repo, "branch", "-f", "main", "HEAD")
    old_file.unlink()
    if old_file.parent != repo:
        old_file.parent.rmdir()
    new_file = repo / new
    new_file.parent.mkdir(exist_ok=True)
    new_file.write_bytes(b"\x00other" if new.endswith(".bin") else b"edited\n")
    git_commit_all(repo, "head shape")
    real_patch = packs.git_diff_literal_patch
    calls = []

    def _patch(*args):
        calls.append(args[-1])
        return real_patch(*args)

    monkeypatch.setattr(packs, "git_diff_literal_patch", _patch)
    pack = build_evidence_pack(repo, target_ref="main")
    assert {e["path"] for e in pack.manifest["entries"]} == {old, new}
    assert bool(calls) == ("ab/" in new)
    assert ("patch" in pack.files) == bool(calls)


def test_metadata_only_exact_limits_and_counter_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"init": "init\n"})
    for i in range(10):
        (repo / f"bin{i}.dat").write_bytes(b"\x00binary")
    git_commit_all(repo, "binary only")

    unlimited = build_evidence_pack(repo, target_ref="main", max_files=1, max_bytes=9999)
    used = len(unlimited.files["MANIFEST.json"])
    assert not unlimited.has_required and len(unlimited.files) == 1
    exact = build_evidence_pack(repo, target_ref="main", max_files=1, max_bytes=used)
    assert len(exact.files["MANIFEST.json"]) == used
    assert len([r for r in pack_inventory(exact) if r[3] == 0]) == 10
    for limits in ({"max_files": 1, "max_bytes": used - 1}, {"max_files": 0, "max_bytes": used}):
        with pytest.raises(PackScopeRefusal, match="limit"):
            build_evidence_pack(repo, target_ref="main", **limits)

    serialize = packs._serialize_manifest

    def _corrupt_counters(*args, **kwargs):
        manifest, raw, non_text = serialize(*args, **kwargs)
        manifest["budget"]["used_files"] += 1
        return manifest, raw, non_text

    monkeypatch.setattr(packs, "_serialize_manifest", _corrupt_counters)
    with pytest.raises(PackScopeRefusal, match="counters"):
        build_evidence_pack(repo, target_ref="main")


def test_hard_caps_above_caller_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"init": "init\n"})
    monkeypatch.setattr(packs, "git_diff_literal_patch", lambda *args: (b"", None))
    for i in range(399):
        (repo / f"empty{i}").touch()
    git_commit_all(repo, "body member limit")
    exact = build_evidence_pack(repo, target_ref="main", max_files=401)
    assert len(exact.files) == 400
    (repo / "one-more").touch()
    git_commit_all(repo, "one member past hard limit")
    with pytest.raises(PackScopeRefusal, match="limit"):
        build_evidence_pack(repo, target_ref="main", max_files=401)

    git_run(repo, "reset", "--hard", "main")
    big = repo / "big"
    big.write_bytes(b"x" * (2 << 20))
    git_commit_all(repo, "over hard byte limit")
    with pytest.raises(PackScopeRefusal, match="limit"):
        build_evidence_pack(repo, target_ref="main", max_bytes=(2 << 20) + 4096)


def test_git_errors_do_not_echo_untrusted_diagnostics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"init": "init\n"})
    monkeypatch.setattr(packs, "git_diff_raw_z", lambda *args: ([], FILL.decode()))
    with pytest.raises(PackGitError, match="^git diff metadata failed$"):
        build_evidence_pack(repo, target_ref="main")


def test_contract_unicode_and_structured_summary(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _review_repo(repo, {"a.py": "x = 0\n"})
    (repo / "a.py").write_text("x = 1\n")
    git_commit_all(repo, "body for citation")
    pack = build_evidence_pack(repo, target_ref="main")
    header = f"REVIEW {CONTRACT_VERSION} pack={pack.digest}\n"

    def _verify(title: str, body: str):
        raw = (header + f"FINDING NIT E0001 head 1-1 {title}\n{body}\n"
               "END_FINDING\nRESULT: FINDINGS 1\nCHECKED E0001\n")
        return verify_report(raw.encode(errors="surrogatepass"), pack.manifest, pack.digest, pack_files=pack.files)

    invisible = {
        0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800, 0x3164, 0xFFA0,
        *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0),
        *range(0xE0000, 0xE0080), 0x2028, 0x2029, 0x0378, 0x0000, 0x000B, 0xD800, 0xE000,
    }
    invisible.update(cp for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Cf")
    for cp in sorted(invisible):
        char = chr(cp)
        assert not _verify(f"bad{char}title", "code").ok, f"title accepted U+{cp:04X}"
        assert not _verify("safe title", f"bad{char}body").ok, f"body accepted U+{cp:04X}"

    body = "\tExample:\n\n`x = 1` and ![example](https://example.com/image.png)"
    result = _verify("Title with café", body)
    assert result.ok, result.violations
    finding, = result.findings
    assert finding.body == body
    assert json.loads(json.dumps(finding.to_summary_dict())) == {
        "severity": "NIT", "entry": "E0001", "side": "head", "start": 1, "end": 1,
    }
