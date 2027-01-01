"""Supply-chain lint for `.github/workflows/*.yml` and the deterministic release SBOM (stdlib only).

A strict indentation-aware reader parses the workflow YAML subset (block mappings, `- ` items, `|` scalars,
raw inline values that keep `# vX.Y.Z` pin comments); unplaceable lines and duplicate keys fail the lint.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
CONSTRAINTS = ROOT / ".github" / "release" / "build-constraints.txt"
GEN_SBOM = ROOT / "scripts" / "gen_sbom.py"
PIN = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
# release.yml publishes either the Python engine, or packages for PyPI that hold only the native programs. Both forms are
# judged in full until the first one is history.
NATIVE_PACKAGES = "\n  try-packages:\n" in (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
LOCAL_CALL = "./.github/workflows/ci.yml"
EXPECTED_PINS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
    "astral-sh/setup-uv": "36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0",
    "actions/attest": "1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2",
    "azure/login": "a641126d1b8aa4d1fa005f4f92df94a3a4c4c906 # v3.1.0",
    "azure/artifact-signing-action": "c7ab2a863ab5f9a846ddb8265964877ef296ee82 # v2.0.0",
    "pypa/gh-action-pypi-publish": "7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3",
    "google-github-actions/auth": "7c6bc770dae815cd3e89ee6cdf493a5fab2cc093 # v3.0.0",
}
SCOREBOARD = {"scoreboard.yml": "submit", "scoreboard-delete.yml": "submit-delete"}  # file -> the one job that holds id-token
TOP_PERMISSIONS = {"ci.yml": {"contents": "read"}, "trials.yml": {"contents": "read"}, "release.yml": {}, "scoreboard.yml": {}, "scoreboard-delete.yml": {}}
NATIVE_BUILDS = ("build-native-linux-x64", "build-native-linux-arm64", "build-native-macos-arm64", "build-native-win-x64")
RELEASE_PERMISSIONS = {"verify-tag": {"contents": "read"}, "ci": {"contents": "read"}, "build": {"contents": "read"},
                       **{job: {"contents": "read"} for job in NATIVE_BUILDS},
                       "sign-windows": {"contents": "read", "id-token": "write"},
                       "package-win-zip": {"contents": "read"},
                       "verify-native": {"contents": "read"},
                       "attest": {"contents": "read", "id-token": "write", "attestations": "write"},
                       "publish-release": {"contents": "write"},
                       "publish-pypi": {"id-token": "write", "contents": "read"}}
WRITE_GRANTS = {("release.yml", "sign-windows", "id-token"),
                ("release.yml", "attest", "id-token"), ("release.yml", "attest", "attestations"),
                ("release.yml", "publish-release", "contents"), ("release.yml", "publish-pypi", "id-token"),
                *(( name, job, "id-token") for name, job in SCOREBOARD.items())}
TAG_PUSH = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
# Jobs that hold a credential also ask who started this attempt: a rerun by anybody but the owner skips them. Until the
# workflow says so, the old form passes too, but only if none of these jobs has the new one.
OWNER_ONLY = "github.triggering_actor" in (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
OWNER_PUSH = TAG_PUSH + (" && github.triggering_actor == github.repository_owner" if OWNER_ONLY else "")
BUILD_GUARD = ("${{ !cancelled() && (github.event_name == 'workflow_dispatch' || "
               "needs.verify-tag.result == 'success') }}")
RELEASE_GUARDS = {
    "verify-tag": ("github.event_name == 'push' && github.ref_type == 'tag'", None),
    "ci": ("github.event_name == 'push' && github.ref_type == 'tag'", "verify-tag"),
    "build": (BUILD_GUARD, "verify-tag"),
    **{job: (BUILD_GUARD, "verify-tag") for job in NATIVE_BUILDS},
    "sign-windows": (OWNER_PUSH, "[build-native-win-x64, ci]"),
    "package-win-zip": (TAG_PUSH, "sign-windows"),
    "verify-native": (TAG_PUSH, "[build-native-linux-x64, build-native-linux-arm64, build-native-macos-arm64, package-win-zip]"),
    "attest": (OWNER_PUSH, "[build, ci, build-native-linux-x64, build-native-linux-arm64, build-native-macos-arm64, package-win-zip, verify-native]"),
    "publish-release": (OWNER_PUSH, "[attest, verify-native]"),
    "publish-pypi": (OWNER_PUSH, "[publish-release]"),
}
if NATIVE_PACKAGES:
    RELEASE_PERMISSIONS["try-packages"] = {"contents": "read"}
    RELEASE_GUARDS |= {"try-packages": (TAG_PUSH, "verify-native"), "attest": (OWNER_PUSH, RELEASE_GUARDS["attest"][1][:-1] + ", try-packages]")}
# D3: only the Windows signing job runs in the `release` environment; PyPI publishing has its own `pypi` environment.
RELEASE_ENV_JOBS = {"sign-windows"}
PYPI_ENVIRONMENT = {"name": "pypi", "url": "https://pypi.org/p/goodfence"}
# These jobs handle signed or attested bytes and credentials: none may check out or run repository code. package-win-zip
# holds no credential and packs with an inline stdlib `python3 -I -S -c`, so only the repository itself is off limits there.
NO_REPO_CODE_JOBS = {("release.yml", job) for job in ("sign-windows", "attest", "publish-release", "publish-pypi")}
NO_CHECKOUT_JOBS = {("release.yml", "package-win-zip")}
NO_CHECKOUT = re.compile(r"actions/checkout|\bgit\b|scripts/|packaging/")
NO_REPO_CODE = re.compile(r"actions/checkout|\b(?:uv|uvx|python3?|pip|git)\b|scripts/|packaging/")
CONSTRAINED_BUILD = "--no-create-gitignore --build-constraints .github/release/build-constraints.txt --require-hashes"


class WorkflowSyntaxError(ValueError):
    """The workflow text leaves the supported YAML subset."""


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _skip(lines: list[str], i: int) -> int:
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    return i


def _parse(lines: list[str], i: int, indent: int) -> tuple[object, int]:
    i = _skip(lines, i)
    if i < len(lines) and lines[i][indent:].startswith("- "):
        seq = []
        while i < len(lines) and _indent(lines[i]) == indent and lines[i][indent:].startswith("- "):
            lines[i] = lines[i][:indent] + "  " + lines[i][indent + 2:]
            node, i = _parse(lines, i, indent + 2)
            seq.append(node)
            i = _skip(lines, i)
        return seq, i
    mapping: dict[str, object] = {}
    while i < len(lines) and _indent(lines[i]) == indent:
        key, colon, value = lines[i].strip().partition(":")
        if not colon or not re.fullmatch(r"[\w-]+", key) or key in mapping:
            raise WorkflowSyntaxError(f"line {i + 1}: unsupported or duplicate key {key!r}")
        value, i = value.strip(), i + 1
        if value in ("|", "|-", ">", ">-"):
            body = []
            while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > indent):
                body.append(lines[i])
                i += 1
            mapping[key] = textwrap.dedent("\n".join(body)).strip("\n") + "\n"
        elif value:
            mapping[key] = value
        elif (j := _skip(lines, i)) < len(lines) and _indent(lines[j]) > indent:
            mapping[key], i = _parse(lines, j, _indent(lines[j]))
        else:
            mapping[key] = None
        i = _skip(lines, i)
    return mapping, i


def parse_workflow(text: str) -> dict:
    lines = text.splitlines()
    doc, end = _parse(lines, 0, 0)
    if end != len(lines) or not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        raise WorkflowSyntaxError(f"unparsed content at line {end + 1}")
    raw_uses = len(re.findall(r"^\s*(?:- )?uses:", text, re.M))
    raw_runs = len(re.findall(r"^\s*(?:- )?run:[ \t]*\S", text, re.M))
    jobs = doc["jobs"].values()
    steps = [s for job in jobs for s in (job.get("steps") or [])]
    if raw_uses != sum("uses" in s for s in steps) + sum("uses" in j for j in jobs) or raw_runs != sum("run" in s for s in steps):
        raise WorkflowSyntaxError("a uses:/run: key sits outside a job step")
    return doc


def _permissions(value: object) -> dict | None:
    if value is None or isinstance(value, dict):
        return value
    return {} if value == "{}" else {"*": value}


def lint(texts: dict[str, str]) -> list[str]:
    """Return human-readable supply-chain violations for a {file name: workflow text} map."""
    errors: list[str] = []
    docs = {}
    for name, text in texts.items():
        try:
            docs[name] = parse_workflow(text)
        except WorkflowSyntaxError as exc:
            errors.append(f"{name}: parse: {exc}")
    for name, doc in docs.items():
        on = doc.get("on")
        if not isinstance(on, dict) or {"pull_request_target", "workflow_run"} & set(on):
            errors.append(f"{name}: forbidden or malformed trigger")
        if name in TOP_PERMISSIONS and _permissions(doc.get("permissions")) != TOP_PERMISSIONS[name]:
            errors.append(f"{name}: top-level permissions must be {TOP_PERMISSIONS[name]}")
        for job_id, job in doc["jobs"].items():
            for scope, level in (_permissions(job.get("permissions")) or {}).items():
                if level not in ("read", "none") and (name, job_id, scope) not in WRITE_GRANTS:
                    errors.append(f"{name}:{job_id}: permission {scope}: {level} is not allowed here")
            if "uses" in job and job["uses"] != LOCAL_CALL:
                errors.append(f"{name}:{job_id}: reusable workflow must be {LOCAL_CALL}")
            for step in job.get("steps") or []:
                errors.extend(f"{name}:{job_id}: {e}" for e in _lint_step(step))
                text = f"{step.get('uses', '')}\n{step.get('run', '')}"
                if ((name, job_id) in NO_REPO_CODE_JOBS and NO_REPO_CODE.search(text)
                        or (name, job_id) in NO_CHECKOUT_JOBS and NO_CHECKOUT.search(text)):
                    errors.append(f"{name}:{job_id}: must not check out or run repository code")
    if "release.yml" in docs:
        errors.extend(_lint_release(docs["release.yml"]))
    for name, id_token_job in SCOREBOARD.items():
        if name in docs:
            errors.extend(_lint_scoreboard(name, docs[name], id_token_job))
    if "ci.yml" in docs:
        errors.extend(_lint_ci(docs["ci.yml"]))
    return errors


def _lint_step(step: dict) -> list[str]:
    errors, uses, run = [], step.get("uses"), step.get("run")
    if uses is not None:
        action, _, ref = str(uses).partition("@")
        if not PIN.fullmatch(str(uses)) or EXPECTED_PINS.get(action) != ref:
            errors.append(f"action {uses!r} is not SHA-pinned to the verified release")
        if action == "actions/checkout" and (step.get("with") or {}).get("persist-credentials") != "false":
            errors.append("actions/checkout must set persist-credentials: false")
        if action == "astral-sh/setup-uv" and {k: (step.get("with") or {}).get(k) for k in (
                "version", "require-checksums", "enable-cache")} != {
                "version": '"0.13.10"', "require-checksums": '"true"', "enable-cache": "false"}:
            errors.append("setup-uv must pin uv 0.13.10 with require-checksums and no cache")
    if run is not None:
        if "${{" in str(run):
            errors.append("expression syntax inside a run: body (move it into env:)")
        for build in re.findall(r"uv build[^\n]*", str(run)):
            if CONSTRAINED_BUILD not in build:
                errors.append("uv build must use the hashed build constraints")
    return errors


def _lint_release(doc: dict) -> list[str]:
    errors = []
    if doc.get("on") != {"push": {"tags": '["v*"]'}, "workflow_dispatch": None}:
        errors.append("release.yml: triggers must be exactly push.tags [v*] and workflow_dispatch")
    if set(doc["jobs"]) != set(RELEASE_PERMISSIONS):
        errors.append(f"release.yml: unexpected job set {sorted(doc['jobs'])}")
    for job_id, job in doc["jobs"].items():
        if _permissions(job.get("permissions")) != RELEASE_PERMISSIONS.get(job_id):
            errors.append(f"release.yml:{job_id}: permissions must be {RELEASE_PERMISSIONS.get(job_id)}")
        if (job.get("if"), job.get("needs")) != RELEASE_GUARDS.get(job_id):
            errors.append(f"release.yml:{job_id}: if/needs guard changed")
        if ("environment" in job) != (job_id in RELEASE_ENV_JOBS | {"publish-pypi"}) or job.get("environment") != (
                PYPI_ENVIRONMENT if job_id == "publish-pypi" else "release" if job_id in RELEASE_ENV_JOBS else None):
            errors.append(f"release.yml:{job_id}: only sign-windows runs in environment release and only publish-pypi in environment pypi")
    return errors


def _lint_scoreboard(name: str, doc: dict, id_token_job: str) -> list[str]:
    """A reusable workflow that is called with an OIDC token: one permission per job, and the token job never checks out."""
    errors = []
    if doc.get("on") != {"workflow_call": None}:
        errors.append(f"{name}: triggers must be exactly workflow_call without inputs")
    for job_id, job in doc["jobs"].items():
        perms = _permissions(job.get("permissions")) or {}
        if len(perms) != 1 or ("id-token" in perms) != (job_id == id_token_job):
            errors.append(f"{name}:{job_id}: exactly one permission, and id-token only in {id_token_job}")
        if job.get("continue-on-error") != "true":
            errors.append(f"{name}:{job_id}: continue-on-error must be true (a scoreboard failure never fails the caller)")
        if job_id == id_token_job and any("actions/checkout" in str(step.get("uses", "")) for step in job.get("steps") or []):
            errors.append(f"{name}:{job_id}: the id-token job must not check out")
    return errors


def _lint_ci(doc: dict) -> list[str]:
    errors = []
    if not isinstance(doc.get("on"), dict) or set(doc["on"]) != {"push", "pull_request", "workflow_call"}:
        errors.append("ci.yml: triggers must be push, pull_request and workflow_call")
    runs = "\n".join(str(s.get("run")) for j in doc["jobs"].values() for s in j.get("steps") or [])
    locked = ('uv sync --locked --python "$PYTHON_VERSION"', "uv run --locked --no-sync pytest -v")
    errors.extend(f"ci.yml: missing locked environment step {n!r}" for n in locked if n not in runs)
    for sync_cmd in re.findall(r"uv sync[^\n]*", runs):
        if "--locked" not in sync_cmd:
            errors.append(f"ci.yml: unlocked environment step (missing locked environment step): {sync_cmd!r}")
    return errors


def _texts() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS.iterdir()) if p.suffix in (".yml", ".yaml")}


def _step(name: str, job: str, title: str) -> dict:
    steps = parse_workflow(_texts()[name])["jobs"][job]["steps"]
    return next(s for s in steps if s["name"] == title)


def test_real_workflows_pass_the_supply_chain_lint():
    texts = _texts()
    assert set(texts) == {"ci.yml", "release.yml", "scoreboard.yml", "scoreboard-delete.yml", "trials.yml"}
    assert lint(texts) == []
    uses = [u for t in texts.values() for u in re.findall(r"^\s*(?:- )?uses: (.+)$", t, re.M)]
    assert uses.count(LOCAL_CALL) == 1 and {u.partition("@")[0] for u in uses if u != LOCAL_CALL} == set(EXPECTED_PINS)
    release = parse_workflow(texts["release.yml"])
    assert release["jobs"]["ci"]["uses"] == LOCAL_CALL
    attest = [s.get("with", {}) for s in release["jobs"]["attest"]["steps"] if "actions/attest@" in s.get("uses", "")]
    if NATIVE_PACKAGES:
        assert len(attest) == 2
    else:
        assert len(attest) == 3 and attest[1]["sbom-path"] == "${{ steps.files.outputs.sbom }}"
        assert "goodfence-*-py3-none-any.whl" in attest[1]["subject-path"] and ".tar.gz" in attest[1]["subject-path"]
    assert "sbom-path" not in attest[0]
    assert attest[-1]["sbom-path"] == "${{ steps.files.outputs.native-sbom }}" and attest[-1]["subject-path"].split() == [
        *(["release-dist/goodfence-*.whl"] if NATIVE_PACKAGES else []), "release-native/goodfence-*.tar.gz", "native-win-final/goodfence.exe", "native-win-final/goodfence-*-win-x64.zip"]
    assert attest[0]["subject-path"].split() == [
        f"release-dist/goodfence-*{'' if NATIVE_PACKAGES else '-py3-none-any'}.whl", "release-dist/goodfence-*.tar.gz", "release-dist/SHA256SUMS.txt",
        "release-native/goodfence-*.tar.gz", "release-native/SHA256SUMS-native.txt",
        "native-win-final/goodfence.exe", "native-win-final/LICENSE", "native-win-final/THIRD_PARTY_NOTICES.md",
        "native-win-final/COPYRIGHT-library.html", "native-win-final/goodfence-*-win-x64.zip", "native-win-final/SHA256SUMS-win.txt"]
    sign_steps = [s.get("with", {}) for s in release["jobs"]["sign-windows"]["steps"]
                  if "azure/artifact-signing-action@" in s.get("uses", "")]
    assert len(sign_steps) == 1
    assert sign_steps[0]["timestamp-rfc3161"] == "http://timestamp.acs.microsoft.com"
    assert sign_steps[0]["file-digest"] == "SHA256" and sign_steps[0]["timestamp-digest"] == "SHA256"


def test_release_build_is_reproducible_and_publish_is_draft_only():
    release = parse_workflow(_texts()["release.yml"])
    build = "\n".join(s.get("run", "") for s in release["jobs"]["build"]["steps"])
    needles = (
            'SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"', 'for out in dist "$RUNNER_TEMP/dist2"',
            'cmp "$entry" "$RUNNER_TEMP/dist2/', "scripts/verify_export.py", "for n in 1 2",
            'cmp "$RUNNER_TEMP/sbom-1.cdx.json" "$RUNNER_TEMP/sbom-2.cdx.json"',
            "sha256sum goodfence-* | LC_ALL=C sort -k2 > SHA256SUMS.txt", "RELEASE_NOTES.md")
    if NATIVE_PACKAGES:
        needles = ("SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)", "for n in 1 2", 'cmp "$RUNNER_TEMP/native-1.cdx.json" "$RUNNER_TEMP/native-2.cdx.json"',
                   '"$GITHUB_REF_NAME" == "v$VERSION"', "sha256sum goodfence-* | LC_ALL=C sort -k2 > SHA256SUMS.txt", "RELEASE_NOTES.md")
        pack = _step("release.yml", "verify-native", "Write the packages for PyPI twice and compare bytes")["run"]
        assert "for n in a b" in pack and "diff -r packages-a packages-b" in pack and "wheels.py --archives candidate" in pack
        everything = "\n".join(str(s.get("run")) for job in release["jobs"].values() for s in job.get("steps") or [])
        assert "uv build" not in everything and "py3-none-any" not in everything  # the Python engine is not released
        read = _step("release.yml", "try-packages", "Verify the form of every package")["run"]
        assert 'git show origin/main:scripts/verify_export.py > "$RUNNER_TEMP/verify_export.py"' in read
        assert ('"$RUNNER_TEMP/verify_export.py" --platform-wheel --source . --source-date-epoch "$(git log -1 --format=%ct)" '
                '--accepted "$RUNNER_TEMP/programs.txt" --wheel "$wheel" --sdist packages/goodfence-*.tar.gz') in " ".join(read.replace("\\\n", "").split())
        install = _step("release.yml", "try-packages", "Install the packages with pip and start the program both ways")["run"]
        assert "--no-binary :all:" in install and "there is no program for this system" in install
    for needle in needles:
        assert needle in build, needle
    uploads = {s["with"]["name"]: s["with"] for s in release["jobs"]["build"]["steps"] if "upload-artifact" in s.get("uses", "")}
    assert set(uploads) == {"release-dist", "release-notes"} and all(u["retention-days"] == "7" for u in uploads.values())
    publish = release["jobs"]["publish-release"]["steps"][-1]
    assert publish["env"] == {"GH_TOKEN": "${{ github.token }}", "TAG": "${{ github.ref_name }}"}
    assert 'gh release create "$TAG" --repo "$GITHUB_REPOSITORY" --verify-tag --draft' in publish["run"]
    compare = release["jobs"]["publish-release"]["steps"][-2]["run"]
    for checked in ("exact release-dist SHA256SUMS.txt", "exact release-native SHA256SUMS-native.txt", "exact native-win-final SHA256SUMS-win.txt",
                    f"Expected exactly {18 if NATIVE_PACKAGES else 16} release files"):
        assert checked in compare, checked


def test_workflow_dispatch_is_a_build_only_dry_run():
    jobs = parse_workflow(_texts()["release.yml"])["jobs"]
    dry_run_jobs = {"build", *NATIVE_BUILDS}
    assert all(job["if"].startswith("github.event_name == 'push' && ") for k, job in jobs.items() if k not in dry_run_jobs)
    for k in dry_run_jobs:
        assert "github.event_name == 'workflow_dispatch'" in jobs[k]["if"] and "id-token" not in jobs[k]["permissions"]


def test_lockfile_and_constraints_are_committed_and_owned():
    assert "uv.lock" not in (ROOT / ".gitignore").read_text().split()
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert re.search(r'^name = "pytest"$', lock, re.M) and 'name = "goodfence"' in lock
    owners = (ROOT / ".github" / "CODEOWNERS").read_text().split("\n")
    assert {"/uv.lock @st-n", "/pyproject.toml @st-n", "/.github/release/ @st-n"} <= set(owners)
    entries = re.findall(r"^([a-z0-9-]+)==\S+ \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", CONSTRAINTS.read_text(), re.M)
    assert {e[0] for e in entries} == {"hatchling", "packaging", "pathspec", "pluggy", "tomlkit", "trove-classifiers"}


def _mutate(name: str, old: str, new: str) -> dict[str, str]:
    texts = _texts()
    assert old in texts[name], old
    return {**texts, name: texts[name].replace(old, new, 1)}


CHECKOUT = "actions/checkout@" + EXPECTED_PINS["actions/checkout"]
ATTEST_NEEDS = RELEASE_GUARDS["attest"][1]
BUILD_PERMS = "    timeout-minutes: 20\n    permissions:\n      contents: read\n"
NEGATIVE_CONTROLS = {
    "sha-to-tag": ("release.yml", CHECKOUT, "actions/checkout@v4", "not SHA-pinned"),
    "drop-version-comment": ("ci.yml", " # v10.4.2", "", "not SHA-pinned"),
    "id-token-on-build": ("release.yml", BUILD_PERMS, BUILD_PERMS + "      id-token: write\n",
                          "build: permission id-token: write"),
    "checkout-in-attest": ("release.yml", "      attestations: write\n    steps:\n",
                           "      attestations: write\n    steps:\n      - name: Checkout\n        uses: " + CHECKOUT
                           + "\n        with:\n          persist-credentials: false\n", "attest: must not check out"),
    "drop-persist-credentials": ("release.yml", "          fetch-depth: 0\n          persist-credentials: false\n",
                                 "          fetch-depth: 0\n", "persist-credentials: false"),
    "expression-in-run": ("release.yml", 'TAG="$GITHUB_REF_NAME"\n', 'TAG="${{ github.event.head_commit.message }}"\n',
                          "expression syntax inside a run"),
    "contents-write-on-attest": ("release.yml", "      contents: read\n      id-token: write\n      attestations: write",
                                 "      contents: write\n      id-token: write\n      attestations: write", "attest: permission contents: write"),
    "contents-write-on-sign-windows": ("release.yml", "      contents: read\n      id-token: write\n    steps:\n      - name: Download unsigned",
                                       "      contents: write\n      id-token: write\n    steps:\n      - name: Download unsigned",
                                       "sign-windows: permission contents: write"),
    "dispatch-reaches-attest": ("release.yml", f"    needs: {ATTEST_NEEDS}\n    if: {OWNER_PUSH}",
                                f"    needs: {ATTEST_NEEDS}\n    if: startsWith(github.ref, 'refs/tags/v')", "attest: if/needs"),
    "dispatch-reaches-sign-windows": ("release.yml", f"    needs: [build-native-win-x64, ci]\n    if: {OWNER_PUSH}",
                                      "    needs: [build-native-win-x64, ci]\n    if: startsWith(github.ref, 'refs/tags/v')", "sign-windows: if/needs"),
    "checkout-in-sign-windows": ("release.yml", "      id-token: write\n    steps:\n      - name: Download unsigned",
                                 "      id-token: write\n    steps:\n      - name: Checkout\n        uses: " + CHECKOUT
                                 + "\n        with:\n          persist-credentials: false\n      - name: Download unsigned",
                                 "sign-windows: must not check out"),
    "id-token-on-build-native-win": ("release.yml", "    timeout-minutes: 30\n    permissions:\n      contents: read\n",
                                     "    timeout-minutes: 30\n    permissions:\n      contents: read\n      id-token: write\n",
                                     "build-native-win-x64: permission id-token: write"),
    "pull-request-target": ("ci.yml", "  pull_request:\n", "  pull_request_target:\n", "forbidden or malformed trigger"),
    "unhashed-ci-build": ("ci.yml", f"build {CONSTRAINED_BUILD}", "build --out-dir x", "hashed build constraints"),
    "unlocked-sync": ("ci.yml", "uv sync --locked", "uv sync", "locked environment step"),
    "no-uv-checksums": ("ci.yml", '          require-checksums: "true"\n', "", "require-checksums"),
    "environment-on-publish-release": ("release.yml", "    timeout-minutes: 10\n    permissions:\n      contents: write\n",
                                       "    timeout-minutes: 10\n    environment: release\n    permissions:\n      contents: write\n",
                                       "publish-release: only sign-windows runs in environment release"),
    "environment-release-on-attest": ("release.yml", "    timeout-minutes: 10\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n",
                                      "    timeout-minutes: 10\n    environment: release\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n",
                                      "attest: only sign-windows runs in environment release"),
    "publish-pypi-in-release-environment": ("release.yml", "    environment:\n      name: pypi\n", "    environment:\n      name: release\n",
                                            "publish-pypi: only sign-windows runs in environment release"),
    "publish-pypi-without-environment": ("release.yml", "    environment:\n      name: pypi\n      url: https://pypi.org/p/goodfence\n", "",
                                         "publish-pypi: only sign-windows runs in environment release"),
    "contents-write-on-publish-pypi": ("release.yml", "      id-token: write\n      contents: read\n    env:\n      GH_TOKEN",
                                       "      id-token: write\n      contents: write\n    env:\n      GH_TOKEN", "publish-pypi: permission contents: write"),
    "id-token-on-publish-release": ("release.yml", "    timeout-minutes: 10\n    permissions:\n      contents: write\n",
                                    "    timeout-minutes: 10\n    permissions:\n      contents: write\n      id-token: write\n",
                                    "publish-release: permission id-token: write"),
    "id-token-on-package-win-zip": ("release.yml", "    timeout-minutes: 10\n    permissions:\n      contents: read\n    steps:\n      - name: Download signed native Windows",
                                    "    timeout-minutes: 10\n    permissions:\n      contents: read\n      id-token: write\n    steps:\n      - name: Download signed native Windows",
                                    "package-win-zip: permission id-token: write"),
    "checkout-in-publish-pypi": ("release.yml", "    steps:\n      - name: Fail closed unless the GitHub release is published",
                                 "    steps:\n      - name: Checkout\n        uses: " + CHECKOUT + "\n        with:\n          persist-credentials: false\n"
                                 "      - name: Fail closed unless the GitHub release is published", "publish-pypi: must not check out"),
    "pypi-action-to-tag": ("release.yml", "pypa/gh-action-pypi-publish@" + EXPECTED_PINS["pypa/gh-action-pypi-publish"],
                           "pypa/gh-action-pypi-publish@release/v1", "not SHA-pinned"),
    "google-auth-to-tag": ("scoreboard.yml", "google-github-actions/auth@" + EXPECTED_PINS["google-github-actions/auth"],
                           "google-github-actions/auth@v3", "not SHA-pinned"),
    "id-token-on-scoreboard-measure": ("scoreboard.yml", "    permissions:\n      contents: read\n    outputs:",
                                       "    permissions:\n      contents: read\n      id-token: write\n    outputs:", "measure: exactly one permission"),
    "checkout-in-scoreboard-submit": ("scoreboard.yml", "    steps:\n      - name: Download the receipt",
                                      "    steps:\n      - name: Checkout\n        uses: " + CHECKOUT + "\n        with:\n          persist-credentials: false\n"
                                      "      - name: Download the receipt", "submit: the id-token job must not check out"),
    "scoreboard-failure-fails-the-caller": ("scoreboard-delete.yml", "    continue-on-error: true\n    permissions:\n      id-token: write",
                                            "    permissions:\n      id-token: write", "submit-delete: continue-on-error must be true"),
    "write-all-in-scoreboard": ("scoreboard.yml", "\npermissions: {}\n", "\npermissions: write-all\n", "top-level permissions"),
    "attest-without-verified-programs": ("release.yml", "package-win-zip, verify-native", "package-win-zip", "attest: if/needs"),
    "duplicate-permissions-key": ("release.yml", BUILD_PERMS, BUILD_PERMS + "    permissions: write-all\n", "duplicate key"),
    **{f"any-actor-reaches-{job}": ("release.yml", f"    needs: {RELEASE_GUARDS[job][1]}\n    if: {OWNER_PUSH}\n",
                                    f"    needs: {RELEASE_GUARDS[job][1]}\n    if: {TAG_PUSH}\n", f"{job}: if/needs")
       for job in ("sign-windows", "attest", "publish-release", "publish-pypi") if OWNER_ONLY},
    "write-all-in-ci": ("ci.yml", "permissions:\n  contents: read\n", "permissions: write-all\n", "top-level permissions"),
}


@pytest.mark.parametrize("control", sorted(NEGATIVE_CONTROLS))
def test_negative_controls_make_the_lint_fail(control):
    name, old, new, expected = NEGATIVE_CONTROLS[control]
    errors = lint(_mutate(name, old, new))
    assert any(expected in e for e in errors), errors


def _bash_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
    if shutil.which("sha256sum") is None:  # macOS runners ship Perl shasum, which accepts the same flags
        (shim := tmp_path / "shim").mkdir()
        (shim / "sha256sum").write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
        (shim / "sha256sum").chmod(0o755)
        env["PATH"] = f"{shim}{os.pathsep}{env.get('PATH', '')}"
    return {**env, "LC_ALL": "C", **extra}


def _release_dir(tmp_path: Path, packages: tuple[str, ...]) -> Path:
    """The folder of `attest` before it checks anything: `packages`, the component lists and SHA256SUMS.txt."""
    _stage_files(out := tmp_path / "release-dist", packages)
    stem = next(name for name in packages if name.endswith(".tar.gz"))[:-len(".tar.gz")]
    boms = [f"{stem}-native.cdx.json", *([] if NATIVE_PACKAGES else [f"{stem}.cdx.json"])]
    for name in boms:
        (out / name).write_text("{}\n")
    (out / "SHA256SUMS.txt").write_text(_sums(out, boms if NATIVE_PACKAGES else [*boms, *packages]))
    return out


def _run_release_attest_check(tmp_path: Path, files: tuple[str, ...], tag: str = "v0.12.0", tamper=lambda out: None) -> subprocess.CompletedProcess[str]:
    script = _step("release.yml", "attest", "Verify exact release artifact set and checksums")["run"]
    tamper(_release_dir(tmp_path, files))
    env = _bash_env(tmp_path, RUNNER_TEMP=str(tmp_path), GITHUB_OUTPUT=str(tmp_path / "output"), GITHUB_ENV=str(tmp_path / "env"), GITHUB_REF_NAME=tag)
    return subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)


BOM = "goodfence-0.12.0-native.cdx.json"
ATTEST_FAULTS = {
    "hidden file": lambda out: (out / ".extra").touch(),
    "file too many": lambda out: (out / f"{BOM}.evil").write_text("{}\n"),
    "folder": lambda out: (out / "more").mkdir(),
    "component list changed": lambda out: (out / BOM).write_text("{ }\n"),
    "component list under another name": lambda out: (out / BOM).rename(out / "stray"),
    "component list missing": lambda out: (out / BOM).unlink(),
    "component list empty": lambda out: ((out / BOM).write_text(""), (out / "SHA256SUMS.txt").write_text(
        _sums(out, [line[66:] for line in (out / "SHA256SUMS.txt").read_text().splitlines()]))),
    "component list is a link": lambda out: ((out / BOM).rename(out.parent / BOM), (out / BOM).symlink_to(out.parent / BOM)),
    "package empty": lambda out: (out / CLEAN_DIST[0]).write_text(""),
    "package is a link": lambda out: ((out / CLEAN_DIST[0]).rename(out.parent / "wheel"), (out / CLEAN_DIST[0]).symlink_to(out.parent / "wheel")),
    "package missing": lambda out: (out / CLEAN_DIST[-1]).unlink(),
    "checksum missing": lambda out: (out / "SHA256SUMS.txt").write_text("".join((out / "SHA256SUMS.txt").read_text().splitlines(keepends=True)[:-1])),
    "checksum too many": lambda out: (out / "SHA256SUMS.txt").write_text((out / "SHA256SUMS.txt").read_text() * 2),
}


@pytest.mark.parametrize("fault", sorted(ATTEST_FAULTS))
def test_attest_artifact_set_check_rejects_tampering(tmp_path, fault):
    """Nothing is attested unless the folder holds exactly these names, as plain files with something in them."""
    done = _run_release_attest_check(tmp_path, CLEAN_DIST, tamper=ATTEST_FAULTS[fault])
    assert done.returncode == 1, done.stdout + done.stderr


def test_attest_artifact_set_check_runs_and_wants_the_version_of_the_tag(tmp_path):
    (tmp_path / "good").mkdir()
    ok = _run_release_attest_check(tmp_path / "good", CLEAN_DIST)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    listed = [p.name for p in (tmp_path / "good/release-dist").iterdir() if p.name != "SHA256SUMS.txt"]
    assert (tmp_path / "good/release-dist/SHA256SUMS.txt").read_text() == _sums(tmp_path / "good/release-dist", listed)
    assert len(listed) == len(CLEAN_DIST) + (1 if NATIVE_PACKAGES else 2)
    assert (tmp_path / "good/output").read_text() == (
        ("" if NATIVE_PACKAGES else "sbom=release-dist/goodfence-0.12.0.cdx.json\n") + f"native-sbom=release-dist/{BOM}\n")
    assert (tmp_path / "good/env").read_text() == "VERSION=0.12.0\n"
    wrong_tag = _run_release_attest_check(tmp_path, CLEAN_DIST, tag="v9.9.9")
    assert wrong_tag.returncode == 1 and "9.9.9" in wrong_tag.stdout


def _win_final(tmp_path: Path, version: str = "0.12.0") -> Path:
    win = tmp_path / "native-win-final"
    win.mkdir()
    for name in ("COPYRIGHT-library.html", "LICENSE", "THIRD_PARTY_NOTICES.md", "goodfence.exe", f"goodfence-{version}-win-x64.zip"):
        (win / name).write_bytes(f"signed-test-payload:{name}\n".encode())
    sums = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(win.iterdir())]
    (win / "SHA256SUMS-win.txt").write_text("".join(sums), encoding="utf-8")
    return win


def test_attest_final_windows_set_check_runs_and_rejects_tampering(tmp_path):
    script = _step("release.yml", "attest", "Verify the final Windows release set and checksums")["run"]
    win = _win_final(tmp_path)
    env = _bash_env(tmp_path, VERSION="0.12.0")

    def run(**extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", "-c", script], cwd=tmp_path, env={**env, **extra}, capture_output=True, text=True)

    assert run().returncode == 0
    assert run(VERSION="0.12.1").returncode == 1  # the zip name carries the version
    (win / ".extra").touch()
    assert run().returncode == 1
    (win / ".extra").unlink()
    (win / "LICENSE").unlink()
    assert run().returncode == 1
    (win / "LICENSE").symlink_to("THIRD_PARTY_NOTICES.md")
    assert run().returncode == 1
    (win / "LICENSE").unlink()
    (win / "LICENSE").write_bytes(b"")
    assert run().returncode == 1  # empty
    (win / "LICENSE").write_bytes(b"signed-test-payload:LICENSE\n")
    assert run().returncode == 0
    (win / "goodfence.exe").write_bytes(b"MZ-tampered-payload")
    assert run().returncode != 0  # the checksum list no longer matches
    sums = win / "SHA256SUMS-win.txt"
    (win / "goodfence.exe").write_bytes(b"signed-test-payload:goodfence.exe\n")
    sums.write_text("".join(sums.read_text().splitlines(keepends=True)[:4]))
    assert run().returncode == 1  # a listed file is missing from the list


def test_attest_native_archive_check_collects_exactly_three_checked_archives(tmp_path):
    script = _step("release.yml", "attest", "Verify native archives and collect them with SHA256SUMS-native.txt")["run"]
    for plat in ("linux-x64", "linux-arm64", "macos-arm64"):
        directory = tmp_path / f"native-{plat}"
        directory.mkdir()
        archive = directory / f"goodfence-0.12.0-{plat}.tar.gz"
        archive.write_bytes(f"archive:{plat}\n".encode())
        (directory / f"{archive.name}.sha256").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    env = _bash_env(tmp_path, VERSION="0.12.0")

    def run() -> subprocess.CompletedProcess[str]:
        shutil.rmtree(tmp_path / "release-native", ignore_errors=True)
        return subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)

    assert run().returncode == 0
    assert len((tmp_path / "release-native" / "SHA256SUMS-native.txt").read_text().splitlines()) == 3
    assert sorted(p.name for p in (tmp_path / "release-native").iterdir()) == sorted(
        [f"goodfence-0.12.0-{plat}.tar.gz" for plat in ("linux-x64", "linux-arm64", "macos-arm64")] + ["SHA256SUMS-native.txt"])
    extra = tmp_path / "native-linux-arm64" / "stray"
    extra.touch()
    assert run().returncode == 1
    extra.unlink()
    (tmp_path / "native-macos-arm64" / "goodfence-0.12.0-macos-arm64.tar.gz").write_bytes(b"tampered\n")
    assert run().returncode != 0
    (tmp_path / "native-macos-arm64" / "goodfence-0.12.0-macos-arm64.tar.gz").write_bytes(b"archive:macos-arm64\n")
    (tmp_path / "native-linux-x64" / "goodfence-0.12.0-linux-x64.tar.gz.sha256").write_text(f"{'0' * 64}  other.tar.gz\n")
    assert run().returncode == 1  # the checksum file must name only its own archive


@pytest.mark.parametrize("text, code", [('{"dsseEnvelope": {"payload": "eA=="}, "verificationMaterial": {}}', 0), ("{}", 1), ("", 1)])
def test_provenance_is_published_only_as_a_signed_bundle(tmp_path, text, code):
    step = _step("release.yml", "attest", "Put the provenance beside the files that it covers")
    (tmp_path / "release-native").mkdir()
    (tmp_path / "bundle").write_text(text)
    env = _bash_env(tmp_path, BUNDLE=str(tmp_path / "bundle"), VERSION="0.12.0")
    done = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True)
    assert bool(done.returncode) == bool(code)
    assert (tmp_path / "release-native" / "goodfence-0.12.0.sigstore.json").exists() == (code == 0)


def test_every_native_program_is_verified_where_it_is_built_and_again_before_attesting():
    jobs = parse_workflow(_texts()["release.yml"])["jobs"]
    for job in NATIVE_BUILDS:
        steps = jobs[job]["steps"]
        check = next(i for i, s in enumerate(steps) if "packaging/native/verify_release.py --program" in s.get("run", ""))
        assert "--sha256" in steps[check]["run"] and "--version" in steps[check]["run"]
        assert not any("cargo" in s.get("run", "") or "codesign --force" in s.get("run", "") for s in steps[check:])
        assert "actions/upload-artifact" in steps[-1]["uses"] and check < len(steps) - 1
    accept = "\n".join(s.get("run", "") for s in jobs["verify-native"]["steps"])
    assert "verify_release.py --folder candidate" in accept and "sign-cmd" not in accept
    names = [s["name"] for s in jobs["attest"]["steps"]]
    assert names.index("Compare the native files with the accepted digests") < min(i for i, n in enumerate(names) if n.startswith("Attest"))


@pytest.mark.parametrize("fault", [None, "changed", "missing", "not judged", "nothing accepted", *(["package changed"] if NATIVE_PACKAGES else [])])
def test_attest_goes_on_only_with_the_accepted_files(tmp_path, fault):
    step = _step("release.yml", "attest", "Compare the native files with the accepted digests")
    linux, windows, packages = tmp_path / "release-native", tmp_path / "native-win-final", tmp_path / "release-dist"
    files = [linux / f"goodfence-0.12.0-{system}.tar.gz" for system in ("linux-x64", "linux-arm64", "macos-arm64")]
    files += [windows / n for n in ("COPYRIGHT-library.html", "LICENSE", "THIRD_PARTY_NOTICES.md", "goodfence.exe", "goodfence-0.12.0-win-x64.zip")]
    if NATIVE_PACKAGES:
        files += [packages / n for n in ("goodfence-0.12.0-py3-none-win_amd64.whl", "goodfence-0.12.0.tar.gz")]
    for folder in (linux, windows, packages):
        folder.mkdir()
    for path in files:
        path.write_text(path.name)
    accepted = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(files, key=lambda p: p.name))
    if fault == "changed":
        files[0].write_text("other")
    elif fault == "missing":
        files[1].unlink()
    elif fault == "package changed":
        files[-1].write_text("other")
    elif fault == "not judged":
        (linux / "goodfence-0.12.0-linux-riscv.tar.gz").touch()
    listed = [p.name for p in packages.iterdir()]
    (packages / "goodfence-0.12.0-native.cdx.json").write_text("{}")
    (packages / "SHA256SUMS.txt").write_text(_sums(packages, [*listed, "goodfence-0.12.0-native.cdx.json"]))
    env = _bash_env(tmp_path, RUNNER_TEMP=str(tmp_path), VERSION="0.12.0", ACCEPTED="" if fault == "nothing accepted" else accepted.rstrip("\n"))
    done = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode == (1 if fault else 0), done.stdout + done.stderr


def _sums(folder: Path, names: list[str]) -> str:
    return "".join(f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(names))


PYPI_FILES = [f"goodfence-0.12.0-py3-none-{tag}.whl" for tag in (
    ("manylinux_2_28_x86_64", "manylinux_2_28_aarch64", "macosx_13_0_arm64", "win_amd64") if NATIVE_PACKAGES else ("any",))]


def _publishable(root: Path) -> str:
    """Write the files of a release as the earlier jobs leave them. Return the accepted digests."""
    v = "goodfence-0.12.0"
    folders = {"release-dist": ("SHA256SUMS.txt", [*PYPI_FILES, f"{v}.tar.gz", f"{v}-native.cdx.json", *([] if NATIVE_PACKAGES else [f"{v}.cdx.json"])]),
               "release-native": ("SHA256SUMS-native.txt", [f"{v}-{s}.tar.gz" for s in ("linux-x64", "linux-arm64", "macos-arm64")]),
               "native-win-final": ("SHA256SUMS-win.txt", ["COPYRIGHT-library.html", "LICENSE", "THIRD_PARTY_NOTICES.md", "goodfence.exe", f"{v}-win-x64.zip"])}
    subjects, accepted = "", ""
    for folder, (listing, names) in folders.items():
        (root / folder).mkdir(parents=True)
        for name in names:
            (root / folder / name).write_text(f"{folder} {name}")
        (root / folder / listing).write_text(_sums(root / folder, names))
        subjects += _sums(root / folder, [n for n in names if not n.endswith(".cdx.json")] + [listing])
        if NATIVE_PACKAGES or folder != "release-dist":
            accepted += _sums(root / folder, [n for n in names if not n.endswith(".cdx.json")])
    statement = {"subject": [{"name": line[66:], "digest": {"sha256": line[:64]}} for line in subjects.splitlines()]}
    bundle = {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}, "verificationMaterial": {}}
    (root / "release-native" / f"{v}.sigstore.json").write_text(json.dumps(bundle))
    (root / "release-notes").mkdir()
    (root / "release-notes" / "RELEASE_NOTES.md").write_text("notes")
    return accepted.rstrip("\n")


def _exchange_program(root: Path) -> None:
    """Another program with a matching checksum list, as somebody would do who can write the files of this job."""
    win = root / "native-win-final"
    (win / "goodfence.exe").write_text("another program")
    (win / "SHA256SUMS-win.txt").write_text(_sums(win, [p.name for p in win.iterdir() if p.name != "SHA256SUMS-win.txt"]))


def _repeat_a_line(root: Path) -> None:
    listing = root / "native-win-final" / "SHA256SUMS-win.txt"
    listing.write_text(listing.read_text() + listing.read_text().splitlines(keepends=True)[1] * 4)


PUBLISH_FAULTS = {
    "file too many": lambda root: (root / "release-native" / "planted.bin").touch(),
    "hidden file": lambda root: (root / "release-dist" / ".planted").write_text("x"),
    "other file instead of the provenance": lambda root: (root / "release-native" / "goodfence-0.12.0.sigstore.json").rename(root / "release-native" / "planted.bin"),
    "empty provenance": lambda root: (root / "release-native" / "goodfence-0.12.0.sigstore.json").write_text(""),
    "provenance of other files": lambda root: (root / "release-native" / "goodfence-0.12.0.sigstore.json").write_text(
        json.dumps({"dsseEnvelope": {"payload": base64.b64encode(b'{"subject": [{"name": "x", "digest": {"sha256": "0"}}]}').decode()}})),
    "exchanged program with a new checksum": _exchange_program,
    "line five times": _repeat_a_line,
    "changed wheel": lambda root: (root / "release-dist" / PYPI_FILES[-1]).write_text("other"),
    "wheel for another system": lambda root: (root / "release-dist" / "goodfence-0.12.0-py3-none-win32.whl").write_text("x"),
    "missing notice": lambda root: (root / "native-win-final" / "LICENSE").unlink(),
    "link": lambda root: ((root / "release-dist" / "SHA256SUMS.txt").rename(root / "sums"), (root / "release-dist" / "SHA256SUMS.txt").symlink_to(root / "sums")),
    "empty notes": lambda root: (root / "release-notes" / "RELEASE_NOTES.md").write_text(""),
}


@pytest.mark.parametrize("fault", [None, *sorted(PUBLISH_FAULTS)])
def test_only_the_files_of_the_list_are_published(tmp_path, fault):
    steps = parse_workflow(_texts()["release.yml"])["jobs"]["publish-release"]["steps"]
    assert ["gh release create" in s.get("run", "") for s in steps[-2:]] == [False, True]
    accepted = _publishable(root := tmp_path / "job")
    if fault:
        PUBLISH_FAULTS[fault](root)
    env = _bash_env(tmp_path, RUNNER_TEMP=str(tmp_path), TAG="v0.12.0", ACCEPTED=accepted)
    done = subprocess.run(["bash", "-c", steps[-2]["run"]], cwd=root, env=env, capture_output=True, text=True)
    assert bool(done.returncode) == bool(fault), done.stdout + done.stderr


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_dependency_rules_come_from_the_target_branch(tmp_path, event):
    """A pull request that brings its own rules and Cargo settings is judged without them."""
    def git(*args: str) -> None:
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
                       cwd=repo, check=True, capture_output=True)

    repo, runner = tmp_path / "repo", tmp_path / "runner"
    repo.mkdir()
    git("init", "-q")
    for commit in ("target", "candidate"):
        for name in ("packaging/native/gen_notices.py", "rust/deny.toml", "rust/Cargo.toml", "rust/Cargo.lock", "rust/src/main.rs",
                     "LICENSE", "docs/THIRD_PARTY_NOTICES.md", *(["rust/.cargo/config.toml"] if commit == "candidate" else [])):
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text(commit)
        git("add", "-A")
        git("commit", "-qm", commit)
    step = _step("ci.yml", "rust-dependencies", "Take the rules from the target branch")
    env = _bash_env(tmp_path, RUNNER_TEMP=str(runner), GITHUB_EVENT_NAME=event, GITHUB_ENV=str(tmp_path / "env"), BASE_REF="HEAD~1")
    done = subprocess.run(["bash", "-c", step["run"]], cwd=repo, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    rules = "target" if event == "pull_request" else "candidate"
    for side, expected in (("target", rules), ("own", "candidate")):
        assert (runner / side / "rules/packaging/native/gen_notices.py").read_text() == expected
        assert (runner / side / "judged/rust/deny.toml").read_text() == expected
        assert (runner / side / "judged/rust/Cargo.lock").read_text() == "candidate"
        assert not list(runner.rglob(".cargo"))
    judge = [s for s in parse_workflow(_texts()["ci.yml"])["jobs"]["rust-dependencies"]["steps"] if "run" in s]
    scripts = [i for i, s in enumerate(judge) if "native/gen_notices.py" in s["run"]]
    assert [("/target" in judge[i]["run"], "/own" in judge[i]["run"]) for i in scripts] == [(True, False), (False, True)]


def test_native_gate_judges_with_the_target_branch_only():
    """The program that judges is built outside the checkout, from the commit of the target branch."""
    job = next(jobs["native-gate"] for jobs in (parse_workflow(t)["jobs"] for t in _texts().values()) if "native-gate" in jobs)
    assert "if" not in job  # a skipped job counts as passed for a required check
    builds = [s["run"] for s in job["steps"] if re.search(r"cargo (?:build|run|test|install)", s.get("run", ""))]
    assert len(builds) == 1 and 'source="$BASE_REF"' in builds[0]
    assert builds[0].index('cd "$RUNNER_TEMP/judge/rust"') < builds[0].index("cargo build --release --locked")


def test_notices_list_exactly_the_locked_crates():
    import tomllib
    raw = (ROOT / "rust" / "Cargo.lock").read_bytes()
    text = (ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    locked = sorted((p["name"], p["version"]) for p in tomllib.loads(raw.decode())["package"] if "source" in p)
    assert sorted(re.findall(r"^\| ([\w-]+) \| (\d[\w.+-]*) \|", text, re.M)) == locked
    assert f"gf:cargo-lock-sha256 {hashlib.sha256(raw).hexdigest()}" in text


def _native(name: str):
    spec = importlib.util.spec_from_file_location(f"_supply_{name}", ROOT / "packaging" / "native" / f"{name}.py")
    sys.modules[spec.name] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_windows_program_is_linked_by_the_same_checked_llvm_mingw():
    """The release that the build script names, compared with its digest before it is unpacked; and the tests use the released target."""
    native, texts = _native("build_native"), _texts()
    triple, docs = native.RELEASE_TARGETS["win-x64"], {name: parse_workflow(texts[name]) for name in ("release.yml", "ci.yml", "trials.yml")}
    pins = {(doc["env"]["LLVM_MINGW"].strip('"'), doc["env"]["LLVM_MINGW_SHA256"]) for doc in docs.values()}
    assert len(pins) == 1 and next(iter(pins))[0] == native.LLVM_MINGW
    installs = []
    for name, job in (("release.yml", "build-native-win-x64"), ("ci.yml", "windows-native"), ("trials.yml", "native")):
        script = _step(name, job, "Install llvm-mingw by digest")["run"].strip().split("\n")
        installs.append(script[:7])
        # What only this target needs stands in its step: the rows of other targets test what they tested before.
        extra = [line for line in script[7:] if not line.startswith("#")]
        assert extra == ([] if name == "release.yml" else [
            'echo "CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS=-C target-feature=+crt-static" >> "$GITHUB_ENV"',
            'echo "CARGO_PROFILE_DEV_DEBUG=0" >> "$GITHUB_ENV"'])
        assert texts[name].count("GNULLVM_RUSTFLAGS") == texts[name].count("CARGO_PROFILE_DEV_DEBUG") == (name != "release.yml")
    assert installs[0] == installs[1] == installs[2]
    fetch, verify, unpack, linker = installs[0][-4:]
    assert fetch.startswith("curl --proto '=https' ") and verify == 'echo "$LLVM_MINGW_SHA256  llvm-mingw.zip" | sha256sum -c --strict -'
    assert unpack == "7z x -y -bso0 -bsp0 llvm-mingw.zip"  # the list of the runner image names 7-Zip, and no unzip
    variable = f"CARGO_TARGET_{triple.upper().replace('-', '_')}_LINKER"
    assert linker == f'echo "{variable}=$(cygpath -m "$PWD/$name/bin/x86_64-w64-mingw32-clang.exe")" >> "$GITHUB_ENV"'
    assert not any("mingw" in line for text in texts.values() for line in text.split("\n") if "PATH=" in line or "GITHUB_PATH" in line)
    assert f"--target {triple}" in _step("release.yml", "build-native-win-x64", "Double-build reproducible Windows native binary")["run"]
    job = docs["ci.yml"]["jobs"]["windows-native"]
    assert {row["os"]: row["target"] for row in job["strategy"]["matrix"]["include"]} == {
        "windows-2025": triple, "windows-latest": "x86_64-pc-windows-msvc"}
    cargo = [line for s in job["steps"] for line in s.get("run", "").split("\n") if re.match(r"\s*cargo ", line)]
    assert len(cargo) == 3 and all(re.search(r"--target (\"\$RUST_TARGET\"|\$env:RUST_TARGET) ", line) for line in cargo)


def test_the_component_list_names_the_runtime_libraries_of_each_program(tmp_path, monkeypatch):
    sbom, native = _native("native_sbom"), _native("build_native")
    (tmp_path / "rust").mkdir()
    (tmp_path / "rust" / "Cargo.lock").write_text('[[package]]\nname = "goodfence-native"\nversion = "0.12.0"\n')
    no_crates = SimpleNamespace(linked=lambda manifest, targets: {})
    monkeypatch.setattr(sbom, "_load", {"gen_notices": no_crates, "build_native": native}.get)
    monkeypatch.setattr(sbom, "_compiler", lambda: "1.99.1")
    found = sbom.build(tmp_path, [], "1700000000")
    std, builtins, *runtimes = found["components"]
    for part in std, builtins:
        assert part["version"] == "1.99.1" and [p["value"] for p in part["properties"]] == list(native.RELEASE_TARGETS)
    assert builtins["name"] == "compiler_builtins" and "LLVM-exception" in builtins["licenses"][0]["expression"]
    assert builtins["bom-ref"] in found["dependencies"][0]["dependsOn"]
    assert [(c["name"], c["version"], c["licenses"][0]) for c in runtimes] == [
        ("mingw-w64-runtime", native.LLVM_MINGW, {"license": {"id": "ZPL-2.1"}}),
        ("libunwind", native.LLVM_MINGW, {"expression": "Apache-2.0 WITH LLVM-exception"})]
    assert all([p["value"] for p in c["properties"]] == ["win-x64"] for c in runtimes)
    assert {c["bom-ref"] for c in runtimes} < set(found["dependencies"][0]["dependsOn"])


def test_the_notices_carry_the_texts_of_the_runtime_libraries_outside_the_generated_part():
    """gen_notices.py knows only crates, and replaces everything between its marks."""
    by_hand = (ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8").split("<!-- gf:notices begin -->")[0]
    section = by_hand.split("\n## Runtime libraries in the programs\n")[1].split("\n## ")[0]
    assert f"[llvm-mingw](https://github.com/mstorsjo/llvm-mingw) {_native('build_native').LLVM_MINGW} " in section
    for text in ("Copyright (c) 2009, 2010, 2011, 2012, 2013 by the mingw-w64 project", "Redistributions in binary form must reproduce the accompanying",
                 "Copyright (C) 1997, 1998, 1999, 2000, 2001 by Lucent Technologies", "LUCENT DISCLAIMS ALL WARRANTIES",
                 "Copyright (c) 2009-2016 by the contributors listed in CREDITS.TXT", "The above copyright notice and this permission notice shall be included in all",
                 "As an exception, if, as a result of your compiling your source code, portions"):
        assert section.count(text) == 1, text


def test_release_notes_extraction_selects_only_the_tagged_section(tmp_path):
    script = _step("release.yml", "build", "Extract release notes from CHANGELOG.md")["run"]
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n\n## [0.9.10]\n\n- later\n\n## [0.9.1] - 2026-12-11\n\n"
                                           "- picked `one`\n- picked two\n\n## [0.9.0]\n\n- older\n")
    notes = tmp_path / "runner" / "release-notes" / "RELEASE_NOTES.md"
    env = _bash_env(tmp_path, RUNNER_TEMP=str(tmp_path / "runner"), RELEASE_VERSION="0.9.1")
    assert subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True).returncode == 0
    assert notes.read_text() == "\n- picked `one`\n- picked two\n\n"
    env["RELEASE_VERSION"] = "0.9.2"
    missing = subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert missing.returncode == 1 and "no notes for 0.9.2" in missing.stdout


def _gen_sbom(tmp_path: Path, wheel: Path, sdist: Path, out: str, constraints: Path = CONSTRAINTS,
              epoch: str | None = "1700000000") -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
    env.update({"SOURCE_DATE_EPOCH": epoch} if epoch else {})
    cmd = [sys.executable, "-I", "-S", "-B", str(GEN_SBOM), "--wheel", str(wheel), "--sdist", str(sdist),
           "--constraints", str(constraints), "--out", str(tmp_path / out)]
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def test_gen_sbom_is_deterministic_cyclonedx_1_6(tmp_path, built_dist):
    wheel, sdist = built_dist
    assert [_gen_sbom(tmp_path, wheel, sdist, out).returncode for out in ("a.json", "b.json")] == [0, 0]
    raw = (tmp_path / "a.json").read_bytes()
    assert raw == (tmp_path / "b.json").read_bytes() and raw.endswith(b"}\n")
    bom = json.loads(raw)
    version = sdist.name[len("goodfence-"):-len(".tar.gz")]
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.6", 1)
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", bom["serialNumber"])
    assert (bom["metadata"]["timestamp"], bom["metadata"]["tools"]["components"][0]["name"]) == ("2023-11-14T22:13:20Z", "gen_sbom.py")
    component = bom["metadata"]["component"]
    assert component["purl"] == f"pkg:pypi/goodfence@{version}" and component["type"] == "application"
    assert component["licenses"] == [{"license": {"id": "Apache-2.0"}}] and component["externalReferences"] == [
        {"type": "vcs", "url": "https://github.com/st-n/goodfence"}]
    assert bom["dependencies"] == [{"ref": "goodfence", "dependsOn": []}]
    files = {c["name"]: c for c in bom["components"] if c["type"] == "file"}
    for artifact in (wheel, sdist):
        data = artifact.read_bytes()
        assert files[artifact.name]["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()},
                                                  {"alg": "SHA-512", "content": hashlib.sha512(data).hexdigest()}]
    libraries = [c for c in bom["components"] if c["type"] == "library"]
    assert [c["name"] for c in libraries] == ["hatchling", "packaging", "pathspec", "pluggy", "tomlkit", "trove-classifiers"]
    assert all(c["scope"] == "excluded" and len(c["hashes"]) >= 1 and c["purl"].startswith("pkg:pypi/") for c in libraries)
    assert _gen_sbom(tmp_path, wheel, sdist, "a.json").returncode == 1  # never overwrites


def test_gen_sbom_refuses_unhashed_constraints_and_inconsistent_inputs(tmp_path, built_dist):
    wheel, sdist = built_dist
    (unhashed := tmp_path / "unhashed.txt").write_text(CONSTRAINTS.read_text() + "extra-build-dep==1.0\n")
    result = _gen_sbom(tmp_path, wheel, sdist, "x.json", constraints=unhashed)
    assert result.returncode == 1 and "--hash=sha256" in result.stderr and not (tmp_path / "x.json").exists()
    (loose := tmp_path / "loose.txt").write_text("hatchling>=1.25 \\\n    --hash=sha256:" + "0" * 64 + "\n")
    assert _gen_sbom(tmp_path, wheel, sdist, "x.json", constraints=loose).returncode == 1
    shutil.copyfile(wheel, renamed := tmp_path / "goodfence-9.9.9-py3-none-any.whl")
    result = _gen_sbom(tmp_path, renamed, sdist, "x.json")
    assert result.returncode == 1 and "inconsistent" in result.stderr
    result = _gen_sbom(tmp_path, wheel, sdist, "x.json", epoch=None)
    assert result.returncode == 1 and "SOURCE_DATE_EPOCH" in result.stderr
    link = tmp_path / wheel.name
    link.symlink_to(wheel)
    assert _gen_sbom(tmp_path, link, sdist, "x.json").returncode == 1
    assert not (tmp_path / "x.json").exists()


PYTHON_DIST = ("goodfence-0.12.0-py3-none-any.whl", "goodfence-0.12.0.tar.gz")  # what ci.yml builds
CLEAN_DIST = (*PYPI_FILES, "goodfence-0.12.0.tar.gz")  # what release.yml publishes
FORBIDDEN_WHEEL_SETS = {
    "platform-cp314": ("goodfence-0.12.0-cp314-linux_x86_64.whl", "goodfence-0.12.0.tar.gz"),
    "tricky-embedded-platform": ("goodfence-0.12.0-cp314-linux_x86_64-py3-none-any.whl", "goodfence-0.12.0.tar.gz"),
    "tricky-matching-sdist": (
        "goodfence-0.12.0-cp314-linux_x86_64-py3-none-any.whl",
        "goodfence-0.12.0-cp314-linux_x86_64.tar.gz",
    ),
    "extra-abi3-wheel": (
        "goodfence-0.12.0-py3-none-any.whl",
        "goodfence-0.12.0-cp314-abi3-manylinux_2_17_x86_64.whl",
        "goodfence-0.12.0.tar.gz",
    ),
    "build-tag-wheel": ("goodfence-0.12.0-1-py3-none-any.whl", "goodfence-0.12.0-1.tar.gz"),
    "py2-py3-wheel": ("goodfence-0.12.0-py2.py3-none-any.whl", "goodfence-0.12.0.tar.gz"),
    "foreign-dist-wheel": ("evil-1.0-py3-none-any.whl", "goodfence-0.12.0.tar.gz"),
}


def _stage_files(directory: Path, names: tuple[str, ...]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        (directory / name).write_bytes(f"fixture:{name}\n".encode())


def _run_release_build_check(tmp_path: Path, files: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    place = ("verify-native", "Write the packages for PyPI twice and compare bytes") if NATIVE_PACKAGES else (
        "build", "Build twice from hashed build constraints and compare bytes")
    script = _step("release.yml", *place)["run"]
    repo, stage, trusted, runner, stub_bin = (tmp_path / n for n in ("repo", "stage", "trusted", "runner", "bin"))
    for d in (repo, trusted, runner, stub_bin):
        d.mkdir()
    _stage_files(stage, files)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "init"],
        cwd=repo, check=True, capture_output=True,
    )
    (repo / "accepted.txt").touch()
    stub_uv = stub_bin / ("python" if NATIVE_PACKAGES else "uv")  # it stands in for the command that writes the packages
    stub_uv.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'out=""\n'
        'while [[ $# -gt 0 ]]; do\n'
        '  if [[ "$1" == "--out-dir" ]]; then out="$2"; shift 2; elif [[ "$1" == "--digests-out" ]]; then : > "$2"; shift 2; else shift; fi\n'
        "done\n"
        '[[ -n "$out" ]] || { echo "stub uv: missing --out-dir" >&2; exit 2; }\n'
        'mkdir -p "$out"\n'
        'cp -f "$STUB_UV_STAGE"/* "$out"/\n',
        encoding="utf-8",
    )
    stub_uv.chmod(0o755)
    gh_env = tmp_path / "github_env"
    gh_env.write_text("", encoding="utf-8")
    env = _bash_env(
        tmp_path,
        RUNNER_TEMP=str(runner),
        TRUSTED_RELEASE_DIR=str(trusted),
        GITHUB_ENV=str(gh_env),
        GITHUB_OUTPUT=str(gh_env),
        GITHUB_REF_TYPE="tag",
        GITHUB_REF_NAME="v0.12.0",
        STUB_UV_STAGE=str(stage),
    )
    env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '')}"
    return subprocess.run(["bash", "-c", script], cwd=repo, env=env, capture_output=True, text=True)


def _run_ci_validate_check(tmp_path: Path, files: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    script = _step("ci.yml", "build-artifacts", "Validate candidate artifact directory")["run"]
    _stage_files(tmp_path / "dist", files)
    return subprocess.run(["bash", "-c", script], cwd=tmp_path, env=_bash_env(tmp_path), capture_output=True, text=True)


WORKFLOW_ARTIFACT_CHECKS = {
    "release-build": _run_release_build_check,
    "release-attest": _run_release_attest_check,
    "ci-validate": _run_ci_validate_check,
}


@pytest.mark.parametrize("check", sorted(WORKFLOW_ARTIFACT_CHECKS))
def test_workflow_artifact_checks_accept_the_clean_packages(tmp_path, check):
    result = WORKFLOW_ARTIFACT_CHECKS[check](tmp_path, PYTHON_DIST if check == "ci-validate" else CLEAN_DIST)
    assert result.returncode == 0, f"{check} rejected clean dist:\nstdout={result.stdout}\nstderr={result.stderr}"
    if check == "release-build" and not NATIVE_PACKAGES:
        assert "RELEASE_VERSION=0.12.0\n" in (tmp_path / "github_env").read_text(encoding="utf-8")


@pytest.mark.parametrize("check", sorted(WORKFLOW_ARTIFACT_CHECKS))
@pytest.mark.parametrize("case", sorted(FORBIDDEN_WHEEL_SETS))
def test_workflow_artifact_checks_reject_forbidden_wheels(tmp_path, check, case):
    """With native packages the wheel for every system is forbidden too: the other three wheels stay beside the case."""
    native = NATIVE_PACKAGES and check != "ci-validate"
    result = WORKFLOW_ARTIFACT_CHECKS[check](tmp_path, (*(PYPI_FILES[1:] if native else ()), *FORBIDDEN_WHEEL_SETS[case]))
    assert result.returncode != 0, f"{check} accepted forbidden {case}:\nstdout={result.stdout}\nstderr={result.stderr}"
    assert ("Expected exactly these files" if native else "Platform or non-universal wheel forbidden") in result.stdout, (
        f"{check} failed {case} without wheel regex gate:\nstdout={result.stdout}\nstderr={result.stderr}"
    )
