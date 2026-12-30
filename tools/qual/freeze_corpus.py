#!/usr/bin/env python3
"""Validate and freeze the pre-registered qualification corpus manifest (stdlib-only).

Supports offline validation (default; ``--validate`` retained as an explicit
alias), immutable SHA freezing directly into ``corpus_manifest.toml`` (plus an
optional JSON lock via ``--output``) from local clones (``--repo-dir``) or
remote ref lookups (``--ls-remote``), and deterministic human non-merge commit
sampling (``--sample-commits``) using Git ``:(glob)`` pathspecs.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

DEFAULT_MANIFEST = Path(__file__).resolve().parent / "corpus_manifest.toml"
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_EXPECTED_LABELS = ("refactor-only", "strengthening", "spec-change", "weakening", "deletion")
_REQUIRED_WHOLE_FILE = frozenset({
    "ruff.toml", ".ruff.toml", "pytest.ini", ".pytest.ini",
    "mypy.ini", ".mypy.ini", "pyrightconfig.json", ".flake8",
    "biome.json", "biome.jsonc", ".clang-tidy",
    ".golangci.yml", ".golangci.yaml",
    "jest.config.*", "vitest.config.*",
    "nextest.toml", ".config/nextest.toml",
})
_REQUIRED_KEY_SLICED = frozenset({".cargo/config.toml", ".cargo/config"})
_REQUIRED_CREATION_ONLY = frozenset({"setup.cfg", "tox.ini"})
_GLOB_META = ("*", "?", "[")
_REPO_ID_RE = re.compile(r'(?m)^id\s*=\s*"([^"]+)"\s*$')
_PINNED_SHA_RE = re.compile(r'(?m)^(pinned_sha\s*=\s*)"[^"]*"(\s*)$')
_STATUS_RE = re.compile(r'(?m)^(status\s*=\s*)"[^"]*"(\s*)$')


def load_manifest(path: Path) -> dict[str, Any]:
    """Load a TOML corpus manifest or frozen JSON lock file."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError(f"expected JSON object in {path}")
        return data
    return tomllib.loads(text)


def _to_git_pathspec(spec: str) -> str:
    """Attach Git's :(glob) magic so patterns like tests/**/*.py match top-level files."""
    if spec.startswith(":("):
        return spec
    if any(ch in spec for ch in _GLOB_META):
        return f":(glob){spec}"
    return spec


def _update_manifest_toml_frozen(raw_text: str, sha_by_id: dict[str, str]) -> str:
    """Update top-level status and every [[repos]] pinned_sha while preserving comments."""
    parts = re.split(r"(?m)^(\[\[repos\]\]\s*)$", raw_text)
    if len(parts) < 3:
        raise ValueError("manifest contains no [[repos]] sections")
    header, header_count = _STATUS_RE.subn(r'\1"frozen"\2', parts[0], count=1)
    if header_count != 1:
        raise ValueError("manifest header missing top-level status field")

    updated_parts = [header]
    updated_ids: set[str] = set()
    for idx in range(1, len(parts), 2):
        marker = parts[idx]
        body = parts[idx + 1]
        m = _REPO_ID_RE.search(body)
        if not m:
            raise ValueError("[[repos]] block missing id field")
        rid = m.group(1)
        if rid not in sha_by_id:
            raise ValueError(f"missing frozen SHA for {rid}")
        sha = sha_by_id[rid]
        if not _HEX40.fullmatch(sha):
            raise ValueError(f"invalid frozen SHA for {rid}: {sha!r}")
        new_body, count = _PINNED_SHA_RE.subn(rf'\1"{sha}"\2', body, count=1)
        if count != 1:
            raise ValueError(f"[[repos]] block for {rid} missing pinned_sha field")
        updated_parts.extend([marker, new_body])
        updated_ids.add(rid)

    missing = set(sha_by_id) - updated_ids
    if missing:
        raise ValueError(f"SHAs provided for unknown repos: {sorted(missing)}")
    rendered = "".join(updated_parts)
    parsed = tomllib.loads(rendered)
    errs = validate_manifest(parsed, require_frozen=True)
    if errs:
        raise ValueError(f"frozen manifest failed validation: {errs}")
    return rendered


def _atomic_write_text(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def validate_manifest(doc: dict[str, Any], *, require_frozen: bool = False) -> list[str]:
    """Return validation errors for a corpus manifest (empty list means valid)."""
    errors: list[str] = []
    if doc.get("schema") != 1:
        errors.append(f"expected schema=1, got {doc.get('schema')!r}")
    repos = doc.get("repos")
    if not isinstance(repos, list) or not repos:
        return [*errors, "repos must be a non-empty array of tables"]

    denom = doc.get("denominators", {})
    k1 = denom.get("k1", {})
    k7 = denom.get("k7", {})
    k8 = denom.get("k8", {})
    if k1.get("min_repos", 0) < 12:
        errors.append("k1.min_repos must be >= 12")
    if k1.get("min_python_repos", 0) < 6 or k1.get("min_rust_repos", 0) < 6:
        errors.append("k1 requires >= 6 Python repos and >= 6 Rust repos")
    if k1.get("min_commits_per_lang", 0) < 600 or k1.get("min_total_commits", 0) < 1200:
        errors.append("k1 requires >= 600 commits per language and >= 1200 total")
    if k7.get("min_repos", 0) < 20 or k7.get("min_workflow_commits", 0) < 400:
        errors.append("k7 requires >= 20 repos and >= 400 workflow commits")
    if k8.get("min_commits_per_filename", 0) < 200:
        errors.append("k8 requires >= 200 commits per filename")

    labelling = doc.get("labelling", {})
    if tuple(labelling.get("labels", ())) != _EXPECTED_LABELS:
        errors.append(f"labelling.labels must equal {list(_EXPECTED_LABELS)!r}")
    if labelling.get("blind_seats") != 2 or labelling.get("tie_breaker") != "owner":
        errors.append("labelling must specify blind_seats=2 and tie_breaker='owner'")

    families = doc.get("k8", {}).get("families", {})
    if not _REQUIRED_WHOLE_FILE.issubset(families.get("whole_file", ())):
        missing = sorted(_REQUIRED_WHOLE_FILE - set(families.get("whole_file", ())))
        errors.append(f"k8.families.whole_file missing: {missing}")
    if not _REQUIRED_KEY_SLICED.issubset(families.get("key_sliced", ())):
        missing = sorted(_REQUIRED_KEY_SLICED - set(families.get("key_sliced", ())))
        errors.append(f"k8.families.key_sliced missing: {missing}")
    if not _REQUIRED_CREATION_ONLY.issubset(families.get("creation_only", ())):
        missing = sorted(_REQUIRED_CREATION_ONLY - set(families.get("creation_only", ())))
        errors.append(f"k8.families.creation_only missing: {missing}")

    seen_ids: set[str] = set()
    k1_py = k1_rs = k7_count = 0
    k1_py_commits = k1_rs_commits = k7_commits = 0
    unfrozen: list[str] = []
    for idx, repo in enumerate(repos):
        rid = repo.get("id", "")
        if not isinstance(rid, str) or "/" not in rid:
            errors.append(f"repos[{idx}].id must be 'owner/name', got {rid!r}")
            continue
        if rid in seen_ids:
            errors.append(f"duplicate repo id: {rid}")
        seen_ids.add(rid)
        url = repo.get("url", "")
        if not isinstance(url, str) or not url.startswith("https://"):
            errors.append(f"{rid}: url must start with https://")
        branch = repo.get("default_branch", "")
        if not isinstance(branch, str) or not branch:
            errors.append(f"{rid}: default_branch must be non-empty")
        sha = repo.get("pinned_sha", "")
        if sha == "":
            unfrozen.append(rid)
        elif not isinstance(sha, str) or not _HEX40.fullmatch(sha):
            errors.append(f"{rid}: pinned_sha must be empty or 40 lowercase hex chars, got {sha!r}")
        roles = set(repo.get("roles", ()))
        if "k1" in roles:
            if repo.get("language") == "python":
                k1_py += 1
                k1_py_commits += int(repo.get("target_k1_commits", 0))
            elif repo.get("language") == "rust":
                k1_rs += 1
                k1_rs_commits += int(repo.get("target_k1_commits", 0))
        if "k7" in roles:
            k7_count += 1
            k7_commits += int(repo.get("target_k7_commits", 0))

    if k1_py < 6:
        errors.append(f"k1 python repos must be >= 6, got {k1_py}")
    if k1_rs < 6:
        errors.append(f"k1 rust repos must be >= 6, got {k1_rs}")
    if k1_py + k1_rs < 12:
        errors.append(f"k1 total repos must be >= 12, got {k1_py + k1_rs}")
    if k1_py_commits < 600:
        errors.append(f"k1 target python commits must be >= 600, got {k1_py_commits}")
    if k1_rs_commits < 600:
        errors.append(f"k1 target rust commits must be >= 600, got {k1_rs_commits}")
    if k7_count < 20:
        errors.append(f"k7 repos must be >= 20, got {k7_count}")
    if k7_commits < 400:
        errors.append(f"k7 target workflow commits must be >= 400, got {k7_commits}")
    if require_frozen and unfrozen:
        errors.append(f"unfrozen repositories ({len(unfrozen)}): {', '.join(unfrozen[:5])}")
    return errors


def _git_stdout(args: list[str], *, cwd: Path | None = None) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout.strip()


def _resolve_sha(repo: dict[str, Any], *, repo_dir: Path | None, ls_remote: bool) -> str:
    rid = repo["id"]
    branch = repo["default_branch"]
    if repo_dir is not None:
        local = repo_dir / rid.replace("/", "__")
        if not local.is_dir():
            local = repo_dir / rid.split("/", 1)[1]
        if not local.is_dir():
            raise RuntimeError(f"local clone missing for {rid} under {repo_dir}")
        sha = _git_stdout(["rev-parse", f"refs/heads/{branch}^{{commit}}"], cwd=local)
    elif ls_remote:
        out = _git_stdout(["ls-remote", "--refs", repo["url"], f"refs/heads/{branch}"])
        if not out:
            raise RuntimeError(f"no ref refs/heads/{branch} returned for {rid}")
        sha = out.splitlines()[0].split("\t", 1)[0].strip()
    else:
        raise RuntimeError("freeze requires either --repo-dir or --ls-remote")
    if not _HEX40.fullmatch(sha):
        raise RuntimeError(f"resolved invalid SHA for {rid}: {sha!r}")
    return sha


def _format_digest(obj: dict[str, Any]) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{sha256(payload).hexdigest()}"


def _is_bot(author: str, patterns: list[re.Pattern[str]]) -> bool:
    return any(pat.search(author) for pat in patterns)


def sample_repo_commits(
    repo_path: Path,
    pinned_sha: str,
    path_specs: list[str],
    limit: int,
    bot_patterns: list[re.Pattern[str]],
) -> list[dict[str, str]]:
    """Return up to `limit` human non-merge commits touching `path_specs` at `pinned_sha`."""
    if not _HEX40.fullmatch(pinned_sha):
        raise ValueError(f"pinned_sha must be 40 hex chars, got {pinned_sha!r}")
    sep = "\x1f"
    git_specs = [_to_git_pathspec(spec) for spec in path_specs]
    raw = _git_stdout(
        ["log", "--no-merges", f"--format=%H{sep}%an <%ae>{sep}%aI{sep}%s", pinned_sha, "--", *git_specs],
        cwd=repo_path,
    )
    rows: list[dict[str, str]] = []
    for line in raw.splitlines():
        if not line:
            continue
        parts = line.split(sep, 3)
        if len(parts) != 4:
            continue
        oid, author, date, subject = parts
        if _is_bot(author, bot_patterns):
            continue
        rows.append({"sha": oid, "author": author, "date": date, "subject": subject})
        if len(rows) >= limit:
            break
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and freeze tools/qual/corpus_manifest.toml.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Path to corpus_manifest.toml or frozen JSON lock")
    parser.add_argument("--validate", action="store_true", help="Validate manifest schema and counts (default behavior; alias)")
    parser.add_argument("--require-frozen", action="store_true", help="Fail if any repo lacks a 40-hex pinned_sha")
    parser.add_argument("--freeze", action="store_true", help="Resolve pinned_sha values, update --manifest in place, and optionally write JSON --output")
    parser.add_argument("--repo-dir", type=Path, default=None, help="Directory holding local clones (<owner>__<name> or <name>)")
    parser.add_argument("--ls-remote", action="store_true", help="Resolve SHAs via `git ls-remote` (requires network)")
    parser.add_argument("--sample-commits", action="store_true", help="Sample human non-merge commits from --repo-dir")
    parser.add_argument("--frozen", type=Path, default=None, help="Optional frozen TOML/JSON path for --sample-commits (defaults to --manifest)")
    parser.add_argument("--output", type=Path, default=None, help="Output JSON path (optional for --freeze; required for --sample-commits)")
    parser.add_argument("--force", action="store_true", help="Allow overwriting existing --output or already-frozen pinned_sha entries")
    args = parser.parse_args(argv)

    try:
        doc = load_manifest(args.manifest)
        errors = validate_manifest(doc, require_frozen=args.require_frozen)
        if errors:
            for err in errors:
                print(f"manifest error: {err}", file=sys.stderr)
            return 1

        if args.freeze:
            if args.manifest.suffix.lower() != ".toml":
                parser.error("--freeze requires a TOML --manifest to update in place")
            if args.output is not None and args.output.exists() and not args.force:
                print(f"refusing to overwrite existing {args.output} (pass --force)", file=sys.stderr)
                return 2
            existing_frozen = [r["id"] for r in doc["repos"] if r.get("pinned_sha")]
            if existing_frozen and not args.force:
                print(
                    f"refusing to overwrite {len(existing_frozen)} already-frozen pinned_sha value(s) in {args.manifest} (pass --force)",
                    file=sys.stderr,
                )
                return 2
            frozen_repos = []
            sha_by_id: dict[str, str] = {}
            for repo in doc["repos"]:
                sha = _resolve_sha(repo, repo_dir=args.repo_dir, ls_remote=args.ls_remote)
                sha_by_id[repo["id"]] = sha
                frozen_repos.append({**repo, "pinned_sha": sha})
            updated_toml = _update_manifest_toml_frozen(args.manifest.read_text(encoding="utf-8"), sha_by_id)
            _atomic_write_text(args.manifest, updated_toml)
            if args.output is not None:
                lock = {
                    "schema": 1,
                    "status": "frozen",
                    "base_ref": doc.get("base_ref", ""),
                    "denominators": doc["denominators"],
                    "labelling": doc["labelling"],
                    "k8": doc["k8"],
                    "repos": frozen_repos,
                }
                lock["manifest_digest"] = _format_digest(lock)
                _atomic_write_text(args.output, json.dumps(lock, sort_keys=True, indent=2) + "\n")
                print(f"froze {len(frozen_repos)} repos into {args.manifest} and wrote {args.output} ({lock['manifest_digest']})")
            else:
                print(f"froze {len(frozen_repos)} repos into {args.manifest} (status=frozen)")
            return 0

        if args.sample_commits:
            if args.repo_dir is None or args.output is None:
                parser.error("--sample-commits requires --repo-dir and --output")
            if args.output.exists() and not args.force:
                print(f"refusing to overwrite existing {args.output} (pass --force)", file=sys.stderr)
                return 2
            source_path = args.frozen if args.frozen is not None else args.manifest
            source_doc = load_manifest(source_path)
            source_errors = validate_manifest(source_doc, require_frozen=True)
            if source_errors:
                for err in source_errors:
                    print(f"manifest error: {err}", file=sys.stderr)
                return 1
            bot_pats = [re.compile(p, re.I) for p in source_doc["labelling"].get("bot_author_patterns", ())]
            samples: dict[str, Any] = {"schema": 1, "repos": {}}
            for repo in source_doc["repos"]:
                rid = repo["id"]
                sha = repo.get("pinned_sha", "")
                if not sha:
                    raise RuntimeError(f"{rid} lacks pinned_sha; run --freeze first")
                local = args.repo_dir / rid.replace("/", "__")
                if not local.is_dir():
                    local = args.repo_dir / rid.split("/", 1)[1]
                entry: dict[str, Any] = {"pinned_sha": sha}
                if "k1" in repo.get("roles", ()) and repo.get("test_globs"):
                    entry["k1"] = sample_repo_commits(
                        local, sha, repo["test_globs"], int(repo.get("target_k1_commits", 0)), bot_pats,
                    )
                if "k7" in repo.get("roles", ()) and repo.get("workflow_globs"):
                    entry["k7"] = sample_repo_commits(
                        local, sha, repo["workflow_globs"], int(repo.get("target_k7_commits", 0)), bot_pats,
                    )
                samples["repos"][rid] = entry
            samples["sample_digest"] = _format_digest(samples)
            _atomic_write_text(args.output, json.dumps(samples, sort_keys=True, indent=2) + "\n")
            print(f"wrote sampled commits: {args.output} ({samples['sample_digest']})")
            return 0

        repos = doc["repos"]
        k1_py = sum(1 for r in repos if "k1" in r.get("roles", ()) and r.get("language") == "python")
        k1_rs = sum(1 for r in repos if "k1" in r.get("roles", ()) and r.get("language") == "rust")
        k7_n = sum(1 for r in repos if "k7" in r.get("roles", ()))
        frozen_n = sum(1 for r in repos if _HEX40.fullmatch(r.get("pinned_sha", "")))
        print(
            f"manifest OK: repos={len(repos)} k1_py={k1_py} k1_rs={k1_rs} k7={k7_n} "
            f"frozen={frozen_n}/{len(repos)} status={doc.get('status')}"
        )
        return 0
    except (OSError, ValueError, RuntimeError, tomllib.TOMLDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
