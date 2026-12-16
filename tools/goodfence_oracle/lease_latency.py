"""Fresh-process lease-check latency benchmark and §16.1–§16.2 verification oracle."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time

_BANNED_EXACT = (
    "dataclasses", "pathlib", "concurrent.futures",
    "goodfence.git_io", "goodfence.cli_full", "goodfence.cli_parser",
    "goodfence.model", "goodfence.config", "goodfence.baseline",
    "goodfence.policy", "goodfence.policy_diff", "goodfence.policy_changes",
    "goodfence.policy_eval", "goodfence.ratchet", "goodfence.layers",
    "goodfence.cache_store", "goodfence.impact", "goodfence.sarif",
    "goodfence.waivers", "goodfence.lockfile_config", "goodfence.lockfile_cargo",
    "goodfence.lockfile_snapshot", "goodfence.terminal",
)
_BANNED_PREFIXES = ("goodfence.agent", "goodfence.langs", "goodfence.review")
_ROUTINE_WORKLOADS = (
    "clean_oid", "one_allowed_edit", "one_denied_edit", "ten_allowed_edits",
    "one_untracked", "one_staged_rename", "staged_masked_wt",
    "forbid_new_membership", "policy_file_edit", "invalid_lease",
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "--no-optional-locks", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return proc.stdout


def _write_lease(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((pct / 100.0) * len(sorted_vals) + 0.999999) - 1))
    return sorted_vals[idx]


def _pick_tracked_files(repo: Path, count: int) -> list[str]:
    raw = subprocess.check_output(["git", "--no-optional-locks", "-C", str(repo), "ls-files", "-z"], stderr=subprocess.DEVNULL)
    paths = [os.fsdecode(p) for p in raw.split(b"\0") if p]
    regular = [
        p for p in paths
        if "/" in p and not p.startswith(".goodfence/") and (repo / p).is_file() and not (repo / p).is_symlink()
    ]
    if len(regular) < count:
        regular = [p for p in paths if (repo / p).is_file() and not (repo / p).is_symlink()]
    if len(regular) < count:
        raise RuntimeError(f"repository {repo} has fewer than {count} regular tracked files")
    return regular[:count]


def _clone_fixture(source_repo: Path, dest: Path, head: str) -> Path:
    subprocess.run(["git", "clone", "--no-hardlinks", "--quiet", str(source_repo), str(dest)], check=True, capture_output=True)
    _git(dest, "checkout", "--quiet", "--detach", head)
    _git(dest, "config", "user.email", "bench@example.com")
    _git(dest, "config", "user.name", "Lease Bench")
    # Backdate index and tracked files past the racy-git second so the clone reflects a settled checkout.
    past = time.time() - 5.0
    for root, dirs, files in os.walk(dest):
        if ".git" in dirs:
            dirs.remove(".git")
        for fname in files:
            p = os.path.join(root, fname)
            if not os.path.islink(p):
                os.utime(p, (past, past))
    _git(dest, "update-index", "-q", "--refresh")
    return dest


def _build_workloads(source_repo: Path, scratch: Path, *, include_stress: bool, stress_files: int) -> dict[str, dict]:
    head = _git(source_repo, "rev-parse", "HEAD").strip()
    tracked = _pick_tracked_files(source_repo, 12)
    lease_dir = scratch / "leases"
    lease_dir.mkdir(mode=0o700)
    os.chmod(lease_dir, 0o700)
    top_dir = tracked[0].split("/", 1)[0]
    allow_top = f"{top_dir}/**" if "/" in tracked[0] else tracked[0]

    def _mk_clone(tag: str) -> Path:
        return _clone_fixture(source_repo, scratch / f"wt_{tag}", head)

    # 1. Clean immutable-OID on the untouched reference repo itself (strictly read-only!)
    clean_lease = _write_lease(lease_dir, "clean.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{allow_top}"]\n')
    workloads: dict[str, dict] = {
        "clean_oid": {
            "repo": source_repo, "lease": clean_lease, "expect_rc": 0, "expect_ok": True, "expect_touched": 0,
            "expect_rule": None, "routine": True,
        },
    }

    # 2. One allowed edit
    r_allow = _mk_clone("one_allowed")
    f0 = r_allow / tracked[0]
    f0.write_bytes(f0.read_bytes() + b"\n// bench edit\n")
    l_allow = _write_lease(lease_dir, "allow1.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{tracked[0]}"]\n')
    workloads["one_allowed_edit"] = {
        "repo": r_allow, "lease": l_allow, "expect_rc": 0, "expect_ok": True, "expect_touched": 1,
        "expect_rule": None, "routine": True,
    }

    # 3. One denied edit
    r_deny = _mk_clone("one_denied")
    fd = r_deny / tracked[0]
    fd.write_bytes(fd.read_bytes() + b"\n// denied edit\n")
    l_deny = _write_lease(lease_dir, "deny1.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["**"]\ndeny_globs = ["{tracked[0]}"]\n')
    workloads["one_denied_edit"] = {
        "repo": r_deny, "lease": l_deny, "expect_rc": 1, "expect_ok": False, "expect_touched": 1,
        "expect_rule": "goodfence-lease-out-of-scope", "routine": True,
    }

    # 4. Ten allowed changed paths
    r_ten = _mk_clone("ten_allowed")
    ten = tracked[:10]
    for rel in ten:
        p = r_ten / rel
        p.write_bytes(p.read_bytes() + b"\n// ten edit\n")
    l_ten = _write_lease(lease_dir, "ten.toml", f'schema = 1\nbase = "{head}"\nallow_globs = {json.dumps(ten)}\n')
    workloads["ten_allowed_edits"] = {
        "repo": r_ten, "lease": l_ten, "expect_rc": 0, "expect_ok": True, "expect_touched": 10,
        "expect_rule": None, "routine": True,
    }

    # 5. One eligible untracked file
    r_untr = _mk_clone("one_untracked")
    untr_rel = f"{top_dir}/__lease_bench_untracked.txt" if "/" in tracked[0] else "__lease_bench_untracked.txt"
    (r_untr / untr_rel).write_text("untracked\n", encoding="utf-8")
    l_untr = _write_lease(lease_dir, "untr.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{untr_rel}"]\n')
    workloads["one_untracked"] = {
        "repo": r_untr, "lease": l_untr, "expect_rc": 0, "expect_ok": True, "expect_touched": 1,
        "expect_rule": None, "routine": True,
    }

    # 6. One staged rename
    r_ren = _mk_clone("staged_rename")
    ren_dst = f"{tracked[0]}.renamed_bench"
    _git(r_ren, "mv", tracked[0], ren_dst)
    l_ren = _write_lease(lease_dir, "ren.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{tracked[0]}", "{ren_dst}"]\n')
    workloads["one_staged_rename"] = {
        "repo": r_ren, "lease": l_ren, "expect_rc": 0, "expect_ok": True, "expect_touched": 2,
        "expect_rule": None, "routine": True,
    }

    # 7. Staged-only denied edit masked by WT (L73)
    r_mask = _mk_clone("staged_masked")
    fm = r_mask / tracked[0]
    orig_bytes = fm.read_bytes()
    fm.write_bytes(orig_bytes + b"\n// staged mask\n")
    _git(r_mask, "add", tracked[0])
    fm.write_bytes(orig_bytes)
    l_mask = _write_lease(lease_dir, "mask.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{tracked[1]}"]\n')
    workloads["staged_masked_wt"] = {
        "repo": r_mask, "lease": l_mask, "expect_rc": 1, "expect_ok": False, "expect_touched": 1,
        "expect_rule": "goodfence-lease-out-of-scope", "routine": True,
    }

    # 8. forbid_new_files with membership query
    r_new = _mk_clone("forbid_new")
    new_rel = f"{top_dir}/__lease_bench_new.txt" if "/" in tracked[0] else "__lease_bench_new.txt"
    (r_new / new_rel).write_text("new\n", encoding="utf-8")
    l_new = _write_lease(lease_dir, "forbid_new.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["**"]\nforbid_new_files = true\n')
    workloads["forbid_new_membership"] = {
        "repo": r_new, "lease": l_new, "expect_rc": 1, "expect_ok": False, "expect_touched": 1,
        "expect_rule": "goodfence-lease-new-file-forbidden", "routine": True,
    }

    # 9. Policy-file edit
    r_pol = _mk_clone("policy_edit")
    pol_file = r_pol / ".goodfence" / "config.toml"
    pol_file.parent.mkdir(parents=True, exist_ok=True)
    pol_file.write_text("schema = 1\n# bench policy edit\n", encoding="utf-8")
    l_pol = _write_lease(lease_dir, "pol.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["{tracked[0]}"]\n')
    workloads["policy_file_edit"] = {
        "repo": r_pol, "lease": l_pol, "expect_rc": 1, "expect_ok": False, "expect_touched": 1,
        "expect_rule": "goodfence-lease-out-of-scope", "routine": True,
    }

    # 10. Invalid external lease
    l_inv = _write_lease(lease_dir, "invalid.toml", 'schema = 99\nbase = "HEAD"\nallow_globs = ["src/**"]\n')
    workloads["invalid_lease"] = {
        "repo": source_repo, "lease": l_inv, "expect_rc": 1, "expect_ok": False, "expect_touched": None,
        "expect_rule": "goodfence-lease-invalid", "routine": True,
    }

    # 11. Symbolic base (separate measured profile)
    r_sym = _mk_clone("sym_base")
    _git(r_sym, "checkout", "--quiet", "-b", "bench-main")
    l_sym = _write_lease(lease_dir, "sym.toml", f'schema = 1\nbase = "bench-main"\nallow_globs = ["{allow_top}"]\n')
    workloads["symbolic_base"] = {
        "repo": r_sym, "lease": l_sym, "expect_rc": 0, "expect_ok": True, "expect_touched": 0,
        "expect_rule": None, "routine": False,
    }

    # 12. Large changed-path stress (separate measured profile)
    if include_stress:
        r_str = _mk_clone("large_stress")
        s_dir = r_str / "__lease_stress"
        s_dir.mkdir()
        for i in range(stress_files):
            (s_dir / f"f_{i:04d}.txt").write_text(f"{i}\n", encoding="utf-8")
        l_str = _write_lease(lease_dir, "stress.toml", f'schema = 1\nbase = "{head}"\nallow_globs = ["__lease_stress/**"]\n')
        workloads["large_stress"] = {
            "repo": r_str, "lease": l_str, "expect_rc": 0, "expect_ok": True, "expect_touched": stress_files,
            "expect_rule": None, "routine": False,
        }
    return workloads


def _run_once(cmd_prefix: list[str], wl: dict, env: dict[str, str]) -> float:
    cmd = [*cmd_prefix, "lease-check", "--root", str(wl["repo"]), "--lease", str(wl["lease"]), "--json"]
    t0 = time.perf_counter_ns()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = proc.communicate()
    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    if proc.returncode != wl["expect_rc"]:
        raise RuntimeError(f"unexpected rc={proc.returncode} (want {wl['expect_rc']}): err={err!r} out={out!r}")
    payload = json.loads(out.decode("utf-8"))
    if payload["ok"] != wl["expect_ok"] or payload["touched_files"] != wl["expect_touched"]:
        raise RuntimeError(f"unexpected payload: {payload}")
    if wl["expect_rule"] is not None:
        if wl["expect_rule"] not in [f["rule"] for f in payload["findings"]]:
            raise RuntimeError(f"missing expected rule {wl['expect_rule']} in {payload}")
    return dt_ms


def _probe_git_children_and_imports(python_exe: str, repo: Path, lease: Path, env: dict[str, str]) -> dict:
    probe = (
        "import json, os, subprocess, sys\n"
        "orig_p = subprocess.Popen\n"
        "orig_s = getattr(os, 'posix_spawn', None)\n"
        "count = {'n': 0}\n"
        "def wrap_p(*a, **kw):\n"
        "    count['n'] += 1\n"
        "    return orig_p(*a, **kw)\n"
        "subprocess.Popen = wrap_p\n"
        "if orig_s is not None:\n"
        "    def wrap_s(*a, **kw):\n"
        "        count['n'] += 1\n"
        "        return orig_s(*a, **kw)\n"
        "    os.posix_spawn = wrap_s\n"
        "from goodfence.cli import main\n"
        f"rc = main(['lease-check', '--root', {str(repo)!r}, '--lease', {str(lease)!r}, '--json'])\n"
        f"banned = [m for m in {_BANNED_EXACT!r} if m in sys.modules]\n"
        f"banned += [m for m in sys.modules if m.startswith({_BANNED_PREFIXES!r})]\n"
        "sys.stderr.write(json.dumps({'rc': rc, 'git_children': count['n'], 'banned': sorted(set(banned))}))\n"
    )
    proc = subprocess.run([python_exe, "-c", probe], capture_output=True, text=True, env=env, check=True)
    return json.loads(proc.stderr)


def _cpu_model() -> str:
    try:
        for ln in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.lower().startswith("model name"):
                return ln.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _file_sha256(path: str | None) -> str | None:
    if not path or not Path(path).is_file():
        return None
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_benchmark(
    repo: Path, *, cmd_prefix: list[str], python_exe: str, warmups: int, samples: int,
    seed: int, include_stress: bool, stress_files: int, wheel_path: str | None = None,
    only: list[str] | None = None,
) -> dict:
    env = os.environ.copy()
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    scratch = Path(tempfile.mkdtemp(prefix="gf_lease_bench_"))
    os.chmod(scratch, 0o700)
    try:
        workloads = _build_workloads(repo, scratch, include_stress=include_stress, stress_files=stress_files)
        selected = [k for k in workloads if (not only or k in only)]
        rng = random.Random(seed)
        cold_ms: dict[str, float] = {}
        for name in selected:
            cold_ms[name] = _run_once(cmd_prefix, workloads[name], env)
        for _ in range(warmups):
            order = list(selected)
            rng.shuffle(order)
            for name in order:
                _run_once(cmd_prefix, workloads[name], env)
        timings: dict[str, list[float]] = {name: [] for name in selected}
        for _ in range(samples):
            order = list(selected)
            rng.shuffle(order)
            for name in order:
                timings[name].append(_run_once(cmd_prefix, workloads[name], env))
        peak_rss_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        probes = {name: _probe_git_children_and_imports(python_exe, workloads[name]["repo"], workloads[name]["lease"], env)
                  for name in selected}
        results = {}
        for name in selected:
            s = sorted(timings[name])
            p95 = _percentile(s, 95.0)
            results[name] = {
                "routine": workloads[name]["routine"],
                "samples": len(s),
                "cold_ms": round(cold_ms[name], 3),
                "median_ms": round(_percentile(s, 50.0), 3),
                "p90_ms": round(_percentile(s, 90.0), 3),
                "p95_ms": round(p95, 3),
                "p99_ms": round(_percentile(s, 99.0), 3),
                "max_ms": round(s[-1], 3),
                "git_children": probes[name]["git_children"],
                "banned_imports": probes[name]["banned"],
                "pass_25ms_p95": (p95 < 25.0) if workloads[name]["routine"] else None,
            }
        return {
            "host": {
                "os": f"{platform.system()} {platform.release()}",
                "cpu": _cpu_model(),
                "cpus": os.cpu_count(),
                "loadavg": [round(x, 2) for x in os.getloadavg()],
                "python": platform.python_version(),
                "git": subprocess.check_output(["git", "--version"], text=True).strip(),
                "cmd_prefix": cmd_prefix,
                "wheel_sha256": _file_sha256(wheel_path),
                "repo": str(repo),
                "repo_head": _git(repo, "rev-parse", "HEAD").strip(),
                "peak_child_rss_kib": peak_rss_kib,
            },
            "protocol": {"warmups": warmups, "samples": samples, "seed": seed},
            "workloads": results,
        }
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fresh-process lease-check latency benchmark (§16.1–§16.2).")
    parser.add_argument("--repo", required=True, type=Path, help="Reference Git repository (never mutated).")
    parser.add_argument("--exe", default=None, help="Installed `goodfence` executable path (defaults to PATH or python -m).")
    parser.add_argument("--python", dest="python_exe", default=sys.executable, help="Python executable for separate import probe.")
    parser.add_argument("--wheel", default=None, help="Optional wheel path to record SHA-256.")
    parser.add_argument("--warmups", type=int, default=20)
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--quick", action="store_true", help="Fast dev preset (5 warmups, 30 samples).")
    parser.add_argument("--seed", type=int, default=110)
    parser.add_argument("--include-stress", action="store_true")
    parser.add_argument("--stress-files", type=int, default=200)
    parser.add_argument("--only", nargs="*", default=None, help="Optional subset of workload names.")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON report to PATH.")
    args = parser.parse_args(argv)
    warmups = 5 if args.quick else args.warmups
    samples = 30 if args.quick else args.samples
    if args.exe:
        cmd_prefix = [args.exe]
    elif found := shutil.which("goodfence"):
        cmd_prefix = [found]
    else:
        cmd_prefix = [args.python_exe, "-m", "goodfence"]
    report = run_benchmark(
        args.repo.resolve(), cmd_prefix=cmd_prefix, python_exe=args.python_exe,
        warmups=warmups, samples=samples, seed=args.seed,
        include_stress=args.include_stress, stress_files=args.stress_files,
        wheel_path=args.wheel, only=args.only,
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    routine_ok = all(w["pass_25ms_p95"] is not False for w in report["workloads"].values())
    imports_ok = all(not w["banned_imports"] for w in report["workloads"].values())
    return 0 if (routine_ok and imports_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
