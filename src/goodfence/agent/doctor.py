"""Health diagnostic command (`goodfence doctor`, <= 15 OK/WARN/FAIL lines, exits 1 on FAIL)."""

from __future__ import annotations

import datetime as dt
import importlib.metadata
import importlib.resources
import subprocess
from pathlib import Path

from goodfence import __version__
from goodfence.baseline import BASELINE_REL, WAIVERS_REL
from goodfence.config import load_config
from goodfence.git_io import is_shallow_repo, resolve_git_toplevel, resolve_merge_base
from goodfence.ratchet import load_and_check_waivers


def _pkg_version(dist_name: str) -> str:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return __version__


def _git(repo: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _bundled_skill_ok() -> tuple[bool, str]:
    try:
        skill_res = importlib.resources.files("goodfence").joinpath("_data/skills/goodfence/SKILL.md")
        if skill_res.is_file():
            txt = skill_res.read_text(encoding="utf-8")
            if txt.strip():
                return True, "bundled skill resource verified"
        return False, "bundled SKILL.md resource missing or empty"
    except Exception as exc:
        return False, f"bundled SKILL.md check failed: {exc}"


def run_doctor(
    *,
    repo: Path | None = None,
    install_only: bool = False,
    home_dir: Path | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """Runs <= 15 concise health checks and returns `(rows, exit_code)` (`1` on any FAIL)."""
    home = (home_dir or Path.home()).resolve()
    rows: list[tuple[str, str]] = []

    # 1. Distribution version
    rows.append(("OK", f"package: goodfence={_pkg_version('goodfence')} (stdlib-only)"))

    # 2. Packaged skill resource loads cleanly from any cwd
    skill_ok, skill_msg = _bundled_skill_ok()
    rows.append(("OK" if skill_ok else "FAIL", f"resources: {skill_msg}"))

    # 3. Skill links
    skill_roots = [
        ("claude", home / ".claude" / "skills" / "goodfence"),
        ("codex", home / ".codex" / "skills" / "goodfence"),
        ("gemini", home / ".gemini" / "skills" / "goodfence"),
    ]
    linked = [name for name, p in skill_roots if p.is_symlink() and p.exists()]
    broken = [name for name, p in skill_roots if p.is_symlink() and not p.exists()]
    if broken:
        rows.append(("FAIL", f"skills: broken symlink(s): {', '.join(broken)}"))
    elif linked:
        rows.append(("OK", f"skills: linked for {', '.join(linked)}"))
    else:
        rows.append(("WARN", "skills: not linked yet (run `goodfence skills install`)"))

    # 4. Optional repo checks (skipped in --install mode)
    if not install_only:
        probe_dir = (repo or Path.cwd()).resolve()
        toplevel = resolve_git_toplevel(probe_dir)
        if toplevel is None:
            rows.append(("WARN", f"repo: {probe_dir} is not a git repository"))
        else:
            cfg, cfg_err = load_config(toplevel)
            if cfg_err or cfg is None:
                rows.append(("FAIL", f"goodfence config: {cfg_err}"))
            else:
                bl_exists = (toplevel / BASELINE_REL).is_file()
                if not bl_exists:
                    rows.append(("WARN", f"goodfence: unattached ({BASELINE_REL} absent; run `goodfence attach`)"))
                else:
                    rows.append(("OK", f"goodfence: attached (mode={cfg.mode}, target={cfg.target or 'origin/HEAD'})"))

                if is_shallow_repo(toplevel):
                    rows.append(("FAIL", "git: shallow clone detected (fetch full history)"))
                else:
                    mb, mb_err = resolve_merge_base(toplevel, None, config_target=cfg.target)
                    if mb_err or mb is None:
                        rows.append(("WARN", f"git merge-base: {mb_err}"))
                    else:
                        rows.append(("OK", f"git merge-base: {mb[:12]}"))

                wav_path = toplevel / WAIVERS_REL
                if wav_path.is_file():
                    active, w_findings = load_and_check_waivers(
                        wav_path.read_text(encoding="utf-8"),
                        as_of=dt.date.today(),
                    )
                    expired = [f for f in w_findings if f.rule == "goodfence-waiver-expired"]
                    if expired:
                        rows.append(("FAIL", f"waivers: {len(expired)} expired waiver(s) in {WAIVERS_REL}"))
                    else:
                        rows.append(("OK", f"waivers: {len(active)} active, 0 expired"))

                rc_hp, hp_out, _ = _git(toplevel, ["config", "--get", "core.hooksPath"])
                if rc_hp == 0 and hp_out.strip():
                    rows.append(("OK", f"hooks: custom core.hooksPath={hp_out.strip()}"))
                else:
                    rc_pp, pp_out, _ = _git(toplevel, ["rev-parse", "--git-path", "hooks/pre-push"])
                    pp_path = Path(pp_out.strip()) if rc_pp == 0 and pp_out.strip() else None
                    if pp_path is not None and not pp_path.is_absolute():
                        pp_path = toplevel / pp_path
                    if pp_path is not None and pp_path.is_file():
                        rows.append(("OK", f"hooks: pre-push present ({pp_path.name})"))
                    else:
                        rows.append(("WARN", "hooks: no pre-push hook (opt-in via `goodfence attach --pre-push`)"))

    rows = rows[:15]
    has_fail = any(level == "FAIL" for level, _ in rows)
    return rows, (1 if has_fail else 0)


def run_doctor_cli(
    *,
    repo: Path | None = None,
    install_only: bool = False,
    home_dir: Path | None = None,
) -> int:
    rows, rc = run_doctor(repo=repo, install_only=install_only, home_dir=home_dir)
    for level, msg in rows:
        print(f"{level:<4} {msg}")
    return rc
