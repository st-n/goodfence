"""Health diagnostic command (`goodfence doctor`, <= 15 OK/WARN/FAIL lines, exits 1 on FAIL)."""

from __future__ import annotations

import datetime as dt
import importlib.metadata
import importlib.resources
from pathlib import Path

from goodfence import __version__
from goodfence.agent.drift import CONFIGURED, MISSING, SYMLINKED, detected, scan_skill_links, scan_stop_hooks
from goodfence.agent.hosts import HOSTS
from goodfence.agent.next_steps import display_name
from goodfence.agent.prepush_refs import doctor_hooks_row, origin_head_warning
from goodfence.baseline import BASELINE_REL, WAIVERS_REL
from goodfence.config import CONFIG_REL, load_config, parse_config
from goodfence.git_io import (
    discover_git_toplevel, git_hooks_path, git_revision_snapshot, is_default_hooks_path, resolve_git_common_dir,
    read_git_file, resolve_commit, resolve_merge_base, resolve_target_ref, run_git, shallow_status,
)
from goodfence.sarif import safe_display_text
from goodfence.ratchet import load_and_check_waivers


def _pkg_version(dist_name: str) -> str:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return __version__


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


def _stop_hooks_row(home: Path) -> tuple[str, str]:
    """One combined, read-only row for the agent harnesses found under `home` (a WARN never changes the exit code)."""
    hooks = scan_stop_hooks(home)
    if not hooks:
        return "OK", "stop-hooks: no supported agent harness detected"
    gaps = [host if state == MISSING else f"{host} ({state})" for host, state in hooks.items()
            if state not in (CONFIGURED, SYMLINKED)]
    linked = [host for host, state in hooks.items() if state == SYMLINKED]
    if not gaps and not linked:
        return "OK", f"stop-hooks: configured for {', '.join(hooks)}"
    hint = gaps[0].split(" ")[0] if len(gaps) == 1 else "<host>"
    parts = [f"missing for {', '.join(gaps)} (run `goodfence hook stop-config --host {hint}`)"] if gaps else []
    parts += [f"cannot verify (symlinked) for {', '.join(linked)}"] if linked else []
    return "WARN", f"stop-hooks: {'; '.join(parts)}"


@git_revision_snapshot()
def run_doctor(
    *, repo: Path | None = None,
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

    # 3. Skill links: broken fails; stale only warns (exit code unchanged); foreign links are never touched
    states = scan_skill_links(home)
    broken = [name for name, (state, _) in states.items() if state == "broken"]
    stale = {name: folder for name, (state, folder) in states.items() if state == "stale"}
    linked = [name for name, (state, _) in states.items() if state != "broken"]
    if broken:
        rows.append(("FAIL", f"skills: broken symlink(s): {', '.join(broken)}"))
    elif linked:
        rows.append(("OK", f"skills: linked for {', '.join(linked)}"))
    else:
        rows.append(("WARN", "skills: not linked yet (run `goodfence skills install`)"))
    if stale:
        old = ", ".join(f"{name} {folder}" for name, folder in stale.items())
        rows.append(("WARN", f"skills: stale link ({old}; this is {__version__}); run `goodfence skills install`"))
    rows.append(_stop_hooks_row(home))
    hosts = [h for h in HOSTS if detected(home, h)]
    if hosts:
        labels = [f"{h.id} ({h.enforcement_class})" for h in hosts]
        if (home / ".gemini/antigravity").is_dir():
            labels.append("Antigravity IDE/App (shared CLI hooks)")
        if any(h.id == "t3code" for h in hosts):
            providers = [h.id for h in hosts if h.id in ("claude-code", "codex")]
            labels.append("t3code providers: " + (", ".join(providers) or "none detected"))
        rows.append(("OK", "hosts: " + ", ".join(labels)))

    # 4. Optional repo checks (skipped in --install mode)
    if not install_only:
        probe_dir = (repo or Path.cwd()).resolve()
        toplevel, discovery_error = discover_git_toplevel(probe_dir)
        if discovery_error == "unsupported local Git config core.hookspath":
            rows.append(("WARN", "hooks: custom core.hooksPath prevents repository checks"))
        elif toplevel is None:
            rows.append(("FAIL", discovery_error) if discovery_error else ("WARN", f"repo: {probe_dir} is not a git repository"))
        else:
            cfg, cfg_err = load_config(toplevel)
            target, _ = resolve_target_ref(toplevel, config_target=cfg.target if cfg else None)
            if target:  # Raises if an update is needed to read the target.
                parse_config(read_git_file(toplevel, target, CONFIG_REL)[0] or "")
            if cfg_err or cfg is None:
                rows.append(("FAIL", f"goodfence config: {cfg_err}"))
            else:
                bl_exists = (toplevel / BASELINE_REL).is_file()
                if not bl_exists:
                    rows.append(("WARN", f"goodfence: unattached ({BASELINE_REL} absent; run `goodfence attach`)"))
                else:
                    rows.append(("OK", f"goodfence: attached (mode={cfg.mode}, target={cfg.target or 'origin/HEAD'})"))

                if warning := origin_head_warning(toplevel, cfg.target, run_git, resolve_commit, display_name):
                    rows.append(("WARN", warning))

                shallow, shallow_err = shallow_status(toplevel)
                if shallow:
                    rows.append(("FAIL", shallow_err or "git: shallow clone detected (fetch full history)"))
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

                hooks, hooks_err = git_hooks_path(toplevel)
                common_dir, paths_err = resolve_git_common_dir(toplevel)
                if hooks is None or common_dir is None:
                    rows.append(("FAIL", f"hooks: {hooks_err or paths_err}"))
                else:
                    rows.append(doctor_hooks_row(toplevel, hooks, is_default_hooks_path(hooks, common_dir, toplevel)))

    rows = [(level, safe_display_text(message)) for level, message in rows[:15]]
    has_fail = any(level == "FAIL" for level, _ in rows)
    return rows, (1 if has_fail else 0)


def run_doctor_cli(
    *, repo: Path | None = None,
    install_only: bool = False,
    home_dir: Path | None = None,
) -> int:
    rows, rc = run_doctor(repo=repo, install_only=install_only, home_dir=home_dir)
    for level, msg in rows:
        print(f"{level:<4} {msg}")
    return rc
