"""`goodfence upgrade`: an offline install advisor that prints exact commands and runs nothing.

The command never downloads, executes, replaces or opens anything: it imports no process, network or browser
module. Detection reads the *unresolved* `sys.prefix`, package location and executable paths, because resolving
symlinks would hide uv, pipx and Homebrew virtual environments behind the interpreter they point at.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from goodfence import __version__

EXIT_UNKNOWN = 2
SIGNER = "st-n/goodfence/.github/workflows/release.yml"
_SPLIT = re.compile(r"[\\/]+")

# One template per output line. `{v}` is the installed version; the Rust engine carries identical literals.
HEAD = "goodfence upgrade: installed {v} via {m}"
RUN = "Run:"
SKILLS = ("Then refresh the agent skill:", "  goodfence skills install")
FOOT = "This command downloaded, executed and replaced nothing."
STANDALONE = (
    "Needs gh >= 2.102: gh 2.68 added `--source-ref` and 2.102 fixed GHSA-4mq3-hpgx-9cx8 ref verification.",
    "The release you download must be strictly newer than the installed {v}; replace the binary only after verification succeeds.",
    "  gh release download v<new-version> --repo st-n/goodfence --dir <new-empty-directory>",
    f"  gh attestation verify <file> --repo st-n/goodfence --signer-workflow {SIGNER} --source-ref refs/tags/v<new-version>",
)
WORKTREE = "goodfence upgrade: this goodfence runs from inside a Git worktree (a development checkout); update it with git, not `upgrade`."
UNKNOWN = ("goodfence upgrade: cannot tell how this goodfence was installed (unknown install); not guessing.",
           "Reinstall with one of: uv tool install goodfence | pipx install goodfence | brew install st-n/tap/goodfence"
           " | winget install --id st-n.goodfence | scoop install goodfence")

COMMANDS = {
    "uv": "uv tool upgrade goodfence",
    "pipx": "pipx upgrade goodfence",
    "Homebrew": "brew upgrade st-n/tap/goodfence",
    "WinGet": "winget upgrade --id st-n.goodfence",
    "Scoop": "scoop update goodfence",
}
USAGE = "usage: goodfence upgrade\nPrints the exact upgrade commands for this installation. Offline: runs nothing."


def _parts(path: str) -> tuple[str, ...]:
    return tuple(p.lower() for p in _SPLIT.split(path) if p)


def _has(parts: tuple[str, ...], *seq: str) -> bool:
    n = len(seq)
    return any(parts[i:i + n] == seq for i in range(len(parts) - n + 1))


def _method_of(path: str) -> str | None:
    """Classifies one unresolved path by its package-manager directory layout."""
    p = _parts(path)
    if _has(p, "uv", "tools", "goodfence"):
        return "uv"
    if _has(p, "pipx", "venvs", "goodfence"):
        return "pipx"
    if _has(p, "scoop", "apps", "goodfence") or _has(p, "scoop", "shims"):
        return "Scoop"
    if _has(p, "winget", "packages") or _has(p, "winget", "links"):
        return "WinGet"
    if _has(p, "cellar", "goodfence") or {"homebrew", ".linuxbrew", "linuxbrew"} & set(p):
        return "Homebrew"
    return None


def detect(paths: list[str]) -> str | None:
    """Returns the first manager found; `paths` is ordered strongest signal first (prefix, package, executables)."""
    for path in paths:
        if (method := _method_of(path)) is not None:
            return method
    return None


def in_worktree(paths: list[str]) -> bool:
    """True when any path (as given, or fully resolved so a symlink cannot hide a checkout) has a `.git` ancestor."""
    for path in paths:
        for cand in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
            node = Path(cand)
            for anc in (node, *node.parents):
                try:
                    anc.joinpath(".git").lstat()
                except OSError:
                    continue
                return True
    return False


def advise(paths: list[str], version: str, *, frozen: bool = False) -> tuple[int, list[str], list[str]]:
    """Returns `(exit_code, stdout_lines, stderr_lines)` for the installation described by `paths`."""
    method = detect(paths)
    if method is None:
        if in_worktree(paths):
            return EXIT_UNKNOWN, [], [WORKTREE]
        if not frozen:
            return EXIT_UNKNOWN, [], list(UNKNOWN)
        method = "standalone binary"
    out = [HEAD.format(v=version, m=method)]
    if method in COMMANDS:
        out += [RUN, "  " + COMMANDS[method]]
    else:
        out += [s.replace("{v}", version) for s in STANDALONE]
    return 0, [*out, *SKILLS, FOOT], []


def _signals() -> list[str]:
    import goodfence

    exes = [os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else "", sys.executable or ""]
    return [p for p in (sys.prefix, getattr(goodfence, "__file__", None) or "", *exes) if p]


def run_upgrade_cli(args: list[str]) -> int:
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if args:
        print("goodfence upgrade: takes no arguments", file=sys.stderr)
        return 2
    code, out, err = advise(_signals(), __version__, frozen=bool(getattr(sys, "frozen", False)))
    for line in out:
        print(line)
    for line in err:
        print(line, file=sys.stderr)
    return code
