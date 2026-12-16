"""Canonical policy paths and alias checks for trees and worktrees."""

from __future__ import annotations

import os
import posixpath
import stat
from pathlib import Path

from goodfence.config_values import guard_key
from goodfence.baseline import BASELINE_REL, VARIANTS_REL, WAIVERS_REL
from goodfence.config import CONFIG_REL
from goodfence.git_io import list_tree_entries_raw
from goodfence.model import Finding

POLICY_FILES: tuple[str, ...] = (CONFIG_REL, BASELINE_REL, VARIANTS_REL, WAIVERS_REL)
POLICY_FILE_SET: frozenset[str] = frozenset(POLICY_FILES)
POLICY_BASENAMES: frozenset[str] = frozenset(posixpath.basename(p) for p in POLICY_FILES)
REGULAR_MODES: frozenset[str] = frozenset({"100644", "100755"})


def _invalid_policy_dir(actual: str) -> Finding:
    return Finding(
        "HARD FAIL", "goodfence-policy-alias", ".goodfence", 1, ".goodfence",
        "regular directory", actual, "`.goodfence` must be a directory and must not be a symlink",
        anchor="nonreg\x00.goodfence",
    )


def changed_aliases(changes, error):
    """Only use literal diff names to diagnose aliases when the tree cannot be projected."""
    for status, _, path in changes:
        top, _, rest = path.partition("/")
        key = top if top != ".goodfence" else top + "/" + rest.partition("/")[0]
        if status != "D" and key != guard_key(key) and guard_key(key) in (".goodfence", *POLICY_FILES):
            yield Finding("HARD FAIL", "goodfence-policy-alias", path, 1, key, "exact policy spelling",
                          f"case-folding alias `{key}`", error, anchor=f"alias\x00{key}")

def check_tree_policy_aliases(repo: Path, tree_or_rev: str) -> tuple[list[Finding], str | None]:
    entries, err = list_tree_entries_raw(repo, tree_or_rev)
    if err is not None:
        return [], err
    findings, seen_alias = [], set()
    for raw, (mode, obj_type, _oid) in entries.items():
        rel = os.fsdecode(raw)
        parts = rel.split("/")
        top = parts[0]
        if guard_key(top) == ".goodfence" and top != ".goodfence":
            if top not in seen_alias:
                seen_alias.add(top)
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, top,
                        "exact `.goodfence` directory only", f"case-folding alias `{top}`",
                        "case-insensitive filesystems alias `.goodfence`; remove conflicting path",
                        anchor=f"alias\x00{top}",
                    )
                )
            continue
        if top == ".goodfence":
            # Recursive ls-tree lists leaves, so a policy name with descendants is a directory.
            if len(parts) == 1:
                findings.append(_invalid_policy_dir(f"mode={mode} type={obj_type}"))
                continue
            if len(parts) > 2 and guard_key(parts[1]) in POLICY_BASENAMES:
                rel = f"{top}/{parts[1]}"
                if rel in seen_alias:
                    continue
                seen_alias.add(rel)
                mode, obj_type = "040000", "tree"
            if obj_type != "blob" or mode not in REGULAR_MODES:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, rel,
                        "regular file (100644/100755)", f"mode={mode} type={obj_type}",
                        "policy files must be regular files (symlinks and submodules refused)",
                        anchor=f"nonreg\x00{rel}",
                    )
                )
            if guard_key(parts[1]) in POLICY_BASENAMES and parts[1] not in POLICY_BASENAMES:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, parts[1],
                        "exact lowercase policy filename", f"case-folding alias `{rel}`",
                        "remove case-folded policy file alias",
                        anchor=f"alias\x00{rel}",
                    )
                )
    return findings, None


def check_worktree_policy_aliases(repo: Path) -> list[Finding]:
    """Rejects case-folded `.goodfence` aliases and symlinked `.goodfence` dir or policy files in the working tree."""
    findings: list[Finding] = []
    try:
        for entry in sorted(os.scandir(repo), key=lambda e: e.name):
            if guard_key(entry.name) == ".goodfence" and entry.name != ".goodfence":
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", entry.name, 1, entry.name,
                        "exact `.goodfence` directory only", f"case-folding alias `{entry.name}`",
                        "remove case-folded `.goodfence` alias",
                        anchor=f"alias\x00{entry.name}",
                    )
                )
    except OSError as exc:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-policy-alias", ".", 1, ".goodfence",
                "readable repository root", exc.strerror or type(exc).__name__,
                "cannot inspect repository root for case-folded `.goodfence` aliases",
                anchor="unreadable\x00.",
            )
        )

    goodfence_dir = repo / ".goodfence"
    try:
        try:
            mode = goodfence_dir.lstat().st_mode
        except FileNotFoundError:
            return findings
        if not stat.S_ISDIR(mode):
            findings.append(_invalid_policy_dir("symlink" if stat.S_ISLNK(mode) else "non-directory"))
            return findings
        for entry in sorted(os.scandir(goodfence_dir), key=lambda e: e.name):
            rel = f".goodfence/{entry.name}"
            st = os.lstat(entry.path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, rel,
                        "regular file", "symlink" if stat.S_ISLNK(st.st_mode) else "non-regular entry",
                        "policy files must be regular files",
                        anchor=f"nonreg\x00{rel}",
                    )
                )
            if guard_key(entry.name) in POLICY_BASENAMES and entry.name not in POLICY_BASENAMES:
                findings.append(
                    Finding(
                        "HARD FAIL", "goodfence-policy-alias", rel, 1, entry.name,
                        "exact lowercase policy filename", f"case-folding alias `{rel}`",
                        "remove case-folded policy file alias",
                        anchor=f"alias\x00{rel}",
                    )
                )
    except OSError as exc:
        findings.append(
            Finding(
                "HARD FAIL", "goodfence-policy-alias", ".goodfence", 1, ".goodfence",
                "readable `.goodfence` directory", exc.strerror or type(exc).__name__,
                "cannot inspect `.goodfence` directory for symlinks or case-folded aliases",
                anchor="unreadable\x00.goodfence",
            )
        )
    return findings
