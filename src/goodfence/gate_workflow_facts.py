"""Workflow records shared by gate analysis and evaluation."""

from __future__ import annotations

from dataclasses import dataclass

from goodfence.langs._script_common import BypassHit, ParseLimit


@dataclass(frozen=True, slots=True)
class _WorkflowStep:
    path: str
    job_id: str
    step_idx: int
    line: int
    gates: tuple[str, ...]
    req_cmds: tuple[tuple[list[str], bool], ...]
    bypasses: tuple[BypassHit, ...]
    coe: tuple[int, str] | None
    if_false: tuple[int, str] | None


@dataclass(frozen=True, slots=True)
class _WorkflowFacts:
    path: str
    ci_triggered: bool
    steps: tuple[_WorkflowStep, ...]
    limits: tuple[ParseLimit, ...]
