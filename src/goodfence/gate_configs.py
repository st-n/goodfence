"""CI-gate analysis for GitHub Actions, package.json, Makefile/justfile, and linter slices (rank 6)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
import re

from goodfence.config import GoodfenceConfig
from goodfence.gate_slices import (
    RULE_MIXED, RULE_PARSE, MakeTarget, canonical_linter_slice_hash, classify_gate_cmd,
    cmd_matches_required, eval_gha_const_bool, evaluate_config_slices, extract_pwsh_exec_commands,
    find_gha_expr_end, has_pass_with_no_tests, is_gate_config_path, is_included_config,
    is_justfile_path, is_makefile_path, is_package_json_path, is_workflow_path, parse_makefile,
    parse_pkg_scripts, resolve_workflow_shell, slice_kind, strip_gha_braces, unwrap_command,
)
from goodfence.git_io import list_tree_entries, read_blobs_batch
from goodfence.langs import pwsh as pwsh_lang, shell as shell_lang
from goodfence.langs._script_common import BypassHit, Match, ParseLimit, split_ascii_ws
from goodfence.langs._shell_gate import ShellAnalyzer, _Group, cmd_head as shell_cmd_head
from goodfence.langs._shell_lex import ShellLimit
from goodfence.model import Finding
from goodfence.script_config import ScriptConfig
from goodfence.yaml_subset import YamlError, YamlNode, parse_yaml_subset

__all__ = [
    "RULE_BYPASS", "RULE_MIXED", "RULE_PARSE", "RULE_REMOVED", "RULE_REQUIRED",
    "canonical_linter_slice_hash", "evaluate_gate_configs", "is_gate_config_path",
    "is_makefile_path", "is_package_json_path", "is_workflow_path",
    "load_and_evaluate_gate_configs", "slice_kind",
]

RULE_BYPASS = "goodfence-gate-bypass-added"
RULE_REMOVED = "goodfence-ci-gate-removed"
RULE_REQUIRED = "goodfence-ci-required-missing"

_ASSIGN_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PKG_GATE_SCRIPTS = frozenset({"test", "tests", "lint", "typecheck", "check", "checks", "ci", "verify"})
_MAKE_GATE_TARGETS = frozenset({"test", "check", "lint", "verify", "ci"})
_NOOP_CMDS = frozenset({"true", ":", "echo", "printf", "exit", "write-output", "write-host"})
_CLEANUP_CMDS = frozenset({"rm", "rmdir", "mkdir", "true", ":", "echo", "printf", "touch", "chmod"})
_CMD_POS_WRAPPERS = frozenset({
    "env", "sudo", "doas", "command", "builtin", "exec", "time", "nohup",
    "setsid", "nice", "ionice", "stdbuf", "timeout",
})
_WRAPPER_OPT_ARGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S", "-a", "--unset", "--chdir", "--argv0"}),
    "sudo": frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t"}),
    "doas": frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "exec": frozenset({"-a"}),
    "time": frozenset({"-f", "-o", "--format", "--output"}),
}
_SHELL_KW_NEXT_CMD = frozenset({"then", "do", "else", "elif", "!"})
_KNOWN_BASH_SHELLS = frozenset({"bash", "sh", "dash", "ash", "ksh", "zsh"})
_KNOWN_PWSH_SHELLS = frozenset({"pwsh", "powershell"})
_MANUAL_ONLY_TRIGGERS = frozenset({"workflow_dispatch", "schedule", "repository_dispatch"})


def _empty_lookup(_path: str) -> Match:
    return Match.NONE


def _extract_shell_exec_commands(text: str, cfg_shell: ScriptConfig) -> list[tuple[int, list[str], bool]]:
    """Extract statically reachable executable commands `(line, words, unconditional)` from Bash/POSIX."""
    try:
        lex_res = shell_lang.lex(text, posix=False)
        sa = ShellAnalyzer(lex_res, lex_res.items, text, cfg_shell)
    except ShellLimit:
        return []
    out: list[tuple[int, list[str], bool]] = []
    call_stack: set[str] = set()

    def walk_group(node: _Group, uncond: bool, depth: int) -> bool:
        if depth > 64:
            return False
        if node.open_tok == "if":
            prior_true, all_false, i = False, True, 0
            while i < len(node.kinds):
                k = node.kinds[i]
                if k in ("if", "elif"):
                    has_then = i + 1 < len(node.kinds) and node.kinds[i + 1] == "then"
                    if not prior_true:
                        seg = node.segs[i]
                        walk_seg(seg, False, depth + 1)
                        ct = sa._eval_ao(seg[-1], {})[0] if seg else None
                        if has_then and ct is not False:
                            walk_seg(node.segs[i + 1], uncond and ct is True, depth + 1)
                        all_false &= ct is False
                        prior_true = ct is True
                    i += 2 if has_then else 1
                else:
                    if k != "else" or not prior_true:
                        walk_seg(node.segs[i], uncond and k == "else" and all_false, depth + 1)
                        prior_true = True
                    i += 1
            return False
        if node.open_tok == "case":
            for seg in sa._reachable_segs(node, {}):
                walk_seg(seg, False, depth + 1)
            return False
        if node.open_tok in ("while", "until", "for", "select"):
            rsegs = sa._reachable_segs(node, {})
            if rsegs and not (node.open_tok in ("while", "until") and len(rsegs) == 1 and len(node.segs) >= 2):
                for seg in node.segs:
                    walk_seg(seg, False, depth + 1)
            return False
        return any(walk_seg(seg, uncond, depth + 1) for seg in node.segs)

    def walk_seg(seg: list[list[tuple[str, bool, list[object]]]], uncond: bool, depth: int) -> bool:
        for ao in seg:
            if len(ao) == 1 and len(ao[0][2]) == 1 and isinstance(ao[0][2][0], _Group) and ao[0][2][0].fn is not None:
                continue
            bg, prev_const, terminated = ao[0][0] == "&", None, False
            for s_idx, (op, neg, pipe) in enumerate(ao):
                if s_idx > 0 and ((op == "&&" and prev_const is False) or (op == "||" and prev_const is True)):
                    break
                st_uncond = uncond and not bg and (s_idx == 0 or op == "&&" or (op == "||" and prev_const is False))
                for c in pipe:
                    if isinstance(c, _Group):
                        if not bg and len(pipe) == 1 and c.open_tok != "(":
                            terminated |= walk_group(c, st_uncond, depth + 1) and len(ao) == 1
                        else:
                            walk_group(c, st_uncond, depth + 1)
                    else:
                        if c.words:
                            out.append((c.line, [w.val.replace("\0", "$") if w.dyn else w.val for w in c.words], st_uncond))
                        for sub_idx in c.inline_subs or ():
                            if 0 <= sub_idx < len(sa.trees):
                                walk_group(sa.trees[sub_idx], st_uncond, depth + 1)
                        if (h := shell_cmd_head(c)) in sa.fnbody and h not in call_stack:
                            call_stack.add(h)
                            walk_group(sa.fnbody[h], st_uncond, depth + 1)
                            call_stack.remove(h)
                prev_const = sa._eval_ao([(op, neg, pipe)], {})[0]
            if terminated or sa._is_uncond_term(ao):
                return True
        return False

    for root in sa.trees[: min(lex_res.top_count, len(sa.trees))]:
        walk_group(root, True, 0)
    return out


def _extract_exec_commands(text: str, cfg_shell: ScriptConfig, is_pwsh: bool) -> list[tuple[int, list[str], bool]]:
    return extract_pwsh_exec_commands(text) if is_pwsh else _extract_shell_exec_commands(text, cfg_shell)


def _extra_gate_tuples(cfg: GoodfenceConfig) -> tuple[tuple[str, ...], ...]:
    out: list[tuple[str, ...]] = []
    for entry in (*cfg.shell.gate_commands, *cfg.powershell.gate_commands):
        parts = tuple(split_ascii_ws(entry))
        if parts and parts not in out:
            out.append(parts)
    return tuple(out)


def _is_noop_command(cmd_text: str, cfg_shell: ScriptConfig, is_pwsh: bool = False) -> bool:
    cmds = _extract_exec_commands(cmd_text, cfg_shell, is_pwsh)
    return not cmds or all(
        not (norm := unwrap_command(words))
        or norm[0].replace("\\", "/").rsplit("/", 1)[-1].lower() in _NOOP_CMDS
        for _, words, _ in cmds
    )


# --- GitHub Actions workflow analysis ---

def _is_shell_dash_c(w: str, is_pwsh_shell: bool) -> bool:
    if is_pwsh_shell:
        return w.lower() in ("-c", "-command", "-encodedcommand", "-e", "-ec")
    return w.startswith("-") and not w.startswith("--") and "c" in w[1:]


def _preprocess_gha_run(text: str, run_node: YamlNode, is_pwsh: bool) -> tuple[str | None, int | None]:
    """Fail closed on `${{ ... }}` in command-verb or `sh -c`/`eval` position; replace safe arg exprs."""
    out: list[str] = []
    cmd_pos, in_sq, in_dq, in_assign = True, False, False, False
    cur_wrapper: str | None = None
    wrapper_skip_arg, timeout_got_dur, shell_c_mode = False, False, 0
    word_buf: list[str] = []
    line, i, n = 1, 0, len(text)

    def reset_cmd(pos_flag: bool) -> None:
        nonlocal cmd_pos, in_assign, cur_wrapper, wrapper_skip_arg, timeout_got_dur, shell_c_mode
        word_buf.clear()
        cmd_pos, in_assign, cur_wrapper, wrapper_skip_arg, timeout_got_dur, shell_c_mode = pos_flag, False, None, False, False, 0

    def finish_word(w: str) -> None:
        nonlocal cmd_pos, in_assign, cur_wrapper, wrapper_skip_arg, timeout_got_dur, shell_c_mode
        if in_assign:
            in_assign = False
            return
        if shell_c_mode == 3:
            shell_c_mode = 0
            return
        if shell_c_mode in (1, 2):
            shell_c_mode = 3 if _is_shell_dash_c(w, shell_c_mode == 2) else (shell_c_mode if w.startswith("-") else 0)
            return
        if not cmd_pos or wrapper_skip_arg:
            wrapper_skip_arg = False
            return
        if cur_wrapper is not None:
            if w == "--":
                cur_wrapper = None
                return
            if w.startswith("-"):
                wrapper_skip_arg = "=" not in w and w in _WRAPPER_OPT_ARGS.get(cur_wrapper, frozenset())
                return
            if (cur_wrapper == "timeout" and not timeout_got_dur) or (cur_wrapper == "env" and _ASSIGN_PREFIX_RE.match(w)):
                timeout_got_dur |= cur_wrapper == "timeout"
                return
            cur_wrapper = None
        if w in _SHELL_KW_NEXT_CMD:
            return
        low = w.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if low in _CMD_POS_WRAPPERS:
            cur_wrapper, timeout_got_dur = low, False
        elif low == "eval":
            shell_c_mode, cmd_pos = 3, False
        elif low in _KNOWN_BASH_SHELLS:
            shell_c_mode, cmd_pos = 1, False
        elif low in _KNOWN_PWSH_SHELLS:
            shell_c_mode, cmd_pos = 2, False
        else:
            cmd_pos = False

    while i < n:
        ch = text[i]
        if not in_sq and not in_dq and ch == "#" and not word_buf:
            end_ln = text.find("\n", i)
            stop = n if end_ln < 0 else end_ln
            out.append(text[i:stop])
            i = stop
            continue
        if text.startswith("${{", i):
            end = find_gha_expr_end(text, i + 3)
            in_cmd_verb = cmd_pos and not in_assign and not wrapper_skip_arg and not (cur_wrapper == "timeout" and not timeout_got_dur)
            if end < 0 or in_cmd_verb or shell_c_mode == 3:
                return None, run_node.map_line(line)
            nl_count = text[i + 3 : end].count("\n")
            out.append("__GF_EXPR__" + ("\n" * nl_count))
            line += nl_count
            word_buf.append("__GF_EXPR__")
            i = end + 2
            continue
        if in_sq or in_dq:
            if in_dq and ch == ("`" if is_pwsh else "\\") and i + 1 < n:
                out.append(text[i : i + 2])
                line += int(text[i + 1] == "\n")
                i += 2
                continue
            qch = "'" if in_sq else '"'
            if is_pwsh and ch == qch and i + 1 < n and text[i + 1] == qch:
                out.append(qch * 2)
                word_buf.append(qch)
                i += 2
                continue
            if ch == qch:
                in_sq = in_dq = False
            line += int(ch == "\n")
            out.append(ch)
            word_buf.append(ch)
            i += 1
        elif ch == ("`" if is_pwsh else "\\") and i + 1 < n:
            out.append(text[i : i + 2])
            line += int(text[i + 1] == "\n")
            word_buf.append(text[i + 1])
            i += 2
        elif ch in ("'", '"'):
            in_sq, in_dq = ch == "'", ch == '"'
            out.append(ch)
            i += 1
        elif ch == "\n":
            reset_cmd(True)
            line += 1
            out.append(ch)
            i += 1
        elif ch in (" ", "\t", "\r"):
            if word_buf:
                finish_word("".join(word_buf))
                word_buf.clear()
            out.append(ch)
            i += 1
        elif ch in (";", "|", "&", "(", "{", ")", "}"):
            reset_cmd(ch not in (")", "}"))
            out.append(ch)
            i += 1
        else:
            if ch == "=" and cmd_pos and cur_wrapper is None and word_buf and _ASSIGN_PREFIX_RE.match("".join(word_buf) + "="):
                in_assign = True
            word_buf.append(ch)
            out.append(ch)
            i += 1
    return "".join(out), None


def _classify_runner(node: YamlNode | None) -> str:
    if node is None:
        return "unix"
    if node.kind == "scalar":
        return "dynamic" if "${{" in node.scalar else ("win" if "windows" in node.scalar.lower() else "unix")
    if node.kind == "seq":
        has_win = False
        for it in node.items:
            if it.kind == "scalar":
                if "${{" in it.scalar:
                    return "dynamic"
                has_win |= "windows" in it.scalar.lower()
        return "win" if has_win else "unix"
    return "unix"


def _is_coe_enabled(node: YamlNode) -> tuple[bool, bool, str]:
    if node.kind != "scalar":
        return False, False, ""
    raw = node.scalar.strip()
    if "${{" in raw:
        inner = strip_gha_braces(raw)
        return True, not (inner is not None and eval_gha_const_bool(inner) is False), raw
    return True, raw.lower() == "true", raw


def _is_if_false(node: YamlNode) -> tuple[bool, bool, str]:
    if node.kind == "null":
        return True, True, "null"
    if node.kind != "scalar":
        return False, False, ""
    raw = node.scalar.strip()
    if not raw:
        return True, True, '""'
    inner = strip_gha_braces(raw)
    return True, eval_gha_const_bool(raw if inner is None else inner) is False, raw


def _extract_default_shell(node: YamlNode) -> tuple[tuple[int, str] | None, int | None]:
    d_e = node.get_entry("defaults")
    if d_e is None or d_e[1].kind == "null":
        return None, None
    if d_e[1].kind != "map":
        return None, d_e[0]
    r_e = d_e[1].get_entry("run")
    if r_e is None or r_e[1].kind == "null":
        return None, None
    if r_e[1].kind != "map":
        return None, r_e[0]
    s_e = r_e[1].get_entry("shell")
    if s_e is None:
        return None, None
    return ((s_e[0], s_e[1].scalar), None) if s_e[1].kind == "scalar" else (None, s_e[0])


def _workflow_is_ci_triggered(doc: YamlNode) -> bool:
    on_node = doc.get("on")
    if on_node is None or on_node.kind == "null":
        return False
    if on_node.kind == "scalar":
        triggers = [t] if (t := on_node.scalar.strip().lower()) else []
    elif on_node.kind == "seq":
        triggers = [t for it in on_node.items if it.kind == "scalar" and (t := it.scalar.strip().lower())]
    else:
        triggers = [t for k, _, _ in on_node.entries if (t := k.strip().lower())]
    return bool(triggers) and not all(t in _MANUAL_ONLY_TRIGGERS for t in triggers)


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


def _check_uses(node: YamlNode, limits: list[ParseLimit]) -> None:
    if (ue := node.get_entry("uses")) is None:
        return
    if ue[1].kind != "scalar":
        limits.append(ParseLimit("workflow-invalid-structure", ue[0], RULE_PARSE))
    elif "${{" in ue[1].scalar:
        limits.append(ParseLimit("workflow-dynamic-uses", ue[0], RULE_PARSE))


def _check_flag(
    node: YamlNode, key: str, pred: Callable[[YamlNode], tuple[bool, bool, str]],
    inherited: tuple[int, str] | None, limits: list[ParseLimit],
) -> tuple[int, str] | None:
    if (entry := node.get_entry(key)) is None:
        return inherited
    ok, active, rv = pred(entry[1])
    if not ok:
        limits.append(ParseLimit("workflow-invalid-structure", entry[0], RULE_PARSE))
        return inherited
    return (entry[0], rv) if active else inherited


def _scan_workflow_step(
    path: str, job_id: str, step_idx: int, step_node: YamlNode, run_line: int, run_node: YamlNode,
    shell_kind: str, step_coe: tuple[int, str] | None, step_if: tuple[int, str] | None,
    cfg: GoodfenceConfig, extra_gates: tuple[tuple[str, ...], ...], limits: list[ParseLimit],
) -> _WorkflowStep | None:
    nm = step_node.get("name") or step_node.get("id")
    label = nm.scalar.strip() if nm and nm.kind == "scalar" and nm.scalar.strip() else f"step-{step_idx}"
    scope = f"{job_id}::{label}"
    modes = (False,) if shell_kind == "shell" else ((True,) if shell_kind == "pwsh" else (False, True))
    gates: list[str] = []
    seen_sites: set[tuple[int, str]] = set()
    req_cmds: list[tuple[list[str], bool]] = []
    step_bypasses: list[BypassHit] = []
    for is_pwsh in modes:
        pre, dyn_line = _preprocess_gha_run(run_node.scalar, run_node, is_pwsh)
        if pre is None:
            limits.append(ParseLimit("workflow-dynamic-command", dyn_line or run_line, RULE_PARSE))
            return None
        for cmd_line, words, uncond in _extract_exec_commands(pre, cfg.shell, is_pwsh):
            gid, norm = classify_gate_cmd(words, extra_gates, is_pwsh=is_pwsh)
            if uncond and norm:
                req_cmds.append((norm, is_pwsh))
            if gid is not None:
                mapped = run_node.map_line(cmd_line)
                if shell_kind != "both" or (mapped, gid) not in seen_sites:
                    seen_sites.add((mapped, gid))
                    gates.append(gid)
                if has_pass_with_no_tests(words, gid):
                    step_bypasses.append(BypassHit(mapped, "pass-with-no-tests", gid, scope, " ".join(words)[:200], RULE_BYPASS))
        raw_script = pre.encode("utf-8")
        sfacts = (
            pwsh_lang.scan(raw_script, path, cfg.powershell, _empty_lookup)
            if is_pwsh else shell_lang.scan(raw_script, path, cfg.shell, _empty_lookup)
        )
        if sfacts.limit is not None:
            if shell_kind != "both" or not is_pwsh:
                limits.append(ParseLimit(sfacts.limit.cause, run_node.map_line(sfacts.limit.line), RULE_PARSE))
        else:
            for hit in sfacts.bypasses:
                if hit.rule == RULE_BYPASS:
                    fn = f"{scope}::{hit.enclosing_function}" if hit.enclosing_function else scope
                    step_bypasses.append(BypassHit(run_node.map_line(hit.line), hit.kind, hit.gate, fn, hit.statement, RULE_BYPASS))
    if shell_kind == "both":
        seen_byp: set[tuple[int, str, str, str]] = set()
        step_bypasses = [
            h for h in step_bypasses
            if (k := (h.line, h.kind, h.gate, h.enclosing_function)) not in seen_byp and not seen_byp.add(k)
        ]
    return _WorkflowStep(path, job_id, step_idx, run_line, tuple(gates), tuple(req_cmds), tuple(step_bypasses), step_coe, step_if)


def _analyze_workflow(
    path: str, raw: bytes, cfg: GoodfenceConfig, extra_gates: tuple[tuple[str, ...], ...],
) -> _WorkflowFacts:
    try:
        doc = parse_yaml_subset(raw)
    except YamlError as exc:
        return _WorkflowFacts(path, False, (), (ParseLimit(exc.cause, exc.line, RULE_PARSE),))
    if doc.kind != "map":
        return _WorkflowFacts(path, False, (), (ParseLimit("workflow-invalid-structure", doc.line, RULE_PARSE),))
    ci_triggered, limits = _workflow_is_ci_triggered(doc), []
    wf_shell, wf_sh_err = _extract_default_shell(doc)
    if wf_sh_err is not None:
        limits.append(ParseLimit("workflow-invalid-structure", wf_sh_err, RULE_PARSE))
    jobs_entry = doc.get_entry("jobs")
    if jobs_entry is None or jobs_entry[1].kind != "map":
        limits.append(ParseLimit("workflow-invalid-structure", jobs_entry[0] if jobs_entry else doc.line, RULE_PARSE))
        return _WorkflowFacts(path, ci_triggered, (), tuple(limits))
    steps_out: list[_WorkflowStep] = []
    for job_id, job_line, job_node in jobs_entry[1].entries:
        if job_node.kind != "map":
            limits.append(ParseLimit("workflow-invalid-structure", job_line, RULE_PARSE))
            continue
        _check_uses(job_node, limits)
        job_coe = _check_flag(job_node, "continue-on-error", _is_coe_enabled, None, limits)
        job_if = _check_flag(job_node, "if", _is_if_false, None, limits)
        runner = _classify_runner(job_node.get("runs-on"))
        job_shell, job_sh_err = _extract_default_shell(job_node)
        if job_sh_err is not None:
            limits.append(ParseLimit("workflow-invalid-structure", job_sh_err, RULE_PARSE))
        steps_entry = job_node.get_entry("steps")
        if steps_entry is None:
            continue
        if steps_entry[1].kind != "seq":
            limits.append(ParseLimit("workflow-invalid-structure", steps_entry[0], RULE_PARSE))
            continue
        for step_idx, step_node in enumerate(steps_entry[1].items):
            if step_node.kind != "map":
                limits.append(ParseLimit("workflow-invalid-structure", step_node.line, RULE_PARSE))
                continue
            _check_uses(step_node, limits)
            step_coe = _check_flag(step_node, "continue-on-error", _is_coe_enabled, job_coe, limits)
            step_if = _check_flag(step_node, "if", _is_if_false, job_if, limits)
            if (run_entry := step_node.get_entry("run")) is None:
                continue
            run_line, run_node = run_entry
            if run_node.kind != "scalar":
                limits.append(ParseLimit("workflow-invalid-structure", run_line, RULE_PARSE))
                continue
            if (sh_e := step_node.get_entry("shell")) is not None:
                if sh_e[1].kind != "scalar":
                    limits.append(ParseLimit("workflow-invalid-structure", sh_e[0], RULE_PARSE))
                    continue
                eff_sh: tuple[int, str] | None = (sh_e[0], sh_e[1].scalar)
            else:
                eff_sh = job_shell or wf_shell
            if (shell_kind := resolve_workflow_shell(eff_sh[1] if eff_sh else None, runner)) is None:
                limits.append(ParseLimit("workflow-unknown-shell", eff_sh[0] if eff_sh else run_line, RULE_PARSE))
                continue
            if (step := _scan_workflow_step(path, job_id, step_idx, step_node, run_line, run_node, shell_kind, step_coe, step_if, cfg, extra_gates, limits)) is not None:
                steps_out.append(step)
    return _WorkflowFacts(path, ci_triggered, tuple(steps_out), tuple(limits))


def _diff_bypass_hits(before: list[tuple[str, BypassHit]], after: list[tuple[str, BypassHit]]) -> list[tuple[str, BypassHit]]:
    old: dict[tuple[str, str, str, str], Counter[str]] = defaultdict(Counter)
    for path, h in before:
        old[(path, h.enclosing_function, h.kind, h.gate)][h.statement] += 1
    pending: list[tuple[tuple[str, str, str, str], BypassHit]] = []
    for path, h in after:
        key = (path, h.enclosing_function, h.kind, h.gate)
        if old[key][h.statement]:
            old[key][h.statement] -= 1
        else:
            pending.append((key, h))
    additions: list[tuple[tuple[str, str, str, str], BypassHit]] = []
    for key, h in pending:
        if avail := sorted(+old[key]):
            old[key][avail[-1]] -= 1
        else:
            additions.append((key, h))
    moved: Counter[tuple[str, str, str]] = Counter()
    for (_, _, kind, gate), counts in old.items():
        for stmt, cnt in counts.items():
            if stmt and cnt > 0:
                moved[(kind, gate, stmt)] += cnt
    out: list[tuple[str, BypassHit]] = []
    for (path, _fn, kind, gate), h in additions:
        mkey = (kind, gate, h.statement)
        if moved[mkey] > 0:
            moved[mkey] -= 1
        else:
            out.append((path, h))
    return out


def _evaluate_workflows(
    base_files: Mapping[str, bytes], cand_files: Mapping[str, bytes],
    touched: AbstractSet[str], cfg: GoodfenceConfig, extra_gates: tuple[tuple[str, ...], ...],
) -> list[Finding]:
    findings: list[Finding] = []
    wf_base = {p: _analyze_workflow(p, raw, cfg, extra_gates) for p, raw in sorted(base_files.items()) if is_workflow_path(p) and is_included_config(p, cfg)}
    wf_cand = {p: _analyze_workflow(p, raw, cfg, extra_gates) for p, raw in sorted(cand_files.items()) if is_workflow_path(p) and is_included_config(p, cfg)}
    cand_limit_paths: set[str] = set()
    for path, wf in sorted(wf_cand.items()):
        for idx, lim in enumerate(wf.limits):
            cand_limit_paths.add(path)
            findings.append(Finding(
                "HARD FAIL", RULE_PARSE, path, lim.line, lim.cause,
                "valid workflow YAML and commands", lim.cause,
                "workflow analysis failed closed", anchor=f"ci-wf-limit\0{path}\0{lim.cause}\0{idx}",
            ))
    if any(is_workflow_path(p) for p in touched):
        for path, bwf in sorted(wf_base.items()):
            if bwf.limits and path in touched and path not in cand_limit_paths:
                lim = bwf.limits[0]
                findings.append(Finding(
                    "HARD FAIL", RULE_PARSE, path, lim.line, f"baseline:{lim.cause}",
                    "parseable baseline workflow", lim.cause,
                    "baseline workflow could not be parsed; cannot verify gate preservation",
                    anchor=f"ci-wf-base-limit\0{path}\0{lim.cause}",
                ))
        before_hits = [(p, h) for p, wf in sorted(wf_base.items()) for st in wf.steps for h in st.bypasses]
        after_hits = [(p, h) for p, wf in sorted(wf_cand.items()) for st in wf.steps for h in st.bypasses]
        for idx, (path, h) in enumerate(_diff_bypass_hits(before_hits, after_hits)):
            sym = f"{h.kind}:{h.gate}"
            findings.append(Finding(
                "HARD FAIL", RULE_BYPASS, path, h.line, sym, "preserve gate failure", h.statement,
                "workflow step masks a gate failure", anchor=f"ci-wf-bypass\0{path}\0{h.enclosing_function}\0{sym}\0{idx}",
            ))
        for attr, kind_tag, exp_msg, detail_msg in (
            ("coe", "continue-on-error", "preserve gate failure", "workflow masks gate failure with continue-on-error"),
            ("if_false", "if-false", "active gate step", "workflow disables gate step with constant false condition"),
        ):
            old_exact: Counter[tuple[str, str, str]] = Counter(
                (st.path, st.job_id, g)
                for wf in wf_base.values() for st in wf.steps if getattr(st, attr) is not None for g in set(st.gates)
            )
            unmatched: list[tuple[_WorkflowStep, str, int, str]] = []
            for wf in sorted(wf_cand.values(), key=lambda w: w.path):
                for st in wf.steps:
                    if (hit := getattr(st, attr)) is None:
                        continue
                    for g in sorted(set(st.gates)):
                        if old_exact[(st.path, st.job_id, g)] > 0:
                            old_exact[(st.path, st.job_id, g)] -= 1
                        else:
                            unmatched.append((st, g, hit[0], hit[1]))
            old_global = Counter({g: sum(c for (_, _, gg), c in old_exact.items() if gg == g and c > 0) for _, _, g in old_exact})
            for st, g, line, raw_val in unmatched:
                if old_global[g] > 0:
                    old_global[g] -= 1
                    continue
                findings.append(Finding(
                    "HARD FAIL", RULE_BYPASS, st.path, line, f"{kind_tag}:{g}",
                    exp_msg, f"{kind_tag}: {raw_val}", detail_msg,
                    anchor=f"ci-{kind_tag}\0{st.path}\0{st.job_id}\0{st.step_idx}\0{g}",
                ))
        t_gates: Counter[str] = Counter()
        t_sites: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for wf in sorted(wf_base.values(), key=lambda w: w.path):
            for st in wf.steps:
                for g in st.gates:
                    t_gates[g] += 1
                    t_sites[g].append((st.path, st.line))
        p_gates = Counter(g for wf in wf_cand.values() for st in wf.steps for g in st.gates)
        for g in sorted(t_gates):
            if p_gates[g] < t_gates[g]:
                for i in range(t_gates[g] - p_gates[g]):
                    site_path, site_line = t_sites[g][min(i, len(t_sites[g]) - 1)]
                    findings.append(Finding(
                        "HARD FAIL", RULE_REMOVED, site_path, site_line,
                        f"workflow-gate:{g}", f">= {t_gates[g]} active gate(s)", str(p_gates[g]),
                        "CI workflow removed a gate step", anchor=f"ci-gate-removed\0{g}\0{i}",
                    ))
    if cfg.ci.required_commands:
        active_cmds = [
            (cmd, is_pwsh) for wf in wf_cand.values() if not wf.limits and wf.ci_triggered
            for st in wf.steps if st.coe is None and st.if_false is None and not st.bypasses
            for cmd, is_pwsh in st.req_cmds
        ]
        for req in cfg.ci.required_commands:
            req_toks = split_ascii_ws(req)
            if not any(cmd_matches_required(cmd, req_toks, pw) for cmd, pw in active_cmds):
                findings.append(Finding(
                    "HARD FAIL", RULE_REQUIRED, ".github/workflows", 1,
                    f"ci-required:{req}", f"active workflow step invoking `{req}`", "missing",
                    "no active non-bypassed workflow step invokes required CI command",
                    anchor=f"ci-required\0{req}",
                ))
    return findings


# --- package.json and Makefile/justfile gate evaluators ---

def _analyze_pkg_scripts(
    path: str, scripts: dict[str, tuple[int, str]], cfg: GoodfenceConfig, extra_gates: tuple[tuple[str, ...], ...],
) -> tuple[list[BypassHit], dict[str, tuple[int, bool]], list[ParseLimit]]:
    bypasses: list[BypassHit] = []
    gate_scripts: dict[str, tuple[int, bool]] = {}
    limits: list[ParseLimit] = []
    for name, (line, cmd_str) in sorted(scripts.items()):
        has_gate = False
        for _, words, _ in _extract_exec_commands(cmd_str, cfg.shell, False):
            gid, _ = classify_gate_cmd(words, extra_gates)
            if gid is not None:
                has_gate = True
                if has_pass_with_no_tests(words, gid):
                    bypasses.append(BypassHit(line, "pass-with-no-tests", gid, f"scripts.{name}", cmd_str[:200], RULE_BYPASS))
        if name in _PKG_GATE_SCRIPTS or has_gate:
            gate_scripts[name] = (line, not _is_noop_command(cmd_str, cfg.shell, False))
        sfacts = shell_lang.scan(cmd_str.encode("utf-8"), path, cfg.shell, _empty_lookup)
        if sfacts.limit is not None:
            limits.append(ParseLimit(sfacts.limit.cause, line, RULE_PARSE))
        else:
            bypasses.extend(
                BypassHit(line, h.kind, h.gate, f"scripts.{name}", h.statement, RULE_BYPASS)
                for h in sfacts.bypasses if h.rule == RULE_BYPASS
            )
    return bypasses, gate_scripts, limits


def _is_cleanup_only(cmds: list[tuple[int, list[str], bool]]) -> bool:
    return bool(cmds) and all(
        words and words[0].replace("\\", "/").rsplit("/", 1)[-1].lower() in _CLEANUP_CMDS
        for _, words, _ in cmds
    )


def _analyze_makefile(
    path: str, targets: dict[str, MakeTarget], cfg: GoodfenceConfig, extra_gates: tuple[tuple[str, ...], ...],
) -> tuple[list[BypassHit], dict[str, tuple[int, bool]], list[ParseLimit]]:
    is_just = is_justfile_path(path)
    bypasses: list[BypassHit] = []
    gate_targets: dict[str, tuple[int, bool]] = {}
    limits: list[ParseLimit] = []
    for name, tgt in sorted(targets.items()):
        is_pwsh, is_gate_target = tgt.is_pwsh, name in _MAKE_GATE_TARGETS
        if is_gate_target:
            has_work = bool(tgt.prereqs) or any(not _is_noop_command(cmd, cfg.shell, is_pwsh) for _, _, cmd in tgt.recipes)
            gate_targets[name] = (tgt.line, has_work)
        for line, ignore_dash, raw_cmd in tgt.recipes:
            pre_cmd = re.sub(r"\{\{[^}]*\}\}", "__GF_EXPR__", raw_cmd) if is_just else raw_cmd.replace("$$", "$")
            exec_cmds = _extract_exec_commands(pre_cmd, cfg.shell, is_pwsh)
            matched_gate = False
            for _, words, _ in exec_cmds:
                gid, _ = classify_gate_cmd(words, extra_gates, is_pwsh=is_pwsh)
                if gid is not None:
                    matched_gate = True
                    if ignore_dash:
                        bypasses.append(BypassHit(line, "make-ignore-error", gid, name, f"-{raw_cmd}"[:200], RULE_BYPASS))
                    if has_pass_with_no_tests(words, gid):
                        bypasses.append(BypassHit(line, "pass-with-no-tests", gid, name, raw_cmd[:200], RULE_BYPASS))
            if ignore_dash and is_gate_target and not matched_gate and exec_cmds and not _is_cleanup_only(exec_cmds):
                bypasses.append(BypassHit(line, "make-ignore-error", name, name, f"-{raw_cmd}"[:200], RULE_BYPASS))
            sfacts = (
                pwsh_lang.scan(pre_cmd.encode("utf-8"), path, cfg.powershell, _empty_lookup)
                if is_pwsh else shell_lang.scan(pre_cmd.encode("utf-8"), path, cfg.shell, _empty_lookup)
            )
            if sfacts.limit is not None:
                limits.append(ParseLimit(sfacts.limit.cause, line, RULE_PARSE))
            else:
                bypasses.extend(
                    BypassHit(line, h.kind, h.gate, name, h.statement, RULE_BYPASS)
                    for h in sfacts.bypasses if h.rule == RULE_BYPASS
                )
    return bypasses, gate_targets, limits


def _base_parse_finding(kind: str, path: str, file_noun: str, err: str) -> Finding:
    return Finding(
        "HARD FAIL", RULE_PARSE, path, 1, f"baseline:{err}",
        f"parseable baseline {file_noun}", err,
        f"baseline {file_noun} could not be parsed; cannot verify gate preservation",
        anchor=f"ci-{kind}-base-limit\0{path}",
    )


def _evaluate_command_surface(
    *,
    kind: str,
    paths: list[str],
    base_files: Mapping[str, bytes],
    cand_files: Mapping[str, bytes],
    cfg: GoodfenceConfig,
    extra_gates: tuple[tuple[str, ...], ...],
) -> list[Finding]:
    is_pkg = kind == "pkg"
    findings: list[Finding] = []
    sym_prefix = "package-script" if is_pkg else "make-target"
    file_noun = "package.json" if is_pkg else "Makefile/justfile"
    noun = "package.json script" if is_pkg else "Makefile/justfile recipe"
    target_noun = "gate script" if is_pkg else "gate target"
    parse_fn = (lambda _p, b: parse_pkg_scripts(b)) if is_pkg else parse_makefile
    analyze_fn = _analyze_pkg_scripts if is_pkg else _analyze_makefile
    for path in paths:
        b_raw, c_raw = base_files.get(path), cand_files.get(path)
        b_parsed, b_err = parse_fn(path, b_raw) if b_raw is not None else ({}, None)
        if c_raw is None:
            if b_err is not None or b_parsed is None:
                findings.append(_base_parse_finding(kind, path, file_noun, b_err or f"{file_noun}-malformed"))
                continue
            _, b_gates, _ = analyze_fn(path, b_parsed, cfg, extra_gates)
            for name, (line, active) in sorted(b_gates.items()):
                if active and (not is_pkg or name in _PKG_GATE_SCRIPTS):
                    findings.append(Finding(
                        "HARD FAIL", RULE_REMOVED, path, line, f"{sym_prefix}:{name}",
                        f"preserve {target_noun}", "removed" if is_pkg else "deleted",
                        f"{file_noun} removed a {target_noun}", anchor=f"ci-{kind}-removed\0{path}\0{name}",
                    ))
            continue
        c_parsed, err = parse_fn(path, c_raw)
        if c_parsed is None:
            cause = err or (f"{'package-json' if is_pkg else 'makefile'}-malformed")
            findings.append(Finding(
                "HARD FAIL", RULE_PARSE, path, 1, cause, f"valid {file_noun}", cause,
                f"{file_noun} could not be parsed", anchor=f"ci-{kind}-limit\0{path}",
            ))
            continue
        if b_err is not None or b_parsed is None:
            findings.append(_base_parse_finding(kind, path, file_noun, b_err or f"{file_noun}-malformed"))
            continue
        if is_pkg and b_parsed and {k: v for k, (_, v) in b_parsed.items()} == {k: v for k, (_, v) in c_parsed.items()}:
            continue
        b_byp, b_gates, _ = analyze_fn(path, b_parsed, cfg, extra_gates)
        c_byp, c_gates, c_lims = analyze_fn(path, c_parsed, cfg, extra_gates)
        for idx, lim in enumerate(c_lims):
            findings.append(Finding(
                "HARD FAIL", RULE_PARSE, path, lim.line, lim.cause,
                f"parseable {noun}", lim.cause, f"{noun} hit parse limit",
                anchor=f"ci-{kind}-limit\0{path}\0{idx}",
            ))
        for idx, (_p, hit) in enumerate(_diff_bypass_hits([(path, h) for h in b_byp], [(path, h) for h in c_byp])):
            sym = f"{hit.kind}:{hit.gate}"
            findings.append(Finding(
                "HARD FAIL", RULE_BYPASS, path, hit.line, sym,
                "preserve gate failure", hit.statement, f"{noun} masks a gate failure",
                anchor=f"ci-{kind}-bypass\0{path}\0{hit.enclosing_function}\0{sym}\0{idx}",
            ))
        for name, (bline, b_active) in sorted(b_gates.items()):
            if not b_active or (is_pkg and name not in _PKG_GATE_SCRIPTS):
                continue
            c_info = c_gates.get(name)
            if c_info is None or not c_info[1]:
                findings.append(Finding(
                    "HARD FAIL", RULE_REMOVED, path, c_info[0] if c_info is not None else bline, f"{sym_prefix}:{name}",
                    f"preserve {target_noun}", "removed or emptied" if is_pkg else "deleted or emptied",
                    f"{file_noun} removed or emptied a {target_noun}", anchor=f"ci-{kind}-removed\0{path}\0{name}",
                ))
    return findings


def evaluate_gate_configs(
    base_files: Mapping[str, bytes],
    cand_files: Mapping[str, bytes],
    touched: AbstractSet[str],
    cfg: GoodfenceConfig,
) -> tuple[list[Finding], list[str]]:
    """Evaluate CI-gate surfaces and canonical linter-config slices on pure `(base, cand)` byte maps."""
    findings: list[Finding] = []
    notices: list[str] = []
    extra_gates = _extra_gate_tuples(cfg)
    if cfg.ci.workflows:
        findings.extend(_evaluate_workflows(base_files, cand_files, touched, cfg, extra_gates))
    if cfg.ci.scripts_json:
        pkg_paths = sorted(p for p in touched if is_package_json_path(p) and is_included_config(p, cfg))
        findings.extend(_evaluate_command_surface(kind="pkg", paths=pkg_paths, base_files=base_files, cand_files=cand_files, cfg=cfg, extra_gates=extra_gates))
    if cfg.ci.makefiles:
        mk_paths = sorted(p for p in touched if is_makefile_path(p) and is_included_config(p, cfg))
        findings.extend(_evaluate_command_surface(kind="make", paths=mk_paths, base_files=base_files, cand_files=cand_files, cfg=cfg, extra_gates=extra_gates))
    if cfg.ci.config_slices:
        s_findings, s_notices = evaluate_config_slices(base_files, cand_files, touched, cfg)
        findings.extend(s_findings)
        notices.extend(s_notices)
    return findings, notices


def _load_tree_gate_files(
    repo: Path, tree_oid: str, wanted_non_wf: AbstractSet[str], cfg: GoodfenceConfig, *, candidate: bool,
) -> tuple[dict[str, bytes], str | None]:
    entries, err = list_tree_entries(repo, tree_oid)
    if err is not None:
        return {}, err
    to_read: list[tuple[str, str]] = []
    for mode, obj_type, oid, rel in entries:
        if candidate and is_gate_config_path(rel) and (obj_type != "blob" or mode not in ("100644", "100755")):
            return {}, f"monitored path is not a regular file: `{rel}`"
        if obj_type == "blob" and mode in ("100644", "100755") and (is_workflow_path(rel) or rel in wanted_non_wf) and is_included_config(rel, cfg):
            to_read.append((rel, oid))
    if not to_read:
        return {}, None
    blobs, berr = read_blobs_batch(repo, [oid for _, oid in to_read])
    if berr is not None:
        return {}, berr
    out: dict[str, bytes] = {}
    for rel, oid in to_read:
        if oid not in blobs:
            return {}, f"missing git blob `{oid}` for `{rel}`"
        out[rel] = blobs[oid]
    return out, None


def _has_symlink_component(repo: Path, rel: str) -> bool:
    cur = repo
    return any((cur := cur / part).is_symlink() for part in rel.split("/"))


def _symlink_finding(rel: str) -> Finding:
    return Finding(
        "HARD FAIL", RULE_PARSE, rel, 1, "gate-config-symlink",
        "regular file", "symlink", "CI or linter config path must be a regular file",
        anchor=f"ci-symlink\0{rel}",
    )


def load_and_evaluate_gate_configs(
    repo: Path,
    target_commit: str,
    tree_P: str | None,
    touched: AbstractSet[str],
    cfg: GoodfenceConfig,
) -> tuple[list[Finding], list[str], str | None]:
    """Load base/candidate CI-gate and linter-config files and evaluate them against `cfg`."""
    wanted_non_wf = {p for p in touched if is_gate_config_path(p) and not is_workflow_path(p)}
    base_files, b_err = _load_tree_gate_files(repo, target_commit, wanted_non_wf, cfg, candidate=False)
    if b_err is not None:
        return [], [], b_err
    if tree_P is not None:
        cand_files, c_err = _load_tree_gate_files(repo, tree_P, wanted_non_wf, cfg, candidate=True)
        if c_err is not None:
            return [], [], c_err
    else:
        cand_files = {}
        for anc in (".github", ".github/workflows"):
            if (repo / anc).is_symlink():
                return [_symlink_finding(anc)], [], None
        wf_dir = repo / ".github" / "workflows"
        cand_paths = set(wanted_non_wf)
        if wf_dir.is_dir():
            for child in sorted(wf_dir.iterdir()):
                rel = f".github/workflows/{child.name}"
                if is_workflow_path(rel):
                    cand_paths.add(rel)
        for rel in sorted(cand_paths):
            if not is_included_config(rel, cfg):
                continue
            if _has_symlink_component(repo, rel):
                return [_symlink_finding(rel)], [], None
            fpath = repo / rel
            if fpath.is_file():
                try:
                    cand_files[rel] = fpath.read_bytes()
                except OSError as exc:
                    return [], [], f"cannot read gate config `{rel}`: {exc}"
    findings, notices = evaluate_gate_configs(base_files, cand_files, touched, cfg)
    return findings, notices, None
