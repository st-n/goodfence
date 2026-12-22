"""Argument parser for the goodfence command line."""

from __future__ import annotations

import argparse
from pathlib import Path

from goodfence import __version__
from goodfence.agent.hosts import CONFIG_HOST_IDS, DEFAULT_STOP_TIMEOUT_S, HOST_BY_ID, TRANSPORT_HOST_IDS
from goodfence.baseline import DETECTOR_VERSION


class _OnceAction(argparse.Action):
    """Reject duplicate or empty string option values."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"duplicate option: {option_string}")
        if not values:
            parser.error(f"empty value for {option_string}")
        setattr(namespace, self.dest, values)


class _Parser(argparse.ArgumentParser):
    def parse_known_args(self, args=None, namespace=None):
        if self.prog == "goodfence check" and args is not None:
            for tok in args:
                if tok == "--":
                    break
                opt = tok.split("=", 1)[0]
                if opt.startswith("--le") and opt != "--lease":
                    self.error(f"unrecognized arguments: {tok}")
        return super().parse_known_args(args, namespace)

    def error(self, message):
        if self.prog in ("goodfence cpp-import", "goodfence unity-import"):
            message = f"invalid {self.prog.split()[-1]} options (see --help)"
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="goodfence",
        description="Zero-dependency polyglot structural ratchet and AI-agent governance CLI",
    )
    parser.add_argument("--version", action="version", version=f"goodfence {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scan repo and initialize .goodfence/ baseline files")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing baseline (interactive TTY required)")

    p_check = sub.add_parser("check", help="Run all structural ratchets against baseline and protected target")
    p_check.add_argument("--target", "--base", dest="target", default=None, help="Protected git target ref")
    p_check.add_argument("--ci", action="store_true", dest="ci_mode", help="Enforce CI protected target-tip Policy Authority v2")
    p_check.add_argument("--as-of", default=None, help="Override YYYY-MM-DD date for waiver expiry checks")
    p_check.add_argument("--format", choices=("text", "json", "sarif"), dest="fmt", default=None, help="Output format (default: text)")
    p_check.add_argument("--json", action="store_true", dest="as_json", help="Alias for --format json")
    p_check.add_argument("--output", default=None, help="Write output atomically to PATH (refuses symlinks/dirs)")
    p_check.add_argument("--lease", action=_OnceAction, default=None, metavar="PATH", help="Enforce an out-of-tree task-scope lease")
    p_check.add_argument("--junit", action=_OnceAction, default=None, metavar="PATH", help="Verify active tests against a workspace JUnit XML report")

    p_lease = sub.add_parser("lease-check", allow_abbrev=False, help="Check worktree changes against an out-of-tree task-scope lease")
    p_lease.add_argument("--lease", required=True, action=_OnceAction, metavar="PATH", help="Out-of-tree task-scope lease TOML file")
    p_lease.add_argument("--root", default=None, metavar="REPO", help="Repository path (default: current directory)")
    p_lease.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON verdict")

    importer = sub.add_parser("cpp-import", allow_abbrev=False, help="Propose offline C/C++ layer policy")
    importer.add_argument("--db", metavar="FILE", action="append", default=[], help="Compilation database")
    importer.add_argument("--colcon", metavar="DIR", action="append", default=[], help="Package build directory")
    importer.add_argument("--map-prefix", metavar="ABS=REL", action="append", default=[])
    importer.add_argument("--scope", metavar="SELECTOR", action="append", default=[])
    importer.add_argument("--unreal", action="store_true", help="Generate Unreal module boundaries")
    unity = sub.add_parser("unity-import", allow_abbrev=False, help="Propose offline Unity assembly policy")
    for cmd in (importer, unity):
        cmd.add_argument("--root", metavar="DIR", type=Path, default=Path("."))
        action = cmd.add_mutually_exclusive_group()
        action.add_argument("--write", action="store_true", help="Append compatible tables interactively")
        action.add_argument("--verify", action="store_true", help="Compare with policy at HEAD without writing")

    p_accept = sub.add_parser("accept", help="Monotonically tighten .goodfence/baseline.toml")
    p_accept.add_argument("--target", default=None, help="Protected git target ref for layer debt rekeys")

    p_rep = sub.add_parser("report",
                           help="Print ranked clones, cycles, unresolved edges, suppressions, and largest files")
    for command in (p_check, p_rep):
        command.add_argument("--no-cache", action="store_true", help="Disable local scan cache reads and writes")
    p_rep_format = p_rep.add_mutually_exclusive_group()
    p_rep_format.add_argument("--json", action="store_true", dest="as_json")
    p_rep_format.add_argument("--layer-baseline", action="store_true", help="Export candidate layer baseline rows")

    p_rev = sub.add_parser("review", help="Build sealed Evidence Pack v2 and run blind multi-provider code review")
    p_rev.add_argument("--with", dest="with_providers", default=None,
                       help="Comma-separated provider names from ~/.config/goodfence/providers.toml")
    p_rev.add_argument("--target", "--base", dest="target", default=None, help="Protected git target ref")
    p_rev.add_argument("--out", type=Path, default=None, help="Output directory strictly outside git repo/admin dirs")
    p_rev.add_argument("--timeout", type=float, default=120.0,
                       help="Per-provider wall-clock deadline in seconds (default: 120)")
    p_rev.add_argument("--dry-run", action="store_true",
                       help="Seal pack, scan secrets, verify budget, print digest, send nothing")

    p_rev.add_argument("--include-context", action="store_true", help="Include unchanged context in the evidence pack")
    p_rev.add_argument("--arbitrate", metavar="PROVIDER", default=None, help="Advisory Round 2: adjudicate the --with findings")
    p_rev.add_argument("--allow-self-arbitration", action="store_true", help="Allow an adjudicator that is also a reviewer")
    sub.add_parser("allowlist-hash", help="Read fixture bytes from stdin and print review allowlist entries")

    p_mig = sub.add_parser("migrate",
                           help="Validate and canonicalize .goodfence/baseline.toml (keeps its detector tag)")
    p_mig.add_argument(
        "--detector", choices=(DETECTOR_VERSION,),
        help="Re-measure baseline and variants in this detector's units (interactive TTY required in local mode)",
    )

    p_pol = sub.add_parser("policy", help="Manage local policy pins (accept/status)")
    pol_sub = p_pol.add_subparsers(dest="policy_cmd", required=True)
    p_pacc = pol_sub.add_parser("accept",
                                help="Pin current local .goodfence/*.toml policy files (interactive TTY required)")
    p_pst = pol_sub.add_parser("status", help="Inspect local .goodfence/*.toml pin drift")

    p_waive = sub.add_parser("waive", help="Add a dated waiver to .goodfence/waivers.toml (interactive TTY required)")
    p_waive.add_argument("--id", required=True, dest="waiver_id")
    p_waive.add_argument("--rule", required=True)
    p_waive.add_argument("--symbol", default="*")
    p_waive.add_argument("--reason", required=True)
    p_waive.add_argument("--expires", required=True, help="YYYY-MM-DD")

    p_var = sub.add_parser("variant", help="Manage intentional clone variants (interactive TTY required)")
    var_sub = p_var.add_subparsers(dest="variant_cmd", required=True)
    p_vadd = var_sub.add_parser("add", help="Append a signed [[variant]] row (interactive TTY required)")
    p_vadd.add_argument("--tokens", type=int, required=True)
    p_vadd.add_argument("--members", required=True, help="Comma-separated member fn_ids")
    p_vadd.add_argument("--reason", required=True)
    p_vadd.add_argument("--parity", required=True)
    p_vadd.add_argument("--signed", required=True)

    sub.add_parser("facts", help="Emit or compare canonical facts/1 JSONL", add_help=False)
    rekey = sub.add_parser("rekey", help="Preview canonical baseline rekeys")
    rekey.add_argument("--preview", action="store_true", required=True)
    rekey.add_argument("--target", required=True, help="Protected target ref")
    rekey.add_argument("--tree", help="Proposal tree (default: worktree)")
    for cmd in (p_init, p_check, p_accept, p_rep, p_rev, p_mig, p_pacc, p_pst, p_waive, p_vadd, rekey):
        cmd.add_argument("--root", type=Path, default=Path("."))
    for cmd in (p_init, p_check, p_accept, p_rep, p_mig):
        cmd.add_argument("--langs", default="auto")

    p_att = sub.add_parser("attach", help="Attach goodfence to a git repository")
    p_att.add_argument("repo", nargs="?", type=Path, default=Path("."), help="Repository path (default: .)")
    p_att.add_argument("--target", default=None, help="Protected target ref (e.g. origin/main)")
    p_att.add_argument("--mode", choices=("local", "team"), default="local", help="Governance mode (default: local)")
    p_att.add_argument("--pre-push", action="store_true", help="Install local .git/hooks/pre-push if unset")

    p_doc = sub.add_parser("doctor", help="Print <= 15 OK/WARN/FAIL health checks (exits 1 on FAIL)")
    p_doc.add_argument("--install", action="store_true",
                       help="Verify install and packaged resources only (cwd-independent)")
    p_doc.add_argument("--repo", type=Path, default=None, help="Repository path to inspect (default: .)")

    p_hook = sub.add_parser("hook", help="Opt-in agent and git lifecycle hooks")
    hook_sub = p_hook.add_subparsers(dest="hook_cmd", required=True)
    p_stop = hook_sub.add_parser("stop", help="Agent Stop hook (20s budget)")
    config = hook_sub.add_parser("stop-config", help="Print host Stop hook configuration as JSON")
    test = hook_sub.add_parser("test", help="Exercise a Stop command in an isolated repository")
    test.add_argument("--preview", action="store_true", help="Test generated configuration instead of installed")
    setup = sub.add_parser("setup", allow_abbrev=False, help="Preview or install agent integration")
    setup.add_argument("--host", choices=HOST_BY_ID, action=_OnceAction)
    setup.add_argument("--scope", choices=("user", "project"), default="user")
    setup.add_argument("--plan", action="store_true", help="Preview only, including for remove or rollback")
    setup.add_argument("--accept-plan", action=_OnceAction, metavar="SHA256")
    setup.add_argument("--json", action="store_true")
    ops = setup.add_mutually_exclusive_group()
    for operation in ("apply", "remove", "rollback"):
        ops.add_argument("--" + operation, dest="operation", action="store_const", const=operation)
    for cmd in (config, test, setup):
        cmd.add_argument("--shell", choices=("cmd", "powershell", "pwsh", "git-bash"))
    for cmd in (config, test):
        cmd.add_argument("--host", choices=CONFIG_HOST_IDS, required=True)
    p_stop.add_argument("--host", choices=TRANSPORT_HOST_IDS)
    p_stop.add_argument("--repo", type=Path, default=None, help="Repository path (default: .)")
    p_stop.add_argument("--timeout", type=int, default=DEFAULT_STOP_TIMEOUT_S, help="Timeout budget in seconds")
    p_pp = hook_sub.add_parser("pre-push", help="Git pre-push hook (exits 0 silently on unattached worktrees)")
    p_pp.add_argument("--head", action="store_true", help="Check HEAD instead of reading Git ref updates")

    sub.add_parser("impact", help="Report measured policy tightenings and opt-in local counts", add_help=False)
    sub.add_parser("upgrade", help="Print install-specific upgrade steps (offline; downloads nothing)", add_help=False)
    sub.add_parser("bug-report", help="Print a redacted goodfence-bug/1 bundle; sends nothing", add_help=False)
    p_skills = sub.add_parser("skills", help="Manage goodfence agent skills and routing snippets")
    skills_sub = p_skills.add_subparsers(dest="skills_cmd", required=True)
    p_sk_inst = skills_sub.add_parser("install", help="Install bundled skill into client skill roots & upsert snippet")
    p_sk_inst.add_argument("--source", type=Path, default=None, help="Explicit skill directory containing SKILL.md")
    p_sk_inst.add_argument("--dry-run", action="store_true", help="Print planned actions without writing")

    return parser
