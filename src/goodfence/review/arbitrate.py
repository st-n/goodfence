"""`goodfence review --arbitrate`: advisory Round-2 adjudication over verified Round-1 findings (receipt/3).

Round 2 never lowers the Round-1 exit code and never hides a Round-1 report; every Round-2 failure becomes
`status = failed` (exit 3) after the Round-1 files are written.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
from typing import Any

from goodfence.agent.safeio import state_dir_path
from goodfence.review import arbitration_contract as ac
from goodfence.review.contract import ReviewFinding, build_review_prompt, review_chapters, review_order_block, verify_report
from goodfence.review.egress_policy import ReviewEgressPolicy, load_policy
from goodfence.review.pack import EvidencePack, build_evidence_pack, pack_inventory
from goodfence.review.providers import (
    FrameNonceCollisionError, ProviderSettings, ProviderSpec, build_http_child_env, frame_nonce_for_pack,
    render_pack_blocks,
)
from goodfence.review.runner import (
    RunSignals, build_receipt, dispatch, evaluate_round1, parse_provider_names, prepare_outbound, preflight,
    print_dry_run_summary, publish, run_guarded, screen_env, validate_out_dir,
)
from goodfence.review.secrets import Cleared, SecretRefusal, UserConfigError, clear
from goodfence.sarif import safe_display_text
from goodfence.terminal import print_flushed

ARBITRATED_RECEIPT_SCHEMA = "goodfence-review-receipt/3"
ROUND2_FILES = ("round2-dossier.txt", "round2-report.txt")


@dataclass(frozen=True)
class _Run:
    """Per-run context that Round 2 reads but never changes."""

    pack: EvidencePack
    allowlist: frozenset[str]
    secrets: tuple[bytes, ...]
    policy: ReviewEgressPolicy | None
    policy_path: Path | None
    settings: Mapping[str, ProviderSettings]
    signals: RunSignals
    scratch: Path
    roots: Sequence[Path]
    timeout_s: float
    src: Mapping[str, str]
    python_exe: str | None


@dataclass
class _Round2:
    """Mutated only by `_round2`, top to bottom; `status` stays `failed` until the report verifies."""

    status: str = "failed"
    adjudicator_status: str = "not-sent"
    candidates: tuple[ac.Candidate, ...] = ()
    dossier: Cleared | None = None
    dossier_sha256: str | None = None
    prompt: Cleared | None = None
    report: Cleared | None = None
    rows: tuple[ac.Row, ...] = ()
    warnings: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()


def _identity(spec: ProviderSpec, settings: Mapping[str, ProviderSettings]) -> tuple[str | None, str]:
    return spec.origin or settings[spec.name].declared_origin, spec.model.strip().casefold()


def vet_adjudicator(
    adj: ProviderSpec, reviewers: Sequence[ProviderSpec], settings: Mapping[str, ProviderSettings],
    src: Mapping[str, str], *, allow_self: bool,
) -> bool:
    """Refuses (exit 2) before any request; returns `self_arbitration`: same name, or same origin and model."""
    if adj.kind != "openai-compat":
        raise UserConfigError(f"adjudicator `{adj.name}` must be kind = \"openai-compat\"")
    if build_http_child_env(adj, src) is None:
        raise UserConfigError(f"adjudicator `{adj.name}` API key is missing or unusable")
    same = any(r.name == adj.name or _identity(r, settings) == _identity(adj, settings) for r in reviewers)
    if same and not allow_self:
        raise UserConfigError(f"adjudicator `{adj.name}` is a Round-1 reviewer; pass --allow-self-arbitration to allow it")
    return same


def _reauthorize(adj: ProviderSpec, policy: ReviewEgressPolicy | None, policy_path: Path | None) -> None:
    """Reloads the policy right before the Round-2 send; a changed or denying policy cancels the send."""
    fresh = load_policy(policy_path)
    if (fresh.sha256 if fresh else None) != (policy.sha256 if policy else None):
        raise UserConfigError("review policy changed during the run")
    if fresh is not None:
        fresh.authorize(adj.name, adj.kind, adj.client, adj.origin, loopback_opt_in=adj.allow_http_loopback)


def _verified_findings(
    entries: Sequence[Mapping[str, Any]], files: Sequence[tuple[str, bytes]], pack: EvidencePack,
) -> list[tuple[str, Sequence[ReviewFinding]]]:
    """Findings of every verified report, in raw report order."""
    reports = dict(files)
    out: list[tuple[str, Sequence[ReviewFinding]]] = []
    for entry in entries:
        if entry["status"] == "ok":
            res = verify_report(reports[f"{entry['name']}.report.txt"], pack.manifest, pack.digest, pack_files=pack.files)
            if not res.ok:
                raise ValueError(f"verified report of `{entry['name']}` no longer verifies")
            out.append((entry["name"], res.findings))
    return out


def _round2(run: _Run, adj: ProviderSpec, specs: Sequence[ProviderSpec], numbered: list[tuple[str, ReviewFinding]]) -> _Round2:
    """Assembles, screens, authorizes and sends the dossier, then verifies the adjudicator's report."""
    out, pack = _Round2(), run.pack
    try:
        terms = [t for spec in specs for t in (spec.name, spec.model, spec.client) if t]
        out.candidates, dossier = ac.assemble_dossier(numbered, terms)
        out.dossier_sha256 = dsha = ac.dossier_sha256(dossier)
        nonce = ac.frame_nonce(pack.digest, dsha)
        if ac.nonce_collides(nonce, dossier, frame_nonce_for_pack(pack.digest)):
            raise FrameNonceCollisionError("arbitration framing nonce collides with the dossier or the Round-1 nonce")
        out.dossier = clear(dossier.encode("utf-8"), ROUND2_FILES[0], allowlist=run.allowlist)
        prompt = clear(ac.build_arbitration_prompt(pack.digest, dsha).encode("utf-8"), "arbitration-prompt", run.allowlist)
        message = f"Arbitrate dossier {dsha} against sealed pack {pack.digest}.\n\n" + "\n".join(
            [ac.frame_dossier(dossier, dsha, nonce), *render_pack_blocks(pack, nonce)],
        )
        body = json.dumps(
            {
                "model": adj.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": prompt.data.decode("utf-8")},
                    {"role": "user", "content": message},
                ],
            },
            ensure_ascii=False,
        ).encode("utf-8")
        for where, data in (("arbitration-user-message", message.encode("utf-8")), (f"http-body:{adj.name}", body)):
            clear(data, where, run.allowlist)
            screen_env(data, run.secrets)
        screen_env(prompt.data, run.secrets)
        out.prompt = prompt
        _reauthorize(adj, run.policy, run.policy_path)
        [res] = dispatch(
            [adj], pack, prompt, run.settings, {adj.name: body}, signals=run.signals, scratch_root=run.scratch,
            roots=run.roots, timeout_s=run.timeout_s, allowlist=run.allowlist, base_env=run.src,
            python_exe=run.python_exe, max_report_bytes=ac.report_cap(len(out.candidates)),
        )
        out.adjudicator_status = res.status
        if res.status != "ok" or res.raw_report is None:
            out.violations = (f"adjudicator status {res.status}",)
            return out
        report = clear(res.raw_report, ROUND2_FILES[1], run.allowlist)
        screen_env(report.data, (*run.secrets, *res.secret_env_values))
        try:
            verdict = ac.verify_arbitration(report.data, out.candidates, pack.manifest, pack.files, pack.digest, dsha)
        except Exception as exc:
            out.violations = (f"arbitration parser error: {type(exc).__name__}",)
            return out
        out.violations = verdict.violations
        if verdict.ok:
            out.status, out.report, out.rows, out.warnings = "ok", report, verdict.rows, verdict.warnings
    except (SecretRefusal, FrameNonceCollisionError, OSError, ValueError, RuntimeError) as exc:
        out.violations = (f"round 2 refused: {type(exc).__name__}",)
    return out


def _arbitration_record(
    status: str, round1_exit: int, final_exit: int, k: tuple[int, int], adj: ProviderSpec, self_arbitration: bool,
    r2: _Round2,
) -> dict[str, Any]:
    rows = {row.label: row for row in r2.rows}
    return {
        "status": status,
        "advisory": True,
        "round1_exit_code": round1_exit,
        "arbitrated_exit_code": final_exit,
        "k_requested": k[0],
        "k_verified": k[1],
        "adjudicator": {
            "name": adj.name, "kind": adj.kind, "client": adj.client, "model": adj.model, "origin": adj.origin,
            "isolation": adj.isolation, "status": r2.adjudicator_status,
        },
        "self_arbitration": self_arbitration,
        "dossier_sha256": r2.dossier_sha256,
        "prompt_sha256": r2.prompt.sha256 if r2.prompt else None,
        "report_sha256": r2.report.sha256 if r2.report else None,
        "candidates": [ac.candidate_record(c, rows.get(c.label)) for c in r2.candidates],
        "warnings": list(r2.warnings),
        "violations": list(r2.violations),
    }


def _summary_lines(record: Mapping[str, Any], r2: _Round2) -> list[str]:
    """Human summary: rejected and voided findings are shown with their original Round-1 text."""
    adj = record["adjudicator"]
    lines = [
        f"arbitration (advisory): status={record['status']} adjudicator={adj['name']} "
        f"round1_exit={record['round1_exit_code']} arbitrated_exit={record['arbitrated_exit_code']}",
    ]
    lines += [f"  warning: {safe_display_text(w)}" for w in record["warnings"]]
    lines += [f"  violation: {safe_display_text(v)}" for v in record["violations"]]
    for cand, row in zip(r2.candidates, r2.rows):
        if row.disposition != "REJECTED" and row.void_reason is None:
            continue
        f = cand.finding
        verdict = f"VOID({row.void_reason}) {row.disposition}" if row.void_reason else row.disposition
        lines.append(f"  {verdict} C{cand.label} {cand.source} {f.severity} {f.entry_id} {f.side} {f.start_line}-{f.end_line}")
        lines += [f"    | {safe_display_text(line)}" for line in (f.title, *f.body.split("\n"))]
        lines.append(f"    adjudicator: {safe_display_text(row.rationale.splitlines()[0])}")
    return lines


def run_arbitrated_review_cli(
    repo: Path,
    *,
    with_providers: str | None,
    arbitrate: str,
    allow_self_arbitration: bool = False,
    target_ref: str | None = None,
    out_dir: Path | None = None,
    timeout_s: float = 120.0,
    dry_run: bool = False,
    include_context: bool = False,
    providers_path: Path | None = None,
    allowlist_path: Path | None = None,
    policy_path: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    python_exe: str | None = None,
) -> int:
    """Authorize and vet everything, run Round 1 exactly as `goodfence review`, then arbitrate once (receipt/3)."""
    src = dict(os.environ if base_env is None else base_env)

    def review(signals: RunSignals) -> int:
        if len(parse_provider_names(with_providers, dry_run=False)) < 2:
            raise UserConfigError("--arbitrate requires at least 2 distinct `--with` providers")
        policy, allowlist, specs, extras, secrets, roots, settings, scratch = preflight(
            repo, with_providers=with_providers, out_dir=out_dir, timeout_s=timeout_s, dry_run=dry_run,
            providers_path=providers_path, allowlist_path=allowlist_path, policy_path=policy_path, src=src,
            extra=(arbitrate,), extra_files=ROUND2_FILES,
        )
        adj = extras[0]
        self_arbitration = vet_adjudicator(adj, specs, settings, src, allow_self=allow_self_arbitration)
        expected = ("review-receipt.json", *(f"{spec.name}.report.txt" for spec in specs), *ROUND2_FILES)
        pack = build_evidence_pack(repo.resolve(), target_ref=target_ref, allowlist=allowlist, include_context=include_context)
        signals.check()
        for path, status, side, size in (pack_inventory(pack) if dry_run else ()):
            print(f"  {path} {status} {side} {size} bytes")
        if pack.omitted:
            reasons = ", ".join(sorted({item["reason"] for item in pack.omitted}))
            print(f"REFUSED: {len(pack.omitted)} required pack body/bodies omitted ({reasons}) (pack={pack.digest}); nothing sent", file=sys.stderr)
            return 3
        if not pack.has_required:
            print(f"goodfence review: nothing to review (0 required entries, {len(pack.non_text)} non-text) pack={pack.digest}")
            return 0
        prompt_text = review_order_block(review_chapters(pack.manifest)) + build_review_prompt(pack.digest)
        prompt = clear(prompt_text.encode("utf-8"), "prompt", allowlist=allowlist)
        bodies = prepare_outbound(specs, pack, prompt, secrets, allowlist)
        if dry_run:
            if any(setting.gateway_missing for setting in settings.values()):
                print("REFUSED: required provider environment is missing or blank", file=sys.stderr)
                return 3
            print_dry_run_summary(pack)
            print(f"  adjudicator: {adj.name} origin={adj.origin} self_arbitration={str(self_arbitration).lower()}")
            return 0

        output = out_dir if out_dir is not None else state_dir_path("reviews", pack.digest[:16])
        if out_dir is None:
            validate_out_dir(output, roots, expected_files=expected)
        results = dispatch(
            specs, pack, prompt, settings, bodies, signals=signals, scratch_root=scratch, roots=roots,
            timeout_s=timeout_s, allowlist=allowlist, base_env=src, python_exe=python_exe,
        )
        signals.check()
        round1_exit, entries, files, env_secrets = evaluate_round1(results, pack, settings, allowlist, secrets)
        run = _Run(pack, allowlist, env_secrets, policy, policy_path, settings, signals, scratch, roots, timeout_s, src, python_exe)
        reports = _verified_findings(entries, files, pack)
        numbered = ac.number_findings(reports)
        r2 = _Round2()
        if len(reports) < 2:
            status = "skipped_insufficient_reports"
        elif len(numbered) > ac.MAX_CANDIDATES:
            status = "skipped_too_many_candidates"
        elif not numbered:
            status = "not_needed"
        else:
            r2 = _round2(run, adj, specs, numbered)
            status = r2.status
        surviving = [ac.surviving_severity(c, row) for c, row in zip(r2.candidates, r2.rows)]
        final_exit = ac.arbitrated_exit(round1_exit, status, surviving)
        record = _arbitration_record(status, round1_exit, final_exit, (len(specs), len(reports)), adj, self_arbitration, r2)
        extra_files = [(name, c.data) for name, c in zip(ROUND2_FILES, (r2.dossier, r2.report)) if c is not None]
        files = build_receipt(
            final_exit, entries, [*files, *extra_files], run.secrets, pack, prompt, policy, allowlist,
            extra={"schema": ARBITRATED_RECEIPT_SCHEMA, "arbitration": record},
        )
        signals.check()
        dir_fd = validate_out_dir(output, roots, expected_files=expected, create=True)
        assert dir_fd is not None
        try:
            publish(dir_fd, files, signals)
        finally:
            os.close(dir_fd)
        summary = ", ".join(f"{p['name']}={p['status']}({len(p['findings'])})" for p in entries)
        print_flushed(
            f"goodfence review: exit={final_exit} pack={pack.digest[:16]} out={safe_display_text(str(output))} [{summary}]\n"
            + "\n".join(_summary_lines(record, r2)),
        )
        return final_exit

    return run_guarded(review)
