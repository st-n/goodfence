"""Development-only engine oracle, run with python3 -m tools.goodfence_oracle.engine.

--mode fixtures   Validate and emit the frozen contract observations.
--mode clang      Compare live Clang output with the recorded common subset.
--mode compare    Score real Goodfence scans, optionally with --live-clang.
--mode reference  Verify raw and lexical WGSL pins without Goodfence.
--mode corpus     Also require production extraction and clone measurements.
--mode tools      Report optional compiler availability separately.

Exit 0 for a completed match, 1 for a difference, 2 for an unavailable or
invalid run. A tool inventory reports availability without running any gate.
"""

from __future__ import annotations

import argparse
from functools import partial
import json
from pathlib import Path
import re
import sys

from . import engine_trace as trace

MANIFEST = Path(__file__).with_name("engine_fixtures.json")
MANIFEST_DIGEST = "5bc193427761bf5d7a46727cee1578d626e7a0baa34183f7cf330638fc9e941f"
DEFAULT_CORPUS = Path(__file__).resolve().parents[3] / "voxel-engine/crates/backend_wgpu/shaders"  # a clone beside this one
REASONS = {"inactive-arm", "independent-seed", "ancestor-search", "conditional-arm"}
LANGUAGES = {"wgsl", "hlsl", "gdshader", "csharp"}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def _expand(case, variant, field):
    return [dict(language=case["language"], variant=variant, **row)
            for row in case["variants"][variant][field]]


def observations(manifest):
    return trace.canonical(row for case in manifest["fixtures"] for variant in case["variants"]
                           for row in _expand(case, variant, "observed"))


def _allowances(extras):
    allowed = {}
    for item in extras:
        row = dict(item)
        reason = row.pop("reason", None)
        trace.canonical([row])
        key = trace.compact(row)
        if reason not in REASONS or key in allowed or row["kind"] not in {"path", "external"}:
            raise ValueError("invalid or duplicate conservative classification")
        allowed[key] = reason
    return allowed


def _check_case(case, seen):
    if (case["language"] not in LANGUAGES or not case["variants"] or not case["files"]
            or case["license"] != "Apache-2.0" or not isinstance(case["options"], dict)):
        raise ValueError("invalid fixture")
    if trace.digest({k: v for k, v in case.items() if k != "sha256"}) != case["sha256"]:
        raise ValueError(f"fixture digest mismatch for {case['id']}")
    for path, text in case["files"].items():
        trace.relative(path)
        if not isinstance(text, str) or "\0" in text:
            raise ValueError("invalid fixture source")
    for variant in case["variants"]:
        identity = case["language"], variant
        if identity in seen:
            raise ValueError("duplicate variant")
        seen.add(identity)
        observed = _expand(case, variant, "observed")
        extras = _expand(case, variant, "extras")
        if trace.canonical(observed) != observed:
            raise ValueError("unsorted observations")
        allowed = _allowances(extras)
        keys = set(map(trace.compact, observed))
        if len(keys) != len(observed) or keys.intersection(allowed):
            raise ValueError("duplicate or conflicting expectation")
        for row in observed + extras:
            text = case["files"][row["file"]]
            if row["line"] > text.count("\n") + int(not text.endswith("\n")):
                raise ValueError("observation beyond end of file")
            if row["kind"] == "path" and row["target"] not in case["files"]:
                raise ValueError("unknown fixture owner")


def load_manifest(path=MANIFEST):
    """Validate pins before materializing any fixture or invoking a provider."""
    data = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique)
    try:
        if data["schema"] != "goodfence-engine-oracle/1" or not data["fixtures"]:
            raise ValueError("invalid engine oracle schema")
        ref = data["reference"]
        if not ref["license"] or not re.fullmatch("[0-9a-f]{40}", ref["revision"]):
            raise ValueError("invalid reference provenance")
        hashes = [ref[k] for k in ("corpus_sha256", "fn_digest", "fam_digest", "entry_digest",
                                   "cargo_lock_sha256", "shader_watcher_sha256")]
        hashes.extend(ref["sources"].values())
        for pin in data["tools"].values():
            if not pin["version"] or not pin["license"]:
                raise ValueError("invalid compiler provenance")
            hashes.append(pin["sha256"])
            if "cargo_lock_sha256" in pin:
                hashes.append(pin["cargo_lock_sha256"])
        if not all(re.fullmatch("[0-9a-f]{64}", h) for h in hashes):
            raise ValueError("invalid sha256")
        parts = {p for recipe in ref["concatenations"].values() for p in recipe if p != "\n"}
        if parts != set(ref["sources"]) or len(parts) != ref["files"]:
            raise ValueError("inconsistent concatenation inventory")
        ids, seen = set(), set()
        for case in data["fixtures"]:
            if case["id"] in ids:
                raise ValueError("duplicate fixture id")
            ids.add(case["id"])
            _check_case(case, seen)
        if trace.digest(observations(data)) != data["observations_sha256"]:
            raise ValueError("observation digest mismatch")
        if trace.digest(data) != MANIFEST_DIGEST:
            raise ValueError("frozen manifest digest mismatch")
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("invalid engine fixture manifest") from exc
    return data


def compare(observed, measured, extras=()):
    """Compare unions per physical site and variant, retaining independent debt.

    A conservative owner is allowed only by a site-specific classification.
    An owner cannot replace required uncertainty, even when that owner is
    itself a supported observation (e.g. a conditional oil provider).
    """
    expected = {trace.compact(row): row for row in trace.canonical(observed)}
    actual = {trace.compact(row): row for row in trace.canonical(measured)}
    allowed = _allowances(extras)
    missing = [row for key, row in expected.items() if key not in actual]
    classified, unexpected, false = [], [], []
    unsafe = {tuple(row[k] for k in trace.ORDER[:-1]) for row in missing if row["kind"] == "unresolved"}
    rejected = {(row["language"], row["variant"]) for row in missing if row["kind"] == "invalid"}
    for key, row in actual.items():
        site = tuple(row[k] for k in trace.ORDER[:-1])
        if row["kind"] in {"path", "external"} and (site in unsafe or site[:2] in rejected):
            false.append(row)
        if key in expected:
            continue
        if key in allowed:
            classified.append(dict(row, reason=allowed[key]))
        else:
            unexpected.append(row)
    return dict(status="failed" if missing or unexpected or false else "ok",
                observed=len(expected), measured=len(actual), missing_observed=missing,
                conservative_extras=classified, unclassified_extras=unexpected, false_certainty=false)


def _reference_rows(ref, variant):
    common = dict(language=ref.lang, variant=variant, file=ref.site.file, line=ref.site.line,
                  form=ref.site.form)
    if ref.editor_guard:
        common["editor_guard"] = True
    unresolved = not ref.candidates
    for candidate in ref.candidates:
        if candidate.kind in {"unresolved", "unknown"}:
            unresolved = True
        else:
            yield dict(common, kind=candidate.kind, target=candidate.target)
    if unresolved:
        yield dict(common, kind="unresolved", target=ref.raw_operand)


def goodfence_observations(case, variant):
    """Use registry dispatch and the raw LayerSink stream before policy filtering."""
    from goodfence.config import GoodfenceConfig
    from goodfence.engine_config import parse_engine
    from goodfence.langs.registry import scan_files
    from goodfence.layers import LayerCollector
    from goodfence.model import LayerRule
    from goodfence.source_io import LayerInputReadError

    lang, files = case["language"], case["files"]
    options, rest = parse_engine({lang: case["options"]})
    if rest:
        raise ValueError("unconsumed fixture options")
    rule = LayerRule("oracle", (lang,), ("**",), ("**",), (), (), True, "Observe owners.")
    config = GoodfenceConfig(languages=lang, engine=options, layer_rules=(rule,))
    rows = []

    class Recorder(LayerCollector):
        def record(self, ref):
            rows.extend(_reference_rows(ref, variant))
            super().record(ref)

        def bind_roles(self, roles):
            super().bind_roles(roles)
            for path in case.get("role_paths", ()):
                if path in roles:
                    for direction in ("source", "destination"):
                        for role in getattr(roles[path], direction):
                            rows.append(dict(language=lang, variant=variant, file=path, line=1,
                                             form=direction + "-role", kind="role", target=role))

    sink = Recorder((rule,), active_langs=(lang,), all_repo_paths=files)
    try:
        snap = scan_files(files, [lang], config=config, layer_sink=sink)
        errors = snap.layers.input_errors
    except LayerInputReadError as exc:
        if exc.fatal:
            raise
        errors = [exc]
    if errors:
        # An escaping Godot include must retain its unresolved site AND reject the measurement.
        # Compare the actual emitted rows, including any unexpected concrete owners.
        if case["id"] == "godot-escape" and all(e.cause == "unsafe-path" for e in errors):
            return trace.canonical(rows)
        # A cycle is an index-wide rejection, not a dependency on a particular
        # DFS starting node. Anchor the diagnostic at the first descriptor.
        if case["id"] == "unity-cycle" and all("cycl" in e.cause.lower() for e in errors):
            return [dict(language=lang, variant=variant, file=min(files), line=1,
                         form="unity-index", target="cycle", kind="invalid")]
        raise ValueError(f"{case['id']} input errors: {sorted(e.cause for e in errors)}")
    return trace.canonical(rows)


def clang_observations(manifest):
    case = next(c for c in manifest["fixtures"] if c["id"] == "clang")
    info = trace.probe_tool("clang")
    if info["status"] != "ok":
        return info
    rows = []
    for feature in (0, 1):
        result = trace.run_clang(case["files"], case["entry"], feature, case["options"]["include_roots"])
        if result["status"] != "ok":
            return result
        rows.extend(result["observations"])
    check = compare(observations({"fixtures": [case]}), rows)
    pinned = manifest["tools"]["clang"]["version"]
    if info["version"] != pinned:
        check.update(status="failed", expected_version=pinned)
    return {**info, **check, "observations": trace.canonical(rows)}


def score_fixtures(manifest, provider=goodfence_observations, *, live_clang=False):
    """The provider receives (case, variant) and returns candidate observations."""
    observed, actual, extras = [], [], []
    if live_clang:
        live = clang_observations(manifest)
        if live["status"] != "ok":
            return live
        observed.extend(live["observations"])
    unavailable = []
    for case in manifest["fixtures"]:
        for variant in case["variants"]:
            if not live_clang or case["id"] != "clang":
                observed.extend(_expand(case, variant, "observed"))
            extras.extend(_expand(case, variant, "extras"))
            try:
                rows = list(provider(case, variant))
            except NotImplementedError as exc:
                unavailable.append(dict(variant=variant, reason=str(exc)))
                continue
            if any(row["variant"] != variant or row["language"] != case["language"] for row in rows):
                raise ValueError("provider returned a different variant or language")
            actual.extend(rows)
    if unavailable:
        return dict(status="unavailable", providers=unavailable)
    report = compare(observed, actual, extras)
    # The frozen inactive arms and independently scanned headers are required
    # by Goodfence even where neither compiler variant visits the site (#if 0).
    retained = set(map(trace.compact, report["conservative_extras"]))
    report["missing_retained"] = [row for row in extras if trace.compact(row) not in retained]
    if report["missing_retained"]:
        report["status"] = "failed"
    return dict(report, observations=trace.canonical(actual))


def goodfence_corpus(sources, *, reference):
    """Return §11.1 row sequences in actual scanner and detector order."""
    from goodfence.clones import detect_clones
    from goodfence.compression import compare as warnings, measure
    from goodfence.langs.shaders import shader_tokens
    from goodfence.langs.registry import scan_files

    snap = scan_files(sources, ["wgsl"])
    graph = snap.graphs["wgsl:workspace"]
    if (snap.suppressions or snap.parse_skipped or any(graph.edges.values())
            or graph.unresolved_edges or set(graph.nodes) != set(sources)):
        raise ValueError("incomplete or unexpected bare WGSL graph, references or suppressions")
    families = detect_clones(snap.functions)
    if sum(fn.body_tokens for fn in snap.functions) != reference["body_tokens"]:
        raise ValueError("WGSL body token count mismatch")
    if not families or [families[0].id, families[0].tokens] != reference["leading_family"]:
        raise ValueError("WGSL leading family mismatch")
    totals = dict.fromkeys(reference["compression"], 0)
    for path, source in sources.items():
        metrics = measure("wgsl", path, source)
        for key in totals:
            totals[key] += getattr(metrics, key)
        # The physical size limit takes precedence over compression warnings.
        if metrics.L <= 2500 and warnings(None, metrics, lang="wgsl", limit=2500):
            raise ValueError(f"formatted compression warning for {path}")
        flat = " ".join(t.raw for t in shader_tokens("wgsl", source) if t.kind != "COMMENT")
        if "dense" not in warnings(None, measure("wgsl", path, flat), lang="wgsl", limit=2500):
            raise ValueError(f"undetected flattened shader {path}")
    if totals != reference["compression"]:
        raise ValueError("WGSL compression totals mismatch")
    return ([(fn.fn_id, fn.line) for fn in snap.functions],
            [(f.id, f.tokens, f.members) for f in families])


def verify_corpus(directory, reference, provider=None):
    """Keep the independent lexical checks visible even if structural work is unavailable."""
    sources, measured = trace.read_wgsl(directory)
    expected = {k: reference[k] for k in ("files", "loc", "functions", "entries", "entry_digest", "corpus_sha256")}
    expected["lexical_digest"] = reference["fn_digest"]
    if provider is not None and measured == expected:
        try:
            measured.update(trace.structural_digests(*provider(sources)))
        except NotImplementedError as exc:
            return dict(status="unavailable", reason=str(exc), measurements=measured)
        expected.update(measured_functions=reference["functions"], fn_digest=reference["fn_digest"],
                        fam_digest=reference["fam_digest"], families=reference["families"],
                        redundant_tokens=reference["redundant_tokens"])
    differences = {k: v for k, v in expected.items() if measured.get(k) != v}
    return dict(status="failed" if differences else "ok", measurements=measured, expected=differences)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--mode", required=True,
                        choices=("fixtures", "clang", "compare", "reference", "corpus", "tools"))
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="directory of bare WGSL files")
    parser.add_argument("--live-clang", action="store_true", help="refresh Clang observations for compare")
    args = parser.parse_args(argv)
    if args.live_clang and args.mode != "compare":
        parser.error("--live-clang requires --mode compare")
    try:
        manifest = load_manifest()
        if args.mode == "fixtures":
            report = dict(status="ok", observations=observations(manifest),
                          observations_sha256=manifest["observations_sha256"])
        elif args.mode == "tools":
            report = dict(status="ok", tools=[trace.probe_tool(name) for name in sorted(trace.TOOL_ARGS)])
        elif args.mode == "clang":
            report = clang_observations(manifest)
        elif args.mode == "compare":
            report = score_fixtures(manifest, live_clang=args.live_clang)
        else:
            provider = partial(goodfence_corpus, reference=manifest["reference"]) if args.mode == "corpus" else None
            report = verify_corpus(args.corpus, manifest["reference"], provider)
    except (ImportError, NotImplementedError) as exc:
        report = dict(status="unavailable", reason=str(exc))
    except (OSError, ValueError, KeyError) as exc:
        report = dict(status="error", reason=str(exc))
    print(trace.compact(report))
    return {"ok": 0, "failed": 1}.get(report["status"], 2)


if __name__ == "__main__":
    sys.path.insert(0, str(MANIFEST.parents[2] / "src"))
    raise SystemExit(main())
