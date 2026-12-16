"""Normalized-statement structural clone detector and protected variant authority."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import replace
import hashlib
from hashlib import blake2s
import json
import re
from typing import Any

from goodfence.config_values import SHADER_LANGS
from goodfence.model import DETECTOR_VERSION, LEGACY_DETECTOR, CloneFamily, Finding, FuncInfo, NormStmt

VARIANTS_REL = ".goodfence/variants.toml"
BASELINE_REL = ".goodfence/baseline.toml"


def family_id(members: Sequence[str]) -> str:
    """Stable clone-family ID over the sorted unique member set."""
    names = "\n".join(sorted(set(members))).encode("utf-8", errors="surrogateescape")
    return "cf-" + blake2s(names, digest_size=4).hexdigest()


def content_moves(before, after, old_paths, new_paths, role):
    """Pair unique disappearing and appearing files, counting even partial extra copies."""
    def inventory(functions):
        by_path = defaultdict(list)
        counts, members = Counter(), defaultdict(list)
        for fn in functions:
            body = [(s.norm_tokens, s.token_count) for s in fn.stmts]
            digest = hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).digest()
            key = (fn.lang, fn.fn_id.removeprefix(fn.rel_path), digest, fn.body_tokens)
            by_path[fn.rel_path].append(key)
            members[fn.fn_id].append(key)
            counts[fn.lang, digest] += 1
        groups = defaultdict(list)
        for path, keys in by_path.items():
            groups[role(path), tuple(sorted(keys))].append(path)
        return groups, counts, members

    old, prior, original = inventory(before)
    new, current, proposed = inventory(after)
    moves = {}
    for signature, paths in old.items():
        destinations = new.get(signature, ())
        if len(paths) != 1 or len(destinations) != 1:
            continue
        src, dst = paths[0], destinations[0]
        if src in new_paths or dst in old_paths:
            continue
        if all(prior[lang, digest] == current[lang, digest] for lang, _, digest, _ in signature[1]):
            moves[src] = dst
    stable = {name for name, keys in original.items()
              if sorted(keys) == sorted(proposed.get(name, ()))
              and all(prior[lang, digest] == current[lang, digest] for lang, _, digest, _ in keys)}
    return moves, stable


def member_overlap(member_sets):
    """Return a predicate testing whether a key shares at least two members with any indexed set."""
    index: dict[str, list[int]] = defaultdict(list)
    for n, members in enumerate(member_sets):
        for member in members:
            index[member].append(n)
    return lambda key: max(Counter(n for member in key for n in index.get(member, ())).values(), default=0) >= 2


def clone_waiver_covers(symbol: str, family: CloneFamily) -> bool:
    """A wildcard, the family's ID or an unreconstructable symbol is treated as covering the family."""
    head = symbol.split(" (+", 1)[0]
    return symbol == "*" or head in (family.id, family_id(family.members)) or not re.fullmatch(r"cf-[0-9a-f]{8}", head)


def _uf_groups(n: int, edges: list[tuple[int, int]]) -> list[list[int]]:
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in edges:
        parent[find(a)] = find(b)
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        groups[find(i)].append(i)
    return list(groups.values())


def _best_chain(points: list[tuple[int, int, int]]) -> tuple[int, list[int]]:
    """Maximum-weight strictly increasing match, preferring the earliest tied point."""
    # A Fenwick tree stores prefix maxima over the second coordinate. Publish
    # each first-coordinate group only after all its queries have completed.
    ranks = {j: k for k, j in enumerate(sorted({p[1] for p in points}), 1)}
    tree = [(0, 0)] * (len(ranks) + 1)
    scores = []
    prev = []
    start = 0
    for u, (i, j, weight) in enumerate(points):
        if points[start][0] != i:
            for v in range(start, u):
                k = ranks[points[v][1]]
                while k < len(tree):
                    if scores[v] > tree[k]:
                        tree[k] = scores[v]
                    k += k & -k
            start = u
        best = (0, 0)
        k = ranks[j] - 1
        while k:
            if tree[k] > best:
                best = tree[k]
            k -= k & -k
        scores.append((best[0] + weight, -u))
        prev.append(-best[1] if best[0] else -1)
    return -max(scores)[1], prev


def _align_pair_all(
    sa: tuple[NormStmt, ...],
    sb: tuple[NormStmt, ...],
    *,
    min_run_stmts: int = 4,
    min_run_tokens: int = 80,
    min_density: float = 0.40,
) -> list[tuple[int, frozenset[int], frozenset[int]]]:
    """Iteratively extracts disjoint ordered matching statement runs clearing density & similarity floors."""
    pos_b: dict[bytes, list[int]] = defaultdict(list)
    for j, stmt in enumerate(sb):
        pos_b[stmt.key].append(j)

    used_a: set[int] = set()
    used_b: set[int] = set()
    extracted: list[tuple[int, frozenset[int], frozenset[int]]] = []

    while True:
        pts: list[tuple[int, int, int]] = []
        for i, stmt_a in enumerate(sa):
            if i in used_a or stmt_a.key not in pos_b:
                continue
            for j in pos_b[stmt_a.key]:
                if j in used_b:
                    continue
                pts.append((i, j, min(stmt_a.token_count, sb[j].token_count)))
                if len(pts) >= 250:
                    break
            if len(pts) >= 250:
                break
        if len(pts) < min_run_stmts:
            break

        end, prev = _best_chain(pts)
        chain: list[tuple[int, int, int]] = []
        while end != -1:
            chain.append(pts[end])
            end = prev[end]
        chain.reverse()

        runs: list[list[tuple[int, int, int]]] = []
        cur = [chain[0]]
        for pt in chain[1:]:
            if pt[0] - cur[-1][0] <= 4 and pt[1] - cur[-1][1] <= 4:
                cur.append(pt)
            else:
                runs.append(cur)
                cur = [pt]
        runs.append(cur)
        runs.sort(key=lambda r: sum(x[2] for x in r), reverse=True)

        found: tuple[int, frozenset[int], frozenset[int]] | None = None
        for run in runs:
            toks = sum(x[2] for x in run)
            span_a = sum(sa[i].token_count for i in range(run[0][0], run[-1][0] + 1))
            span_b = sum(sb[j].token_count for j in range(run[0][1], run[-1][1] + 1))
            span = max(span_a, span_b, 1)
            if len(run) < min_run_stmts or toks < min_run_tokens or (toks / span) < min_density:
                continue
            na = [tk for p in run for tk in sa[p[0]].norm_tokens]
            nb = [tk for p in run for tk in sb[p[1]].norm_tokens]
            matches = sum(x == y for x, y in zip(na, nb))
            if (2 * matches) / max(len(na) + len(nb), 1) >= 0.80:
                found = (toks, frozenset(p[0] for p in run), frozenset(p[1] for p in run))
                break
        if found is None:
            break
        extracted.append(found)
        used_a.update(found[1])
        used_b.update(found[2])

    return extracted


def detect_clones(
    functions: list[FuncInfo],
    *,
    detector: str = DETECTOR_VERSION,
    min_run_stmts: int = 4,
    min_run_tokens: int = 80,
    min_density: float = 0.40,
    min_family_tokens: int = 200,
) -> list[CloneFamily]:
    """Clusters functions sharing redundant normalized statements into deterministic clone families.

    Hashes full normalized function bodies into exact-duplicate buckets BEFORE near-clone seed
    filtering (`2 <= freq <= 16`) so 17+ identical copies collapse into one family.
    `detector` is the unit of the token numbers: `goodfence/1` weighs a Python statement by its AST events.
    """
    if detector == LEGACY_DETECTOR:
        functions = [
            replace(fn, stmts=tuple(replace(s, token_count=len(s.norm_tokens)) for s in fn.stmts))
            if fn.lang == "python" else fn
            for fn in functions
        ]
    exact_buckets: dict[tuple[str, tuple[NormStmt, ...]], list[int]] = defaultdict(list)
    for fi, fn in enumerate(functions):
        if len(fn.stmts) < min_run_stmts:
            continue
        body_toks = sum(s.token_count for s in fn.stmts)
        if body_toks < min_run_tokens:
            continue
        # Frozen statements include the key, weight and complete normalized
        # token sequence. Dict equality checks all of them even on hash ties.
        exact_buckets[fn.lang, fn.stmts].append(fi)

    accepted: list[tuple[int, int, int, frozenset[int], frozenset[int]]] = []
    exact_bucket_of: dict[int, int] = {}
    representatives: list[int] = []
    for bucket_id, members_idx in enumerate(exact_buckets.values()):
        representatives.append(members_idx[0])
        if len(members_idx) >= 2:
            full_set = frozenset(range(len(functions[members_idx[0]].stmts)))
            body_toks = sum(s.token_count for s in functions[members_idx[0]].stmts)
            for idx_pos, fi in enumerate(members_idx):
                exact_bucket_of[fi] = bucket_id
                if idx_pos > 0:
                    accepted.append((members_idx[idx_pos - 1], fi, body_toks, full_set, full_set))

    seen_exact = {fi for idxs in exact_buckets.values() for fi in idxs}
    for fi in range(len(functions)):
        if fi not in seen_exact:
            representatives.append(fi)
    representatives.sort()

    # Preserve the shared legacy cutoff. Build one seed index at a time, keyed by the original bytes.
    domains: dict[str, list[int]] = defaultdict(list)
    for fi in representatives:
        lang = functions[fi].lang
        domains[lang if lang in SHADER_LANGS else ""].append(fi)

    def seed_postings():
        for group in domains.values():
            freq = Counter(stmt.key for fi in group for stmt in functions[fi].stmts)
            postings: dict[bytes, Counter[int]] = defaultdict(Counter)
            for fi in group:
                for stmt in functions[fi].stmts:
                    if 2 <= freq[stmt.key] <= 16:
                        postings[stmt.key][fi] += 1
            yield from postings.values()

    hits: dict[tuple[int, int], int] = defaultdict(int)
    for by_fn_counts in seed_postings():
        fn_indices = sorted(by_fn_counts)
        for idx, fn_a in enumerate(fn_indices):
            for fn_b in fn_indices[idx + 1 :]:
                if functions[fn_a].lang != functions[fn_b].lang:
                    continue
                if fn_a in exact_bucket_of and exact_bucket_of.get(fn_a) == exact_bucket_of.get(fn_b):
                    continue
                hits[(fn_a, fn_b)] += min(by_fn_counts[fn_a], by_fn_counts[fn_b])

    for (fn_a, fn_b), count in hits.items():
        if count < 2:
            continue
        for toks, set_a, set_b in _align_pair_all(
            functions[fn_a].stmts,
            functions[fn_b].stmts,
            min_run_stmts=min_run_stmts,
            min_run_tokens=min_run_tokens,
            min_density=min_density,
        ):
            accepted.append((fn_a, fn_b, toks, set_a, set_b))

    by_fn: dict[int, list[tuple[int, int, frozenset[int], int]]] = defaultdict(list)
    for pi, (fn_a, fn_b, toks, set_a, set_b) in enumerate(accepted):
        by_fn[fn_a].append((pi, 0, set_a, toks))
        by_fn[fn_b].append((pi, 1, set_b, toks))

    pair_to_region: dict[tuple[int, int], int] = {}
    region_info: list[tuple[int, int]] = []
    for fi, items in by_fn.items():
        edges: list[tuple[int, int]] = []
        for u in range(len(items)):
            su = items[u][2]
            for v in range(u + 1, len(items)):
                sv = items[v][2]
                inter_len = len(su & sv)
                union_len = len(su | sv)
                if inter_len >= min_run_stmts and inter_len * 2 >= union_len:
                    edges.append((u, v))
        for grp in _uf_groups(len(items), edges):
            rid = len(region_info)
            region_info.append((fi, max(items[u][3] for u in grp)))
            for u in grp:
                pair_to_region[(items[u][0], items[u][1])] = rid

    comp_edges = [(pair_to_region[(pi, 0)], pair_to_region[(pi, 1)]) for pi in range(len(accepted))]
    tokens_by_members: dict[tuple[str, ...], int] = defaultdict(int)
    for comp in _uf_groups(len(region_info), comp_edges):
        weights = [region_info[r][1] for r in comp]
        members = tuple(sorted({functions[region_info[r][0]].fn_id for r in comp}))
        redundant = sum(weights) - max(weights)
        if redundant >= min_family_tokens and len(members) >= 2:
            tokens_by_members[members] += redundant

    where = {fn.fn_id: (fn.rel_path, fn.line) for fn in functions} if tokens_by_members else {}
    families: list[CloneFamily] = []
    for members, total_tok in tokens_by_members.items():
        families.append(CloneFamily(family_id(members), total_tok, members, where[members[0]]))
    families.sort(key=lambda f: (-f.tokens, f.id, f.members))
    return families


def _shares_two(a: tuple[str, ...] | list[str], b: tuple[str, ...] | list[str]) -> bool:
    return len(set(a) & set(b)) >= 2


def _variant_row_key(vr: dict[str, Any]) -> str:
    """Canonical sorted JSON over a whole variant row, retaining duplicates and extra fields."""
    return json.dumps(vr, sort_keys=True, separators=(",", ":"))


def _clone_members_anchor(members: Sequence[str]) -> str:
    """Stable SHA-256 anchor over a finding's own sorted member set so signed variants stay distinct."""
    return hashlib.sha256("\x00".join(sorted(members)).encode("utf-8", errors="surrogateescape")).hexdigest()


def _assign_head_to_rows(
    head_fams: list[CloneFamily], rows: list[CloneFamily]
) -> tuple[dict[str, list[CloneFamily]], list[CloneFamily]]:
    assigned: dict[str, list[CloneFamily]] = defaultdict(list)
    unmatched: list[CloneFamily] = []
    for hf in head_fams:
        hf_set = set(hf.members)
        cands = [br for br in rows if len(hf_set & set(br.members)) >= 2]
        if not cands:
            unmatched.append(hf)
            continue
        best_br = max(
            cands,
            key=lambda br: (
                1 if br.id == hf.id else 0,
                len(hf_set & set(br.members)) / max(len(hf_set | set(br.members)), 1),
                br.tokens,
                br.id,
            ),
        )
        assigned[best_br.id].append(hf)
    return assigned, unmatched


def evaluate_clones(
    head_fams: list[CloneFamily],
    head_bl: list[CloneFamily],
    head_variants: list[dict[str, Any]],
    *,
    base_bl: list[CloneFamily] | None = None,
    base_variants: list[dict[str, Any]] | None = None,
    enforce_variant_authority: bool = True,
) -> tuple[list[Finding], dict[str, list[CloneFamily]]]:
    """Evaluates clone families against baseline ceilings and protected signed variants."""
    findings: list[Finding] = []
    for group in (head_fams, head_bl, base_bl or []):
        if len({f.id for f in group}) != len(group):
            return [Finding("HARD FAIL", "goodfence-baseline-invalid", BASELINE_REL, 1, "clone_family",
                            "unique family IDs", "ambiguous family ID")], {}
    signed_vars: list[dict[str, Any]] = []

    base_signed_rows = [
        bvr for bvr in (base_variants or ()) if str(bvr.get("signed", "")).strip()
    ]
    base_signed_counts: Counter[str] = Counter(_variant_row_key(bvr) for bvr in base_signed_rows)

    def variant_failure(rule, expected, actual, detail):
        findings.append(Finding("HARD FAIL", rule, VARIANTS_REL, 1, vlabel, expected, actual, detail, anchor=vanchor))

    for idx, vr in enumerate(head_variants):
        vlabel = f"variant[{idx}] ({vr['members'][0].split('::')[-1]})"
        vanchor = _clone_members_anchor(vr["members"])
        if not str(vr.get("signed", "")).strip():
            variant_failure("goodfence-variant-stale", "owner signature", "unsigned",
                            "variant entry must be signed in protected target policy")
            continue
        row_key = _variant_row_key(vr)
        if enforce_variant_authority:
            if base_signed_counts[row_key] <= 0:
                variant_failure("goodfence-variant-unsigned-new", "matching signed variant in protected policy", "new, modified, or duplicated signed variant in diff",
                                "diff-added, modified, or duplicated signed [[variant]] is non-waivable")
                continue
            base_signed_counts[row_key] -= 1
        matched = [hf for hf in head_fams if _shares_two(hf.members, vr["members"])]
        if not matched:
            variant_failure("goodfence-variant-stale", "detected clone family", "0 matches",
                            "remove retired variant row")
            continue
        signed_vars.append(vr)
        base_caps = [
            int(bvr["tokens"])
            for bvr in base_signed_rows
            if _shares_two(bvr["members"], vr["members"])
        ]
        vr_cap = min([int(vr["tokens"]), *base_caps])
        total_matched = sum(hf.tokens for hf in matched)
        if total_matched > vr_cap:
            variant_failure("goodfence-clone-grown", f"<= {vr_cap}", str(total_matched),
                            "signed variant exceeded baseline token ceiling")

    signed_sets = [set(vr["members"]) for vr in signed_vars]
    non_var_head = [hf for hf in head_fams if not any(row.issuperset(hf.members) for row in signed_sets)]
    assigned_head, unmatched_head = _assign_head_to_rows(non_var_head, head_bl)
    assigned_base: dict[str, list[CloneFamily]] = {}
    unmatched_base: list[CloneFamily] = []
    if base_bl is not None:
        assigned_base, unmatched_base = _assign_head_to_rows(non_var_head, base_bl)

    seen_new: set[str] = set()
    for hf in unmatched_head + unmatched_base:
        if hf.id in seen_new:
            continue
        seen_new.add(hf.id)
        findings.append(
            Finding(
                "HARD FAIL",
                "goodfence-clone-new",
                *(hf.site or (BASELINE_REL, 1)),
                hf.id,
                "0",
                f"{hf.tokens} tokens ({len(hf.members)} fns)",
                "extract shared helper instead of duplicating logic",
                anchor=_clone_members_anchor(hf.members),
            )
        )

    grown_by_key: dict[tuple[str, ...], tuple[str, int, str, int, int, str]] = {}
    row_checks: list[tuple[list[CloneFamily], dict[str, list[CloneFamily]]]] = [(head_bl, assigned_head)]
    if base_bl is not None:
        row_checks.append((base_bl, assigned_base))
    for rows, amap in row_checks:
        for br in rows:
            if any(_shares_two(br.members, vr["members"]) for vr in signed_vars):
                continue
            hfs = amap.get(br.id, [])
            if not hfs:
                continue
            total_tok = sum(h.tokens for h in hfs)
            if total_tok > br.tokens:
                key = tuple(sorted(h.id for h in hfs))
                primary = max(hfs, key=lambda h: (h.tokens, h.id))
                rel_file, line = primary.site or (BASELINE_REL, 1)
                sym = primary.id if len(hfs) == 1 else f"{br.id} (+{len(hfs) - 1} disjoint)"
                g_anchor = _clone_members_anchor(sorted({m for h in hfs for m in h.members}))
                prev = grown_by_key.get(key)
                if prev is None or br.tokens < prev[3]:
                    grown_by_key[key] = (rel_file, line, sym, br.tokens, total_tok, g_anchor)
    for rel_file, line, sym, cap, total_tok, g_anchor in sorted(grown_by_key.values()):
        findings.append(
            Finding(
                "HARD FAIL",
                "goodfence-clone-grown",
                rel_file,
                line,
                sym,
                f"<= {cap}",
                str(total_tok),
                "clone family grew beyond baseline cap",
                anchor=g_anchor,
            )
        )

    shrinks: dict[str, list[CloneFamily]] = {}
    for br in head_bl:
        if any(_shares_two(br.members, vr["members"]) for vr in signed_vars):
            continue
        hfs = assigned_head.get(br.id, [])
        if sum(h.tokens for h in hfs) < br.tokens:
            shrinks[br.id] = hfs

    return findings, shrinks


def migration_rows(
    fams: list[CloneFamily], baseline: list[CloneFamily], variants: list[dict[str, Any]],
) -> tuple[list[CloneFamily], list[dict[str, Any]]]:
    """Re-measures a policy against `fams` (live families in the new unit): `(baseline rows, variant rows)`.

    A variant row keeps covering what it covered: its members grow to the closure under "shares two members
    with a live family" and its tokens become the sum of those families, so `evaluate_clones`' two predicates
    (`_shares_two` for the cap, subset for coverage) agree on it. A row whose members or tokens changed loses
    its signature; a row matching nothing is retired. A family gets a baseline row unless a variant row contains
    it, and a baseline row whose family is still live stays: a re-measure changes numbers, not which rows exist.
    """
    rows: dict[frozenset[str], dict[str, Any]] = {}
    for vr in variants:
        members, size = set(vr["members"]), 0
        while len(members) != size:
            size = len(members)
            hit = [f for f in fams if len(members.intersection(f.members)) >= 2]
            members.update(*(f.members for f in hit))
        if hit:
            row = {**vr, "tokens": sum(f.tokens for f in hit)}
            if members != set(vr["members"]):
                row["members"] = sorted(members)
            if (row["tokens"], row["members"]) != (vr["tokens"], vr["members"]):
                row["signed"] = ""
            rows.setdefault(frozenset(members), row)
    had = {frozenset(f.members) for f in baseline}
    kept = [f for f in fams if frozenset(f.members) in had or not any(set(f.members) <= key for key in rows)]
    return kept, list(rows.values())


def evaluate_detector_migration(
    old_fams: list[CloneFamily],
    new_fams: list[CloneFamily],
    old_bl: list[CloneFamily],
    old_variants: list[dict[str, Any]],
    new_bl: list[CloneFamily],
    new_variants: list[dict[str, Any]],
    *,
    old_tag: str,
    new_tag: str,
) -> list[Finding]:
    """A detector tag change is an exact re-measure of unchanged code, or it fails (`goodfence-detector-migration`).

    Numbers in different units are never compared. Instead: the tag only moves forward, the code is clean
    under the old policy in the old unit, and the new policy is exactly `migration_rows` of the new unit.
    """
    def fail(rel: str, symbol: str, expected: str, actual: str, detail: str) -> Finding:
        return Finding("HARD FAIL", "goodfence-detector-migration", rel, 1, symbol, expected, actual, detail,
                       anchor=f"migration\x00{rel}\x00{symbol}")

    redo = f"re-run `goodfence migrate --detector {DETECTOR_VERSION}` and change nothing else in the same PR"
    if new_tag != DETECTOR_VERSION:
        return [fail(BASELINE_REL, "detector", DETECTOR_VERSION, f"{old_tag} -> {new_tag}",
                     "the detector tag only moves forward")]
    out = [
        fail(f.file, f.symbol, f"{f.expected} ({old_tag})", f.actual,
             f"not clean under {old_tag}: fix or accept it in a {old_tag} PR before migrating")
        for f in evaluate_clones(old_fams, old_bl, old_variants, enforce_variant_authority=False)[0]
        if f.rule in ("goodfence-clone-new", "goodfence-clone-grown")
    ]
    want_bl, want_var = migration_rows(new_fams, old_bl, old_variants)
    want, have = {f.members: f for f in want_bl}, {f.members: f for f in new_bl}
    for members in sorted(want.keys() | have.keys()):
        w, h = want.get(members), have.get(members)
        if w is None or h is None or (w.id, w.tokens) != (h.id, h.tokens):
            expected = f"{w.tokens} {new_tag} tokens" if w else "no row"
            actual = f"{h.tokens} tokens" if h else "no row"
            out.append(fail(BASELINE_REL, next(f.id for f in (w, h) if f), expected, actual, redo))
    if len(have) != len(new_bl):
        out.append(fail(BASELINE_REL, "clone_family", f"{len(want)} rows",
                        f"{len(new_bl)} rows (duplicate members)", redo))

    def key(vr: dict[str, Any]) -> tuple[tuple[str, ...], int]:
        return tuple(sorted(vr["members"])), int(vr["tokens"])

    want_rows, have_rows = Counter(map(key, want_var)), Counter(map(key, new_variants))
    for (members, tokens), _ in sorted(((want_rows - have_rows) + (have_rows - want_rows)).items()):
        missing = want_rows[(members, tokens)] > have_rows[(members, tokens)]
        out.append(fail(
            VARIANTS_REL, f"variant ({members[0].split('::')[-1]}, {len(members)} members, {tokens} tokens)",
            "this exact re-measured row" if missing else "no such row",
            "missing" if missing else "not a re-measure of a target variant", redo,
        ))
    return out
