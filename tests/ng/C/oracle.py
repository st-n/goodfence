"""Rebuild deterministic CPython 3.14.4 vectors. Run with python3 -I -S -B."""
from datetime import date
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'src'))
from goodfence.baseline import format_baseline_toml
from goodfence.clones import detect_clones
from goodfence.config import parse_config
from goodfence.cycles import compute_all_cycles
from goodfence.facts import dump_facts_jsonl, _body_digest
from goodfence.langs.registry import scan_files
from goodfence.model import DETECTOR_VERSION, LayerKey
from goodfence.policy_diff import POLICY_FILES, _build_policy_bundle, diff_policies, canonical_rekey
from goodfence.policy_eval import _self_check, evaluate_snapshot_against_policy
from goodfence.policy_rename import remap_policy_for_renames

assert sys.version_info[:3] == (3, 14, 4)
SEED = 20261214
OLD = "tools/voxel-sense/sense/motion.py"
NEW = OLD.replace("/sense/", "/clu_sense/")
CONFIG = '''[[layers.forbid]]
id="demo"
langs=["python","jsts"]
from=["**"]
to=["**"]
reason="forbidden"
'''


def historical(rev, path):
    return subprocess.check_output(["git", "-C", str(HERE.parents[3] / "voxel-engine"),
                                    "show", rev + ":" + path]).decode()


def policy(bl, variant="", waiver="", config=""):
    bundle = _build_policy_bundle(dict(zip(POLICY_FILES, [config, bl, variant or None, waiver or None])))
    assert not bundle.errors, bundle.errors
    return bundle


def motion(files):
    snap = scan_files(files)
    fam, = detect_clones(snap.functions)
    assert fam.tokens == 201
    paths = list(files)
    rows = json.loads(dump_facts_jsonl(files=files).splitlines()[1])
    functions = []
    # Preserve equality of normalized tokens without embedding source identifiers.
    intern = {}
    for fn in snap.functions:
        weight, digest = _body_digest(fn, DETECTOR_VERSION)
        functions.append(dict(member=fn.fn_id, language=fn.lang, digest=digest, weight=weight,
            statements=[dict(key=int.from_bytes(s.key, "big"), weight=s.token_count,
                             tokens=[str(intern.setdefault(t, len(intern))) for t in s.norm_tokens])
                        for s in fn.stmts]))
    assert rows["path"] == paths[0]
    return dict(functions=functions, record=rows)


def transitions(snapshot, family):
    """Fuzz the four authoritative TOMLs and date without writing a policy file."""
    from dataclasses import replace
    rng = random.Random(SEED)
    configs = ["", "[size]\nwarn_lines=800\nfail_lines=900\n",
               "[cycles]\ngate=['python']\n", 'protected_globs=["Admin/**"]\n']
    baselines = [format_baseline_toml(rows, {}, {}) for rows in
                 [[], [family], [replace(family, tokens=200)], [replace(family, tokens=230)]]]
    signed = ('schema=1\ndetector="goodfence/2"\n[[variant]]\ntokens=201\n'
              f'members={json.dumps(family.members)}\nreason="platform"\nparity="t.py"\nsigned="owner"\n')
    variants = ["", signed, signed.replace("owner", "changed")]
    waivers = [""] + ['[[waiver]]\nid="transition"\nrule="goodfence-clone-new"\n'
                      f'reason="fixture"\nexpires="2026-12-{day}"\n' for day in [13, 14, 15]]
    tables = [configs, baselines, variants, waivers]
    policies = {}
    cases = []

    def bundle(state):
        if state not in policies:
            cfg, bl, var, wav = [table[n] for table, n in zip(tables, state)]
            policies[state] = policy(bl, var, wav, cfg)
        return policies[state]

    for i in range(200):
        a = tuple(rng.randrange(len(t)) for t in tables)
        b = list(a)
        if i % 2:
            j = rng.randrange(4)
            b[j] = (a[j] + rng.randrange(1, len(tables[j]))) % len(tables[j])
        t, p = bundle(a), bundle(tuple(b))
        when = date(2026, 12, rng.choice([13, 14, 15, 16]))
        cycles = compute_all_cycles(snapshot.graphs)
        diff = diff_policies(t, p)
        hits = _self_check(snapshot, [family], cycles, p, when)
        if not diff.loosened:
            for authority in (p, t):
                fs, _, _ = evaluate_snapshot_against_policy(snapshot, [family], cycles, {},
                    authority, as_of=when, base_policy=t, head_sources={}, include_policy_state_findings=authority is p)
                hits.extend(fs)
        rules = sorted({f.rule for f in hits if f.severity == "HARD FAIL"})
        cases.append([a, b, when.isoformat(), bool(diff.loosened), rules, p.digest])
    return dict(tables=tables, cases=cases)


def package(name):
    pkg = "python:" + name
    files = {name + "/__init__.py": "", name + "/mod.py": "from . import *\n# noqa\n"}
    summary = compute_all_cycles(scan_files(files).graphs)[pkg]
    cycle = {k: getattr(summary, k) for k in ("modules", "in_cycle", "acyclic", "cyclic")}
    edge = LayerKey("demo", "python", name + "/mod.py", "path", name + "/__init__.py")
    return format_baseline_toml([], {pkg: cycle}, {pkg: 1}, layer_edges=[edge])


def build():
    orig = {OLD: historical("7eefc560^", OLD)}
    moved = {NEW: historical("7eefc560", NEW)}
    stale = {NEW: historical("68c03f33", NEW)}
    assert stale == moved
    assert "cf-9941c386" in historical("68c03f33", POLICY_FILES[1])
    old, new = motion(orig), motion(stale)
    snap = scan_files(stale)
    family, = detect_clones(snap.functions)
    prior = scan_files(orig)
    initial = format_baseline_toml(detect_clones(prior.functions), {}, {})
    target = policy(initial)
    pure = {NEW: orig[OLD]}
    mapped = remap_policy_for_renames(target, {}, orig, pure)
    preview = canonical_rekey(target, mapped, [family]).decode()
    assert preview == format_baseline_toml([family], {}, {})
    cases = {}
    cfg, error = parse_config(CONFIG)
    assert not error
    for eol, name in [("\r\n", "crlf"), ("\n", "lf")]:
        files = {"x/__init__.py": "from . import mod" + eol,
                 "x/mod.py": "import x" + eol + "# noqa" + eol,
                 "a.ts": '<T>require("./dep")', "dep.ts": "", "a.tsx": '<T>require("./dep")',
                 "café😀.py": ""}
        cases[name] = dict(files=files, stream=dump_facts_jsonl(files=files, config=cfg))
    return dict(seed=SEED, initial=initial, preview=preview, old=old, new=new, cfg=CONFIG,
                packages=[package("x"),package("y")], streams=cases, transitions=transitions(snap, family))


if __name__ == "__main__":
    payload = json.dumps(build(), ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    file = HERE / "oracle.json"
    if "--write" in sys.argv:
        file.write_bytes(payload.encode())
    assert payload.encode() == file.read_bytes()
    print("CPython vectors", hashlib.sha256(payload.encode()).hexdigest())
