"""Regenerate offline Cargo fixtures, check metadata parity and time the live corpus.

Run with Python 3.11+ and rustup's pinned toolchain. Only --record updates
reviewable inputs (lockfiles and metadata-derived expectations). No network
is needed even for the local file:// Git cache preparation.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from goodfence.lockfile_cargo import CargoInputError, compare_cargo_locks, key_order, parse_cargo_lock
from goodfence.lockfile_config import CargoLockPolicy

FIXTURES = Path(__file__).with_name("fixtures") / "cargo_lock"
REFERENCE = ROOT.parent / "voxel-engine/Cargo.lock"  # a clone beside this one
CARGO = ["cargo", "+1.99.1"]
METADATA = ["metadata", "--format-version", "1", "--locked", "--offline"]
GIT_URL = "file:///goodfence-cargo-oracle/shared"
RUFF = (
    "b87515ceb3170d342ef0f9fbce0bddf0f2f4508e",
    "8f96dbe35b965b06ff9096ab74c8f538674e4f32",
    "16af12ec60945f343ec69a6f68bcbfad5224e698",
)
CONFIG = """
[registries.alternate]
index = "https://alternate.invalid/index"
[registries.sparse-test]
index = "sparse+https://sparse.invalid/index/"

[source.alternate]
registry = "https://alternate.invalid/index"
replace-with = "vendor"
[source.sparse-test]
registry = "sparse+https://sparse.invalid/index/"
replace-with = "vendor"
[source.crates-io]
replace-with = "vendor"
[source.vendor]
directory = "vendor"
"""


def run(root, env, *args):
    result = subprocess.run(args, cwd=root, env=env, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


def digest(data):
    return sha256(data).hexdigest()


def crate(root, name, version="1.0.0", extra=""):
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src/lib.rs").write_text("// oracle\n")
    manifest = f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n'
    (root / "Cargo.toml").write_text(manifest + extra)


def inputs(folder):
    return {
        str(path.relative_to(folder)): digest(path.read_bytes())
        for path in sorted(folder.rglob("*"))
        if path.is_file() and ".git" not in path.parts and path.name != "Cargo.lock"
    }


def provision(root):
    git = root / "source"
    home = root / "cargo-home"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(root),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
        "CARGO_HOME": str(home),
        "CARGO_NET_GIT_FETCH_WITH_CLI": "true",
        "GIT_ALLOW_PROTOCOL": "file",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"url.{git.as_uri()}.insteadOf",
        "GIT_CONFIG_VALUE_0": GIT_URL,
    }
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Cargo Oracle"
        env[f"GIT_{role}_EMAIL"] = "fixture@example.invalid"
        env[f"GIT_{role}_DATE"] = "2026-01-01T00:00:00Z"
    crate(git, "shared")
    run(git, env, "git", "init", "-b", "main", "--object-format=sha1")
    revisions = []
    for i in range(2):
        (git / "src/lib.rs").write_text(f"pub const REV: usize = {i};\n")
        run(git, env, "git", "add", ".")
        run(git, env, "git", "commit", "-m", f"revision {i}")
        revisions.append(run(git, env, "git", "rev-parse", "HEAD"))
    # Prepopulate a private Cargo home from this local repository. A stable
    # file URL makes the exact lockfile bytes independent of the temp path.
    seed = root / "seed"
    crate(seed, "seed", extra=f'[dependencies]\nshared = {{git = "{GIT_URL}"}}\n')
    run(seed, env, *CARGO, "fetch")
    env["CARGO_NET_OFFLINE"] = "true"
    return env, revisions


def workspace(root, revision, projected):
    for name, version in (
        ("shared", "1.0.0"), ("multi", "1.0.0"), ("multi", "2.0.0"),
        ("alternate", "1.0.0"), ("sparse_dep", "1.0.0"), ("optional_dep", "1.0.0"),
        ("target_dep", "1.0.0"), ("dev_dep", "1.0.0"), ("build_dep", "1.0.0"),
    ):
        directory = root / "vendor" / f"{name}-{version}"
        crate(directory, name, version)
        files = inputs(directory)
        checksum = digest(json.dumps(files, sort_keys=True).encode())
        data = {"files": files, "package": checksum}
        (directory / ".cargo-checksum.json").write_text(json.dumps(data))
    (root / ".cargo").mkdir()
    (root / ".cargo/config.toml").write_text(CONFIG)
    crate(root / "local", "shared")
    crate(root / "unused", "unused_patch")
    crate(root / "parent", "parent", extra='[dependencies]\nmulti = "1"\n')
    extra = f"""
[workspace]
members = ["local", "parent"]
exclude = ["unused"]

[patch.crates-io]
unused_patch = {{path = "unused"}}

[dependencies]
child = {{package = "shared", path = "local"}}
registry_child = {{package = "shared", version = "1"}}
git_child = {{package = "shared", git = "{GIT_URL}", rev = "{revision}"}}
multi = "1"
second = {{package = "multi", version = "2"}}
alternate = {{registry = "alternate", version = "1"}}
sparse_dep = {{registry = "sparse-test", version = "1"}}
parent = {{path = "parent"}}
"""
    if projected:
        crate(root / "another", "another", extra='[dependencies]\nmulti = "1"\n')
        extra += """
another = {path = "another"}
optional_dep = {version = "1", optional = true}
[target.'cfg(windows)'.dependencies]
target_dep = "1"
[dev-dependencies]
dev_dep = "1"
[build-dependencies]
build_dep = "1"
"""
    crate(root, "app", "1.2.3-beta.1+test.03", extra)


def projection(data):
    keys = {p["id"]: (p["name"], p["version"], p["source"]) for p in data["packages"]}
    edges = {
        (keys[node["id"]], keys[dep["pkg"]])
        for node in data["resolve"]["nodes"] for dep in node["deps"]
    }
    return set(keys.values()), edges


def fixture(root, env, label, revision, record):
    projected = label == "features"
    folder = root / label
    workspace(folder, revision, projected)
    manifest = inputs(folder)
    run(folder, env, *CARGO, "generate-lockfile", "--offline")
    raw = (folder / "Cargo.lock").read_bytes()
    graph = parse_cargo_lock(raw)
    default = json.loads(run(folder, env, *CARGO, *METADATA))
    packages, edges = projection(default)
    difference = "Default features, all targets. Exact active graph parity."
    if projected:
        all_features = json.loads(run(folder, env, *CARGO, *METADATA, "--all-features"))
        complete, recorded = projection(all_features)
        assert [k[0] for k in complete - packages] == ["optional_dep"]
        assert [e[1][0] for e in recorded - edges] == ["optional_dep"]
        assert packages <= complete and edges <= recorded
        packages, edges = complete, recorded
        difference = (
            "Default metadata excludes optional_dep and its edge. Unfiltered metadata includes "
            "the Windows target, development and build edges. All features matches the lockfile."
        )
    assert set(graph.packages) == packages
    assert graph.edges == edges
    unused = [("unused_patch", "1.0.0", None)]
    assert list(graph.unused) == unused
    provenance = {
        "cargo": run(folder, env, *CARGO, "--version"),
        "git_revision": revision,
        "inputs_sha256": manifest,
        "lock_sha256": digest(raw),
        "metadata": [METADATA, METADATA + ["--all-features"]] if projected else [METADATA],
        "review": difference,
        "packages": sorted(packages, key=key_order),
        "edges": sorted(edges, key=lambda e: (key_order(e[0]), key_order(e[1]))),
        "unused": unused,
    }
    for name, data in (
        ("Cargo.lock", raw),
        ("provenance.json", (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode()),
    ):
        dest = FIXTURES / label / name
        if record:
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(data)
        assert dest.read_bytes() == data, dest
    print(f"{label} matched {len(packages)} packages, {len(edges)} edges, {len(unused)} unused")
    return graph


def fixtures(record):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        env, revisions = provision(root)
        old = fixture(root, env, "closed", revisions[0], record)
        new = fixture(root, env, "revision", revisions[1], record)
        features = fixture(root, env, "features", revisions[1], record)
        change, = compare_cargo_locks("Cargo.lock", old, new, CargoLockPolicy(enabled=True))
        assert change.rule == "goodfence-lockfile-source-changed"
        added = compare_cargo_locks("Cargo.lock", new, features, CargoLockPolicy(enabled=True))
        assert Counter(f.rule for f in added) == {
            "goodfence-lockfile-package-added": 5,
            "goodfence-lockfile-dep-added": 6,
        }


def ruff(repo, refs):
    revisions = refs or RUFF
    graphs = []
    for rev in revisions:
        command = ["git", "--no-lazy-fetch", "--no-optional-locks", "-C", str(repo)]
        oid = subprocess.check_output([*command, "rev-parse", "--verify", rev + "^{commit}"]).decode().strip()
        raw = subprocess.check_output([*command, "show", oid + ":Cargo.lock"])
        graphs.append(parse_cargo_lock(raw))
        print(f"Ruff {oid} lock SHA-256 {digest(raw)}")
    base = graphs[0]
    for candidate, target in zip(graphs[1:], [("memchr", "2.8.3"), ("ruff_python_stdlib", "0.0.24")]):
        assert base.packages.keys() == candidate.packages.keys()
        assert base.edges < candidate.edges
        (parent, child), = candidate.edges - base.edges
        assert parent[:2] == ("ruff_text_size", "0.0.24") and child[:2] == target
        finding, = compare_cargo_locks("Cargo.lock", base, candidate, CargoLockPolicy(enabled=True))
        assert finding.rule == "goodfence-lockfile-dep-added"
        granted = CargoLockPolicy(enabled=True, allow_dep_edge_add=True)
        assert not compare_cargo_locks("Cargo.lock", base, candidate, granted)
        print(f"Ruff verified {parent[:2]} -> {target}")


def reference(path, samples):
    raw = path.read_bytes()
    assert digest(raw) == "9e5dfeb8cad108b33fabfb3e0bb354132cbcd14e76afb7632c0620b9500387af"
    graph = parse_cargo_lock(raw)
    counts = Counter(key[0] for key in graph.packages)
    assert len(raw) == 117762 and len(counts) == 437 and sum(n > 1 for n in counts.values()) == 32
    assert sum("+" in k[1] for k in graph.packages) == 8
    assert sum(k[2] is None for k in graph.packages) == 16
    assert sum(" " not in dep for r in graph.packages.values() for dep in r.dependencies) == 1026
    assert len(graph.packages) == 473 and len(graph.edges) == 1325 and not graph.unused
    changed = raw.replace(b'dependencies = [\n', b'dependencies = [\n "accesskit",\n', 1)
    policy = CargoLockPolicy(enabled=True)
    times = []
    for _ in range(samples + 5):
        start = perf_counter_ns()
        before = parse_cargo_lock(raw)
        parsed = perf_counter_ns()
        after = parse_cargo_lock(changed)
        ready = perf_counter_ns()
        finding, = compare_cargo_locks("Cargo.lock", before, after, policy)
        end = perf_counter_ns()
        assert finding.rule == "goodfence-lockfile-dep-added"
        times.append((parsed - start, end - ready, end - start))
    single, comparison, pair = (median(t) / 1e6 for t in zip(*times[5:]))
    print(f"{path} verified 473 packages, 1325 edges, 32 multiversion names, 8 build versions, 0 errors")
    print(f"Python {sys.version.split()[0]}, {samples} samples, median parse {single:.3f} ms, "
          f"comparison {comparison:.3f} ms, changed pair {pair:.3f} ms")
    print(f"Process peak RSS {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss} (KiB on Linux)")
    if single >= 15 or comparison >= 2 or pair >= 30:
        raise SystemExit("Reference timing target missed")


def limits():
    """Measure a single live graph at all three physical input ceilings."""
    records = bytearray(b"version = 4\n")
    for i in range(16384):
        deps = ", ".join(f'"c{(i+j+1)%16384}"' for j in range(8))
        row = f'[[package]]\nname = "c{i}"\nversion = "1.0.0"\ndependencies = [{deps}]\n'
        records.extend(row.encode())
    raw = (bytes(records) + b"#").ljust(4 * 1024**2, b"x")
    del records
    assert len(raw) == 4 * 1024**2
    start = perf_counter_ns()
    graph = parse_cargo_lock(raw)
    elapsed = (perf_counter_ns() - start) / 1e6
    assert len(graph.packages) == 16384 and len(graph.edges) == 131072
    try:
        parse_cargo_lock(raw + b"x")
    except CargoInputError as exc:
        assert exc.rule == "goodfence-lockfile-limit" and exc.reason == "bytes"
    else:
        raise AssertionError("oversized lockfile accepted")
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(f"Python {sys.version.split()[0]}, 4 MiB, 16384 packages, 131072 edges, "
          f"{elapsed:.1f} ms, peak RSS {peak} (KiB on Linux)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--reference", type=Path, default=REFERENCE)
    parser.add_argument("--samples", type=int, default=51)
    parser.add_argument("--limits-only", action="store_true")
    parser.add_argument("--ruff", type=Path, help="check the Ruff benchmark repository")
    parser.add_argument("--ruff-refs", nargs=3, metavar=("BASE", "CLEAN", "CAND"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("verification requires assertions")
    if args.limits_only:
        return limits()
    fixtures(args.record)
    if args.ruff:
        ruff(args.ruff, args.ruff_refs)
    reference(args.reference, args.samples)


if __name__ == "__main__":
    main()
