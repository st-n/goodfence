"""Development-only Clang differential. Run with PYTHONPATH=src and a scratch --output."""
from __future__ import annotations

import argparse
import gzip
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from fnmatch import fnmatchcase
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import subprocess
import tempfile
import time

if __package__:
    from . import provenance
    from .trace import ABSENT, RecordingSink, full_check, make_paths, parse_trace, policy
else:
    import provenance
    from trace import ABSENT, RecordingSink, full_check, make_paths, parse_trace, policy

MANIFEST = Path(__file__).with_name("fixtures.json")
MAX_OUTPUT = 64 << 20
TIMEOUT = 20
SPACE = 15 << 30


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, timeout=180, text=True).strip()


def checkout(work, name, cfg):
    root = work / name
    if not root.exists():
        root.mkdir(parents=True)
        git(root, "init", "-q")
        git(root, "fetch", "-q", "--depth=1", f"https://github.com/{name}.git", cfg["commit"])
        git(root, "checkout", "-q", "--detach", "FETCH_HEAD")
    if git(root, "rev-parse", "HEAD") != cfg["commit"] or git(root, "status", "--porcelain"):
        raise ValueError(f"expected clean pinned checkout at {root}")
    tracked = frozenset(p for p in git(root, "ls-files", "-z").split("\0") if p and
                        not (root / p).is_symlink() and (root / p).is_file())
    return root, tracked


def choose(root, tracked, cfg, count):
    """Round-robin strata, breaking ties by stable path digest."""
    names = Counter(Path(p).name for p in tracked)
    strata = defaultdict(list)
    for file in sorted({p for pattern in cfg["units"] for p in root.glob(pattern)}):
        path = file.relative_to(root).as_posix()
        if path not in tracked or re.search(r"_(?:test|benchmark)\.", path):
            continue
        if any(fnmatchcase(path, pattern) for pattern in cfg.get("exclude_units", ())):
            continue
        text = file.read_bytes()
        loads = re.findall(rb"(?m)^\s*#\s*(?:include|import)\s+([^\n]+)", text)
        computed = any(not name.startswith((b"<", b'"')) for name in loads)
        collision = any(names[os.path.basename(name[1:-1].decode(errors="replace"))] > 1 for name in loads)
        branches = bool(re.search(rb"(?m)^\s*#\s*if", text))
        key = (file.suffix == ".c", branches, computed, collision, min(len(loads) // 4, 3))
        strata[key].append((sha256(path.encode()).hexdigest(), path))
    queues = deque(deque(sorted(rows)) for _, rows in sorted(strata.items(), reverse=True))
    while queues and count:
        queue = queues.popleft()
        yield queue.popleft()[1]
        if queue:
            queues.append(queue)
        count -= 1


def primary_units(root, tracked, cfg, smoke):
    """Keep independent samples and add bounded, same-language unity translation units."""
    size = cfg.get("unity_size", 1)
    if type(size) is not int or not 1 <= size <= 24:
        raise ValueError("unity_size must be an integer from 1 to 24")
    if smoke:
        if unit := cfg.get("smoke_unit"):
            if unit not in choose(root, tracked, cfg, len(tracked)):
                raise ValueError(f"invalid smoke unit {unit}")
            yield unit
        else:
            yield from choose(root, tracked, cfg, 1)
        return
    standalone = 4
    paths = choose(root, tracked, cfg, standalone + (24 - standalone) * size)
    batches = {}
    count = 0
    for path in paths:
        if count < standalone or size == 1:
            yield path
        else:
            group = batches.setdefault(path.endswith(".c"), [])
            group.append(path)
            if len(group) < size:
                continue
            yield tuple(group)
            group.clear()
        count += 1
        if count == 24:
            return
    for group in batches.values():
        if group and count < 24:
            yield tuple(group)
            count += 1


def invoke(argv, root, scratch, receipt, *, binary=False):
    """Drain both pipes under one byte limit and a monotonic deadline."""
    log = dict(argv=argv, cwd=str(root))
    receipt["commands"].append(log)
    deadline = time.monotonic() + TIMEOUT
    out, err = bytearray(), bytearray()
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(scratch), "HOME": str(scratch)}
    with subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, env=env) as proc, selectors.DefaultSelector() as poll:
        poll.register(proc.stdout, selectors.EVENT_READ, out)
        poll.register(proc.stderr, selectors.EVENT_READ, err)
        try:
            while poll.get_map():
                ready = poll.select(max(0, deadline - time.monotonic()))
                if not ready or time.monotonic() >= deadline:
                    raise TimeoutError("compiler timeout")
                for key, _ in ready:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        poll.unregister(key.fd)
                    elif len(out) + len(err) + len(chunk) > MAX_OUTPUT:
                        raise ValueError("compiler output cap")
                    else:
                        key.data.extend(chunk)
            log["exit"] = proc.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            log["exit"] = proc.wait()
            log["environment"] = env
            for key, data in (("stdout", out), ("stderr", err)):
                digest = sha256(data).hexdigest()
                log[key + "_sha256"] = digest
                if folder := receipt.get("raw_dir"):
                    path = Path(folder) / (digest + ".gz")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
                        tmp.write(gzip.compress(data, compresslevel=1, mtime=0))
                    try:
                        os.link(tmp.name, path)
                    except FileExistsError:
                        if gzip.decompress(path.read_bytes()) != data:
                            raise ValueError("changed raw stream")
                    finally:
                        os.unlink(tmp.name)
                else:
                    log[key] = data.decode(errors="surrogateescape")
    if binary:
        return log["exit"], bytes(out), bytes(err)
    return log["exit"], out.decode(errors="surrogateescape")


def generate(scratch, filename, contents, result):
    """Write only beneath this job's new private scratch directory."""
    if not filename or Path(filename).is_absolute() or ".." in Path(filename).parts:
        raise ValueError(f"invalid scratch path {filename!r}")
    path = scratch / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    data = contents.encode()
    with path.open("xb") as stream:
        stream.write(data)
    result["generated"][str(path)] = dict(contents=contents, sha256=sha256(data).hexdigest())
    return str(path)


def compile_flags(clang, lang, cfg, defines, scratch, result):
    standard = cfg.get("std") or cfg["standards"][lang]
    flags = [clang, "-x", lang, "-std=" + standard]
    flags.extend("-iquote" + path for path in cfg.get("quote_roots", ()))
    flags.extend("-I" + path for path in cfg["roots"])
    if stubs := cfg.get("stubs"):
        folder = scratch / "stubs"
        for filename, contents in sorted(stubs.items()):
            generate(folder, filename, contents, result)
        flags.append("-I" + str(folder))
    flags.extend("-isystem" + path for path in cfg["sdk"])
    flags.extend("-D" + d for d in cfg.get("defines", []) + defines)
    extra = cfg.get("extra_flags", [])
    if not isinstance(extra, list) or not all(isinstance(arg, str) for arg in extra):
        raise ValueError("extra_flags must be an array of arguments")
    return flags + extra


def probe_controls(root, tracked, result, argv, source, scratch, lanes):
    """Annotate, never subtract, a dependency-only libstdc++ backend test."""
    extras = result["closure_extra"]
    result["extra_evidence"] = {p: dict(probe_only_extra=False) for p in extras}
    if result["repository"].split("/")[-1].lower() != "onetbb" or "include/tbb/tbb.h" not in extras:
        return
    path = "include/tbb/tbb.h"
    evidence = result["extra_evidence"][path]
    for event in result["events"]:
        if event["event"] != "enter" or not event["system"] or not event["path"].endswith("bits/c++config.h"):
            continue
        file = root / event["path"]
        for n, line in enumerate(file.read_text().splitlines(), 1):
            if "_GLIBCXX_USE_TBB_PAR_BACKEND" in line and "__has_include(<tbb/tbb.h>)" in line:
                evidence.update(file=str(file), line=n, probe=line, sha256=sha256(file.read_bytes()).hexdigest())
                break
    if not evidence.get("probe"):
        return
    try:
        direct, off = lanes([*argv, "-D_GLIBCXX_USE_TBB_PAR_BACKEND=0"], source)
        probe = generate(scratch, "real-control", "#include <tbb/tbb.h>\n", result)
        direct, real = lanes(argv, probe)
        _, _, entered = parse_trace(direct, root, tracked, result["forced"])
        evidence.update(disabled=sorted(off & tracked), real=sorted(real & tracked), entered=sorted(entered),
                        probe_only_extra=path not in off and path in entered and path in real)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        evidence["control_error"] = repr(exc)


def profile_chain(cfg, profile):
    if not cfg.get("search"):
        return "FLAT", (), None
    key = cfg.get("profile_map", {}).get(profile, profile)
    row, = [row for row in cfg["search"] if row["id"] == key]
    chain = [p for k in ("quote_roots", "include_roots", "system_roots") for p in row.get(k, ())]
    return key, chain, row


def measure(job):
    root, tracked, cfg, name, profile, defines, tu, wrapper, work, clang = job
    result = dict(repository=name, commit=cfg["commit"], profile=profile, translation_unit=tu,
                  wrapper=wrapper, stubbed=bool(cfg.get("stubs")), commands=[], generated={}, success=False)
    result.update(stage="setup", status="harness_error", raw_dir=cfg.get("raw_dir"),
                  policy_provenance=cfg.get("policy_provenance", "historical flat"),
                  dialect_limitation="physical .c only, headers and .C use C++ regardless of caller")
    try:
        key, chain, search = profile_chain(cfg, profile)
        with tempfile.TemporaryDirectory(dir=work) as temp:
            scratch = Path(temp)
            unity = isinstance(tu, tuple)
            first = tu[0] if unity else tu
            lang = cfg["language"] if wrapper else ("c" if first.endswith(".c") else "c++")
            compiler = cfg if search is None else dict(cfg, roots=search["include_roots"],
                quote_roots=search.get("quote_roots", ()), sdk=[*search.get("system_roots", ()), *cfg["sdk"]])
            flags = compile_flags(clang, lang, compiler, defines, scratch, result)
            result["stub_manifest"] = {k: v["sha256"] for k, v in result["generated"].items()}
            forced = cfg.get("force_alternate", []) if profile == "alternate" else []

            result["forced"] = forced
            def lanes(options, source):
                result["stage"] = "compiler"
                rc, raw, skips = invoke([*options, "-E", "-dI", "-H", "-fshow-skipped-includes", source],
                                         root, scratch, result, binary=True)
                direct = raw.decode(errors="surrogateescape")
                result["_skipped"] = skips.decode(errors="surrogateescape")
                status, make = invoke([*options, "-M", "-MG", "-MT", "goodfence_oracle", source],
                                      root, scratch, result)
                if rc or status:
                    raise ValueError(f"compiler failed E={rc}, M={status}")
                result["stage"] = "parse"
                deps = make_paths(make)
                result.setdefault("missing_generated", []).extend(sorted(
                    d for d in deps if not (root / d).exists()))
                return direct, {os.path.relpath(root / d, root) for d in deps}

            result["probes"] = []
            for i, header in enumerate(forced):
                probe = generate(scratch, f"forced-{i}", f'#include "{header}"\n', result)
                direct, probe_deps = lanes(flags, probe)
                events = []
                sites, _, visited = parse_trace(direct, root, tracked, events=events, skipped=result["_skipped"],
                                               chain=chain, stubs=result["stub_manifest"])
                result["probes"].append(dict(header=header, visited=sorted(visited), sites=sites, events=events,
                                             dependencies=sorted(probe_deps)))
            source = generate(scratch, "wrapper", f"#include <{tu}>\n", result) if wrapper else tu
            if unity:
                contents = "".join(f'#include "{root / path}"\n' for path in tu)
                source = generate(scratch, "unity", contents, result)
            argv = flags + [arg for path in forced for arg in ("-include", path)]
            direct, closure = lanes(argv, source)
            result.update(events=[], dependencies=sorted(closure))
            entry = search and search.get("entry_root")
            entry_slot = chain.index(entry) if entry and Path(source).is_relative_to(entry) else None
            sites, synthetic, visited = parse_trace(
                direct, root, tracked, forced, events=result["events"], skipped=result["_skipped"],
                chain=chain, entry_slot=entry_slot, stubs=result["stub_manifest"],
                quote_count=len(compiler.get("quote_roots", ())))
            result.update(synthetic=synthetic, visited=sorted(visited), active_sites=sites,
                          closure_extra=sorted((closure & tracked) - visited),
                          closure_missing=sorted(visited - closure))
            probe_controls(root, tracked, result, argv, source, scratch, lanes)
            result["stage"] = "scanner"
            sink = RecordingSink(root, tracked, cfg["roots"], cfg=policy(cfg), profile=key)
            result.update(sink.score(sites, visited), success=True, stage="complete", status="success")
    except Exception as exc:
        result["error"] = repr(exc)
        if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
            result["status"] = "timeout"
        elif isinstance(exc, MemoryError) or str(exc) == "compiler output cap":
            result["status"] = "resource_cap"
        elif isinstance(exc, (ValueError, SyntaxError)):
            result["status"] = {"scanner": "goodfence_scanner_failed", "compiler": "compiler_failed",
                                "parse": "oracle_parse_failed"}.get(result["stage"], "harness_error")
    result.pop("_skipped", None)
    return result


def verify_parser(work, manifest, clang):
    """Exercise forced order, guards, remaps, escaped Make paths and computed syntax."""
    files = {
        "first.h": '#pragma once\n#include "a #b.h"\n',
        "second.h": '#pragma once\n#include "first.h"\n',
        "a #b.h": "#pragma once\n",
        "probe.h": '#error existence tests must not enter the file\n',
        "main.cpp": '#inc\\\nlude "first.h"\n#line 500 "alias"\n#include "second.h"\n'
                    '#define HEADER "a #b.h"\n#include HEADER\n#if __has_include("probe.h")\n#endif\n',
    }
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        for name, contents in files.items():
            (root / name).write_bytes(contents.encode())
        cfg = dict(commit=None, standards=manifest["standards"], roots=["."], sdk=[], defines=[],
                   force_alternate=["first.h", "second.h"])
        result = measure((root, frozenset(files), cfg, "parser", "alternate", [], "main.cpp", False, work, clang))
        for name, contents in files.items():
            result["generated"][str(root / name)] = dict(contents=contents, sha256=sha256(contents.encode()).hexdigest())
        (work / "parser.json").write_text(json.dumps(result, indent=2))
        expected = [("first.h", 2), ("second.h", 2), ("main.cpp", 1), ("main.cpp", 4), ("main.cpp", 6)]
        if (not result["success"] or result["missing"] or result["closure_missing"]
                or len(result["computed"]) != 1 or result["inactive_extras"]
                or [(s["path"], s["line"]) for s in result["active_sites"]] != expected):
            raise ValueError(f"parser self-check failed, see {work / 'parser.json'}")


def limit_worker():
    cap = 2 << 30
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def summary(rows):
    ok = [x for x in rows if x["success"]]
    counts = Counter(s["classification"] for r in ok for s in r["active_sites"])
    eligible = counts["path_checked"] + counts["external_checked"]
    return {
        **{k: counts[k] for k in (*ABSENT, "path_checked", "external_checked")},
        "eligible": eligible, "eligible_fraction": eligible / counts.total() if counts else None,
        "contexts": len(rows), "successful": len(ok), "failed": len(rows) - len(ok),
        "unity-contexts": sum(isinstance(r["translation_unit"], tuple) for r in rows),
        "active-importers": len({(r["repository"], site["path"]) for r in ok for site in r["active_sites"]}),
        "importers": len({(r["repository"], p) for r in ok for p in r["visited"]}),
        "literal-sites": len({(r["repository"], *s) for r in ok for s in r["literals"]}),
        "active-missing": sum(len(r["missing"]) for r in ok),
        **{k: sum(len(r[k]) for r in ok) for k in ("active_sites", "computed", "inactive_extras",
                                                   "ambiguous", "wrong_owner", "unresolved",
                                                   "closure_extra", "closure_missing", "synthetic")},
        "unresolved_before": sum(r["unresolved_before"] for r in ok),
    }


def check_space(work):
    if sum(p.stat().st_size for p in work.rglob("*") if p.is_file() and not p.is_symlink()) > SPACE:
        raise ValueError("workspace limit exceeded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--allow-clang-version", metavar="PREFIX",
                        help="Explicitly allow this numeric Clang version prefix instead of the exact pin")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--repos", nargs="+")
    parser.add_argument("--output", "--out", type=Path, required=True)
    parser.add_argument("--clang", default="/usr/bin/clang")
    parser.add_argument("--run-lock", type=Path)
    parser.add_argument("--lock-sha256")
    parser.add_argument("--build", default="candidate")
    opts = parser.parse_args()
    pins = provenance.snapshot()
    lock = None
    if opts.run_lock:
        lock = json.loads(opts.run_lock.read_bytes())
        data = json.dumps(lock, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        if provenance.digest(data) != opts.lock_sha256:
            parser.error("changed run lock")
        pins = provenance.verify(provenance.expected(lock, opts.build))
        if opts.allow_clang_version or opts.smoke:
            parser.error("locked run cannot override compiler or population")
    elif not opts.smoke:
        parser.error("full run needs --run-lock and --lock-sha256")
    if not 1 <= opts.workers <= 2:
        parser.error("--workers must be 1 or 2")
    signal.alarm(3600)
    start = time.monotonic()
    manifest_bytes = opts.manifest.read_bytes()
    manifest = json.loads(manifest_bytes)
    version = subprocess.check_output([opts.clang, "--version"], text=True, timeout=TIMEOUT)
    installed = re.search(r"clang version (\d+(?:\.\d+)*)", version)
    prefix = opts.allow_clang_version
    if lock:
        pinned = lock["provenance"]
        if (provenance.digest(manifest_bytes) != pinned["datasets"]["fixtures"]
                or provenance.digest(Path(opts.clang).read_bytes()) != pinned["tools"][Path(opts.clang).name]["sha256"]
                or manifest["clang"] != "21.1.8"):
            parser.error("compiler or fixture provenance mismatch")
    if not installed or (installed[1] != manifest["clang"] if prefix is None else
                         not (installed[1] + ".").startswith(prefix + ".")):
        raise ValueError(version)
    work = opts.output.resolve()
    work.mkdir(parents=True, exist_ok=True)
    receipts = work if opts.smoke else work / "expanded"
    receipts.mkdir(exist_ok=True)
    catalog = manifest["repositories"]
    repos = opts.repos or list(catalog)[:6 if opts.smoke else None]
    if lock and any(catalog[name]["commit"] != pinned["repo_commits"][name] for name in repos):
        parser.error("repository pin mismatch")
    if len(set(repos)) != len(repos):
        parser.error("duplicate repositories")
    rows, observed, omissions, errors = [], [], {}, {}
    with ProcessPoolExecutor(max_workers=opts.workers, initializer=limit_worker) as pool:
        pool.submit(verify_parser, work, manifest, opts.clang).result()
        for name in repos:
            cfg = dict(catalog[name], standards=manifest["standards"], sdk=[])
            for library, includes in cfg.get("system_roots", {}).items():
                sdk, _ = checkout(work, library, catalog[library])
                cfg["sdk"].extend(str(sdk / folder) for folder in includes)
            root, tracked = checkout(work, name, cfg)
            cfg["raw_dir"] = str(receipts / "raw")
            check_space(work)
            inventory = pool.submit(full_check, root, tracked, cfg).result()
            errors[name] = inventory["errors"]
            omissions[name] = set()
            with (receipts / (name.replace("/", "-") + ".physical.json")).open("x") as stream:
                json.dump(inventory, stream)
            units = [(tu, False) for tu in primary_units(root, tracked, cfg, opts.smoke)]
            units += [(header, True) for header in cfg.get("headers", ())]
            jobs = [(root, tracked, cfg, name, profile, defines, tu, wrapper, work, opts.clang)
                    for tu, wrapper in units for profile, defines in manifest["profiles"].items()]

            current = []
            for row in pool.map(measure, jobs):
                current.append(row)
                receipt = receipts / (name.replace("/", "-") + f'-{len(current):03}.json')
                observed.append(receipt.stem)
                row["traversal_omissions"] = sorted(set(row.get("visited", [])) - set(inventory["visited"]))
                omissions[name].update(row["traversal_omissions"])
                with receipt.open("x") as stream:
                    json.dump(row, stream)
            rows.extend(current)
            print(name, summary(current), flush=True)
            check_space(work)
    finish = provenance.verify(pins)
    if lock:
        provenance.inventory([a["trial_id"] for a in lock["schedule"] if a["build"] == opts.build
                              and a.get("lane") == 1], observed)
    totals = summary(rows)
    result = dict(start=pins, finish=finish, version=version, runner=manifest["runner"], elapsed=time.monotonic() - start,
                  workers=opts.workers, allowed_prefix=prefix,
                  manifest_sha256=sha256(manifest_bytes).hexdigest(), totals=totals,
                  stubbed=summary([x for x in rows if x["stubbed"]]),
                  unmodified=summary([x for x in rows if not x["stubbed"]]),
                  traversal_omissions={k: sorted(v) for k, v in omissions.items()}, full_check_errors=errors,
                  profiles={p: summary([x for x in rows if x["profile"] == p]) for p in manifest["profiles"]},
                  repositories={r: summary([x for x in rows if x["repository"] == r]) for r in repos})
    (receipts / "summary.json").write_text(json.dumps(result, indent=2))
    print("total", totals)
    return int(bool(totals["active-missing"] or totals["failed"] or totals["wrong_owner"]
                    or totals["closure_missing"] or any(omissions.values()) or any(errors.values())))


if __name__ == "__main__":
    raise SystemExit(main())
