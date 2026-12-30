"""Single-writer T7 collector. Run with a frozen JSON plan and a new evidence directory."""
from collections import Counter
from hashlib import file_digest, sha256
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3] / "voxel-engine-notes/tools/gf091_bench"))
from compete.parsers import relative, require

REPS = {"fast": 100, "medium": 25, "heavy": 10, "first-download": 1, "usn": 100}
PHASES = "launch index walk read extract reduce supervise opens bytes rss".split()


def tach(raw, code, root):
    """tach 0.35.3 check --dependencies --output json, matched flat Python modules only."""
    rows = json.loads(raw)
    require(isinstance(rows, list))
    edges = set()
    for row in rows:
        loc = row["Located"]
        require(loc["severity"] == "Error" and loc["line_number"] > 0)
        record = loc["details"]["Code"]["UndeclaredDependency"]
        origin = relative(loc["file_path"], root)
        require(origin == record["usage_module"] + ".py")
        target = record["definition_module"]
        require(target.isidentifier() and record["dependency"].split(".")[0] == target)
        edges.add((origin, target + ".py"))
    require(code == int(bool(edges)))
    return edges


def coverage(trials):
    stats = Counter()
    for actual, expected in trials:
        stats["cases"] += 1
        stats["planted"] += len(expected)
        if actual is None:
            stats["abstentions"] += 1
        else:
            stats["hits"] += len(actual & expected)
            stats["false_alarms"] += len(actual - expected)
    return dict(stats, coverage=stats["hits"] / stats["planted"] if stats["planted"] else None,
                false_alarms=stats["false_alarms"], abstentions=stats["abstentions"])


def telemetry():
    data = dict(host=platform.node(), platform=platform.platform(), cpu=platform.processor(),
                load=os.getloadavg() if hasattr(os, "getloadavg") else None)
    if os.name == "nt":
        script = """
        $ErrorActionPreference = 'Stop'
        $s = Get-MpComputerStatus
        $p = Get-MpPreference
        $cpu = Get-CimInstance Win32_Processor
        @{engine=$s.AMEngineVersion; signature=$s.AntivirusSignatureVersion;
          rtp=$s.RealTimeProtectionEnabled; mhz=@($cpu.CurrentClockSpeed);
          load=@($cpu.LoadPercentage); exclusions=@($p.ExclusionPath + $p.ExclusionExtension +
            $p.ExclusionProcess + $p.ExclusionIpAddress | Where-Object {$_})} | ConvertTo-Json -Compress
        """
        data.update(json.loads(subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=30)))
        require(data["engine"] and data["signature"] and data["rtp"] and not data["exclusions"])
    elif sys.platform == "darwin":
        data["mhz"] = [int(subprocess.check_output(["sysctl", "-n", "hw.cpufrequency"])) / 1e6]
    else:
        data["mhz"] = [float(s.split(":")[1]) for s in Path("/proc/cpuinfo").read_text().splitlines()
                       if s.startswith("cpu MHz")]
    require(data["mhz"] and min(data["mhz"]) > 0, "CPU telemetry unavailable")
    return data


def digest(path):
    with Path(path).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def store(directory, raw):
    key = sha256(raw).hexdigest()
    path = directory / key
    if not path.exists():
        with path.open("xb") as f:
            f.write(raw)
    require(not path.is_symlink() and digest(path) == key)
    return key


def validate(plan):
    require(plan["host"] == platform.node() and plan["scope"] and plan["cache"])
    require(plan["threads"] > 0 and plan["timeout_s"] > 0)
    require(plan["dirty_patch_sha256"] and plan["root"] and plan["arms"])
    for arm in plan["arms"].values():
        path = Path(arm["argv"][0])
        require(path.is_absolute() and digest(path) == arm["sha256"], "changed executable")
        if "--ci" in arm["argv"] or "pre-push" in arm["argv"]:
            require("--no-cache" in arm["argv"] and plan.get("manifest"))
        require(set(arm["expected"]) == {"exit", "stdout", "stderr"})
    if plan.get("manifest"):
        path = Path(plan["manifest"])
        require(not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o222 == 0)
        require(digest(path) == plan["manifest_sha256"], "changed snapshot")
    if plan["cell"] in {"first-download", "usn"}:
        require(os.name == "nt" and len(plan["arms"]) == 1)
        if plan["cell"] == "first-download":
            require(plan["fresh_image_id"] and plan["signed_pe"])


def schedule(plan):
    rng = random.Random(plan["seed"])
    order = sorted(plan["arms"])
    rng.shuffle(order)
    for i in range(REPS[plan["cell"]]):
        start = i % len(order)
        for arm in order[start:] + order[:start]:
            yield f'{plan["id"]}/{i}/{arm}', arm


def attempt(plan, arm, run_id, raw):
    env = os.environ.copy()
    metrics = raw.parent / ("phase-" + sha256(run_id.encode()).hexdigest() + ".json")
    if arm.get("instrumented"):
        env["GF_BENCH_PHASES"] = str(metrics.absolute())
    start = time.monotonic_ns()
    try:
        p = subprocess.run(arm["argv"], env=env, capture_output=True, cwd=plan["root"],
                           timeout=plan["timeout_s"], stdin=subprocess.DEVNULL)
        out, err, status = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out, err, status = e.stdout or b"", e.stderr or b"", "timeout"
    except OSError as e:
        out, err, status = b"", str(e).encode(), "launch-failed"
    elapsed = time.monotonic_ns() - start
    result = {"exit": status, "stdout": store(raw, out), "stderr": store(raw, err)}
    valid = isinstance(status, int) and result == arm["expected"]
    valid &= b"fallback" not in (out + err).lower()
    if arm.get("parser") == "tach":
        try:
            valid &= tach(out, status, plan["root"]) == set(map(tuple, arm["edges"]))
        except (KeyError, TypeError, ValueError):
            valid = False
    if arm.get("instrumented"):
        try:
            phases = json.loads(metrics.read_bytes())
            require(set(phases) == set(PHASES))
            require(all(type(v) is int and v >= 0 for v in phases.values()))
            result["phases"] = phases
        except (OSError, ValueError, TypeError, AttributeError):
            valid = False
    return dict(result, id=run_id, monotonic_ns=start, elapsed_ns=elapsed, valid=valid)


def summarize(plan, rows):
    ids = list(schedule(plan))
    require([r["id"] for r in rows] == [i for i, _ in ids], "missing, duplicate or reordered attempts")
    result = {}
    for name in plan["arms"]:
        data = [r for r, (_, arm) in zip(rows, ids) if arm == name]
        times = sorted(r["elapsed_ns"] for r in data)
        maximum, med = times[-1], statistics.median(times)
        failures = sum(not r["valid"] for r in data)
        goal = plan["arms"][name].get("median_ms")
        limit = plan["arms"][name].get("max_ms")
        if plan["cell"] in {"first-download", "usn"}:
            limit = 100
        passed = not failures and (not goal or med < goal * 1e6) and (not limit or maximum < limit * 1e6)
        result[name] = dict(median_ns=med, p95_ns=times[math.ceil(.95 * len(times))-1],
                            max_ns=maximum, failures=failures, passed=passed)
        if all("phases" in r for r in data):
            result[name]["phase_medians"] = {
                k: statistics.median(r["phases"][k] for r in data) for k in PHASES
            }
    return result


def collect(plan, dest):
    validate(plan)
    dest.mkdir()
    raw = dest / "raw"
    raw.mkdir()
    before = telemetry()
    ids = list(schedule(plan))
    (dest / "frozen.json").write_bytes(canonical(dict(plan=plan, ids=ids, before=before)))
    with (dest / "attempts.jsonl").open("xb") as stream:
        for run_id, name in ids:
            row = attempt(plan, plan["arms"][name], run_id, raw)
            stream.write(canonical(row) + b"\n")
            stream.flush()
    after = telemetry()
    (dest / "after.json").write_bytes(canonical(after))
    validate(plan)
    for key in ["host", "signature", "engine"]:
        require(before.get(key) == after.get(key), "host or Defender changed")
    rows = [json.loads(row) for row in (dest / "attempts.jsonl").read_bytes().splitlines()]
    for row in rows:
        for key in ["stdout", "stderr"]:
            require(digest(raw / row[key]) == row[key])
    result = summarize(plan, rows)
    (dest / "result.json").write_bytes(canonical(result))
    require(all(v["passed"] for v in result.values()), "failed cell")
    return result


if __name__ == "__main__":
    print(collect(json.loads(Path(sys.argv[1]).read_bytes()), Path(sys.argv[2])))
