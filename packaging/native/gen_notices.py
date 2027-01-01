#!/usr/bin/env python3
"""Render or verify docs/THIRD_PARTY_NOTICES.md from Cargo.lock and checksum-verified .crate archives. Offline, stdlib only."""
from __future__ import annotations
import argparse, glob, hashlib, io, os, re, subprocess, tarfile, tomllib
from pathlib import Path

ALLOW = ("Apache-2.0", "MIT", "Zlib", "BSD-3-Clause", "Unicode-3.0")   # preference order; must equal rust/deny.toml
TARGETS = {"win": "x86_64-pc-windows-gnullvm", "linux": "x86_64-unknown-linux-gnu", "mac": "aarch64-apple-darwin"}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LEGAL = re.compile(r"(?:licen[cs]es?/[^/]+|(?:licen[cs]e|unlicense|copying|copyright|notice|authors)[^/]*)", re.I)
BODY = {"Apache-2.0": ("apache license", "version 2.0"), "Zlib": ("provided 'as-is'", "altered source versions"),
        "MIT": ("permission is hereby granted", "the above copyright notice"), "Unicode-3.0": ("unicode license v3",),
        "BSD-3-Clause": ("redistribution and use in source and binary forms", "neither the name")}
# Generated tables in our own sources that carry Unicode data; they need the Unicode license even without a crate.
UNICODE_DATA = ("rust/src/python/xid.rs", "rust/src/custody/paths.rs")
BEGIN, END = "<!-- gf:notices begin -->\n", "<!-- gf:notices end -->\n"

def stop(msg: str) -> None: raise SystemExit(f"gen_notices: {msg}")
def spdx(expr: str) -> str: return re.sub(r"\s*/\s*", " OR ", expr.strip())   # Cargo's old `A/B` means `A OR B`
def clean(raw: bytes) -> str:
    text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").replace("\f", "")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")
def is_text_of(lic: str, text: str) -> bool:
    flat = " ".join(text.lower().replace("‘", "'").replace("’", "'").split())
    return all(needle in flat for needle in BODY[lic])

def elect(expr: str) -> list[str]:
    """Pick the permitted alternative of an SPDX expression. AND keeps every part; WITH is never dropped silently."""
    toks, pos = re.findall(r"\(|\)|[^\s()]+", spdx(expr)), 0
    def atom():
        nonlocal pos
        t = toks[pos]; pos += 1
        if t == "(":
            v = either(); pos += 1; return v
        if pos < len(toks) and toks[pos] == "WITH": t = f"{t} WITH {toks[pos + 1]}"; pos += 2
        return [t] if t in ALLOW else None
    def both():
        nonlocal pos
        v = atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1; w = atom(); v = None if v is None or w is None else v + w
        return v
    def either():
        nonlocal pos
        opts = [both()]
        while pos < len(toks) and toks[pos] == "OR": pos += 1; opts.append(both())
        opts = [o for o in opts if o]
        return min(opts, key=lambda o: [ALLOW.index(x) for x in o]) if opts else None
    got = either()
    if not got or pos != len(toks): stop(f"no permitted license in {expr!r}")
    return got

def linked(manifest: Path, targets: dict[str, str] = TARGETS) -> dict[tuple[str, str], list[str]]:
    out: dict[tuple[str, str], list[str]] = {}
    for tag, triple in targets.items():
        text = subprocess.run(["cargo", "tree", "--manifest-path", str(manifest), "--locked", "--offline", "--target", triple,
                               "-e", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}"],
                              check=True, capture_output=True, text=True).stdout
        for key in set(re.findall(r"^(\S+) v(\S+)", text, re.M)): out.setdefault(key, []).append(tag)
    return out

def archive(p: dict, cache: list[str]) -> tuple[dict, dict[str, str]]:
    """Return (package table, {file name: text}) after checking the archive against Cargo.lock. Members are read, never extracted."""
    stem = f"{p['name']}-{p['version']}"
    if p["source"] != REGISTRY: stop(f"{stem}: unexpected source {p['source']}")
    hits = [h for c in cache for h in glob.glob(os.path.join(os.path.expanduser(c), glob.escape(stem) + ".crate"))]
    if not hits: stop(f"{stem}.crate is not cached; run `cargo fetch --locked` first")
    data = Path(hits[0]).read_bytes()
    if hashlib.sha256(data).hexdigest() != p["checksum"]: stop(f"{stem}: archive does not match Cargo.lock")
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        pkg = tomllib.loads(tf.extractfile(f"{stem}/Cargo.toml").read().decode())["package"]
        legal = {}
        for m in tf.getmembers():
            name = m.name.removeprefix(stem + "/")
            if not LEGAL.fullmatch(name): continue
            if not m.isfile(): stop(f"{stem}: {name} is not a regular file")
            legal[name] = clean(tf.extractfile(m).read())
    if not pkg.get("license"): stop(f"{stem}: no SPDX license field")
    return pkg, legal

def render(root: Path, cache: list[str]) -> str:
    raw = (root / "rust/Cargo.lock").read_bytes()
    own = clean((root / "LICENSE").read_bytes())
    link, rows, texts, unicode_text = linked(root / "rust/Cargo.toml"), [], {}, None
    for p in sorted((p for p in tomllib.loads(raw.decode())["package"] if "source" in p), key=lambda p: (p["name"], p["version"], p["source"])):
        pkg, legal = archive(p, cache)
        stem, tags, ids = f"{p['name']} {p['version']}", link.get((p["name"], p["version"]), []), elect(pkg["license"])
        if tags:
            for lic in ids:
                if not any(is_text_of(lic, t) for t in legal.values()) and not (lic == "Apache-2.0" and is_text_of(lic, own)):
                    stop(f"{stem}: no file contains the {lic} text")
            for name, text in sorted(legal.items()):
                texts.setdefault(text, []).append(f"{stem}: {name}")
                if is_text_of("Unicode-3.0", text): unicode_text = unicode_text or text
        who = ", ".join(a for a in (re.sub(r"\s*(<[^>]*>|\S+@\S+)", "", x).strip() for x in pkg.get("authors", [])) if a)
        rows.append(f"| {p['name']} | {p['version']} | {spdx(pkg['license'])} | {' AND '.join(ids)} | {', '.join(tags) or 'not linked'} "
                    f"| `{p['checksum'][:12]}` | {(who or 'not listed').replace('|', '/')} |")
    users = [f for f in UNICODE_DATA if (root / f).exists()]
    if users:
        if unicode_text is None: stop("no Unicode-3.0 text found for the generated Unicode tables")
        texts[unicode_text] += [f"goodfence's own {f}" for f in users]
    out = [f"<!-- gf:cargo-lock-sha256 {hashlib.sha256(raw).hexdigest()} -->", "",
           f"`rust/Cargo.lock` names {len(rows)} third-party packages, all from crates.io. \"Archive\" is the start of the SHA-256 that Cargo checks.", "",
           "| Crate | Version | License (SPDX) | Used under | Linked into | Archive | Authors listed in the crate |",
           "|---|---|---|---|---|---|---|", *rows, "",
           "The files below are copied from every linked crate. Identical files are shown once. Email addresses are left out of the table but kept here."]
    for text, names in sorted(texts.items(), key=lambda kv: kv[1]):
        out += ["", "<details><summary>" + "; ".join(names) + "</summary>", "", *("    " + s if s else "" for s in text.split("\n")), "", "</details>"]
    return "\n".join(out) + "\n"

def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--root", type=Path, required=True); ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", type=Path); ap.add_argument("--cache", action="append", default=["~/.cargo/registry/cache/*"])
    a = ap.parse_args(); out = a.out or a.root / "docs/THIRD_PARTY_NOTICES.md"
    if set(tomllib.loads((a.root / "rust/deny.toml").read_text())["licenses"]["allow"]) != set(ALLOW): stop("ALLOW differs from rust/deny.toml")
    text = out.read_bytes().decode("utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1: stop("the document needs exactly one pair of gf:notices markers")
    head, rest = text.split(BEGIN); tail = rest.split(END)[1]
    new = head + BEGIN + render(a.root, a.cache) + END + tail
    if a.check: print("notices: OK" if new == text else "notices: STALE"); return int(new != text)
    out.write_bytes(new.encode()); return 0

if __name__ == "__main__": raise SystemExit(main())
