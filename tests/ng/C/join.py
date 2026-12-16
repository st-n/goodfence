"""Build an isolated integration driver against supplied extractor source directories."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
RUST = HERE.parents[2] / "rust"


def build(output, cfamily, python):
    manifest = RUST / "Cargo.toml"
    meta = tomllib.loads(manifest.read_text())
    records = subprocess.check_output(["cargo", "build", "--locked", "--manifest-path", str(manifest),
                                      "--message-format=json"], text=True)
    args = ["rustc", "--edition=2024", "--crate-name=lane_c", "-o", output]
    deps = set(meta["dependencies"]) | {"libc", "windows-sys"}
    for line in records.splitlines():
        row = json.loads(line)
        if row["reason"] != "compiler-artifact":
            continue
        name = row["target"]["name"]
        if name.replace("_", "-") not in deps and name not in deps:
            continue
        for path in row["filenames"]:
            if path.endswith(".rlib"):
                args.extend(["-L", "dependency=" + str(Path(path).parent), "--extern", f"{name}={path}"])
    modules = ["authority", "cfamily", "check", "custody", "failpoints", "facts_types",
               "git", "graph", "lease", "python", "resolvers", "sys", "types"]
    root = '#![deny(unsafe_code)]\n'
    for name in modules:
        src = {"cfamily": cfamily, "python": python}.get(name) or (RUST / "src" / name)
        path = src / "mod.rs" if src.is_dir() else src.with_suffix(".rs")
        root += f'#[path={json.dumps(str(path.resolve()))}] pub mod {name};\n'
    root += '''fn main() -> std::process::ExitCode {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let code = check::dispatch(&args).unwrap_or_else(|e| { eprintln!("{e}"); 2 });
        std::process::ExitCode::from(code as u8)
    }'''
    subprocess.run([*args, "-"], input=root, text=True, check=True,
                   env=dict(os.environ, CARGO_PKG_VERSION=meta["package"]["version"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cfamily", type=Path)
    parser.add_argument("--python", type=Path)
    parser.add_argument("output", type=Path)
    build(**vars(parser.parse_args()))
