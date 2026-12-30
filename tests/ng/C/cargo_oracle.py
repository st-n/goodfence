"""Check the Rust manifest vectors against Python's in-memory manifest index."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "src"))
from goodfence.config import parse_config
from goodfence.langs.registry import scan_files


def manifest_case():
    config = '''[[layers.forbid]]
id="workspace"
langs=["rust"]
from=["**"]
to=["**"]
reason="test"
'''
    files = {
        "ws/Cargo.toml": '[workspace]\nmembers=["crates/*"]\n[workspace.dependencies]\nhelper={path="dep"}\n',
        "ws/dep/Cargo.toml": '[package]\nname="helper"\n',
        "ws/crates/app/Cargo.toml": (
            '[package]\nname="app"\n# café\n[dependencies]\nhelper={workspace=true}\n'
            'implicit={path="../../implicit"}\n[dev-dependencies]\ndirect={package="helper",path="../../dep"}\n'
        ),
        "ws/implicit/Cargo.toml": '[package]\nname="implicit"\n[build-dependencies]\nhelper.workspace=true\n',
        "other/Cargo.toml": (
            '[package]\nname="other"\nworkspace="../ws"\n[target.\'cfg(unix)\'.dependencies]\nhelper={workspace=true}\n'
        ),
    }
    cfg, error = parse_config(config)
    assert not error
    layers = scan_files(files, config=cfg).layers
    assert not layers.input_errors, layers
    edges = [[k.source, k.kind, k.target,
              [[s.line, s.offset, s.form, s.provenance] for s in layers.edge_records[k].sites]]
             for k in sorted(layers.edges, key=lambda k: (k.source, k.kind, k.target))]
    return dict(config=config, files=files, edges=edges)


if __name__ == "__main__":
    case = manifest_case()
    if "--print" in sys.argv:
        print(json.dumps(case, indent=2, sort_keys=True))
    else:
        assert case == json.loads((HERE / "cargo_oracle.json").read_bytes())
