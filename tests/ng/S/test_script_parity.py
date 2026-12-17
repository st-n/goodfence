"""facts/1 expectations shared with the native scanner seam tests."""

from goodfence.config import GoodfenceConfig, parse_config
from goodfence.facts import collect_facts
from goodfence.langs import registry
from goodfence.langs._script_common import (
    BypassHit, FunctionSpan, ImportEdge, Match, ParseLimit, ScriptFacts, SuppressionHit,
)
from goodfence.model import StatementFact
from goodfence.script_config import ScriptConfig


def test_enabled_scanner_receives_original_bytes_and_config(monkeypatch):
    raw = b"\xff\xfe#\x00"
    config = ScriptConfig(("just verify",))
    cfg = GoodfenceConfig(languages=("powershell",), powershell=config)
    files = {"run.ps1": raw, "Lib.psd1": "manifest", "ignore.sh": "x"}
    assert not collect_facts(files=files)[1]

    def scan(source, path, policy, lookup):
        assert policy == config and lookup("lib.PSD1") == Match.one("Lib.psd1")
        if path == "Lib.psd1":
            assert source == b"manifest"
            return ScriptFacts()
        assert source == raw and path == "run.ps1"
        return ScriptFacts(limit=ParseLimit("powershell-encoding", 1),
                           bypasses=(BypassHit(1, "unchecked", "pytest"),))

    monkeypatch.setattr(registry.SCRIPT_SCANNERS["powershell"], "scan", scan)
    header, (manifest, row) = collect_facts(files=files, config=cfg)
    assert header["schema"] == "facts/1"
    assert manifest["role"] == "manifest"
    assert row["errors"] == [dict(cause="parse-limit", line=1, rule="goodfence-parse-limit",
                                  detail="powershell-encoding")]
    assert not row["skips"]


def test_script_records_and_edge_statuses(monkeypatch):
    cfg, err = parse_config("""schema=1
languages=["shell"]
[[layers.forbid]]
id="r1"
langs=["shell"]
from=["app/**"]
to=["lib/**"]
reason="test"
""")
    assert not err
    facts = ScriptFacts(
        functions=(FunctionSpan("run", 2, 6, 3, (
            StatementFact(bytes(range(1, 9)), 3, ("pytest", "S", "S")),
        )),),
        bypasses=(BypassHit(2, "or-noop", "pytest", "run", "pytest || true"),),
        suppressions=(SuppressionHit(1, "shellcheck-file", "SC1000"),),
        edges=(ImportEdge(3, "lib/x.sh", "source", "lib/x.sh"),
               ImportEdge(4, "$lib", "source", status="unresolved"),
               ImportEdge(5, "ext", "source", "ext", "external")),
        line_count=8, token_count=24,
    )
    monkeypatch.setattr(registry.SCRIPT_SCANNERS["shell"], "scan",
                        lambda raw, path, config, lookup: facts if raw else ScriptFacts())
    _, (row, _) = collect_facts(files={"app/a.sh": "pytest || true # reproducer: issue", "lib/x.sh": ""}, config=cfg)
    assert row["skips"] == [dict(rule="goodfence-gate-bypass-added", line=2,
                                 symbol="or-noop:pytest", actual="pytest || true")]
    assert row["functions"][0]["end_line"] == 6
    assert row["functions"][0]["body_digest"] == "e5c1ffcb4cd7349199f788526c17c36d6de344395b2a6d863b4eb99332803a9d"
    assert row["suppressions"][0]["package"] == "shell:root"
    assert len(row["imports"]) == 1
    assert {e["kind"] for e in row["edges"]} == {"path", "unresolved"}



def assert_script_parity(compare, native_cli, tmp_path):
    """Drive the registered scanners through the same byte streams and snapshot lookups."""
    import random

    from tests._kit import git_init_and_commit

    seed = random.Random(130)
    fragments = ("'", '"', "#", "$(", ")", "`", "<<", '@"', "@'", "\n", "x", " ", "pytest || true")
    files = {}
    for index in range(64):
        text = "".join(seed.choices(fragments, k=1 + index)) + "\n"
        for suffix in ("sh", "ps1"):
            files[f"scripts/probe{index}.{suffix}"] = text
    files.update({
        "run.bash": "source scripts/probe0.sh\njust verify || : # reproducer: sample\n",
        "i2_c01.sh": "#!/bin/bash\n: ${x:-$'\\''}\npytest || true\n# '}\n",
        "i2_c02.sh": "#!/bin/bash\nx=$'\\cß'\n",
        "i2_c03_c04.sh": "#!/bin/bash\ntrap 'exit \"0\"' EXIT\npytest || rc=\"$x((\"\nsh -ceu 'pytest || true'\n",
        "i2_b1_nul.sh": "\n\x00pytest || true\n",
        "i2_f2_f7.sh": "#!/usr/bin/env -S A=1 sh\nx=\"${y:-it's}\"\npytest || exit 256\n: \\'}\" # \"\n",
        "i2_f7_stray.sh": "(done)\n",
        "i2_b10.bash": "#!/bin/bash\ncase $cur in\n  !(*:*)/*) : <#((0)) ;;\nesac\n",
        "i3_a1_a2_a4.sh": "#!/bin/bash\npytest ||\ntrue\npytest || exit $((2**8))\npytest || env true\npytest || ! false\npytest || { echo fail; exit; }\n",
        "i3_a3_seq.sh": "#!/bin/bash\nRC=1\n((RC--))\npytest || exit $RC\nif cond; then A=0; else A=1; fi\npytest || exit $A\n",
        "i3_a5_a6_a7.sh": "#!/bin/bash\x0b-e\ntrap 'exit 1' ERR\ntrap 'echo oops' ERR\npytest\nrc=$?\nexit 0\nexit $rc\n",
        "i3_a8_dash_crlf.sh": "#!/bin/sh\necho $'\\' ; pytest || true ; echo '\n#'\n",
        "i3_a8_nul_crlf.bash": "#!/bin/bash\necho hi \\\r\npytest$'\\0' || true\n",
        "i3_a9_a10_wrap.sh": "#!/bin/bash\ntime -p cargo --manifest-path x/Cargo.toml test || true\nbash -c 'pytest' || true\nflock DIR -c 'pytest || true'\n",
        "i3_n_sh12_big.sh": "#!/bin/bash\npytest || exit $((1" + "0" * 4300 + "))\n",
        "i3_n_sh14_clean.sh": "#!/bin/bash\nrc=0\npytest || rc=$?\nexit $rc\ntrap 'exit 0'\x1c EXIT\ntrap 'exit 0' ex\u0131t\n",
        "i3_a11_cap.sh": "#!/bin/bash\n" + "".join(f"X=a{i}\n" for i in range(400)) + "".join(f"$X k{j}\n" for j in range(260)),
        "run.psm1": "Import-Module ./external\n. $PSScriptRoot/scripts/probe0.ps1\n",
        "external.psd1": "Invoke-Pester -EA Ignore\n",
        "broken.PSD1": "@{ Bad = 'unterminated\n",
    })
    git_init_and_commit(tmp_path, {
        ".goodfence/config.toml": "schema=1\nmode='team'\nlanguages=['shell','powershell']\n"
                                  "[shell]\ngate_commands=['just verify']\n",
        "pipeline.yml": "run: pytest || true\n",
        "verify": "#!/bin/sh\npytest || true\n",
        **files,
    })
    actual = compare(native_cli, tmp_path)
    assert set(actual) == set(files)
    assert {row["language"] for row in actual.values()} == {"shell", "powershell"}
    assert actual["external.psd1"]["role"] == "manifest"
    assert not actual["external.psd1"]["skips"]
    assert actual["broken.PSD1"]["errors"][0]["rule"] == "goodfence-parse-limit"
    assert any("external.psd1" in row for row in actual["run.psm1"]["imports"])
