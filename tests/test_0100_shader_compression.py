"""Shader compression calibration, physical positions and differential history."""

from dataclasses import replace

import pytest

from goodfence import compression as comp
from goodfence.config_values import SHADER_LANGS
from goodfence.langs.registry import LANG_REGISTRY
from goodfence.langs.shaders import shader_tokens
from goodfence.model import ScanSnapshot
from tests._kit import git_init_and_commit


ASSIGN = "x = x + 1;"
DIALECTS = [(lang, ext) for lang in SHADER_LANGS for ext in sorted(LANG_REGISTRY[lang][0])]


def _measure(src):
    return comp.measure("wgsl", "fixture.wgsl", src)


def _summary(m):
    return m.L, m.Q - m.E, m.T, m.E, m.P


def _flatten(src):
    return " ".join(t.raw for t in shader_tokens("wgsl", src) if t.kind != "COMMENT")


def _pack(src, width):
    out, run = [], []
    for raw in src.splitlines():
        line = raw.partition("//")[0].strip()
        if line.endswith(";"):
            run.append(line)
            if len(run) == width:
                out.append(" ".join(run))
                run.clear()
        else:
            if run:
                out.append(" ".join(run))
                run.clear()
            if line:
                out.append(line)
    if run:
        out.append(" ".join(run))
    return "\n".join(out)


def _assignments(single, width, groups, blanks=0):
    return "\n".join([
        "fn f() -> i32 {", "var x: i32 = -1;",
        *[""] * blanks, *[ASSIGN * width] * groups, *[ASSIGN] * single,
        "return x;", "}",
    ])


def _lut(count):
    row = "vec4<f32>(.1, .2, .3, .4), " * 4
    return f"const lut = array<vec4<f32>, {count}>(\n" + (row + "\n") * (count // 4) + ");"


def _fill(rows, lines, code, tokens):
    """Distribute remaining tokens over non-semicolon lines without adding excess."""
    count = code - len(rows) + rows.count("")
    width, extra = divmod(tokens - len(_flatten("\n".join(rows)).split()), count)
    assert 1 <= width < 48
    for i in range(count):
        rows.append(" ".join(["x"] * (width + (i < extra))))
    return "\n".join(rows + ["// blank"] * (lines - len(rows)))


def _temporal():
    # Histogram of semicolon runs from the 2,683-line temporal shader. Braces
    # stop 291 semicolon joins on flattening. Blank lines break the other runs.
    histogram = {1: 269, 2: 90, 3: 70, 4: 36, 5: 20, 6: 14, 7: 11, 8: 6, 9: 1, 10: 4,
                 13: 1, 14: 1, 15: 2, 16: 1, 19: 1, 24: 1}
    rows = []
    runs = [length for length, count in histogram.items() for _ in range(count)]
    long = "x = x" + " + 1" * 11 + ";"
    for i, length in enumerate(runs):
        run = [ASSIGN] * length
        if length == 5 and i < runs.index(5) + 3:
            # Three trailing pairs exceed 48 tokens only when grouped by threes.
            run[-2:] = [long, long]
        rows.extend(["{", *run, "}"] if i < 291 else [*run, ""])
    rows.extend(["x " * 49] * 4)
    return _fill(rows, 2683, 2355, 21984)


def _corpus():
    # Portable parity with each file's physical lines, code lines, tokens and flat P.
    for lines, code, tokens, joins in [
        (67, 54, 375, 13), (761, 649, 6582, 222), (276, 242, 1936, 99), (211, 170, 2406, 77),
        (923, 814, 7367, 388), (283, 245, 2145, 107), (791, 713, 7085, 372), (670, 585, 5580, 239),
        (626, 530, 5940, 305), (1102, 937, 9585, 465), (705, 584, 6513, 279),
    ]:
        rows = [ASSIGN] * joins
        if joins == 372:
            rows[:39] = [ASSIGN * 3] * 9 + [ASSIGN * 2] * 6
        if joins == 465:
            rows[:4] = [ASSIGN * 2] * 2
        if joins == 305:
            rows.extend(["x " * 49] * 3)
        yield _fill(rows, lines, code, tokens)
    yield _temporal()


def _check_corpus(sources):
    assert len(sources) == 12
    for inputs, expected, hits in [
        (sources, (9098, 7878, 77498, 25, 26), 0),
        (map(_flatten, sources), (12, 12, 77498, 3552, 3552), 12),
    ]:
        metrics = list(map(_measure, inputs))
        assert tuple(map(sum, zip(*map(_summary, metrics)))) == expected
        assert sum(m.C for m in metrics) == 0
        assert sum(comp.shader_dense(m, 2500) for m in metrics) == hits
        for m in metrics:
            reasons = comp.compare(None, m, lang="wgsl", limit=2500)
            assert ("dense" in reasons) == bool(hits)
            if not hits:
                assert not reasons


def test_dense_matrix():
    _check_corpus(list(_corpus()))


@pytest.mark.parametrize("name, expected, limit, dense", [
    ("helpers", (24, 24, 792, 0, 24), 1200, False),
    ("temporal3", (1758, 1758, 21984, 487, 597), 2500, True),
    ("temporal99", (1606, 1606, 21984, 663, 749), 2500, True),
    ("lut64", (18, 18, 911, 16, 0), 1200, False),
    ("lut256", (66, 66, 3599, 64, 0), 1200, False),
    ("flat256", (1, 1, 3599, 74, 0), 1200, True),
    ("paired", (22, 22, 276, 0, 14), 1200, False),
    ("padded", (2124, 124, 6499, 960, 960), 2500, True),
    ("mixed", (1001, 1001, 9601, 600, 600), 1200, True),
    ("assign1", (964, 964, 5779, 0, 0), 1200, False),
    ("assign2", (484, 484, 5779, 0, 480), 1200, True),
    ("assign4", (244, 244, 5779, 720, 720), 1200, True),
])
def test_density_examples(name, expected, limit, dense):
    helper = "fn f(x: i32) -> i32 { let y = x + 1 + 2 + 3; return y + x + 1 + 2 + 3; }\n"
    group = "x = (x + 1);"
    fixtures = {
        "helpers": lambda: helper * 24,
        "temporal3": lambda: _pack(_temporal(), 3),
        "temporal99": lambda: _pack(_temporal(), 99),
        "lut64": lambda: _lut(64),
        "lut256": lambda: _lut(256),
        "flat256": lambda: _flatten(_lut(256)),
        "paired": lambda: (group * 2 + "\n") * 14 + (group + "\n") * 2 + (ASSIGN + "\n") * 6,
        "padded": lambda: _assignments(0, 9, 120, 2000),
        "mixed": lambda: (ASSIGN * 4 + "\n") * 200 + (ASSIGN + "\n") * 800 + "}",
        "assign1": lambda: _assignments(960, 1, 0),
        "assign2": lambda: _assignments(0, 2, 480),
        "assign4": lambda: _assignments(0, 4, 240),
    }
    m = _measure(fixtures[name]())
    assert _summary(m) == expected
    assert comp.shader_dense(m, limit) is dense
    assert ("dense" in comp.compare(None, m, lang="wgsl", limit=limit)) is dense
    assert comp.compare(m, m, lang="wgsl", limit=limit) == ()


@pytest.mark.parametrize("lang", SHADER_LANGS)
def test_density_transition_at_same_limit(lang):
    m = _measure(_assignments(120, 2, 40))
    assert _summary(m) == (164, 164, 1219, 0, 40)
    old = replace(m, P=39)
    for limit in (200, 203):
        assert comp.compare(None, m, lang=lang, limit=limit) == ("dense",)
    assert comp.compare(old, m, lang=lang, limit=203) == ("dense",)
    assert comp.compare(old, m, lang=lang, limit=200) == ()
    assert comp.compare(m, old, lang=lang, limit=203) == ()
    assert comp.compare(None, m, lang=lang, limit=204) == ()
    assert comp.compare(None, m, lang=lang, limit=163) == ("q",)
    prior = comp.Metrics(200, 300, 200, 0, 0, 0)
    now = comp.Metrics(200, 3000, 240, 40, 120, 10)
    reasons = ("abs", "comma", "dense", "pack", "proj", "q", "refill", "semi")
    assert comp.compare(prior, now, lang=lang, limit=200) == reasons
    assert comp.compare(None, replace(now, T=2800), lang=lang, limit=200) == ("dense", "q")
    for legacy in ("python", "rust", "cpp", "jsts"):
        assert comp.compare(prior, now, lang=legacy, limit=200) == tuple(r for r in reasons if r != "dense")


@pytest.mark.parametrize("tokens, code, excess, joins, expected", [
    (255, 1, 10, 40, False), (256, 64, 0, 32, True), (256, 65, 0, 32, False),
    (256, 4, 8, 0, False), (257, 4, 8, 0, True), (257, 4, 7, 0, False),
    (256, 128, 8, 8, True), (256, 129, 8, 8, False), (256, 129, 8, 9, True),
])
def test_density_boundaries(tokens, code, excess, joins, expected):
    m = comp.Metrics(code, tokens, code + excess, excess, joins, 0)
    assert comp.shader_dense(m, 1200) is expected


def test_wgsl_comment_closure_and_logical_breaks():
    with pytest.raises(ValueError, match="^unterminated block comment$"):
        _measure("/* outer /* inner */")
    assert _measure("/* outer /* inner */ */ .5f").T == 1
    for br in "\n\r\v\f\u0085\u2028\u2029":
        src = "// skip" + br + "x = .5f + 0x1.fp-2h;"
        assert _measure(src).lines == ((2 if br in "\r\n" else 1, 0, 6),)


@pytest.mark.parametrize("lang", ("hlsl", "gdshader"))
def test_shader_macros(lang):
    def measure(src):
        return comp.measure(lang, "a." + lang, src)

    packed = measure("#define STEP " + "a();" * 70)
    assert _summary(packed) == (1, 1, 283, 69, 69)
    assert comp.compare(None, packed, lang=lang, limit=1200) == ("dense",)
    src = "/* lead */ # /* before */ de\\\nfine X a();\\\nb();c()\n"
    assert measure(src).lines == ((3, 0, 7), (2, 0, 5), (1, 0, 2))
    assert measure("#define X .5f + 0x1.fp-2h\n.5f\n").T == 7
    assert measure("#define X a(); /* gap\n */ b();c()\n.5f").lines == ((1, 0, 7), (2, 0, 7), (3, 0, 1))
    src = "f(\n#define X a();b();c()\n#define OPEN (\na();b();c())\na();b();c()"
    assert measure(src).P == 4
    assert measure("// #define SKIP x();x();\n#include \"x\"\n").T == 1


@pytest.mark.parametrize("lang, ext", DIALECTS)
def test_rename_history_and_physical_precedence(tmp_path, lang, ext):
    path = "new" + ext.upper()
    original = "old" + ext
    other = "old" + min(LANG_REGISTRY[lang][0] - {ext})
    src = _assignments(120, 2, 40)
    target = git_init_and_commit(tmp_path, {original: src, other: src})
    snap = ScanSnapshot({lang: {path: src}}, file_line_counts={path: 164})

    def check(old, fail=204):
        return comp.evaluate_compression(
            tmp_path, snap, target_oid=target, tree_oid=None, diff_entries=[("R100", old, path)],
            rename_pairs={old: path}, warn_lines=200, fail_lines=fail,
        )

    assert not check(original)
    warning, = check(other)
    assert warning.rule == "goodfence-file-compression"
    assert warning.actual == "warn_lines reasons=dense"
    assert not check(other, 163)


def test_shader_resource_limits(monkeypatch):
    monkeypatch.setattr(comp, "_MAX_BYTES", 5)
    monkeypatch.setattr(comp, "_MAX_TOKENS", 2)
    assert _measure("π π").T == 2
    with pytest.raises(ValueError, match="file byte limit"):
        _measure("π π ")
    with pytest.raises(ValueError, match="token limit"):
        _measure("x+y")
