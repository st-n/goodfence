import pytest


@pytest.mark.parametrize("lang", ["wgsl", "hlsl", "gdshader"])
def test_shader_numbers(lang):
    from goodfence.langs.shaders import shader_tokens

    tokens = shader_tokens(lang, ".5f 0x1.fp-2h 1u >>")
    assert [t.raw for t in tokens] == [".5f", "0x1.fp-2h", "1u", ">>"]
    assert [t.kind for t in tokens] == ["NUM", "NUM", "NUM", "OP"]


def test_multiline_oil_group_preserves_spans():
    from goodfence.langs.shaders import shader_tokens

    directive = '#import Foo::{\n  a, /* } /* } */ */\n  bar::{c, d}, // }\n  "x{",\n};'
    src = '/* #import fake */\n  ' + directive + '\nfn f() { let x = "#else"; }'
    tokens = shader_tokens("wgsl", src)
    pre, = [t for t in tokens if t.kind == "PREPROC"]
    assert pre.raw == directive == src[pre.start:pre.end]
    assert pre.line == 2
    assert next(t for t in tokens if t.raw == "fn").line == 7
    for token in tokens:
        assert token.raw == src[token.start:token.end]
        assert token.line == 1 + src.count("\n", 0, token.start)


def test_nested_depth_and_closure():
    from goodfence.compression_streams import _streams
    from goodfence.langs._cfamily_literals import block_comment_span, block_comment_end
    from goodfence.langs.shaders import shader_tokens

    for src, closed in (("/* /* */ */", True), ("/* /* */", False), ("/*", False)):
        assert block_comment_span(src, 0, nested=True) == (len(src), closed)
        assert block_comment_end(src, 0, nested=True) == len(src)
    assert block_comment_span("/* /* */", 0, nested=False) == (8, True)
    with pytest.raises(ValueError):
        [list(stream) for stream in _streams("wgsl", "a.wgsl", "/* /* */")]
    for src in ("#import x::{a", "#import x::{a}}", "#import " + "{" * 65 + "}" * 65):
        with pytest.raises(ValueError):
            shader_tokens("wgsl", src)


def test_hlsl_cursor_preserves_arms_flags_and_physical_lines():
    from goodfence.langs._cpp_scan import scan_cpp_ops
    from goodfence.model import CPP_OP_COMPUTED, CPP_OP_CONDITIONAL

    src = 'module x;\n#if 0\n#include "a"\n#else\n#include_with_pragmas <b>\n#endif\n#include MACRO\n'
    ops, errors = scan_cpp_ops(src, dialect="hlsl")
    assert not errors
    assert [(op.line, op.delimiter, op.flags) for op in ops] == [
        (3, "quote", CPP_OP_CONDITIONAL), (5, "angle", CPP_OP_CONDITIONAL), (7, "none", CPP_OP_COMPUTED),
    ]
    for op in ops:
        assert src[op.offset] == "#"
    raw = 'R"tag(\n#include "actual"\n)tag"'
    assert scan_cpp_ops(raw) == ((), ())
    assert scan_cpp_ops(raw, dialect="hlsl")[0][0].literal_or_none == "actual"
    for bad in ('#include "bad', '#include <bad', "#if A\n#include HEADER", "#else\n"):
        assert scan_cpp_ops(bad, dialect="hlsl")[1]
