//! What the reader of HLSL and Godot shaders takes from a source text: functions, their statements and suppressions.

use goodfence_native::cfamily::extract_cfamily;
use goodfence_native::facts_types::{FileFacts, FileRole, LangDialect, PaddedSource};

const BOTH: [LangDialect; 2] = [LangDialect::Hlsl, LangDialect::Gdshader];

fn read_as(dialect: LangDialect, role: FileRole, text: impl AsRef<[u8]>) -> FileFacts {
    let mut buf = text.as_ref().to_vec();
    extract_cfamily(&PaddedSource::from_vec("a.hlsl", dialect, role, &mut buf)).expect("facts")
}

fn read(dialect: LangDialect, text: impl AsRef<[u8]>) -> FileFacts {
    read_as(dialect, FileRole::Production, text)
}

fn functions(facts: &FileFacts) -> Vec<(&str, u32)> {
    facts.bodies.iter().map(|body| (body.symbol.as_str(), body.start_line)).collect()
}

fn suppressions(facts: &FileFacts) -> Vec<(u32, &str)> {
    let all = facts.directives.iter().filter(|d| d.kind == "suppression" && d.rule == "#pragma warning");
    all.map(|d| (d.line, d.detail.as_str())).collect()
}

/// The words of the first statement of a function.
fn statement(facts: &FileFacts, function: usize) -> String {
    facts.bodies[function].statements[0].tokens.iter().collect::<Vec<_>>().join(" ")
}

#[test]
fn functions_stand_apart_from_everything_that_looks_like_one() {
    let facts = read(LangDialect::Hlsl, r#"cbuffer Params : register(b0, space1) { float4 tint : packoffset(c0); };
Texture2D<float4> tex : register(t0);
SamplerState samp : register(s0) { Filter = LINEAR; };
float4 proto(float2 uv : TEXCOORD) : SV_Target0;
static float4 color = make(0);
static float4 lut[2] = { float4(0,0,0,1), float4(1,1,1,1) };
[numthreads(8, 8, 1)]
void main(uint3 id : SV_DispatchThreadID) { if (id.x > 1) { return; } }
[shader("pixel")]
static inline precise float4
shade(float2 uv : TEXCOORD0) : SV_Target0 { return tex.Sample(samp, uv); }
float4 shade() : SV_Target1 { return tint; }
namespace Post {
    struct Data { float value; float read() { return value; } };
    class Pass { float read() const { return 1; } };
    struct Data make() { return (Data)0; }
}
"#);
    assert!(facts.errors.is_empty());
    assert_eq!(functions(&facts), [
        ("::main", 8), ("::shade", 11), ("::shade#2", 12),
        ("::Post::Data::read", 14), ("::Post::Pass::read", 15), ("::Post::make", 16),
    ]);
    assert_eq!(statement(&facts, 1), "return I . .Sample ( I , I ) ;");
}

#[test]
fn calls_blocks_and_prototypes_are_no_functions() {
    let text = "if (enabled) { fake(); }
for (;;) { } while (enabled) {}
[numthreads(1, 1, 1)] { }
loose_call(foo) { }
Thing t = factory(1) { float fake() {} };
float prototype();
void real() { for (;;) { break; } }
";
    for dialect in BOTH {
        assert_eq!(functions(&read(dialect, text)), [("::real", 7)]);
    }
}

#[test]
fn only_hlsl_has_semantics_and_classes_behind_a_signature() {
    let text = "float4 a() : SV_Target { return x; }\nclass C { void b() { } };\nvoid c() const { }\n";
    assert_eq!(functions(&read(LangDialect::Hlsl, text)), [("::a", 1), ("::C::b", 2), ("::c", 3)]);
    assert_eq!(functions(&read(LangDialect::Gdshader, text)), []);
}

#[test]
fn godot_entry_points_are_functions() {
    let facts = read(LangDialect::Gdshader, "shader_type spatial;
uniform sampler2D albedo : source_color;
struct Item { float value; };
float helper(float x);
void vertex() { VERTEX.x += TIME; }
void fragment() { ALBEDO = texture(albedo, UV).rgb; }
void start() { ACTIVE = true; }
void process() { if (!ACTIVE) { return; } }
float helper(float x) { return x; }
");
    let names = ["::vertex", "::fragment", "::start", "::process", "::helper"];
    assert_eq!(functions(&facts), names.into_iter().zip(5..).collect::<Vec<_>>());
}

#[test]
fn a_statement_keeps_the_words_of_shaders_and_not_those_of_cpp() {
    let facts = read(LangDialect::Hlsl, "void f() { static const goto = sizeof + p->q; }\nvoid g() { using = a.b + 1 ; }\n");
    assert_eq!(statement(&facts, 0), "static const I = I + I -> .q ;");
    assert_eq!(statement(&facts, 1), "I = I . .b + 0 ;");
    let facts = read(LangDialect::Hlsl, "void f() { cbuffer a = b + c; typedef a = b + c; }");
    assert!(facts.bodies[0].statements.is_empty(), "a declaration is no statement");
}

#[test]
fn pragmas_count_where_the_preprocessor_reads_one() {
    let text = "#pragma warning(disable: 3206 3557 3206)
#if 0
#pragma warning(push; disable: 3557; error: 123; disable: 3557 456)
#endif
#/*p*/prag\\
ma warning( /* comment */ dis\\
able: 32\\
06 /* 99 */ 42)
#pragma warning(/* block
*/disable: 101)
#pragma warning(push; default: 1; once: 2; error: 3; pop)
#pragma message(\"warning(disable: 4)\")
#pragma warning(push /* ;disable: 5 */) // disable: 6
#define HIDDEN \\
#pragma warning(disable: 7)
// continued \\
#pragma warning(disable: 8)
/*
#pragma warning(disable: 9)
*/
string s = \"#pragma warning(disable: 10)\";
void real() {}
";
    let facts = read(LangDialect::Hlsl, text);
    assert_eq!(suppressions(&facts), [(1, "3206"), (1, "3557"), (3, "3557"), (3, "456"), (5, "3206"), (5, "42"), (9, "101")]);
    assert_eq!(functions(&facts), [("::real", 22)]);
    assert!(suppressions(&read(LangDialect::Gdshader, text)).is_empty());
}

/// An ignore holds to the end of the file, or to the `pop` behind it.
#[test]
fn a_warning_that_is_switched_off_is_an_ignore() {
    let ignores = |text: &str| {
        let facts = read(LangDialect::Hlsl, format!("{text}\nvoid f() {{}}\n"));
        facts.ignores.iter().map(|i| (i.line, i.codes.join(","), i.whole)).collect::<Vec<_>>()
    };
    let one = |line, codes: &str, whole| vec![(line, codes.to_owned(), whole)];
    assert_eq!(ignores("#pragma warning(disable: 3206)"), one(1, "3206", true));
    assert_eq!(ignores("# pragma /* c */ warn\\\ning(dis\\\nable: 3206 3557)"), one(1, "3206,3557", true));
    assert_eq!(ignores("#pragma warning(once: 1; disable: 3206)"), one(1, "3206", true));
    assert_eq!(ignores("#pragma warning(push; disable: 3206)\nvoid g() {}\n#pragma warning(pop)"), one(1, "3206", false));
    for text in ["#pragma warning(once: 3206)", "#pragma warning(error: 3206; default: 1)", "// #pragma warning(disable: 3206)", "#pragma pack_matrix(row_major)"] {
        assert_eq!(ignores(text), [], "{text}");
    }
}

/// A comment takes no part in a directive of WGSL, wherever it stands.
#[test]
fn a_comment_hides_no_diagnostic_that_is_switched_off() {
    let ignores = |text: &str| {
        let facts = read(LangDialect::Wgsl, format!("{text}\nfn f() {{}}\n"));
        facts.ignores.iter().map(|i| (i.codes.join(","), i.whole)).collect::<Vec<_>>()
    };
    for (form, whole) in [("diagnostic~(~off~,~a.b~)~;", true), ("@~diagnostic~(~off~,~a.b~)", false)] {
        for gap in ["", " ", "/* c */", "/* /* c */ */\n", "// c\n"] {
            assert_eq!(ignores(&form.replace('~', gap)), [("a.b".to_owned(), whole)], "{form} {gap:?}");
        }
    }
    for text in ["// diagnostic(off, a);", "/* diagnostic(off, a); */", "diagnostic(info /* off, */, a);"] {
        assert_eq!(ignores(text), [], "{text}");
    }
}

/// Both readers count the lines of the file, not those of the joined text.
#[test]
fn hidden_line_ends_join_words_and_keep_the_lines_of_the_file() {
    let facts = read(LangDialect::Hlsl, "/* \u{3bb}\n*/ #define A /*\n\n*/ x\nvoid sha\\ \t\nde() {\n  a.lo\\\nng = b\x0b+ c;\n}\nvoid last() { }\n");
    assert_eq!(functions(&facts), [("::shade", 5), ("::last", 10)]);
    assert_eq!(facts.bodies[0].end_line, 9);
    assert_eq!(statement(&facts, 0), "I . .long = I + I ;");
}

/// The apostrophe hides the first comment from the reader of comments, but not from the reader of directives.
#[test]
fn a_comment_behind_an_apostrophe_ends_where_the_next_one_ends() {
    let facts = read(LangDialect::Hlsl, "#error don't /* x\n { /* y\n */ void f() { a = b + c; }\n");
    assert_eq!((functions(&facts), facts.token_count), (vec![("::f", 3)], 12));
}

#[test]
fn a_branch_that_is_never_compiled_holds_no_function() {
    for condition in ["#if 0", "#/**/if 0", "#if /* off\n */ 0", "#i\\\nf 0"] {
        let text = format!("{condition}\nvoid gone() {{ }}\n#endif\nvoid run() {{ int x = 1; }}");
        for dialect in BOTH {
            let facts = read(dialect, &text);
            assert_eq!(functions(&facts), [("::run", text.lines().count() as u32)], "{text}");
            assert_eq!(facts.token_count, 11);
        }
    }
}

#[test]
fn bytes_that_are_no_text_are_an_error_and_not_an_empty_file() {
    for dialect in BOTH {
        for (raw, cause) in [(&b"void f() { }\xff"[..], "invalid-utf8"), (b"void f() { }\0", "nul-byte")] {
            let facts = read(dialect, raw);
            assert_eq!(facts.errors.iter().map(|e| e.cause.as_str()).collect::<Vec<_>>(), [cause]);
        }
    }
}

#[test]
fn a_test_file_has_tokens_and_no_functions() {
    let facts = read_as(LangDialect::Hlsl, FileRole::Test, "#pragma warning(disable: 1)\nvoid f() { }");
    assert_eq!((facts.bodies.len(), suppressions(&facts).len(), facts.token_count), (0, 0, 6));
}

#[test]
fn a_text_that_ends_anywhere_is_read_without_a_panic() {
    const SIZE: usize = 1 << 20;
    for unit in ["/*", "\\\n"] {
        for dialect in BOTH {
            read(dialect, unit.repeat(SIZE / unit.len()));
        }
    }
    let whole = "#if A\n#pragma warning(disable: 1)\nnamespace N { struct S : B { float4 f(int a[2]) const : C { return \"s\" + 'c'; } }; }\n#endif /* x\n*/\\\n// y";
    for end in 0..=whole.len() {
        for dialect in BOTH {
            read(dialect, &whole[..end]);
        }
    }
}


/// How many places of a file may hold a function that nobody can read.
fn unread(facts: &FileFacts) -> u32 {
    facts.directives.iter().filter(|d| d.kind == "unreadable").map(|d| d.detail.parse::<u32>().expect("a number")).sum()
}

#[test]
fn macros_of_the_file_are_read_where_they_make_a_function() {
    for (text, expected) in [
        ("#define OPEN {\nfloat f() OPEN\nreturn 1;\n}", ("::f", 2)),
        ("#define CLOSE }\nfloat f() {\nreturn 1;\nCLOSE", ("::f", 2)),
        ("#define DECL(n) float n() {\nDECL(f)\nreturn 1;\n}", ("::f", 2)),
        ("#define OPEN {\n#define DECL(n) float n() OPEN\n#define F(n) DECL(n)\nF(f)\nreturn 1;\n}", ("::f", 4)),
        ("#define EMPTY\nfloat f() EMPTY {\nreturn 1;\n}", ("::f", 2)),
        ("#define NAME g\n#undef NAME\n#define NAME f\nfloat NAME() {\nreturn 1;\n}", ("::f", 4)),
        ("#ifdef A\n#define OPEN {\n#else\n#define OPEN {\n#endif\nfloat f() OPEN\nreturn 1;\n}", ("::f", 6)),
        ("#ifndef GUARD\n#define GUARD\n#define OPEN {\nfloat f() OPEN\n}\n#endif", ("::f", 4)),
        ("#define OPEN {\n#if 0\n#undef OPEN\n#endif\nfloat f() OPEN\n}", ("::f", 5)),
    ] {
        for dialect in BOTH {
            let facts = read(dialect, text);
            assert_eq!((functions(&facts), unread(&facts)), (vec![expected], 0), "{text}");
        }
    }
}

#[test]
fn array_returns_specializations_and_operators_are_functions() {
    let godot = read(LangDialect::Gdshader, "float[2] f() {\nreturn float[2](0.0, 1.0);\n}\nvec3[N] g(vec3 v) { }");
    assert_eq!(functions(&godot), [("::f", 1), ("::g", 4)]);
    let hlsl = read(LangDialect::Hlsl, "template<typename T> T f(T x) { return x; }\ntemplate<> float f<float>(float x) {\nreturn x;\n}
struct S { S operator+(S o) { return o; } float operator()(int i) { return 1; } float operator[](int i) { return 1; } };");
    let names = ["::f", "::f#2", "::S::operator+", "::S::operator", "::S::operator[]"];
    assert_eq!(functions(&hlsl).iter().map(|f| f.0).collect::<Vec<_>>(), names);
}

#[test]
fn a_struct_in_a_signature_does_not_open_the_body_for_macros() {
    let text = "struct V { float a; };\n#define STEP x = x + 1; y = y * 2;\nfloat f(struct V i) {\nSTEP\nSTEP\n}";
    for text in [text.to_owned(), text.replace("struct V i", "V i"), text.replace("f(struct V i)", "f(struct V i, V j)")] {
        assert_eq!(read(LangDialect::Hlsl, &text).bodies[0].body_tokens, 2, "{text}");
    }
}

#[test]
fn a_specialized_struct_keeps_its_functions() {
    let text = "template<> struct S<float> { float f() { return 1; } };\nstruct S<2> : B<float> { float g() { return 1; } };\nstruct S<int> h() { }";
    assert_eq!(functions(&read(LangDialect::Hlsl, text)), [("::S::f", 1), ("::S::g", 2), ("::h", 3)]);
}

#[test]
fn a_function_that_only_some_definitions_of_a_macro_make_is_counted() {
    for (text, functions, places) in [
        ("#ifdef A\n#define F float f() { return 1; }\n#else\n#define F float g() { return 1; }\n#endif\nF\nfloat c() { }", 1, 1),
        ("#ifdef A\n#define F BODY(f)\n#else\n#define F BODY(g)\n#endif\n#define BODY(n) float n() { return 1; }\nF", 0, 1),
        ("#ifdef A\n#define F(n) float n() { return 1; }\n#endif\nF(a)\nfloat c() { }", 1, 1),
        ("#ifdef A\n#define T half\n#else\n#define T float\n#endif\nT c() { return 1; }", 1, 0),
        ("#ifdef A\n#define STEP { x = 1; }\n#else\n#define STEP { if (x) { y = 1; } }\n#endif\nfloat c() { STEP }", 1, 0),
    ] {
        for dialect in BOTH {
            let facts = read(dialect, text);
            assert_eq!((facts.bodies.len(), unread(&facts)), (functions, places), "{text}");
        }
    }
}

fn spans(facts: &FileFacts) -> Vec<(&str, u32, u32)> {
    facts.bodies.iter().map(|body| (body.symbol.as_str(), body.start_line, body.end_line)).collect()
}

#[test]
fn a_function_ends_with_its_own_brace() {
    for (text, expected) in [
        ("float a() { return 1; } float b() {\nreturn 2;\n}", vec![("::a", 1, 1), ("::b", 1, 3)]),
        ("float v; float a() {\nreturn v;\n}", vec![("::a", 1, 3)]),
        ("float a() {\n#if 0\n}\n#endif\nreturn 1;\n}", vec![("::a", 1, 6)]),
    ] {
        for dialect in BOTH {
            assert_eq!(spans(&read(dialect, text)), expected, "{text}");
        }
    }
}

#[test]
fn a_body_keeps_the_macros_that_the_author_wrote() {
    let facts = read(LangDialect::Hlsl, "#define V float3(1, 2, 3)\n#define LOOP for (;;) { x = x + 1; }\nvoid f() { x = x + V; LOOP }");
    assert_eq!((facts.bodies[0].body_tokens, statement(&facts, 0).as_str()), (7, "I = I + I ;"));
}

#[test]
fn what_cannot_be_read_is_counted() {
    for (text, functions, places) in [
        // Each use of a macro that is a whole function.
        ("#define F(n) float n() { return 1; }\nF(a)\nF(b)\nfloat c() { return 1; }", 1, 2),
        // Macros of other files: the head, one brace, or both.
        ("KERNEL(a) { return 1; }", 0, 1),
        ("float a() OPEN\nreturn 1;\n}", 0, 2),
        ("DECL(a)\nfloat b() { return 1; }", 1, 1),
        ("DECL(a);", 0, 1),
        ("DECL(a)", 0, 1),
        ("float a() {\nreturn 1;\nCLOSE", 0, 1),
        // The file does not say which of the two is taken.
        ("#ifdef A\n#define OPEN {\n#else\n#define OPEN ;\n#endif\nfloat a() OPEN\n}", 0, 2),
        ("#ifdef A\n#define OPEN {\n#endif\nfloat a() OPEN\n}", 0, 2),
        ("#ifdef A\n#define SIG float f()\n#else\n#define SIG float g()\n#endif\nSIG { x = 1; }", 0, 1),
        // A word of another file for a whole head.
        ("HEAD { x = 1; }", 0, 1),
        ("static HEAD { if (a) { b(); } }", 0, 1),
        // A macro that never ends.
        ("#define A B\n#define B A\nfloat a() A { }", 0, 1),
    ] {
        for dialect in BOTH {
            let facts = read(dialect, text);
            assert_eq!((facts.bodies.len(), unread(&facts)), (functions, places), "{text}");
        }
    }
}

#[test]
fn declarations_that_hold_no_function_are_not_counted() {
    let hlsl = read(LangDialect::Hlsl, "cbuffer P : register(b0, space1) { float4 t : packoffset(c0); };
Texture2D<float4> tex : register(t0);
SamplerState s : register(s0) { Filter = LINEAR; };
static float4 lut[2] = { float4(0,0,0,1), float4(1,1,1,1) }, one = make(1);
[numthreads(8, 8, 1)] void main(uint3 id : SV_DispatchThreadID) { }
struct S { float4 p : SV_Position; float4 f() const; } both;
float4 proto(float2 uv : TEXCOORD) : SV_Target0;
technique T { pass P { VertexShader = compile vs_3_0 main(); SetPixelShader(CompileShader(ps_5_0, main())); } }
technique { pass { ZEnable = true; } }
sampler2D old = sampler_state { Texture = (tex); };
BlendState b { BlendEnable[0] = TRUE; };
enum { A, B }; enum class E : int { C }; interface I { float f(); };
#ifdef Q
#define HALF half
#define ZERO { 0, 0 }
#else
#define HALF float
#define ZERO { 0.0, 0.0 }
#endif
static HALF zero[2] = ZERO;
CBUFFER_START(UnityPerMaterial)
float4 _Color; UNITY_DEFINE_INSTANCED_PROP(float4, _Tint)
CBUFFER_END
TEXTURE2D(_Map); SAMPLER(sampler_Map);
struct Varyings { UNITY_FOG_COORDS(1) float4 p : SV_POSITION; };
");
    let godot = read(LangDialect::Gdshader, "shader_type spatial;
uniform sampler2D a : source_color, filter_linear;
uniform float b : hint_range(0, 1, 0.1) = 0.5;
const vec2 c[2] = { vec2(0.0), vec2(1.0) };
float proto(float x);
");
    assert_eq!((unread(&hlsl), unread(&godot)), (0, 0));
}

#[test]
fn every_function_is_read_or_counted() {
    let function = "float f(float x) { return x; }";
    for (head, tail, functions) in [
        ("struct S {", "};", 1),
        ("template<> struct S<(3>2)> {", "};", 0),
        ("struct {", "} s;", 0),
        ("namespace A::B {", "}", 0),
        ("cbuffer P {", "}", 0),
        ("extern \"C\" {", "}", 0),
        ("UNKNOWN struct S FOREIGN {", "};", 0),
        ("float x[1] = {", "};", 0),
        ("{", "}", 0),
        ("template<> float f<(3>2)>(float x) {", "}", 0),
        ("template<int N = 3> float f<(3>2)>(float x) : A : B {", "}", 0),
        ("float f() -> float {", "}", 0),
    ] {
        let facts = read(LangDialect::Hlsl, format!("{head} {function} {tail}\nvoid last() {{ }}"));
        assert_eq!((facts.bodies.len(), unread(&facts)), (functions + 1, 1 - functions as u32), "{head}");
    }
}

#[test]
fn a_macro_can_join_two_words() {
    let facts = read(LangDialect::Hlsl, "#define DECL(n, m) float n##_##m()\nDECL(f, g) {\nreturn 1;\n}");
    assert_eq!((spans(&facts), unread(&facts)), (vec![("::f_g", 2, 4)], 0));
}

#[test]
fn a_shader_in_an_old_encoding_is_measured() {
    for dialect in BOTH {
        let facts = read(dialect, b"// f\xfcr\r\nfloat a() {\r\nreturn 1;\r\n}\r\n");
        assert_eq!((functions(&facts), facts.errors.len()), (vec![("::a", 2)], 0));
    }
}
