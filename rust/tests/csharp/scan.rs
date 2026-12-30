//! The reader of C# names against recorded answers of goodfence 0.18.0, against code of which a person said what
//! stands where, and against hostile files.
use super::*;
use serde_json::{Value, json};

/// Each line: a source, then its declarations, requests and errors as goodfence 0.18.0 answers them. That release did
/// not know that a property hides a name as a field does.
const ANSWERS: &str = include_str!("answers.jsonl");
/// Members in which every `EditorApi` stands for a type.
const TYPES: &str = include_str!("types.txt");
/// Statements in which every `EditorApi` stands for a value.
const VALUES: &str = include_str!("values.txt");

/// `A::B` in code. Goodfence 0.18.0 says nothing about it, so an `extern alias` hid what stands behind it.
fn is_behind_alias(op: &Op) -> bool {
    op.tag == "cs-qualified" && op.flags & (ALIASED | UNCERTAIN) != 0
}

fn answer(src: &str) -> Value {
    let mut ops = read(src);
    ops.requests.retain(|op| !is_behind_alias(op) && !matches!(op.tag, "cs-name" | "cs-call"));
    ops.declarations.retain(|op| !matches!(op.tag, "cs-extension" | "cs-method"));
    let declared = |o: &Op| json!([o.tag, o.line, o.offset, o.operand, o.flags]);
    // Goodfence 0.18.0 does not tell the name of an attribute from others.
    let requested = |o: &Op| json!([o.tag, o.line, o.offset, o.operand, o.name.as_deref().map(without_arity).filter(|name| *name != o.operand), o.context[..3].join("#"), o.flags & !ATTRIBUTE]);
    json!([
        src,
        ops.declarations.iter().map(declared).collect::<Vec<_>>(),
        ops.requests.iter().map(requested).collect::<Vec<_>>(),
        ops.errors.iter().map(|e| json!([e.cause, e.line])).collect::<Vec<_>>(),
    ])
}

fn causes(src: &str) -> Vec<String> {
    read(src).errors.into_iter().map(|e| e.cause).collect()
}

fn operands(src: &str) -> Vec<String> {
    let ops = read(src);
    assert_eq!(ops.errors, [], "{src}");
    ops.requests.into_iter().filter(|o| !matches!(o.tag, "cs-name" | "cs-call")).map(|o| o.operand).collect()
}

#[test]
fn recorded_answers_are_the_same() {
    let (mut count, mut compound) = (0, 0);
    for line in ANSWERS.lines() {
        let mut expected: Value = serde_json::from_str(line).unwrap();
        let mut found = answer(expected[0].as_str().unwrap());
        // Goodfence 0.18.0 calls `using A = (B, C.D[]);` and `using A::B;` unknown and then sees `C.D` in the first. Both
        // stand for the line here.
        let is_compound = |op: &&Value| op[0] != "cs-qualified" && op[4].is_null() && op[6].as_u64().unwrap() & u64::from(UNCERTAIN) != 0;
        let place = |op: &Value| (op[2].as_u64().unwrap(), op[2].as_u64().unwrap() + "using unsafe ".len() as u64 + op[3].as_str().unwrap().len() as u64);
        let places: Vec<_> = expected[2].as_array().unwrap().iter().filter(is_compound).map(place).collect();
        for ops in [&mut expected[2], &mut found[2]] {
            let ops = ops.as_array_mut().unwrap();
            let count = ops.len();
            ops.retain(|op| !places.iter().any(|&(from, to)| (from..to).contains(&op[2].as_u64().unwrap())));
            assert!(count >= ops.len() + places.len());
        }
        assert_eq!(found, expected);
        count += 1;
        compound += places.len();
    }
    assert_eq!((count, compound), (181, 12));
}

#[test]
fn an_alias_of_a_compound_type_has_the_names_in_it() {
    let names = |src: &str| read(src).requests.into_iter().filter(|op| op.tag != "cs-name").map(|op| (op.tag, op.name.unwrap(), op.flags)).collect::<Vec<_>>();
    for (src, expected) in [
        ("using A = N.T[];", &["N.T"][..]), ("using A = N.T?;", &["N.T"]), ("using unsafe A = N.T*[,];", &["N.T"]),
        ("using A = (N.T Left, int Right, (M.S<int>[], string) Rest);", &["N.T", "M.S`1"]),
        ("using unsafe A = delegate* unmanaged[Cdecl]<N.T, M.S*, void>;", &["N.T", "M.S"]),
        ("using A = (int X, int Y);", &[""]), ("using A = int;", &[""]), ("using A = object[];", &[""]),
    ] {
        assert_eq!(names(src), expected.iter().map(|name| ("cs-alias", (*name).to_owned(), 0)).collect::<Vec<_>>(), "{src}");
    }
    assert_eq!(names("using A = (global::N.T, M.S);"), [("cs-alias", "N.T".into(), ABSOLUTE), ("cs-alias", "M.S".into(), 0)]);
    assert_eq!(names("using static A::B.C;"), [("cs-static", "A.B.C".into(), ALIASED)]);
}

/// `code` in a class in which `EditorApi` is a field, a parameter or a local. A type also has to be found where only
/// members can stand.
fn bound(binding: &str, code: &str, is_type: bool) -> String {
    let is_indexer = code.contains("this[int i] {");
    let is_property = code.starts_with("object F() =>");
    match binding {
        "parameter" if is_indexer => format!("class C(object EditorApi) {{ {code} }}"),
        "local" if is_indexer => {
            let accessor = if code.contains("get {") { "get {" } else { "set {" };
            format!("class C {{ {} }}", code.replacen(accessor, &format!("{accessor} object EditorApi;"), 1))
        }
        "parameter" if is_property => format!("class C {{ {} }}", code.replacen("F()", "F(object EditorApi)", 1)),
        "field" if is_type || is_indexer || is_property => format!("class C {{ object EditorApi; {code} }}"),
        "field" => format!("class C {{ object EditorApi; void Run() {{ {code} }} }}"),
        "parameter" => format!("class C {{ void Run(object EditorApi) {{ {code} }} }}"),
        "property" => bound("field", code, is_type).replacen("object EditorApi;", "public override object EditorApi { get; set; }", 1),
        "getter" => bound("field", code, is_type).replacen("object EditorApi;", "object EditorApi => a;", 1),
        _ => format!("class C {{ void Run() {{ object EditorApi; {code} }} }}"),
    }
}

/// What hides each `EditorApi.` of `code`, and how many there have to be.
fn hidden_by(binding: &str, code: &str, is_type: bool) -> (Vec<String>, usize, String) {
    let src = bound(binding, code, is_type);
    let place = src.find("EditorApi").unwrap() + 1;
    let found = read(&src).requests.into_iter().filter(|o| o.operand.starts_with("EditorApi."));
    (found.map(|o| o.context[2].clone()).collect(), code.matches("EditorApi.").count(), place.to_string())
}

#[test]
fn no_variable_hides_a_type() {
    for code in TYPES.lines() {
        for binding in ["field", "parameter", "local", "property", "getter"] {
            let (found, count, _) = hidden_by(binding, code, true);
            assert_eq!(found, vec!["0"; count], "{binding}: {code}");
            assert_ne!(count, 0);
        }
    }
}

#[test]
fn every_variable_hides_a_value() {
    for code in VALUES.lines() {
        for binding in ["field", "parameter", "local", "property", "getter"] {
            let (found, count, place) = hidden_by(binding, code, false);
            assert_eq!(found, vec![place; count], "{binding}: {code}");
            assert_ne!(count, 0);
        }
    }
}

#[test]
fn a_property_hides_nothing_outside_of_its_type() {
    let hides = |src: &str| read(src).requests.iter().any(|op| op.operand == "Db.Run" && op.context[2] != "0");
    assert!(hides("class A { object Db { get; } void F() { Db.Run(); } }"));
    assert!(!hides("class B { object Db { get; } } class A { void F() { Db.Run(); } }"));
    assert!(!hides("class A {\n#if X\nobject Db { get; }\n#endif\nvoid F() { Db.Run(); } }"));
    assert!(!hides("class A { object I.Db { get; } void F() { Db.Run(); } }"));
    // With the name of its type it does not hide what the type offers.
    for own in ["Db Db { get; }", "public App.Db? Db => null;", "Lazy<Db> Db { get; }"] {
        assert!(!hides(&format!("class A {{ {own} void F() {{ Db.Run(); }} }}")), "{own}");
    }
}

/// `code` with `EditorApi` alone where a member of it stood.
fn without_members(code: &str) -> String {
    let mut parts = code.split("EditorApi.");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |out, part| out + "EditorApi" + part.trim_start_matches(|c: char| c.is_alphanumeric() || c == '_'))
}

fn is_told_as_type(src: &str) -> bool {
    read(src).requests.iter().any(|op| op.tag == "cs-name" && op.operand == "EditorApi")
}

#[test]
fn a_value_without_a_dot_is_never_told_as_a_type() {
    let told: Vec<_> = VALUES.lines().map(without_members).filter(|code| is_told_as_type(&format!("class C {{ void Run() {{ {code} }} }}"))).collect();
    assert_eq!(told, [""; 0]);
}

#[test]
fn a_type_without_a_dot_is_told_where_no_value_can_stand() {
    let told = |code: &str| is_told_as_type(&format!("class C {{ {code} }}"));
    for code in [
        "EditorApi x;", "EditorApi? P { get; set; }", "static async EditorApi F() { }", "void F(int a, EditorApi b) { }", "EditorApi this[int i] => 0;",
        "List<EditorApi[]> x;", "Map<int, (EditorApi, int)> x;", "object F() => new EditorApi();", "object F() => new EditorApi[3];",
        "object F() => (EditorApi)x;", "object F() => typeof(EditorApi);", "object F() => x as EditorApi;", "bool F() => x is EditorApi;",
        "void F() { foreach (EditorApi x in y) { } }", "void F() { try { } catch (EditorApi) { } }", "void F() { G(out EditorApi x); }",
        "int F() => v switch { EditorApi { } => 1 };", "int F() => v switch { EditorApi => 1 };", "bool F() => x is not EditorApi;", "bool F() => x is A.B or EditorApi;", "class D : EditorApi { }", "class D<T> where T : EditorApi { }", "EditorApi<int> x;",
    ] {
        assert!(told(code), "{code}");
    }
    // Limits: these could be values.
    for code in ["(EditorApi, int) x;", "EditorApi* x;", "string F() => nameof(EditorApi);", "void F() { switch (x) { case EditorApi: break; } }"] {
        assert!(!told(code), "{code}");
    }
}

#[test]
fn a_ref_struct_as_type_argument_is_no_declaration() {
    let src = "class C<T> where T : A.B, allows ref struct { D.E x; } ref struct S { }";
    assert_eq!(operands(src), ["A.B", "D.E"]);
    let names: Vec<_> = read(src).declarations.into_iter().map(|o| o.operand).collect();
    assert_eq!(names, ["C", "S"]);
}

#[test]
fn an_alias_has_its_decoded_name() {
    let ops = read("using @\\u0041b\u{200b} = X.Y; using Z.W;");
    let aliases: Vec<_> = ops.requests.iter().map(|o| o.alias.as_deref()).collect();
    assert_eq!(aliases, [Some("Ab"), None]);
}

#[test]
fn a_name_behind_an_alias_is_a_request_wherever_it_stands() {
    let uses = [
        "[A::N.T] class C { }", "class C : A::N.T { }", "class C { A::N.T x; }", "class C { void F() { A::N.T.Run(); } }",
        "class C { object x = typeof(A::N.T); }", "class C { string x = nameof(A::N.T); }", "class C { List<A::N.T> x; }",
        "A::N.T.Run();", "class C { void F(object A) { A::N.T.Run(); } }", "class C { A::T x; }",
    ];
    for (head, flag) in [("extern alias A; ", UNCERTAIN), ("using A = B.C; ", ALIASED), ("", ALIASED)] {
        for code in uses {
            let ops = read(&format!("{head}{code}"));
            let found: Vec<_> = ops.requests.iter().filter(|op| op.tag == "cs-qualified").collect();
            assert_eq!(ops.errors, [], "{head}{code}");
            assert!(matches!(&found[..], [op] if is_behind_alias(op) && op.flags & !ATTRIBUTE == flag && op.context[2] == "0"), "{head}{code}");
        }
    }
    assert_eq!(operands("extern alias A; class C { global::N.T x; }"), ["global::N.T"]);
}

#[test]
fn an_attribute_is_told_from_what_looks_like_one() {
    let is_attribute = |code: &str| read(code).requests.iter().any(|op| op.operand.ends_with("N.T") && op.flags & ATTRIBUTE != 0);
    for code in [
        "[N.T] class C { }", "[assembly: N.T]", "[A, N.T(1)] class C { }", "[A][N.T] class C { }", "class C { [N.T] int x; }",
        "class C { [return: N.T] int F() => 1; }", "class C { void F(int a, [N.T] int b) { } }", "class C<[N.T] X> { }",
        "class C { object f = [N.T] () => 1; }", "class C { object f = [N.T] x => 1; }", "[L::N.T] class C { }", "class C { int P { [N.T] get; } }",
    ] {
        assert!(is_attribute(code), "{code}");
    }
    for code in [
        "[N.@T] class C { }", "[A(N.T)] class C { }", "class C { int F() => a[N.T]; }", "class C { int[] a = [N.T]; }", "class C { int[] a = [1, N.T]; }",
        "class C { object x = new int[N.T]; }", "class C { object x = new D { [N.T] = 1 }; }", "unsafe struct C { fixed byte b[N.T]; }",
        "class C { bool F() => x is [N.T]; }", "class C { void F() { G([N.T]); } }", "class C { int F() => a ? [N.T] : [N.T]; }", "class C { N.T x; }",
    ] {
        assert!(!is_attribute(code), "{code}");
    }
}

#[test]
fn an_extern_alias_holds_only_where_it_is_declared() {
    let is_assembly = |code: &str| read(code).requests.iter().any(|op| op.operand == "A::T" && op.flags & UNCERTAIN != 0);
    for code in ["extern alias A; class C { A::T x; }", "extern alias A; namespace N { class C { A::T x; } }", "namespace N { extern alias A; namespace M { class C { A::T x; } } }"] {
        assert!(is_assembly(code), "{code}");
    }
    for code in ["namespace N { extern alias A; } namespace M { class C { A::T x; } }", "namespace N { extern alias A; } class C { A::T x; }", "namespace N { extern alias A; } namespace N { class C { A::T x; } }"] {
        assert!(!is_assembly(code), "{code}");
    }
    // The scopes are the places 3 and 35.
    assert!(!is_assembly("  namespace N { extern alias A; } namespace M { class C { A::T x; } }"));
}

#[test]
fn only_the_editor_guard_makes_an_import_editor_only() {
    let is_editor = |src: &str| read(src).requests.iter().map(is_editor_only).collect::<Vec<_>>();
    assert_eq!(is_editor("#if UNITY_EDITOR\nusing A.B;\n#endif\nusing C.D;"), [true, false]);
    assert_eq!(is_editor("#if UNITY_EDITOR\nusing A.B;\n#else\nusing C.D;\n#endif"), [false, false]);
    assert_eq!(is_editor("#if UNITY_EDITOR\nusing A.B;\n#endif\n#define UNITY_EDITOR"), [false]);
}

#[test]
fn long_names_are_errors_and_not_lost() {
    assert_eq!(operands(&format!("using {};", "é".repeat(4096))).len(), 1);
    assert_eq!(causes(&format!("using {};", "é".repeat(4097))), ["cs-invalid-operand"]);
    assert_eq!(causes(&format!("class {} {{ }}", "a".repeat(8193))), ["cs-invalid-operand"]);
    let nested = format!("using {}int{};", "A<".repeat(4000), ">".repeat(4000));
    assert_eq!(causes(&nested), ["cs-invalid-operand"]);
}

#[test]
fn conditions_nest_only_so_deep() {
    let nest = |n: usize| format!("{}A.B();\n{}using ;", "#if X\n".repeat(n), "#endif\n".repeat(n));
    assert_eq!(causes(&nest(512)), ["cs-incomplete-using"]);
    let ops = read(&nest(513));
    assert_eq!(ops.errors, [error("cs-conditional-cap", 513)]);
    assert_eq!(ops.requests, []);
}

/// Work counted in token reads would miss walks over indexes, so this looks at what a deep or long file gives back.
/// A walk that recursed or started over at each level would overflow the stack or not come to an end.
#[test]
fn hostile_files_are_read_to_the_end() {
    const N: usize = 20_000;
    let around = |open: &str, close: &str| format!("class C {{ object v = {}A.B{}; }} class D {{ E.F x; }}", open.repeat(N), close.repeat(N));
    for (open, close) in [("(", ")"), ("[", "]"), ("a<", ">"), ("a=>", ""), ("{", "}"), ("(x)=>", ""), ("a?", ":b"), ("!", "")] {
        let found = operands(&around(open, close));
        assert_eq!(found.last().map(String::as_str), Some("E.F"), "{open}");
        assert!(found.iter().any(|o| o == "A.B"), "{open}");
    }
    for broken in ["(", "{", "[", "a<", "a=>", "namespace a{", "class a{", "using ", "(x) where ", "$\"{", "@", "\\", "a!", "a.", "x is (", "#if"] {
        read(&broken.repeat(N));
    }
    read(&format!("{}A.B{}", "$\"{".repeat(N), "}\"".repeat(N)));
}

#[test]
fn many_namespaces_keep_their_scopes_apart() {
    let src = "namespace a {".repeat(3000) + "A.B();" + &"}".repeat(3000) + "namespace b { A.B(); }";
    let ops = read(&src);
    let last = ops.requests.last().unwrap();
    assert_eq!((last.context[0].as_str(), last.context[1].as_str()), ("b", "42007"));
    assert!(ops.errors.iter().all(|e| e.cause == "cs-invalid-operand"));
    assert!(!ops.errors.is_empty());
}
