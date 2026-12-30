#![forbid(unsafe_code)]

//! Per-language rules, keyword tables, RFC 7693 BLAKE2s-64, and `facts/1` canonical digest helpers.

use crate::cfamily::tokens::{JsRole, Tok, TokKind, has_js_line_break};
use crate::facts_types::LangDialect;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyKind {
    Rust,
    Wgsl,
    Cpp,
    CSharp,
    Swift,
    Kotlin,
    JsTs,
    Hlsl,
    Gdshader,
}

#[derive(Clone, Copy, Debug)]
pub struct LexOpts {
    pub nested_block_comments: bool,
    pub wgsl: bool,
    pub shader_numbers: bool,
    pub cpp_raw_strings: bool,
    pub csharp_strings: bool,
    pub template_strings: bool,
    pub preproc_lines: bool,
    pub single_quote_string: bool,
    pub js_regex_literals: bool,
    pub typescript: bool,
    pub jsx: bool,
    pub swift_strings: bool,
    pub kotlin_strings: bool,
    /// `<!--`, and `-->` at the start of a line, begin a comment, as in a script that is no module.
    pub html_comments: bool,
}

impl LexOpts {
    pub const fn default_opts() -> Self {
        Self {
            nested_block_comments: false,
            wgsl: false,
            shader_numbers: false,
            cpp_raw_strings: false,
            csharp_strings: false,
            template_strings: false,
            preproc_lines: false,
            single_quote_string: false,
            js_regex_literals: false,
            typescript: false,
            jsx: false,
            swift_strings: false,
            kotlin_strings: false,
            html_comments: false,
        }
    }

    pub const fn for_dialect(dialect: LangDialect) -> Option<Self> {
        let mut o = Self::default_opts();
        match dialect {
            LangDialect::Python2 => return None,
            LangDialect::Rust => {
                o.nested_block_comments = true;
            }
            LangDialect::Wgsl => {
                o.wgsl = true;
                o.shader_numbers = true;
            }
            LangDialect::Hlsl | LangDialect::Gdshader => {
                o.preproc_lines = true;
                o.shader_numbers = true;
            }
            LangDialect::C => {
                o.cpp_raw_strings = false;
                o.preproc_lines = true;
            }
            LangDialect::Cpp => {
                o.cpp_raw_strings = true;
                o.preproc_lines = true;
            }
            LangDialect::CSharp => {
                o.csharp_strings = true;
                o.preproc_lines = true;
            }
            LangDialect::Swift => {
                o.nested_block_comments = true;
                o.swift_strings = true;
            }
            LangDialect::Kotlin => {
                o.nested_block_comments = true;
                o.kotlin_strings = true;
            }
            LangDialect::JavaScript | LangDialect::Jsx => {
                o.template_strings = true;
                o.single_quote_string = true;
                o.js_regex_literals = true;
                o.jsx = true;
                o.typescript = false;
            }
            LangDialect::TypeScript => {
                o.template_strings = true;
                o.single_quote_string = true;
                o.js_regex_literals = true;
                o.jsx = false;
                o.typescript = true;
            }
            LangDialect::Tsx => {
                o.template_strings = true;
                o.single_quote_string = true;
                o.js_regex_literals = true;
                o.jsx = true;
                o.typescript = true;
            }
        }
        Some(o)
    }

    pub const fn strict_dot(&self) -> bool {
        self.swift_strings || self.kotlin_strings || self.csharp_strings
    }
}

pub const fn family_of(dialect: LangDialect) -> Option<FamilyKind> {
    match dialect {
        LangDialect::Python2 => None,
        LangDialect::Rust => Some(FamilyKind::Rust),
        LangDialect::Wgsl => Some(FamilyKind::Wgsl),
        LangDialect::Hlsl => Some(FamilyKind::Hlsl),
        LangDialect::Gdshader => Some(FamilyKind::Gdshader),
        LangDialect::C | LangDialect::Cpp => Some(FamilyKind::Cpp),
        LangDialect::CSharp => Some(FamilyKind::CSharp),
        LangDialect::Swift => Some(FamilyKind::Swift),
        LangDialect::Kotlin => Some(FamilyKind::Kotlin),
        LangDialect::JavaScript | LangDialect::Jsx | LangDialect::TypeScript | LangDialect::Tsx => {
            Some(FamilyKind::JsTs)
        }
    }
}

pub const fn match_default_multi_op(bytes: &[u8]) -> usize {
    let b0 = bytes[0];
    let b1 = bytes[1];
    let b2 = bytes[2];
    match b0 {
        b'=' => match b1 {
            b'=' if b2 == b'=' => 3,
            b'=' | b'>' => 2,
            _ => 1,
        },
        b'!' => match b1 {
            b'=' if b2 == b'=' => 3,
            b'=' => 2,
            _ => 1,
        },
        b'>' => match b1 {
            b'>' if b2 == b'>' || b2 == b'=' => 3,
            b'=' | b'>' => 2,
            _ => 1,
        },
        b'<' => match b1 {
            b'<' if b2 == b'=' => 3,
            b'=' | b'<' => 2,
            _ => 1,
        },
        b'.' => match b1 {
            b'.' if b2 == b'=' || b2 == b'.' => 3,
            b'.' => 2,
            _ => 1,
        },
        b'&' => if b1 == b'&' || b1 == b'=' { 2 } else { 1 },
        b'|' => if b1 == b'|' || b1 == b'=' { 2 } else { 1 },
        b':' => if b1 == b':' { 2 } else { 1 },
        b'-' => if matches!(b1, b'>' | b'=' | b'-') { 2 } else { 1 },
        b'+' => if matches!(b1, b'=' | b'+') { 2 } else { 1 },
        b'?' => if matches!(b1, b'?' | b'.') { 2 } else { 1 },
        b'*' | b'/' | b'%' | b'^' if b1 == b'=' => { 2 },
        _ => 1,
    }
}

pub const fn match_rust_multi_op(bytes: &[u8]) -> usize {
    let b0 = bytes[0];
    let b1 = bytes[1];
    let b2 = bytes[2];
    match b0 {
        b'.' => match b1 {
            b'.' if b2 == b'=' => 3,
            b'.' => 2,
            _ => 1,
        },
        b'<' => if matches!(b1, b'=' | b'<') { 2 } else { 1 },
        b'>' => if matches!(b1, b'=' | b'>') { 2 } else { 1 },
        b'=' => if matches!(b1, b'=' | b'>') { 2 } else { 1 },
        b'!' => if b1 == b'=' { 2 } else { 1 },
        b'&' => if b1 == b'&' { 2 } else { 1 },
        b'|' => if b1 == b'|' { 2 } else { 1 },
        b':' => if b1 == b':' { 2 } else { 1 },
        b'-' => if matches!(b1, b'>' | b'=') { 2 } else { 1 },
        b'+' | b'*' | b'/' if b1 == b'=' => { 2 },
        _ => 1,
    }
}

pub fn is_type_kw(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Cpp => matches!(s, "class" | "struct" | "namespace" | "enum"),
        FamilyKind::CSharp => matches!(s, "class" | "struct" | "record" | "namespace" | "interface" | "enum"),
        FamilyKind::Kotlin => matches!(s, "class" | "interface" | "object"),
        FamilyKind::Swift => matches!(s, "class" | "struct" | "enum" | "protocol" | "extension"),
        FamilyKind::JsTs => matches!(s, "class" | "interface" | "namespace" | "enum"),
        FamilyKind::Wgsl | FamilyKind::Gdshader => s == "struct",
        FamilyKind::Hlsl => matches!(s, "struct" | "class" | "namespace"),
        FamilyKind::Rust => false,
    }
}

pub fn is_fn_kw(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Wgsl => s == "fn",
        FamilyKind::JsTs => s == "function",
        FamilyKind::Swift => s == "func",
        FamilyKind::Kotlin => s == "fun",
        _ => false,
    }
}

pub fn is_decl_kw(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Rust => matches!(
            s,
            "use" | "const" | "static" | "type" | "struct" | "enum" | "trait" | "impl" | "mod" | "fn" | "pub" | "extern" | "#"
        ),
        FamilyKind::Wgsl => matches!(s, "struct" | "alias" | "fn"),
        FamilyKind::Hlsl | FamilyKind::Gdshader => {
            matches!(s, "struct" | "class" | "namespace" | "cbuffer" | "tbuffer" | "typedef")
        }
        FamilyKind::Cpp => matches!(
            s,
            "typedef" | "using" | "namespace" | "struct" | "class" | "enum" | "template" | "extern"
        ),
        FamilyKind::CSharp => matches!(
            s,
            "using" | "namespace" | "class" | "struct" | "interface" | "enum" | "record" | "delegate"
        ),
        FamilyKind::Swift | FamilyKind::Kotlin => matches!(
            s,
            "import" | "package" | "class" | "struct" | "enum" | "protocol" | "interface" | "object" | "extension" | "typealias"
        ),
        FamilyKind::JsTs => matches!(
            s,
            "import" | "export" | "type" | "interface" | "enum" | "class" | "namespace" | "declare"
        ),
    }
}

pub fn is_ctrl_kw(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Rust => matches!(s, "if" | "else" | "for" | "while" | "loop" | "match" | "let"),
        FamilyKind::Wgsl => matches!(
            s,
            "if" | "else" | "switch" | "case" | "default" | "for" | "while" | "loop" | "continuing"
        ),
        FamilyKind::Hlsl | FamilyKind::Gdshader => matches!(s, "if" | "else" | "for" | "while" | "do" | "switch"),
        FamilyKind::Cpp => matches!(s, "if" | "else" | "for" | "while" | "do" | "switch" | "try" | "catch"),
        FamilyKind::CSharp => matches!(
            s,
            "if" | "else" | "for" | "foreach" | "while" | "do" | "switch" | "try" | "catch" | "lock" | "using"
        ),
        FamilyKind::Swift | FamilyKind::Kotlin => matches!(
            s,
            "if" | "else" | "for" | "while" | "repeat" | "switch" | "when" | "guard" | "try" | "catch" | "let" | "var" | "val"
        ),
        FamilyKind::JsTs => matches!(
            s,
            "if" | "else" | "for" | "while" | "do" | "switch" | "try" | "catch" | "const" | "let" | "var"
        ),
    }
}

pub fn is_kept_kw(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Rust => matches!(
            s,
            "let" | "mut" | "if" | "else" | "match" | "for" | "in" | "while" | "loop" | "return"
                | "break" | "continue" | "as" | "ref" | "move" | "unsafe" | "async" | "await" | "true" | "false"
        ),
        FamilyKind::Wgsl => {
            is_ctrl_kw(FamilyKind::Wgsl, s)
                || matches!(s, "return" | "break" | "continue" | "discard" | "let" | "var" | "const" | "true" | "false")
        }
        FamilyKind::Hlsl | FamilyKind::Gdshader => {
            is_ctrl_kw(lang, s)
                || matches!(
                    s,
                    "case" | "default" | "return" | "break" | "continue" | "discard" | "const" | "static" | "true" | "false"
                )
        }
        FamilyKind::Cpp => matches!(
            s,
            "if" | "else" | "for" | "while" | "do" | "switch" | "case" | "default" | "return"
                | "break" | "continue" | "goto" | "try" | "catch" | "throw" | "const" | "constexpr"
                | "static" | "auto" | "true" | "false" | "nullptr" | "sizeof" | "new" | "delete"
        ),
        FamilyKind::CSharp => matches!(
            s,
            "if" | "else" | "for" | "foreach" | "in" | "while" | "do" | "switch" | "case" | "default"
                | "return" | "break" | "continue" | "try" | "catch" | "finally" | "throw" | "yield"
                | "await" | "async" | "var" | "new" | "null" | "true" | "false" | "is" | "as" | "ref" | "out"
        ),
        FamilyKind::Swift | FamilyKind::Kotlin => matches!(
            s,
            "if" | "else" | "for" | "in" | "while" | "repeat" | "switch" | "when" | "case" | "default"
                | "guard" | "return" | "break" | "continue" | "try" | "catch" | "throw" | "defer"
                | "let" | "var" | "val" | "true" | "false" | "nil" | "null" | "is" | "as" | "await" | "async"
        ),
        FamilyKind::JsTs => matches!(
            s,
            "if" | "else" | "for" | "of" | "in" | "while" | "do" | "switch" | "case" | "default"
                | "return" | "break" | "continue" | "try" | "catch" | "finally" | "throw" | "yield"
                | "await" | "async" | "const" | "let" | "var" | "new" | "null" | "undefined" | "true" | "false"
                | "typeof" | "instanceof" | "void"
        ),
    }
}

pub fn is_member_op(lang: FamilyKind, s: &str) -> bool {
    match lang {
        FamilyKind::Rust | FamilyKind::Wgsl | FamilyKind::CSharp => s == ".",
        FamilyKind::Cpp | FamilyKind::Hlsl | FamilyKind::Gdshader => matches!(s, "." | "->"),
        FamilyKind::Swift | FamilyKind::Kotlin | FamilyKind::JsTs => matches!(s, "." | "?."),
    }
}

pub fn is_non_fn_header_kw(s: &str) -> bool {
    matches!(
        s,
        "if" | "else" | "for" | "foreach" | "while" | "switch" | "catch" | "lock" | "using" | "fixed"
            | "checked" | "unchecked" | "synchronized" | "when" | "guard" | "repeat" | "return" | "throw"
            | "yield" | "await" | "new" | "delete" | "sizeof" | "typeof" | "decltype" | "alignof"
            | "public" | "private" | "protected" | "internal" | "static" | "virtual" | "override"
            | "abstract" | "sealed" | "readonly" | "partial" | "unsafe" | "extern" | "const"
            | "constexpr" | "inline" | "explicit" | "friend"
    )
}

pub fn is_cs_not_type(s: &str) -> bool {
    is_non_fn_header_kw(s)
        || matches!(
            s,
            "is" | "as" | "in" | "await" | "async" | "or" | "and" | "not" | "when" | "case" | "out" | "ref"
                | "switch" | "with" | "else" | "select" | "from" | "let" | "join" | "on" | "equals" | "by"
                | "into" | "orderby" | "group" | "delegate"
        )
}

pub fn is_cs_not_fn_name(s: &str) -> bool {
    matches!(
        s,
        "bool" | "byte" | "sbyte" | "char" | "decimal" | "double" | "float" | "int" | "uint" | "nint"
            | "nuint" | "long" | "ulong" | "short" | "ushort" | "object" | "string" | "dynamic" | "void"
            | "delegate"
    )
}

pub fn is_operator_symbol(s: &str, csharp: bool) -> bool {
    if csharp && s == ">>>" {
        return true;
    }
    matches!(
        s,
        "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "~" | "!" | "=" | "<" | ">" | "<=" | ">=" | "<<"
            | ">>" | "==" | "!=" | "+=" | "-=" | "*=" | "/=" | "%=" | "^=" | "&=" | "|=" | "<<=" | ">>="
            | "++" | "--" | "&&" | "||" | "," | "->"
    )
}

pub fn is_js_regex_prev_kw(s: &str) -> bool {
    matches!(
        s,
        "return" | "throw" | "case" | "in" | "instanceof" | "typeof" | "void" | "delete" | "yield"
            | "await" | "new" | "else" | "do" | "export" | "default"
    )
}

pub fn is_js_expr_brace_kw(s: &str) -> bool {
    s == "extends" || (is_js_regex_prev_kw(s) && !matches!(s, "else" | "do" | "export"))
}

pub fn is_js_expr_brace_op(s: &str) -> bool {
    matches!(
        s,
        "(" | "[" | "=" | "," | "?" | "&&" | "||" | "??" | "+" | "-" | "*" | "**" | "/" | "%" | "&"
            | "|" | "^" | "~" | "!" | "==" | "!=" | "===" | "!==" | "<" | "<=" | ">" | ">=" | "<<"
            | ">>" | ">>>" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^="
    )
}

pub fn is_jsx_prev_op(s: &str) -> bool {
    matches!(s, "(" | "[" | "{" | "," | ";" | "=" | "=>" | ":" | "?" | "&&" | "||" | "??" | "!")
}

pub fn is_jsts_decl_start(raw: &str, prev: &str) -> bool {
    let decl = matches!(
        raw,
        "function" | "export" | "import" | "class" | "interface" | "type" | "const" | "let" | "var"
            | "async" | "declare" | "namespace" | "enum" | "abstract" | "private" | "protected"
            | "public" | "readonly" | "override" | "static" | "if" | "for" | "while" | "switch"
            | "try" | "return" | "throw"
    );
    decl && !(matches!(raw, "import" | "readonly") && is_jsts_type_cont(prev))
}

pub fn is_jsts_type_prefix(s: &str) -> bool {
    matches!(s, ":" | "|" | "&" | "<" | "," | "=>" | "?" | "is" | "extends" | "keyof")
}

pub fn is_jsts_type_cont(s: &str) -> bool {
    is_jsts_type_prefix(s) || matches!(s, "." | "readonly")
}

pub fn is_jsts_type_suffix(s: &str) -> bool {
    is_jsts_type_cont(s) || matches!(s, ">" | ">>" | ">>>" | "[")
}

pub(super) fn is_js_type_word(s: &str) -> bool {
    matches!(s, "typeof" | "keyof" | "readonly" | "unique" | "infer")
}

pub(super) fn is_js_not_operand(s: &str) -> bool {
    is_js_type_word(s)
        || matches!(
            s,
            "as" | "satisfies" | "extends" | "implements" | "in" | "instanceof" | "is" | "return"
                | "case" | "default" | "new" | "await" | "yield" | "delete" | "throw" | "else"
                | "do" | "type" | "interface" | "class" | "let" | "const" | "var" | "export"
        )
}

pub(super) fn is_js_expr_prefix(s: &str) -> bool {
    matches!(
        s,
        "as" | "await" | "delete" | "extends" | "in" | "instanceof" | "new" | "satisfies" | "typeof" | "void" | "yield"
    )
}

pub(super) fn is_js_as_type_stop(s: &str) -> bool {
    matches!(
        s,
        "," | "=" | ";" | "&&" | "||" | "??" | "?" | ":" | "+" | "-" | "*" | "/" | "%" | "**"
            | "==" | "!=" | "===" | "!==" | "<" | "<=" | ">" | ">=" | "in" | "instanceof"
    )
}

pub(super) fn is_js_after_expr_close(s: &str) -> bool {
    matches!(
        s,
        "&&" | "||" | "??" | "?" | ":" | "," | ")" | "]" | "." | "?." | "*" | "%" | "**" | "=="
            | "!=" | "===" | "!==" | "instanceof" | "=>" | "extends"
    )
}

pub(super) fn is_js_stmt_prefix(s: &str) -> bool {
    matches!(s, "return" | "throw" | "else" | "do" | "case" | "default" | "of" | "export")
}

pub(super) fn is_js_expr_start(s: &str) -> bool {
    matches!(s, "[" | "{" | "!" | "~" | "+" | "-" | "++" | "--" | "<" | ">" | "/" | "/=" | "..." | "#" | "@")
}

pub(super) fn is_js_modifier(s: &str) -> bool {
    matches!(
        s,
        "readonly" | "declare" | "public" | "private" | "protected" | "static" | "abstract" | "override" | "accessor"
    )
}

pub(super) fn is_js_annotation_lead(s: &str) -> bool {
    is_js_modifier(s) || matches!(s, "let" | "const" | "var" | "(" | "," | "{" | ";")
}

pub(super) fn is_js_type_list_stop(s: &str) -> bool {
    matches!(
        s,
        "+" | "-" | "*" | "/" | "%" | "**" | "??" | "!" | "~" | "++" | "--" | "<=" | ">=" | "<<"
            | "^" | "?." | "..." | "@" | "#" | "in" | "instanceof" | "as" | "satisfies" | "class"
            | "function" | "await" | "yield" | "delete" | "new" | "+=" | "-=" | "*=" | "/=" | "%="
            | "**=" | "|=" | "&=" | "^=" | "<<=" | ">>=" | ">>>=" | "&&=" | "||=" | "??="
    )
}

pub(super) fn is_js_type_inner_stop(s: &str) -> bool {
    if matches!(s, "+" | "-" | "..." | "in" | "as") {
        return false;
    }
    is_js_type_list_stop(s) || matches!(s, "&&" | "||" | "==" | "!=" | "===" | "!==")
}

pub(super) fn is_js_type_prefix_word(s: &str) -> bool {
    is_js_type_word(s) || matches!(s, "extends" | "is" | "asserts" | "in" | "as" | "import")
}

pub(super) fn is_js_void_type_next(s: &str) -> bool {
    matches!(s, "," | ">" | ">>" | ">>>" | "|" | "&" | ")" | "]" | "}" | "=" | "?" | ":" | ";" | "=>" | "extends")
}

pub(super) fn is_js_stmt_word(s: &str) -> bool {
    matches!(
        s,
        "return" | "if" | "for" | "while" | "do" | "switch" | "throw" | "try" | "const" | "let"
            | "var" | "break" | "continue" | "debugger"
    )
}

// JS group and expression context shared by tokenization and JSX lookahead.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JsGroupKind {
    Plain,
    Hole,
    Expression,
    Object,
}

pub(super) struct JsGroup {
    close: u8,
    kind: JsGroupKind,
    ternaries: usize,
    angles: usize,
    headers: Vec<bool>,
}

impl JsGroup {
    pub(super) fn new(close: u8, kind: JsGroupKind) -> Self {
        Self { close, kind, ternaries: 0, angles: 0, headers: Vec::new() }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JsParenKind {
    None,
    For,
    Other,
}

#[inline]
pub(super) fn tok_is(src: &str, tok: Option<Tok>, s: &str) -> bool {
    tok.is_some_and(|t| t.slice(src) == s)
}

#[inline]
fn tok_is_member_access(src: &str, tok: Option<Tok>) -> bool {
    tok.is_some_and(|t| matches!(t.slice(src), "." | "?." | "#"))
}

fn js_after_for_of(src: &str, prev: Option<Tok>, before: Option<Tok>, for_head: bool) -> bool {
    for_head
        && tok_is(src, prev, "of")
        && before.is_some_and(|b| b.kind == TokKind::Ident || matches!(b.slice(src), "]" | "}"))
}

fn js_expression_brace(src: &str, pad: &[u8], prev: Option<Tok>, before: Option<Tok>, start: usize) -> bool {
    let Some(p) = prev else {
        return false;
    };
    if matches!(p.js_role, JsRole::ExprColon | JsRole::Hole) {
        return true;
    }
    let ps = p.slice(src);
    if is_js_expr_brace_op(ps) {
        return !matches!(p.js_role, JsRole::TypeClose | JsRole::JsxClose | JsRole::NonNull);
    }
    p.kind == TokKind::Ident
        && p.js_role != JsRole::TypeWord
        && is_js_expr_brace_kw(ps)
        && !tok_is_member_access(src, before)
        && (!matches!(ps, "return" | "yield") || !has_js_line_break(src, pad, p.end, start))
}

pub(super) struct JsPosition<'a> {
    pub(super) src: &'a str,
    pub(super) pad: &'a [u8],
    pub(super) prev: Option<Tok>,
    pub(super) prev2: Option<Tok>,
    pub(super) start: usize,
    pub(super) control_close: bool,
    pub(super) for_head: bool,
}

pub(super) fn js_group_role(
    pos: JsPosition<'_>,
    raw: &str,
    kind: TokKind,
    prev3: Option<Tok>,
    groups: &mut Vec<JsGroup>,
    typescript: bool,
    hole: bool,
) -> JsRole {
    let JsPosition { src, pad, prev, prev2, start, control_close, for_head } = pos;
    let g_idx = groups.len() - 1;
    if kind == TokKind::Ident && matches!(raw, "class" | "function") && !tok_is_member_access(src, prev) {
        let (before, earlier) = if tok_is(src, prev, "async") { (prev2, prev3) } else { (prev, prev2) };
        let expr = js_expression_brace(src, pad, before, earlier, start)
            && !(tok_is(src, before, "default") && tok_is(src, earlier, "export"));
        groups[g_idx].headers.push(expr);
        return JsRole::None;
    }
    if kind == TokKind::Ident && raw == "void" && typescript && tok_is(src, prev, ":") && !groups[g_idx].headers.is_empty() {
        return JsRole::TypeWord;
    }
    if kind != TokKind::Op {
        return JsRole::None;
    }
    if raw == "{" && hole {
        groups.push(JsGroup::new(b'}', JsGroupKind::Hole));
        return JsRole::Hole;
    }
    if raw == "{" {
        let role = if !groups[g_idx].headers.is_empty()
            && groups[g_idx].angles == 0
            && !(typescript && prev.is_some_and(|p| matches!(p.slice(src), ":" | "|" | "&")))
        {
            if groups[g_idx].headers.pop().unwrap_or(false) { JsRole::Expression } else { JsRole::None }
        } else if js_expression_brace(src, pad, prev, prev2, start) || js_after_for_of(src, prev, prev2, for_head) {
            JsRole::Object
        } else {
            JsRole::None
        };
        let gkind = match role {
            JsRole::Expression => JsGroupKind::Expression,
            JsRole::Object => JsGroupKind::Object,
            _ => JsGroupKind::Plain,
        };
        groups.push(JsGroup::new(b'}', gkind));
        return role;
    }
    if raw == "(" || raw == "[" {
        groups.push(JsGroup::new(if raw == "(" { b')' } else { b']' }, JsGroupKind::Plain));
    } else if raw.len() == 1 && raw.as_bytes()[0] == groups[g_idx].close && groups.len() > 1 {
        let popped = groups.pop().unwrap();
        if matches!(popped.kind, JsGroupKind::Object | JsGroupKind::Expression) {
            return JsRole::ExprClose;
        }
        if control_close {
            return JsRole::ControlClose;
        }
    } else if raw == "?" {
        groups[g_idx].ternaries += 1;
    } else if raw == ":" {
        if prev.is_some_and(|p| matches!(p.slice(src), "class" | "function")) && !groups[g_idx].headers.is_empty() {
            groups[g_idx].headers.pop();
        }
        if groups[g_idx].ternaries > 0 {
            groups[g_idx].ternaries -= 1;
            return JsRole::ExprColon;
        }
        if groups[g_idx].kind == JsGroupKind::Object {
            return JsRole::ExprColon;
        }
    } else if typescript && raw == "<" && prev.is_some_and(|p| p.kind == TokKind::Ident || groups[g_idx].angles > 0) {
        groups[g_idx].angles += 1;
    } else if matches!(raw, ">" | ">>" | ">>>") && groups[g_idx].angles >= raw.len() {
        groups[g_idx].angles -= raw.len();
        return JsRole::TypeClose;
    } else if raw == "=" && prev.is_some_and(|p| matches!(p.slice(src), "class" | "function")) && !groups[g_idx].headers.is_empty() {
        groups[g_idx].headers.pop();
    } else if matches!(raw, "&&" | "||" | "==" | "!=" | "===" | "!==") || (raw == "=" && groups[g_idx].headers.is_empty()) {
        groups[g_idx].angles = 0;
    } else if raw == ";" {
        groups[g_idx].angles = 0;
        groups[g_idx].ternaries = 0;
        groups[g_idx].headers.clear();
    } else if typescript
        && raw == "!"
        && prev.is_some_and(|p| p.js_role != JsRole::ControlClose && !has_js_line_break(src, pad, p.end, start))
    {
        let p = prev.unwrap();
        let ps = p.slice(src);
        let non_null = matches!(p.kind, TokKind::Num | TokKind::Str | TokKind::Regex)
            || matches!(p.js_role, JsRole::ExprClose | JsRole::TypeClose | JsRole::JsxClose | JsRole::NonNull)
            || matches!(ps, ")" | "]")
            || (p.kind == TokKind::Ident && (!is_js_regex_prev_kw(ps) || tok_is_member_access(src, prev2)));
        if non_null {
            return JsRole::NonNull;
        }
    }
    JsRole::None
}

pub(super) fn can_start_js_regex(pos: JsPosition<'_>, jsx: bool) -> bool {
    let JsPosition { src, pad, prev, prev2, start: cur_pos, control_close, for_head } = pos;
    if jsx && pad[cur_pos + 1] == b'>' && prev.is_some_and(|p| matches!(p.slice(src), "}" | ">")) {
        return false;
    }
    let Some(p) = prev else {
        return true;
    };
    if p.kind == TokKind::Ident {
        let ps = p.slice(src);
        if ps == "of" {
            return js_after_for_of(src, prev, prev2, for_head);
        }
        return is_js_regex_prev_kw(ps) && !tok_is_member_access(src, prev2);
    }
    if p.kind == TokKind::Op {
        if p.end == cur_pos && p.slice(src) == "<" {
            return false;
        }
        return !matches!(p.js_role, JsRole::ExprClose | JsRole::TypeClose | JsRole::JsxClose | JsRole::NonNull)
            && (control_close || !matches!(p.slice(src), ")" | "]" | "++" | "--"));
    }
    false
}

pub(super) fn update_js_parens(src: &str, ch: &str, prev: Option<Tok>, prev2: Option<Tok>, parens: &mut Vec<JsParenKind>) -> bool {
    if ch == "(" {
        let ctrl = if let Some(p) = prev {
            let ps = p.slice(src);
            if matches!(ps, "if" | "while" | "for" | "with" | "switch" | "catch") && !tok_is_member_access(src, prev2) {
                if ps == "for" { JsParenKind::For } else { JsParenKind::Other }
            } else if ps == "await" && tok_is(src, prev2, "for") {
                JsParenKind::For
            } else {
                JsParenKind::None
            }
        } else {
            JsParenKind::None
        };
        parens.push(ctrl);
        false
    } else if ch == ")" {
        parens.pop().is_some_and(|k| k != JsParenKind::None)
    } else if ch == ";" {
        if let Some(last) = parens.last_mut()
            && *last == JsParenKind::For {
                *last = JsParenKind::Other;
            }
        false
    } else {
        false
    }
}

pub(super) fn can_start_jsx(src: &str, prev: Option<Tok>, prev2: Option<Tok>) -> bool {
    let Some(p) = prev else {
        return true;
    };
    if p.kind == TokKind::Ident {
        return is_js_regex_prev_kw(p.slice(src)) && !tok_is_member_access(src, prev2);
    }
    p.kind == TokKind::Op && p.js_role != JsRole::NonNull && is_jsx_prev_op(p.slice(src))
}

pub fn is_swift_decl_start(s: &str) -> bool {
    matches!(
        s,
        "func" | "var" | "let" | "class" | "struct" | "enum" | "protocol" | "extension" | "typealias"
            | "associatedtype" | "init" | "deinit" | "subscript" | "import" | "public" | "private"
            | "fileprivate" | "internal" | "open" | "static" | "mutating" | "nonmutating" | "override"
            | "final" | "required" | "convenience" | "actor" | "nonisolated" | "indirect" | "@"
    )
}

pub fn blake2s_8(data: &[u8]) -> [u8; 8] {
    crate::blake2s::blake2s(data)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Canonical Python `json.dumps(s, ensure_ascii=True)` string serializer.
pub fn write_cjson_str(out: &mut String, s: &str) {
    use std::fmt::Write;
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x80 => out.push(c),
            c if (c as u32) <= 0xffff => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let mut u16buf = [0u16; 2];
                for u in c.encode_utf16(&mut u16buf) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
        }
    }
    out.push('"');
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StmtFact {
    pub key8: [u8; 8],
    pub token_count: u32,
    pub norm_tokens: Vec<String>,
}

pub fn compute_body_digest(stmts: &[StmtFact]) -> (u32, String) {
    use std::fmt::Write;
    let mut hasher = Sha256::new();
    let mut total: u32 = 0;
    let mut line = String::new();
    for stmt in stmts {
        total += stmt.token_count;
        line.clear();
        line.push('[');
        let key_hex = hex_encode(&stmt.key8);
        write_cjson_str(&mut line, &key_hex);
        let _ = write!(line, ",{},[", stmt.token_count);
        for (idx, tok) in stmt.norm_tokens.iter().enumerate() {
            if idx > 0 {
                line.push(',');
            }
            write_cjson_str(&mut line, tok);
        }
        line.push_str("]]\n");
        hasher.update(line.as_bytes());
    }
    (total, hex_encode(&hasher.finalize()))
}
