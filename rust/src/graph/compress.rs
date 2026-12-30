//! Files that were packed into fewer lines to stay below the size limit.
//!
//! The measure is taken from the tokens and the lines they stand on. Layout changes which line a token is on and never
//! which tokens there are, so a packed file still shows its whole content.
use crate::{
    cfamily::{
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily, lex_rust, lex_wgsl_shader_tokens},
        tokens::JsRole,
    },
    facts_types::{FileRole, LangDialect, PaddedSource, count_lines},
    python,
    types::{FenceResult, Problem},
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    ops::Range,
};

const MAX_BYTES: usize = 16 << 20;
const MAX_TOKENS: i64 = 2_000_000;
const MAX_NESTING: usize = 128;
/// From this share of equal content on, a deleted and an added file are one file that moved.
const MOVED_PERCENT: usize = 90;
/// Git's own limit (`diff.renameLimit`): it compares at most as many pairs as this number of files on both sides makes.
/// Equal files do not count. Above the limit, only they are one file that moved.
const MOVED_FILES: usize = 1000;

/// A changed file on both sides. A file that was moved is there twice, once without `old` and once without `new`.
pub struct Change<'a> {
    pub lang: &'a str,
    pub path: &'a str,
    pub old: Option<Cow<'a, [u8]>>,
    pub new: Option<Cow<'a, [u8]>>,
}

impl Change<'_> {
    /// How the file is read. `None`: its language is not measured.
    fn dialect(&self) -> Option<LangDialect> {
        Some(match self.lang {
            "python" => LangDialect::Python2,
            "rust" => LangDialect::Rust,
            "wgsl" => LangDialect::Wgsl,
            "hlsl" => LangDialect::Hlsl,
            "gdshader" => LangDialect::Gdshader,
            "cpp" if suffix(self.path) == "c" => LangDialect::C,
            "cpp" => LangDialect::Cpp,
            "jsts" => match suffix(self.path).to_ascii_lowercase().as_str() {
                "ts" | "mts" | "cts" => LangDialect::TypeScript,
                "tsx" => LangDialect::Tsx,
                _ => LangDialect::Jsx,
            },
            _ => return None,
        })
    }

    /// Only a file of the same kind can be the past of a moved one.
    fn kind(&self) -> Option<(LangDialect, String)> {
        let dialect = self.dialect()?;
        let suffix = if dialect.is_shader() { suffix(self.path).to_ascii_lowercase() } else { String::new() };
        Some((dialect, suffix))
    }
}

fn suffix(path: &str) -> &str {
    path.rsplit_once('.').map_or("", |(_, suffix)| suffix)
}

/// A token as the measure sees it. Every literal is a `0`, so that a long text does not look like dense code.
struct Word<'a> {
    line: u32,
    raw: Cow<'a, str>,
    name: bool,
}

/// One line with too much on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Dense {
    excess: i64,
    tokens: i64,
    line: std::cmp::Reverse<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Metrics {
    lines: i64,
    tokens: i64,
    /// Lines that the content would take at a usual width.
    units: i64,
    /// Units above the lines that have code.
    excess: i64,
    /// Statements that follow another one on the same line.
    joins: i64,
    /// Calls that follow another one on the same line behind a comma.
    calls: i64,
    densest: Vec<Dense>,
}

impl std::fmt::Display for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { lines, tokens, units, excess, joins, calls, .. } = self;
        write!(f, "L={lines} T={tokens} Q={units} E={excess} P={joins} C={calls}")
    }
}

/// Tokens that fit on one line of the language, and the tokens per line of the limit that no file may have.
fn density(dialect: LangDialect) -> (i64, i64) {
    match dialect {
        LangDialect::Python2 | LangDialect::Rust => (36, 12),
        LangDialect::C | LangDialect::Cpp => (40, 14),
        dialect if dialect.is_shader() => (48, 14),
        _ => (48, 10),
    }
}

fn ceil(count: i64, by: i64) -> i64 {
    (count + by - 1) / by
}

#[derive(Default)]
struct Row {
    tokens: i64,
    width: i64,
    joins: i64,
    calls: i64,
}

/// What stands before the current token on its line.
#[derive(Clone, Copy, PartialEq)]
enum Before {
    Nothing,
    Semicolon,
    /// A comma behind a closing bracket, outside of brackets.
    Comma,
    /// The name behind such a comma.
    Name,
}

/// Each stream has brackets of its own; the lines are those of the file.
fn count(streams: &[Vec<Word<'_>>]) -> Result<BTreeMap<u32, Row>, String> {
    let mut rows = BTreeMap::<u32, Row>::new();
    let mut total = 0;
    for stream in streams {
        let mut open: Vec<&str> = Vec::new();
        let (mut last_line, mut last, mut before) = (0, "", Before::Nothing);
        for word in stream {
            total += 1;
            if total > MAX_TOKENS {
                return Err("compression token limit exceeded".into());
            }
            let raw = &*word.raw;
            if word.line != last_line {
                (last, before) = ("", Before::Nothing);
            }
            let row = rows.entry(word.line).or_default();
            row.tokens += 1;
            row.width += raw.chars().take(32).count() as i64;
            row.joins += i64::from(before == Before::Semicolon && !matches!(raw, ";" | ")" | "]" | "}"));
            row.calls += i64::from(before == Before::Name && raw == "(");
            let statements = open.last().is_none_or(|bracket| *bracket == "{");
            before = match raw {
                ";" if statements => Before::Semicolon,
                "," if statements && last == ")" => Before::Comma,
                _ if before == Before::Comma && word.name => Before::Name,
                _ => Before::Nothing,
            };
            match raw {
                "(" | "[" | "{" if open.len() == MAX_NESTING => return Err("compression nesting limit exceeded".into()),
                "(" | "[" | "{" => open.push(raw),
                ")" | "]" | "}" => _ = open.pop(),
                _ => {}
            }
            (last_line, last) = (word.line, raw);
        }
    }
    Ok(rows)
}

fn measure(dialect: LangDialect, path: &str, raw: &[u8]) -> Result<Metrics, String> {
    if raw.len() > MAX_BYTES {
        return Err("compression file byte limit exceeded".into());
    }
    let text = if dialect == LangDialect::Python2 {
        python::active::decode_python_text(raw)
    } else {
        let text = String::from_utf8_lossy(raw);
        text.strip_prefix('\u{feff}').unwrap_or(&text).replace("\r\n", "\n").replace('\r', "\n")
    };
    let rows = match dialect {
        LangDialect::Python2 => count(&python_words(path, &text)?)?,
        LangDialect::C | LangDialect::Cpp | LangDialect::Hlsl | LangDialect::Gdshader => {
            let joined = Joined::of(&text, dialect == LangDialect::Cpp);
            count(&joined.words(dialect)?)?
        }
        _ => {
            let text = PaddedText::from_string(text);
            let (toks, holes) = match (dialect, LexOpts::for_dialect(dialect)) {
                (LangDialect::Wgsl, _) => (lex_wgsl_shader_tokens(&text)?, vec![]),
                (LangDialect::Rust, _) | (_, None) => (lex_rust(&text), vec![]),
                (_, Some(opts)) => lex_cfamily(&text, &opts, true),
            };
            let streams = [toks].into_iter().chain(holes);
            count(&streams.map(|toks| words(&toks, text.as_str(), |tok| tok.line)).collect::<Result<Vec<_>, _>>()?)?
        }
    };

    let (fit, _) = density(dialect);
    let mut all = Metrics { lines: i64::from(count_lines(raw)), ..Metrics::default() };
    for (&line, row) in &rows {
        let units = ceil(row.tokens, fit).max(ceil(row.width, 120)).max(if row.joins >= 2 { 1 + row.joins } else { 1 });
        all.tokens += row.tokens;
        all.units += units;
        all.joins += row.joins;
        all.calls += row.calls;
        all.densest.push(Dense { excess: units - 1, tokens: row.tokens, line: std::cmp::Reverse(line) });
    }
    all.excess = all.units - rows.len() as i64;
    all.densest.sort_unstable_by(|a, b| b.cmp(a));
    all.densest.truncate(3);
    Ok(all)
}

/// The words of C-like tokens. A literal or comment that never ends has swallowed code: nobody can count that.
fn words<'a>(toks: &[Tok], src: &'a str, line: impl Fn(&Tok) -> u32) -> Result<Vec<Word<'a>>, String> {
    let mut out = Vec::with_capacity(toks.len());
    for tok in toks {
        let raw = tok.raw(src);
        match tok.kind {
            TokKind::Comment if raw.starts_with("/*") && !(raw.len() >= 4 && raw.ends_with("*/")) => {
                return Err("unterminated block comment".into());
            }
            TokKind::Comment => continue,
            TokKind::Str | TokKind::Char if !raw.is_empty() && !is_closed(raw, tok.js_role == JsRole::JsxAttr) => {
                return Err("unterminated literal".into());
            }
            _ => {}
        }
        let literal = matches!(tok.kind, TokKind::Num | TokKind::Char | TokKind::Str | TokKind::Regex | TokKind::Preproc);
        let name = matches!(tok.kind, TokKind::Ident | TokKind::RawIdent);
        out.push(Word { line: line(tok), raw: if literal { "0" } else { raw }.into(), name });
    }
    Ok(out)
}

/// The delimiter of a raw string in C++, such as `x` in `R"x(..)x"`, and where its text begins.
fn cpp_raw(raw: &str) -> Option<(&str, usize)> {
    let body = ["u8", "u", "U", "L", ""].iter().find_map(|prefix| raw.strip_prefix(prefix)?.strip_prefix("R\""))?;
    let (delimiter, _) = body.split_once('(')?;
    let plain = delimiter.chars().count() <= 16 && !delimiter.contains(|c: char| c.is_whitespace() || matches!(c, ')' | '\\'));
    plain.then(|| (delimiter, raw.len() - body.len() + delimiter.len() + 1))
}

/// The number signs of a raw string in Rust and where its text begins.
fn rust_raw(raw: &str) -> Option<(&str, usize)> {
    let signs = raw.strip_prefix(['b', 'c']).unwrap_or(raw).strip_prefix('r')?;
    let text = signs.trim_start_matches('#').strip_prefix('"')?;
    let start = raw.len() - text.len();
    Some((&raw[raw.len() - signs.len()..start - 1], start))
}

fn is_closed(raw: &str, is_jsx: bool) -> bool {
    if let Some((delimiter, start)) = cpp_raw(raw) {
        return raw[start..].strip_suffix('"').and_then(|text| text.strip_suffix(delimiter)).is_some_and(|text| text.ends_with(')'));
    }
    if let Some((signs, start)) = rust_raw(raw) {
        return raw[start..].strip_suffix(signs).is_some_and(|text| text.ends_with('"'));
    }
    // Rust has byte and C strings.
    let quoted = raw.strip_prefix(['b', 'c']).unwrap_or(raw);
    let Some(quote) = quoted.chars().next() else { return false };
    let Some(text) = quoted[quote.len_utf8()..].strip_suffix(quote) else { return false };
    // JSX has no escapes: a path may end with a backslash.
    is_jsx || (text.len() - text.trim_end_matches('\\').len()).is_multiple_of(2)
}

/// The end of spaces and of comments within one line.
fn skip_blank(line: &str) -> usize {
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\x0b', '\x0c']);
        match rest.strip_prefix("/*").and_then(|comment| comment.split_once("*/")) {
            Some((comment, after)) if !comment.contains('\n') => rest = after,
            _ => return line.len() - rest.len(),
        }
    }
}

fn is_define(directive: &str) -> bool {
    let Some(rest) = directive.strip_prefix('#') else { return false };
    let after = rest[skip_blank(rest)..].strip_prefix("define");
    after.is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

fn literals_and_comments(src: &str, cpp: bool) -> Vec<(TokKind, Range<usize>)> {
    let opts = LexOpts { cpp_raw_strings: cpp, ..LexOpts::default_opts() };
    let toks = lex_cfamily(&PaddedText::from_string(src.to_owned()), &opts, false).0;
    let wanted = toks.iter().filter(|tok| matches!(tok.kind, TokKind::Comment | TokKind::Str));
    wanted.map(|tok| (tok.kind, tok.start..tok.end)).collect()
}

/// A text of the C preprocessor with every logical line on one line, and where in it a line of the file begins.
struct Joined {
    text: PaddedText,
    breaks: Vec<usize>,
}

impl Joined {
    fn of(src: &str, cpp: bool) -> Self {
        // A raw string keeps its backslashes.
        let mut kept = Vec::new();
        if cpp && src.contains("R\"") && src.contains("\\\n") {
            kept = literals_and_comments(src, true);
            kept.retain(|(kind, at)| *kind == TokKind::Str && cpp_raw(&src[at.clone()]).is_some());
        }
        let (mut text, mut breaks, mut from) = (String::with_capacity(src.len()), Vec::new(), 0);
        for (at, _) in src.match_indices("\\\n") {
            if !kept.iter().any(|(_, raw)| raw.contains(&at)) {
                text.push_str(&src[from..at]);
                breaks.push(text.len());
                from = at + 2;
            }
        }
        text.push_str(&src[from..]);
        let mut text = text.replace(['\x0b', '\x0c'], " ");

        // A directive goes on behind a comment of several lines.
        if text.contains("/*") && (text.contains('#') || text.contains("%:")) {
            for (kind, at) in literals_and_comments(&text, cpp) {
                if kind == TokKind::Comment && text[at.clone()].contains('\n') {
                    breaks.extend(text[at.clone()].match_indices('\n').map(|(end, _)| at.start + end + 1));
                    let blank = text[at.clone()].replace('\n', " ");
                    text.replace_range(at, &blank);
                }
            }
            breaks.sort_unstable();
        }
        // `%:` is another way to write `#`.
        let mut start = 0;
        while text.contains("%:") && start < text.len() {
            let sign = start + skip_blank(&text[start..]);
            if text[sign..].starts_with("%:") {
                text.replace_range(sign..sign + 2, "# ");
            }
            start = text[start..].find('\n').map_or(text.len(), |end| start + end + 1);
        }
        Self { text: PaddedText::from_string(text), breaks }
    }

    /// The code, and for each macro its text: a macro may open a bracket that only its user closes.
    fn words(&self, dialect: LangDialect) -> Result<Vec<Vec<Word<'_>>>, String> {
        let src = self.text.as_str();
        let opts = LexOpts::for_dialect(dialect).unwrap_or(LexOpts::default_opts());
        let line = |at: usize, line: u32| line + self.breaks.partition_point(|&start| start <= at) as u32;
        let toks = lex_cfamily(&self.text, &opts, false).0;
        let (macros, code): (Vec<Tok>, Vec<Tok>) =
            toks.into_iter().partition(|tok| tok.kind == TokKind::Preproc && is_define(tok.raw(src)));
        let mut streams = vec![words(&code, src, |tok| line(tok.start, tok.line))?];
        for directive in macros {
            let text = PaddedText::from_string(directive.raw(src).to_owned());
            let toks = lex_cfamily(&text, &LexOpts { preproc_lines: false, ..opts }, false).0;
            let own = words(&toks, text.as_str(), |tok| line(directive.start + tok.start, directive.line + tok.line - 1))?;
            streams.push(own.into_iter().map(|word| Word { raw: word.raw.into_owned().into(), ..word }).collect());
        }
        Ok(streams)
    }
}

/// Where a token of Python stands: in the text of an f-string or in one of its fields.
enum Place<'a> {
    Text(&'a str),
    /// The number of its stream, the open brackets, and whether the expression is over (`!r`, `=`).
    Field { stream: usize, open: usize, over: bool },
}

/// The code, and each expression in an f-string or t-string for itself.
fn python_words<'a>(path: &str, src: &'a str) -> Result<Vec<Vec<Word<'a>>>, String> {
    let mut raw = src.as_bytes().to_vec();
    let source = PaddedSource::from_vec(path, LangDialect::Python2, FileRole::Production, &mut raw);
    let facts = python::extract_python_v2(&source).map_err(|e| e.message)?;
    if facts.errors.iter().any(|error| error.cause == "parse-skipped") {
        return Err("lexical failure: this is no Python that can be read".into());
    }
    let mut streams = vec![vec![]];
    let mut places: Vec<Place<'_>> = Vec::new();
    let mut end = 0;
    for piece in python::active::readable_pieces(src) {
        let start = piece.raw.as_ptr() as usize - src.as_ptr() as usize;
        // Its beginning took this piece in: `1` `.` `5` is one number.
        if start < end {
            continue;
        }
        let stream = match places.last_mut() {
            Some(Place::Text(quote)) => {
                match piece.raw {
                    raw if piece.is_str && raw == *quote => _ = places.pop(),
                    "{" if !piece.is_str => {
                        places.push(Place::Field { stream: streams.len(), open: 0, over: false });
                        streams.push(vec![]);
                    }
                    "}" if !piece.is_str => _ = places.pop(),
                    _ => {}
                }
                continue;
            }
            Some(Place::Field { stream, open, over }) => {
                match piece.raw {
                    "}" if *open == 0 => {
                        places.pop();
                        continue;
                    }
                    ":" if *open == 0 => {
                        // The format ends with the field, never with a quote.
                        places.pop();
                        places.push(Place::Text(""));
                        continue;
                    }
                    "!" | "=" if *open == 0 => *over = true,
                    "(" | "[" | "{" => *open += 1,
                    ")" | "]" | "}" => *open -= 1,
                    _ => {}
                }
                if *over {
                    continue;
                }
                *stream
            }
            None => 0,
        };
        let (raw, name) = if piece.is_str {
            let quote = piece.raw.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            if piece.raw[..piece.raw.len() - quote.len()].contains(['f', 'F', 't', 'T']) {
                places.push(Place::Text(quote));
            }
            ("0", false)
        } else {
            let (len, is_number) = python_word(&src[start..]);
            end = start + len.max(piece.raw.len());
            (if is_number { "0" } else { &src[start..end] }, piece.is_ident)
        };
        streams[stream].push(Word { line: piece.line, raw: raw.into(), name });
    }
    for field in &mut streams[1..] {
        drop_grouping(field);
    }
    Ok(streams)
}

/// How far the operator or number at the start of `text` reaches, and whether it is a number.
fn python_word(text: &str) -> (usize, bool) {
    if let Some(operator) = ["...", "**", "//", "<<", ">>", "->"].iter().find(|operator| text.starts_with(**operator)) {
        return (operator.len(), false);
    }
    if !text.strip_prefix('.').unwrap_or(text).starts_with(|c: char| c.is_ascii_digit()) {
        return (0, false);
    }
    let decimal = !text.starts_with("0x") && !text.starts_with("0X");
    let (mut last, mut point) = (' ', false);
    let end = text.find(|c: char| {
        let sign = decimal && matches!(c, '+' | '-') && matches!(last, 'e' | 'E');
        let first_point = c == '.' && !point;
        point |= c == '.';
        last = c;
        !(sign || first_point || c.is_ascii_alphanumeric() || c == '_')
    });
    (end.unwrap_or(text.len()), true)
}

/// Round brackets around a whole field only group it. Those of a tuple or a generator are a part of the value.
fn drop_grouping(field: &mut Vec<Word<'_>>) {
    loop {
        let (mut depth, mut groups, mut close) = (0, true, 0);
        for (at, word) in field.iter().enumerate() {
            match &*word.raw {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                "," | "for" if depth == 1 => groups = false,
                _ => {}
            }
            if depth == 0 {
                close = at;
                break;
            }
        }
        if !groups || close < 2 || close + 1 != field.len() || field[0].raw != "(" {
            return;
        }
        field.pop();
        field.remove(0);
    }
}

/// Bytes for each distinct piece of a file. As in Git, a piece ends at a line end or after 64 bytes.
fn pieces(raw: &[u8]) -> HashMap<&[u8], usize> {
    let mut out = HashMap::new();
    for line in raw.split(|&byte| byte == b'\n') {
        for piece in line.strip_suffix(b"\r").unwrap_or(line).chunks(64) {
            *out.entry(piece).or_default() += piece.len();
        }
    }
    out
}

/// One side of a move: the number of its change, how it is read and what is in it.
struct Side<'a> {
    at: usize,
    kind: (LangDialect, String),
    raw: &'a [u8],
    pieces: HashMap<&'a [u8], usize>,
}

impl Side<'_> {
    fn is_like(&self, other: &Self) -> bool {
        let [size, theirs] = [self, other].map(|side| side.pieces.values().sum::<usize>());
        let enough = size.max(theirs) * MOVED_PERCENT;
        if self.kind != other.kind || size.min(theirs) * 100 < enough {
            return false;
        }
        let shared = |(piece, &n): (&&[u8], &usize)| other.pieces.get(piece).map_or(0, |&m| n.min(m));
        size > 0 && self.pieces.iter().map(shared).sum::<usize>() * 100 >= enough
    }
}

/// The old content of each file that moved, by the number of its change. An edited file counts only without any other
/// candidate: a wrong past would excuse a packed file.
fn moved<'a>(changes: &'a [Change<'_>]) -> HashMap<usize, &'a Change<'a>> {
    let (mut gone, mut added) = (Vec::new(), Vec::new());
    for (at, change) in changes.iter().enumerate() {
        match (&change.old, &change.new, change.kind()) {
            (Some(raw), None, Some(kind)) => gone.push(Side { at, kind, raw, pieces: HashMap::new() }),
            (None, Some(raw), Some(kind)) => added.push(Side { at, kind, raw, pieces: HashMap::new() }),
            _ => {}
        }
    }
    let mut past = equal_files(&gone, &added);
    let paired: HashSet<usize> = past.iter().flat_map(|(&new, &old)| [new, old]).collect();
    gone.retain(|old| !paired.contains(&old.at));
    added.retain(|new| !paired.contains(&new.at));

    let mut pairs = Vec::new();
    if !gone.is_empty() && gone.len() * added.len() <= MOVED_FILES * MOVED_FILES {
        for side in gone.iter_mut().chain(&mut added) {
            side.pieces = pieces(side.raw);
        }
        for old in &gone {
            pairs.extend(added.iter().filter(|new| old.is_like(new)).map(|new| (old.at, new.at)));
        }
    }
    let mut candidates: HashMap<usize, usize> = HashMap::new();
    for (old, new) in &pairs {
        *candidates.entry(*old).or_default() += 1;
        *candidates.entry(*new).or_default() += 1;
    }
    pairs.retain(|(old, new)| candidates[old] == 1 && candidates[new] == 1);
    past.extend(pairs.into_iter().map(|(old, new)| (new, old)));
    past.into_iter().map(|(new, old)| (new, &changes[old])).collect()
}

/// For each new file the old one with the same content, one to one. It makes no difference which of equal files moved
/// where. Only if there are more of them than before, nobody knows which one is new.
fn equal_files(gone: &[Side<'_>], added: &[Side<'_>]) -> HashMap<usize, usize> {
    let mut equal: HashMap<_, [Vec<usize>; 2]> = HashMap::new();
    for (place, files) in [gone, added].into_iter().enumerate() {
        for file in files {
            equal.entry((&file.kind, file.raw)).or_default()[place].push(file.at);
        }
    }
    let certain = equal.into_values().filter(|[old, new]| new.len() <= old.len());
    certain.flat_map(|[old, new]| new.into_iter().zip(old)).collect()
}

/// The lines that the new content would have as loosely packed as the old one.
fn projection(old: Option<&Metrics>, new: &Metrics) -> Option<i64> {
    let old = old.filter(|old| old.lines > 0 && old.tokens > 0)?;
    Some(ceil(old.lines * new.tokens, old.tokens))
}

/// Shaders have few statements and long tables, so for them the density of one version counts by itself.
fn is_dense_shader(m: &Metrics, limit: i64) -> bool {
    let code = (m.units - m.excess).max(1);
    let joined = m.joins >= 32 && (2 * m.joins >= code || (m.lines <= limit && limit < m.lines + m.joins));
    let wide = m.excess >= 8 && (m.tokens > 64 * code || m.joins >= ceil(code, 16).max(8));
    m.tokens >= 256 && (joined || wide)
}

/// Every sign that the new version was packed to stay below `limit`, in the order of the alphabet.
fn signs(dialect: LangDialect, old: Option<&Metrics>, new: &Metrics, limit: i64) -> Vec<&'static str> {
    let cap = density(dialect).1 * limit;
    let mut signs = match (old, projection(old, new)) {
        (Some(old), Some(projected)) => {
            let near = 5 * old.lines.max(new.lines) >= 4 * limit;
            let grown = near && new.tokens - old.tokens >= ceil(old.tokens, 100).max(24);
            let units = new.units - old.units;
            let fair = if old.excess == 0 { limit } else { ceil(limit * old.units, old.lines) };
            vec![
                ("abs", new.tokens > old.tokens.max(cap)),
                ("comma", near && new.calls - old.calls >= 8),
                ("pack", near && new.excess - old.excess >= 8),
                ("proj", grown && projected > limit + ceil(limit, 50).max(4)),
                ("q", grown && new.units > old.units.max(fair)),
                ("refill", grown && old.lines + units > limit && units - (new.lines - old.lines) >= 4),
                ("semi", near && new.joins - old.joins >= 8),
            ]
        }
        _ => vec![("abs", new.tokens > cap), ("q", new.units > limit)],
    };
    let was_dense = old.is_some_and(|old| is_dense_shader(old, limit));
    signs.push(("dense", dialect.is_shader() && !was_dense && is_dense_shader(new, limit)));
    signs.sort_unstable();
    signs.into_iter().filter(|(_, shown)| *shown).map(|(sign, _)| sign).collect()
}

/// `limits` are the lines at which a file gets a warning and at which it fails. `long` also measures a file above the
/// second: where an old one may stay that long, it could be packed there first and then slip below the limit.
pub fn findings(changes: &[Change<'_>], limits: [u32; 2], blocks: bool, long: bool) -> FenceResult<Vec<Problem>> {
    let [warn, fail] = limits.map(i64::from);
    let moved = moved(changes);
    let mut out = Vec::new();
    for (at, change) in changes.iter().enumerate() {
        let (Some(dialect), Some(raw)) = (change.dialect(), &change.new) else { continue };
        // A file over the limit has a finding of its own.
        let is_long = i64::from(count_lines(raw)) > fail;
        if is_long && !long {
            continue;
        }
        let past = if change.old.is_some() { Some(change) } else { moved.get(&at).copied() };
        let past = past.and_then(|past| Some((past.path, past.old.as_ref()?)));
        let measured = measure(dialect, change.path, raw)
            .and_then(|new| Ok((past.map(|(path, raw)| measure(dialect, path, raw)).transpose()?, new)));
        let problem = |rule: &str, expected: String, actual: String, detail: String| Problem {
            blocks,
            rule: rule.into(),
            file: change.path.into(),
            line: 1,
            symbol: change.path.into(),
            expected,
            actual,
            detail,
            anchor: change.path.into(),
        };
        let (old, new) = match measured {
            Ok(both) => both,
            Err(reason) => {
                let rule = "goodfence-compression-unavailable";
                out.push(problem(rule, "compression measurement".into(), reason, String::new()));
                continue;
            }
        };
        let old = old.as_ref().filter(|old| !long || old.lines >= 10);
        // How dense a little text is says nothing about a file, so one that had no more is measured like a new one too. The
        // lines that somebody packed are counted, and count beside any text.
        let is_little = long && old.is_some_and(|old| old.tokens * 10 < new.tokens);
        let signs = |limit: i64| {
            let mut shown = signs(dialect, old, &new, limit);
            if is_little {
                shown.retain(|sign| !matches!(*sign, "proj" | "refill"));
                shown.extend(self::signs(dialect, None, &new, limit));
                shown.sort_unstable();
                shown.dedup();
            }
            shown
        };
        // A longer file may keep its length. Packed, its content would take more lines than either version has.
        let own = if is_long { new.lines.max(old.map_or(0, |old| old.lines)) } else { fail };
        let (mut limit, mut shown) = ("fail_lines", signs(own));
        if is_long && old.is_some() {
            // The other signs would also stop somebody who adds a few lines to a file that was dense before.
            shown.retain(|sign| matches!(*sign, "comma" | "dense" | "pack" | "proj" | "semi"));
        }
        if shown.is_empty() && new.lines <= warn && old.is_none_or(|old| old.lines <= warn) {
            (limit, shown) = ("warn_lines", signs(warn));
        }
        if shown.is_empty() {
            continue;
        }
        let projected = projection(old, &new).map_or("n/a".into(), |lines| lines.to_string());
        let before = old.map_or("none".into(), Metrics::to_string);
        let dense = |d: &Dense| format!("{} (excess={} tokens={})", d.line.0, d.excess, d.tokens);
        let densest: Vec<_> = new.densest.iter().map(dense).collect();
        out.push(problem(
            "goodfence-file-compression",
            format!("fail_lines={fail} warn_lines={warn}"),
            format!("{limit} reasons={}", shown.join(",")),
            format!("old {before}, new {new}, L_hat={projected}, top lines {}", densest.join(", ")),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
