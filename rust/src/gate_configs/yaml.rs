#![forbid(unsafe_code)]
//! Strict YAML reader for GitHub Actions workflows. What it reads, a full YAML reader reads alike; the rest is refused with its line.

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_YAML_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_YAML_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    pub cause: &'static str,
    pub line: u32,
    pub detail: String,
    /// Whether GitHub refuses it for certain, as every reader of YAML does or GitHub's own reader. Without that the file may well run.
    pub broken: bool,
}

impl YamlError {
    pub(crate) fn new(cause: &'static str, line: u32, detail: impl Into<String>) -> Self {
        Self {
            cause,
            line: line.max(1),
            detail: detail.into(),
            broken: false,
        }
    }

    fn broken(line: u32, detail: impl Into<String>) -> Self {
        Self { broken: true, ..Self::new("yaml-syntax", line, detail) }
    }

    /// GitHub reports `is already defined`, but not for a key that is an expression.
    fn duplicate(line: u32, key: &str) -> Self {
        Self { broken: !key.contains("${{"), ..Self::new("yaml-duplicate-key", line, format!("duplicate mapping key `{key}`")) }
    }

    /// GitHub expects the end of the file behind the first document.
    fn second_document(line: u32, detail: &str) -> Self {
        Self { broken: true, ..Self::new("yaml-multi-doc", line, detail) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YamlKind {
    Null,
    Scalar {
        value: String,
        quoted: bool,
        line_map: Vec<u32>,
    },
    Seq(Vec<YamlNode>),
    Map(Vec<(String, u32, YamlNode)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlNode {
    pub line: u32,
    pub kind: YamlKind,
}

impl YamlNode {
    pub fn null(line: u32) -> Self {
        Self { line, kind: YamlKind::Null }
    }

    pub fn scalar(line: u32, value: String, quoted: bool, line_map: Vec<u32>) -> Self {
        Self {
            line,
            kind: YamlKind::Scalar { value, quoted, line_map },
        }
    }

    pub fn get_entry(&self, key: &str) -> Option<(u32, &YamlNode)> {
        if let YamlKind::Map(entries) = &self.kind {
            entries.iter().find(|(k, _, _)| k == key).map(|(_, l, v)| (*l, v))
        } else {
            None
        }
    }

    pub fn get(&self, key: &str) -> Option<&YamlNode> {
        self.get_entry(key).map(|(_, v)| v)
    }

    /// About how many bytes of YAML this value stands for, and how deep it nests.
    fn extent(&self) -> (usize, usize) {
        let add = |(size, depth): (usize, usize), (key, child): (usize, &Self)| {
            let (more, below) = child.extent();
            (size + key + more, depth.max(below + 1))
        };
        match &self.kind {
            YamlKind::Null => (1, 0),
            YamlKind::Scalar { value, .. } => (1 + value.len(), 0),
            YamlKind::Seq(items) => items.iter().map(|item| (0, item)).fold((1, 0), add),
            YamlKind::Map(entries) => entries.iter().map(|(key, _, value)| (key.len(), value)).fold((1, 0), add),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        if let YamlKind::Scalar { value, .. } = &self.kind {
            Some(value.as_str())
        } else {
            None
        }
    }

    pub fn map_line(&self, inner_line: u32) -> u32 {
        if let YamlKind::Scalar { line_map, .. } = &self.kind
            && !line_map.is_empty()
        {
            let idx = (inner_line.saturating_sub(1) as usize).min(line_map.len() - 1);
            return line_map[idx];
        }
        self.line.saturating_add(inner_line.saturating_sub(1))
    }
}

fn decode_yaml(raw: &[u8]) -> Result<(Vec<String>, bool), YamlError> {
    if raw.len() > MAX_YAML_BYTES {
        return Err(YamlError::new("yaml-size-limit", 1, "YAML exceeds 2 MiB limit"));
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let text = std::str::from_utf8(body)
        .map_err(|e| YamlError::new("yaml-encoding", 1, format!("invalid UTF-8: {e}")))?;
    let owned = text.replace("\r\n", "\n");
    let normalized = owned.as_str();
    let begins_line = |pos: usize| normalized[..pos].trim_end_matches([' ', '\t']).chars().next_back().is_none_or(|c| c == '\n');
    let unclear = |&(pos, c): &(usize, char)| match c {
        '\n' | '\t' => false,
        // Readers disagree whether these end a line, so a key could hide behind one in a comment.
        '\u{85}' | '\u{2028}' | '\u{2029}' => true,
        // Some readers skip a byte order mark before the text of a line. Within a line it is a character like others.
        '\u{feff}' => begins_line(pos),
        c => c.is_control(),
    };
    if let Some((pos, c)) = normalized.char_indices().find(unclear) {
        let line = normalized[..pos].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
        return Err(YamlError::new("yaml-encoding", line, format!("character U+{:04X} in YAML", c as u32)));
    }
    if normalized.is_empty() {
        return Ok((Vec::new(), false));
    }
    let has_nl = normalized.ends_with('\n');
    let trimmed = if has_nl { &normalized[..normalized.len() - 1] } else { normalized };
    Ok((trimmed.split('\n').map(str::to_owned).collect(), has_nl))
}

/// The text before a comment. `s` begins outside quotes, and a quote within plain text is only a character.
fn strip_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let end = (0..b.len()).find(|&i| b[i] == b'#' && (i == 0 || matches!(b[i - 1], b' ' | b'\t')));
    s[..end.unwrap_or(b.len())].trim_end_matches([' ', '\t'])
}

/// `mark` alone or before a blank, as in `- item`, `? key` and `--- `.
fn starts_with_mark(s: &str, mark: &str) -> bool {
    s.strip_prefix(mark).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
}

fn check_forbidden_prefix(s: &str, line: u32) -> Result<(), YamlError> {
    match s.as_bytes().first().copied() {
        Some(b'&') => Err(YamlError::new("yaml-anchor", line, "YAML anchors (&) are forbidden")),
        Some(b'*') => Err(YamlError::new("yaml-alias", line, "YAML aliases (*) are forbidden")),
        Some(b'!') => Err(YamlError::new("yaml-tag", line, "YAML explicit tags (!) are forbidden")),
        Some(c @ (b'%' | b'@' | b'`' | b',' | b']' | b'}')) => {
            let detail = format!("a value that starts with `{}` needs quotes", c as char);
            // A line may begin with `%` above the document.
            Err(YamlError { broken: c != b'%', ..YamlError::new("yaml-syntax", line, detail) })
        }
        _ if starts_with_mark(s, "?") => Err(YamlError::new("yaml-syntax", line, "explicit mapping keys (?) are forbidden")),
        _ => Ok(()),
    }
}

fn unescape_dq(s: &str, line: u32) -> Result<String, YamlError> {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= b.len() {
            return Err(YamlError::new("yaml-syntax", line, "dangling backslash in double-quoted string"));
        }
        match b[i] {
            b'n' => { out.push('\n'); i += 1; }
            b'r' => { out.push('\r'); i += 1; }
            b't' => { out.push('\t'); i += 1; }
            b'\\' => { out.push('\\'); i += 1; }
            b'"' => { out.push('"'); i += 1; }
            b'/' => { out.push('/'); i += 1; }
            b'0' => { out.push('\0'); i += 1; }
            b' ' => { out.push(' '); i += 1; }
            b'b' => { out.push('\x08'); i += 1; }
            b'f' => { out.push('\x0c'); i += 1; }
            b'a' => { out.push('\x07'); i += 1; }
            b'v' => { out.push('\x0b'); i += 1; }
            b'e' => { out.push('\x1b'); i += 1; }
            b'\t' => { out.push('\t'); i += 1; }
            b'x' | b'u' | b'U' => {
                let width = match b[i] { b'x' => 2, b'u' => 4, _ => 8 };
                let hex = s
                    .get(i + 1..i + 1 + width)
                    .filter(|hex| hex.bytes().all(|c| c.is_ascii_hexdigit()))
                    .ok_or_else(|| YamlError::broken(line, "invalid unicode escape"))?;
                let code = u32::from_str_radix(hex, 16)
                    .map_err(|_| YamlError::broken(line, "invalid unicode escape"))?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| YamlError::new("yaml-syntax", line, "invalid unicode code point"))?;
                out.push(ch);
                i += 1 + width;
            }
            _ => {
                let bad = s[i..].chars().next().unwrap_or('?');
                return Err(YamlError::new("yaml-syntax", line, format!("unsupported escape \\{bad}")));
            }
        }
    }
    Ok(out)
}

/// The colon behind the key that `s` begins with.
fn find_mapping_colon(s: &str) -> Option<usize> {
    let quote = s.bytes().next()?;
    if !matches!(quote, b'\'' | b'"') {
        return find_plain_colon(s);
    }
    let end = Parser::scan_quote_line(s, 1, quote, false).0? + 1;
    let colon = end + s[end..].bytes().take_while(|b| matches!(b, b' ' | b'\t')).count();
    starts_with_mark(&s[colon..], ":").then_some(colon)
}

fn find_plain_colon(s: &str) -> Option<usize> {
    let text = strip_comment(s);
    text.match_indices(':').map(|(i, _)| i).find(|&i| starts_with_mark(&text[i..], ":"))
}

fn parse_key_text(raw: &str, line: u32) -> Result<String, YamlError> {
    let s = raw.trim_matches([' ', '\t']);
    if s.is_empty() {
        return Err(YamlError::new("yaml-syntax", line, "empty mapping key"));
    }
    check_forbidden_prefix(s, line)?;
    if s.starts_with('\'') {
        if s.len() < 2 || !s.ends_with('\'') {
            return Err(YamlError::broken(line, "unterminated single-quoted key"));
        }
        return Ok(s[1..s.len() - 1].replace("''", "'"));
    }
    if s.starts_with('"') {
        if s.len() < 2 || !s.ends_with('"') {
            return Err(YamlError::broken(line, "unterminated double-quoted key"));
        }
        return unescape_dq(&s[1..s.len() - 1], line);
    }
    if s.starts_with(['|', '>', '[', '{']) {
        return Err(YamlError::new("yaml-syntax", line, "a key that starts with a bracket, `|` or `>` needs quotes"));
    }
    if s == "<<" {
        return Err(YamlError::new("yaml-merge-key", line, "YAML merge key (<<) is forbidden"));
    }
    Ok(s.to_owned())
}

fn block_header(s: &str, line: u32) -> Result<Option<(u8, u8, Option<usize>)>, YamlError> {
    let Some(&style) = s.as_bytes().first() else { return Ok(None) };
    if style != b'|' && style != b'>' {
        return Ok(None);
    }
    let rest = &strip_comment(s)[1..];
    let mut chomp = 0u8;
    let mut indent = None;
    for b in rest.bytes() {
        if (b == b'-' || b == b'+') && chomp == 0 {
            chomp = b;
        } else if (b'1'..=b'9').contains(&b) && indent.is_none() {
            indent = Some((b - b'0') as usize);
        } else {
            return Err(YamlError::new("yaml-syntax", line, format!("invalid block scalar header `{s}`")));
        }
    }
    Ok(Some((style, chomp, indent)))
}

struct FlowParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    lines: &'a [u32],
    pos: usize,
}

impl<'a> FlowParser<'a> {
    fn line_at(&self, idx: usize) -> u32 {
        if self.lines.is_empty() {
            1
        } else {
            self.lines[idx.min(self.lines.len() - 1)]
        }
    }

    fn line(&self) -> u32 {
        self.line_at(self.pos)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            let c = self.bytes[self.pos];
            if matches!(c, b' ' | b'\t' | b'\n') {
                self.pos += 1;
            } else if c == b'#' && (self.pos == 0 || matches!(self.bytes[self.pos - 1], b' ' | b'\t' | b'\n')) {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn parse(&mut self, depth: usize) -> Result<YamlNode, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", self.line(), "YAML nesting exceeds 64"));
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(YamlError::broken(self.line(), "unexpected end of flow collection"));
        }
        check_forbidden_prefix(&self.text[self.pos..], self.line())?;
        match self.bytes[self.pos] {
            b'[' => self.parse_seq(depth + 1),
            b'{' => self.parse_map(depth + 1),
            quote @ (b'\'' | b'"') => self.parse_quoted(quote),
            _ => self.parse_plain(),
        }
    }

    fn parse_quoted(&mut self, quote: u8) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        let start = self.pos + 1;
        let end = Parser::scan_quote_line(self.text, start, quote, false).0;
        let end = end.ok_or_else(|| YamlError::broken(start_line, "unterminated quoted string"))?;
        let mut segs = Vec::new();
        self.pos = start;
        for part in self.text[start..end].split('\n') {
            segs.push((self.line(), part.to_owned()));
            self.pos += part.len() + 1;
        }
        let (value, line_map) = Parser::fold_quoted_segs(&segs, quote)?;
        Ok(YamlNode::scalar(start_line, value, true, line_map))
    }

    fn plain_ends_at(&self, at: usize) -> bool {
        let blank = |c: &u8| matches!(c, b' ' | b'\t' | b'\n');
        let bracket_or_comma = |c: &u8| matches!(c, b',' | b'[' | b']' | b'{' | b'}');
        match &self.bytes[at] {
            b':' => self.bytes.get(at + 1).is_none_or(|c| blank(c) || bracket_or_comma(c)),
            b'#' => blank(&self.bytes[at - 1]),
            c => *c == b'\n' || bracket_or_comma(c),
        }
    }

    fn parse_plain(&mut self) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        let text = &self.text[self.pos..];
        if text.starts_with(['|', '>', '#', '?', ':']) || starts_with_mark(text, "-") || text.starts_with("-\n") {
            return Err(YamlError::new("yaml-syntax", start_line, "an entry between brackets needs a value or quotes"));
        }
        let mut val = String::new();
        let mut line_map = vec![start_line];
        loop {
            let start = self.pos;
            self.pos = (start..self.bytes.len()).find(|&at| self.plain_ends_at(at)).unwrap_or(self.bytes.len());
            val.push_str(self.text[start..self.pos].trim_matches([' ', '\t']));
            let rest = &self.text[self.pos..];
            let next = self.pos + rest.len() - rest.trim_start_matches([' ', '\t', '\n']).len();
            if !rest.starts_with('\n') || next == self.bytes.len() || self.plain_ends_at(next) {
                break;
            }
            let blanks = self.text[self.pos + 1..next].matches('\n').count();
            val.push_str(&if blanks == 0 { " ".to_owned() } else { "\n".repeat(blanks) });
            line_map.extend(std::iter::repeat_n(self.line_at(next), blanks));
            self.pos = next;
        }
        if matches!(val.as_str(), "null" | "Null" | "NULL" | "~") {
            Ok(YamlNode::null(start_line))
        } else {
            Ok(YamlNode::scalar(start_line, val, false, line_map))
        }
    }

    /// The entry of `key`, up to the comma or bracket behind it. `{a, b: }` has two null values.
    fn parse_pair(&mut self, key: YamlNode, depth: usize) -> Result<(String, u32, YamlNode), YamlError> {
        let line = key.line;
        let YamlKind::Scalar { value: name, quoted, .. } = key.kind else {
            return Err(YamlError::new("yaml-syntax", line, "flow mapping key must be a scalar"));
        };
        if name == "<<" && !quoted {
            return Err(YamlError::new("yaml-merge-key", line, "YAML merge key (<<) is forbidden"));
        }
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b':') {
            return Ok((name, line, YamlNode::null(line)));
        }
        if self.line() != line {
            return Err(YamlError::new("yaml-syntax", self.line(), "a key and its ':' must share a line"));
        }
        self.pos += 1;
        self.skip_ws();
        let empty = matches!(self.bytes.get(self.pos), Some(b',' | b']' | b'}'));
        let val = if empty { YamlNode::null(line) } else { self.parse(depth)? };
        Ok((name, line, val))
    }

    fn parse_seq(&mut self, depth: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(YamlError::broken(start_line, "unterminated flow sequence"));
            }
            if self.bytes[self.pos] == b']' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Seq(items) });
            }
            let mut item = self.parse(depth)?;
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b':') {
                let line = item.line;
                item = YamlNode { line, kind: YamlKind::Map(vec![self.parse_pair(item, depth + 1)?]) };
                self.skip_ws();
            }
            items.push(item);
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                self.pos += 1;
                continue;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Seq(items) });
            }
            return Err(YamlError::broken(self.line(), "expected ',' or ']' in flow sequence"));
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        self.pos += 1;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(YamlError::broken(start_line, "unterminated flow mapping"));
            }
            if self.bytes[self.pos] == b'}' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Map(entries) });
            }
            let key = self.parse(depth)?;
            let (key, kline, val) = self.parse_pair(key, depth)?;
            if !seen.insert(key.clone()) {
                return Err(YamlError::duplicate(kline, &key));
            }
            entries.push((key, kline, val));
            self.skip_ws();
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                self.pos += 1;
                continue;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Map(entries) });
            }
            return Err(YamlError::broken(self.line(), "expected ',' or '}' in flow mapping"));
        }
    }
}

/// Follows a flow collection from line to line to the bracket that closes it.
#[derive(Default)]
struct FlowScan {
    quote: Option<u8>,
    depth: u32,
    last: u8,
}

impl FlowScan {
    /// True once the collection is closed. A wrong guess here is an error in `FlowParser`, never another reading.
    fn closes_in(&mut self, line: &str) -> bool {
        let (mut escaped, mut after_blank) = (false, true);
        for c in line.bytes() {
            let blank = matches!(c, b' ' | b'\t');
            match (self.quote, c) {
                (Some(_), _) if escaped => escaped = false,
                (Some(b'"'), b'\\') => escaped = true,
                (Some(quote), _) if c == quote => {
                    // The second half of `''` opens the text again, as behind a comma.
                    (self.quote, self.last, after_blank) = (None, b',', false);
                    continue;
                }
                (Some(_), _) => {}
                // Within plain text a quote is only a character.
                (None, b'\'' | b'"') if matches!(self.last, b'[' | b'{' | b',' | b':') => self.quote = Some(c),
                (None, b'#') if after_blank => break,
                (None, b'[' | b'{') => self.depth += 1,
                (None, b']' | b'}') if self.depth <= 1 => return true,
                (None, b']' | b'}') => self.depth -= 1,
                _ => {}
            }
            after_blank = blank;
            if !blank {
                self.last = c;
            }
        }
        false
    }
}

struct Parser {
    lines: Vec<String>,
    has_trailing_nl: bool,
    idx: usize,
    saw_content: bool,
    saw_doc_start: bool,
    anchors: BTreeMap<String, YamlNode>,
    copied: usize,
}

impl Parser {
    fn indent_of(&self, idx: usize) -> Result<usize, YamlError> {
        let ln = &self.lines[idx];
        let sp = ln.bytes().take_while(|&b| b == b' ').count();
        if ln.as_bytes().get(sp) == Some(&b'\t') {
            let trimmed = ln.trim_matches([' ', '\t']);
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                return Err(YamlError::new("yaml-tab-indent", idx as u32 + 1, "tab indentation is forbidden"));
            }
        }
        Ok(sp)
    }

    /// Takes `&name` from the start of a value.
    fn take_anchor(rest: &str, line: u32) -> Result<(Option<&str>, &str), YamlError> {
        let Some(named) = rest.strip_prefix('&') else { return Ok((None, rest)) };
        let (name, value) = named.split_once([' ', '\t']).unwrap_or((named, ""));
        let value = value.trim_start_matches([' ', '\t']);
        // Before a key on the same line the anchor would name the key, not the mapping.
        let odd_name = name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if odd_name || value.starts_with(['&', '*']) || starts_with_mark(value, "-") || find_mapping_colon(value).is_some() {
            return Err(YamlError::new("yaml-anchor", line, "an anchor (&) must stand alone or before one value"));
        }
        Ok((Some(name), value))
    }

    /// Called behind the whole value, so that no value can hold itself.
    fn keep(&mut self, anchor: Option<&str>, node: &YamlNode, line: u32) -> Result<(), YamlError> {
        if let Some(name) = anchor
            && self.anchors.insert(name.to_owned(), node.clone()).is_some()
        {
            return Err(YamlError::new("yaml-anchor", line, format!("anchor `{name}` is set twice")));
        }
        Ok(())
    }

    /// The value that `*name` stands for, as a copy with the lines of the original.
    fn take_alias(&mut self, rest: &str, line: u32, depth: usize) -> Result<Option<YamlNode>, YamlError> {
        let Some(name) = strip_comment(rest).strip_prefix('*') else { return Ok(None) };
        let Some(node) = self.anchors.get(name) else {
            // Behind a blank or a colon it may be the key of a mapping.
            let broken = !name.contains([' ', '\t', ':']);
            return Err(YamlError { broken, ..YamlError::new("yaml-alias", line, format!("no anchor `{name}` above this alias")) });
        };
        let (size, below) = node.extent();
        self.copied += size;
        if self.copied > MAX_YAML_BYTES {
            return Err(YamlError::new("yaml-size-limit", line, "YAML aliases stand for more than 2 MiB"));
        }
        if depth + below > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", line, "YAML nesting exceeds 64"));
        }
        self.idx += 1;
        Ok(Some(node.clone()))
    }

    /// A document ends at these marks, even within quotes or brackets.
    fn refuse_document_mark(&self) -> Result<(), YamlError> {
        let ln = &self.lines[self.idx];
        if starts_with_mark(ln, "---") || starts_with_mark(ln, "...") {
            return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "document marker within a value"));
        }
        Ok(())
    }

    fn is_blank_or_comment(&self, idx: usize) -> bool {
        let s = self.lines[idx].trim_start_matches([' ', '\t']);
        s.is_empty() || s.starts_with('#')
    }

    fn skip_ignorable(&mut self) -> Result<(), YamlError> {
        while self.idx < self.lines.len() {
            let ln = &self.lines[self.idx];
            let no_sp = ln.trim_start_matches(' ');
            if no_sp.starts_with('\t') {
                let t = no_sp.trim_matches([' ', '\t']);
                if !t.is_empty() && !t.starts_with('#') {
                    return Err(YamlError::new("yaml-tab-indent", self.idx as u32 + 1, "tab indentation is forbidden"));
                }
            }
            let s = no_sp.trim_matches([' ', '\t']);
            if s.is_empty() || s.starts_with('#') {
                self.idx += 1;
                continue;
            }
            if starts_with_mark(ln, "---") {
                if self.saw_content || self.saw_doc_start {
                    return Err(YamlError::second_document(self.idx as u32 + 1, "multi-document YAML is forbidden"));
                }
                if !strip_comment(&s[3..]).trim_matches([' ', '\t']).is_empty() {
                    return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "inline content on document start marker is forbidden"));
                }
                self.saw_doc_start = true;
                self.idx += 1;
                continue;
            }
            if starts_with_mark(ln, "...") {
                if !strip_comment(&s[3..]).trim_matches([' ', '\t']).is_empty() {
                    return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "inline content on document end marker is forbidden"));
                }
                self.idx += 1;
                while self.idx < self.lines.len() {
                    if !self.is_blank_or_comment(self.idx) {
                        return Err(YamlError::second_document(self.idx as u32 + 1, "content after document end marker is forbidden"));
                    }
                    self.idx += 1;
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<YamlNode, YamlError> {
        self.skip_ignorable()?;
        if self.idx >= self.lines.len() {
            return Ok(YamlNode::null(1));
        }
        self.saw_content = true;
        let indent = self.indent_of(self.idx)?;
        let node = self.parse_block(indent, 0, 0)?;
        self.skip_ignorable()?;
        if self.idx < self.lines.len() {
            return Err(YamlError::broken(self.idx as u32 + 1, "unexpected trailing YAML content"));
        }
        Ok(node)
    }

    fn parse_block(&mut self, indent: usize, parent_indent: usize, depth: usize) -> Result<YamlNode, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", self.idx as u32 + 1, "YAML nesting exceeds 64"));
        }
        let content = self.lines[self.idx][indent..].to_owned();
        let line_no = self.idx as u32 + 1;
        check_forbidden_prefix(&content, line_no)?;
        if content == "-" || content.starts_with("- ") || content.starts_with("-\t") {
            return self.parse_seq(indent, depth);
        }
        if content.starts_with('[') || content.starts_with('{') {
            return self.parse_flow_starting_at(&content, line_no, depth);
        }
        if let Some(hdr) = block_header(&content, line_no)? {
            return self.parse_block_scalar(hdr, parent_indent, line_no);
        }
        if find_mapping_colon(&content).is_some() {
            return self.parse_map(indent, depth);
        }
        self.parse_scalar_value(&content, line_no, parent_indent)
    }

    fn parse_seq(&mut self, seq_indent: usize, depth: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.idx as u32 + 1;
        let mut items = Vec::new();
        loop {
            self.skip_ignorable()?;
            if self.idx >= self.lines.len() {
                break;
            }
            let indent = self.indent_of(self.idx)?;
            if indent < seq_indent {
                break;
            }
            if indent > seq_indent {
                return Err(YamlError::broken(self.idx as u32 + 1, "unexpected indentation in sequence"));
            }
            let content = self.lines[self.idx][indent..].to_owned();
            if !(content == "-" || content.starts_with("- ") || content.starts_with("-\t")) {
                break;
            }
            let line_no = self.idx as u32 + 1;
            let after_dash = &content[1..];
            let ws_len = after_dash.bytes().take_while(|&b| b == b' ').count();
            if after_dash.as_bytes().get(ws_len) == Some(&b'\t') {
                let t = after_dash.trim_matches([' ', '\t']);
                if !t.is_empty() && !t.starts_with('#') {
                    return Err(YamlError::new("yaml-tab-indent", line_no, "tab indentation after '-' is forbidden"));
                }
            }
            let rest = &after_dash[ws_len..];
            let rest_col = indent + 1 + ws_len;
            let (anchor, rest) = Self::take_anchor(rest, line_no)?;
            if let Some(node) = self.take_alias(rest, line_no, depth + 1)? {
                items.push(node);
                continue;
            }
            if rest.is_empty() || rest.starts_with('#') {
                self.idx += 1;
                self.skip_ignorable()?;
                if self.idx < self.lines.len() && self.indent_of(self.idx)? > seq_indent {
                    let next_ind = self.indent_of(self.idx)?;
                    items.push(self.parse_block(next_ind, seq_indent, depth + 1)?);
                } else {
                    items.push(YamlNode::null(line_no));
                }
                self.keep(anchor, &items[items.len() - 1], line_no)?;
                continue;
            }
            check_forbidden_prefix(rest, line_no)?;
            if rest == "-" || rest.starts_with("- ") || rest.starts_with("-\t") {
                items.push(self.parse_inline_nested_seq(rest, rest_col, line_no, depth + 1)?);
            } else if let Some(hdr) = block_header(rest, line_no)? {
                items.push(self.parse_block_scalar(hdr, seq_indent, line_no)?);
            } else if rest.starts_with('[') || rest.starts_with('{') {
                items.push(self.parse_flow_starting_at(rest, line_no, depth + 1)?);
            } else if find_mapping_colon(rest).is_some() {
                items.push(self.parse_map_from_first(rest, rest_col, line_no, depth + 1)?);
            } else {
                items.push(self.parse_scalar_value(rest, line_no, seq_indent)?);
            }
            self.keep(anchor, &items[items.len() - 1], line_no)?;
        }
        Ok(YamlNode { line: start_line, kind: YamlKind::Seq(items) })
    }

    fn parse_inline_nested_seq(&mut self, rest: &str, col: usize, line_no: u32, depth: usize) -> Result<YamlNode, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", line_no, "YAML nesting exceeds 64"));
        }
        let start_idx = self.idx;
        let saved = std::mem::replace(&mut self.lines[start_idx], format!("{}{}", " ".repeat(col), rest));
        let res = self.parse_seq(col, depth);
        self.lines[start_idx] = saved;
        res
    }

    fn parse_map_from_first(&mut self, first: &str, map_indent: usize, line_no: u32, depth: usize) -> Result<YamlNode, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", line_no, "YAML nesting exceeds 64"));
        }
        let start_idx = self.idx;
        let saved = std::mem::replace(&mut self.lines[start_idx], format!("{}{}", " ".repeat(map_indent), first));
        let res = self.parse_map(map_indent, depth);
        self.lines[start_idx] = saved;
        res
    }

    fn parse_map(&mut self, map_indent: usize, depth: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.idx as u32 + 1;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ignorable()?;
            if self.idx >= self.lines.len() {
                break;
            }
            let indent = self.indent_of(self.idx)?;
            if indent < map_indent {
                break;
            }
            if indent > map_indent {
                return Err(YamlError::broken(self.idx as u32 + 1, "unexpected indentation in mapping"));
            }
            let content = self.lines[self.idx][indent..].to_owned();
            let line_no = self.idx as u32 + 1;
            if content == "-" || content.starts_with("- ") || content.starts_with("-\t") {
                break;
            }
            check_forbidden_prefix(&content, line_no)?;
            let Some(colon) = find_mapping_colon(&content) else {
                // A mark for block text may stand below its key.
                let broken = !content.starts_with(['|', '>']);
                return Err(YamlError { broken, ..YamlError::new("yaml-syntax", line_no, "expected ':' in mapping entry") });
            };
            let key = parse_key_text(&content[..colon], line_no)?;
            if !seen.insert(key.clone()) {
                return Err(YamlError::duplicate(line_no, &key));
            }
            let rest = content[colon + 1..].trim_start_matches([' ', '\t']);
            let (anchor, rest) = Self::take_anchor(rest, line_no)?;
            if let Some(node) = self.take_alias(rest, line_no, depth + 1)? {
                entries.push((key, line_no, node));
                continue;
            }
            if rest.is_empty() || rest.starts_with('#') {
                self.idx += 1;
                self.skip_ignorable()?;
                let val = if self.idx < self.lines.len() {
                    let nxt_ind = self.indent_of(self.idx)?;
                    let nxt_c = &self.lines[self.idx][nxt_ind..];
                    if nxt_ind > map_indent
                        || (nxt_ind == map_indent
                            && (nxt_c == "-" || nxt_c.starts_with("- ") || nxt_c.starts_with("-\t")))
                    {
                        self.parse_block(nxt_ind, map_indent, depth + 1)?
                    } else {
                        YamlNode::null(line_no)
                    }
                } else {
                    YamlNode::null(line_no)
                };
                self.keep(anchor, &val, line_no)?;
                entries.push((key, line_no, val));
                continue;
            }
            check_forbidden_prefix(rest, line_no)?;
            let val = if let Some(hdr) = block_header(rest, line_no)? {
                self.parse_block_scalar(hdr, map_indent, line_no)?
            } else if rest.starts_with('[') || rest.starts_with('{') {
                self.parse_flow_starting_at(rest, line_no, depth + 1)?
            } else {
                self.parse_scalar_value(rest, line_no, map_indent)?
            };
            self.keep(anchor, &val, line_no)?;
            entries.push((key, line_no, val));
        }
        Ok(YamlNode { line: start_line, kind: YamlKind::Map(entries) })
    }

    fn parse_block_scalar(
        &mut self,
        (style, chomp, explicit): (u8, u8, Option<usize>),
        parent_indent: usize,
        header_line: u32,
    ) -> Result<YamlNode, YamlError> {
        self.idx += 1;
        let mut raw_lines: Vec<(u32, String)> = Vec::new();
        let mut block_indent = explicit.map(|e| parent_indent + e);
        while self.idx < self.lines.len() {
            let ln = &self.lines[self.idx];
            let sp = ln.bytes().take_while(|&b| b == b' ').count();
            if ln.as_bytes().get(sp) == Some(&b'\t') && block_indent.is_none_or(|bi| sp < bi) {
                return Err(YamlError::new("yaml-tab-indent", self.idx as u32 + 1, "tab indentation in block scalar"));
            }
            if ln.trim_matches([' ', '\t']).is_empty() {
                if let Some(bi) = block_indent
                    && ln.len() > bi
                {
                    raw_lines.push((self.idx as u32 + 1, ln[bi..].to_owned()));
                } else {
                    raw_lines.push((self.idx as u32 + 1, String::new()));
                }
                self.idx += 1;
                continue;
            }
            if let Some(bi) = block_indent {
                if sp < bi {
                    break;
                }
            } else if sp <= parent_indent {
                break;
            } else if raw_lines.iter().any(|(line, _)| self.lines[*line as usize - 1].len() > sp) {
                return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "block text starts left of a blank line above it"));
            } else {
                block_indent = Some(sp);
            }
            let bi = block_indent.unwrap();
            raw_lines.push((self.idx as u32 + 1, ln[bi..].to_owned()));
            self.idx += 1;
        }
        let mut trail = 0usize;
        while raw_lines.last().is_some_and(|(_, s)| s.is_empty()) {
            raw_lines.pop();
            trail += 1;
        }
        let mut ended_with_nl = self.idx < self.lines.len() || self.has_trailing_nl;
        if !ended_with_nl && trail > 0 {
            // Only blanks behind the last line break of the file.
            trail -= 1;
            ended_with_nl = true;
        }
        if raw_lines.is_empty() {
            let text = if chomp == b'+' { "\n".repeat(trail) } else { String::new() };
            return Ok(YamlNode::scalar(header_line, text, true, vec![header_line]));
        }
        let (mut body, lmap) = if style == b'|' {
            let lmap: Vec<u32> = raw_lines.iter().map(|(l, _)| *l).collect();
            let body = raw_lines.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>().join("\n");
            (body, lmap)
        } else {
            let mut body_lines = Vec::new();
            let mut lmap = Vec::new();
            let mut prev_kind: u8 = 0; // 0=none, 1=norm, 2=more
            let mut i = 0;
            while i < raw_lines.len() {
                let (ln, ref s) = raw_lines[i];
                if s.is_empty() {
                    let mut j = i;
                    while j < raw_lines.len() && raw_lines[j].1.is_empty() {
                        j += 1;
                    }
                    let nxt_more = j < raw_lines.len() && raw_lines[j].1.starts_with([' ', '\t']);
                    let emit_n = if prev_kind == 1 && j < raw_lines.len() && !nxt_more {
                        j - i - 1
                    } else {
                        j - i
                    };
                    for k in 0..emit_n {
                        body_lines.push(String::new());
                        lmap.push(raw_lines[i + k].0);
                    }
                    i = j;
                } else if s.starts_with([' ', '\t']) {
                    body_lines.push(s.clone());
                    lmap.push(ln);
                    prev_kind = 2;
                    i += 1;
                } else {
                    let mut parts = vec![s.as_str()];
                    let first_ln = ln;
                    i += 1;
                    while i < raw_lines.len()
                        && !raw_lines[i].1.is_empty()
                        && !raw_lines[i].1.starts_with([' ', '\t'])
                    {
                        parts.push(raw_lines[i].1.as_str());
                        i += 1;
                    }
                    body_lines.push(parts.join(" "));
                    lmap.push(first_ln);
                    prev_kind = 1;
                }
            }
            (body_lines.join("\n"), lmap)
        };
        if chomp != b'-' && ended_with_nl {
            if chomp == b'+' {
                for _ in 0..=trail {
                    body.push('\n');
                }
            } else {
                body.push('\n');
            }
        }
        Ok(YamlNode::scalar(lmap[0], body, true, lmap))
    }

    fn parse_flow_starting_at(&mut self, first: &str, start_line: u32, depth: usize) -> Result<YamlNode, YamlError> {
        let mut joined = first.to_owned();
        let mut line_of = vec![start_line; first.len()];
        let mut scan = FlowScan::default();
        let mut closed = scan.closes_in(first);
        self.idx += 1;
        while !closed {
            if self.idx >= self.lines.len() {
                // Other readers take a quote right behind a colon for text, and then the end is no part of it.
                let broken = !joined.contains(":\"") && !joined.contains(":'");
                return Err(YamlError { broken, ..YamlError::new("yaml-syntax", start_line, "unterminated flow collection") });
            }
            self.refuse_document_mark()?;
            self.indent_of(self.idx)?;
            let ln_no = self.idx as u32 + 1;
            joined.push('\n');
            line_of.push(ln_no);
            let ln = &self.lines[self.idx];
            joined.push_str(ln);
            line_of.extend(std::iter::repeat_n(ln_no, ln.len()));
            closed = scan.closes_in(ln);
            self.idx += 1;
        }
        let mut fp = FlowParser {
            text: &joined,
            bytes: joined.as_bytes(),
            lines: &line_of,
            pos: 0,
        };
        let node = fp.parse(depth)?;
        fp.skip_ws();
        if fp.pos < fp.bytes.len() {
            return Err(YamlError::new("yaml-syntax", fp.line(), "unexpected trailing content after flow collection"));
        }
        Ok(node)
    }

    fn parse_scalar_value(&mut self, raw: &str, line_no: u32, parent_indent: usize) -> Result<YamlNode, YamlError> {
        if raw.starts_with('\'') || raw.starts_with('"') {
            return self.parse_quoted_scalar(raw, line_no);
        }
        let first = strip_comment(raw);
        if first.is_empty() {
            self.idx += 1;
            return Ok(YamlNode::null(line_no));
        }
        let unclear = |line| YamlError::broken(line, "plain text with `: ` or a leading `- ` needs quotes");
        if starts_with_mark(raw, "-") || find_plain_colon(raw).is_some() {
            return Err(unclear(line_no));
        }
        self.idx += 1;
        let mut val = first.to_owned();
        let mut line_map = vec![line_no];
        // A comment ends the text; what follows it is left for the caller to refuse.
        let mut open = first.len() == raw.trim_end_matches([' ', '\t']).len();
        while open {
            let blank = |ln: &&String| ln.trim_matches([' ', '\t']).is_empty();
            let blanks = self.lines[self.idx..].iter().take_while(blank).count();
            let next = self.idx + blanks;
            if next >= self.lines.len() || self.is_blank_or_comment(next) || self.indent_of(next)? <= parent_indent {
                break;
            }
            let text = self.lines[next].trim_matches([' ', '\t']);
            let part = strip_comment(text);
            if find_plain_colon(text).is_some() {
                return Err(unclear(next as u32 + 1));
            }
            open = part.len() == text.len();
            val.push_str(&if blanks == 0 { " ".to_owned() } else { "\n".repeat(blanks) });
            val.push_str(part);
            line_map.extend(std::iter::repeat_n(next as u32 + 1, blanks));
            self.idx = next + 1;
        }
        if matches!(val.as_str(), "null" | "Null" | "NULL" | "~") {
            Ok(YamlNode::null(line_no))
        } else {
            Ok(YamlNode::scalar(line_no, val, false, line_map))
        }
    }

    fn scan_quote_line(s: &str, start: usize, quote: u8, mut esc: bool) -> (Option<usize>, bool) {
        let b = s.as_bytes();
        let mut i = start;
        while i < b.len() {
            let c = b[i];
            if quote == b'"' {
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'"' {
                    return (Some(i), false);
                }
            } else if c == b'\'' {
                if i + 1 < b.len() && b[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                return (Some(i), false);
            }
            i += 1;
        }
        (None, esc)
    }

    fn fold_quoted_segs(segs: &[(u32, String)], quote: u8) -> Result<(String, Vec<u32>), YamlError> {
        if segs.len() == 1 {
            let (lno, ref inner) = segs[0];
            let val = if quote == b'\'' {
                inner.replace("''", "'")
            } else {
                unescape_dq(inner, lno)?
            };
            let nlines = val.bytes().filter(|&b| b == b'\n').count() + 1;
            return Ok((val, vec![lno; nlines]));
        }
        let mut out = String::new();
        let mut lmap = vec![segs[0].0];
        let mut i = 0;
        let m = segs.len();
        while i < m {
            let (lno, ref raw) = segs[i];
            let mut text = if i > 0 { raw.trim_start_matches([' ', '\t']) } else { raw.as_str() };
            let is_last = i + 1 == m;
            let mut bs_cont = false;
            if !is_last {
                if quote == b'"' {
                    let bs = text.bytes().rev().take_while(|&b| b == b'\\').count();
                    if bs % 2 == 1 {
                        bs_cont = true;
                        text = &text[..text.len() - 1];
                    }
                }
                if !bs_cont {
                    let b = text.as_bytes();
                    let mut k = b.len();
                    while k > 0 && matches!(b[k - 1], b' ' | b'\t') {
                        k -= 1;
                    }
                    if quote == b'"' {
                        let bs = b[..k].iter().rev().take_while(|&&c| c == b'\\').count();
                        if bs % 2 == 1 && k < b.len() {
                            k += 1;
                        }
                    }
                    text = &text[..k];
                }
            }
            let piece = if quote == b'\'' {
                text.replace("''", "'")
            } else {
                unescape_dq(text, lno)?
            };
            let nls = piece.bytes().filter(|&b| b == b'\n').count();
            out.push_str(&piece);
            lmap.extend(std::iter::repeat_n(lno, nls));
            if is_last {
                break;
            }
            let mut j = i + 1;
            while j + 1 < m && segs[j].1.trim_matches([' ', '\t']).is_empty() {
                j += 1;
            }
            let blanks = j - (i + 1);
            if blanks == 0 && !bs_cont {
                out.push(' ');
            } else {
                for _ in 0..blanks {
                    out.push('\n');
                    lmap.push(segs[j].0);
                }
            }
            i = j;
        }
        Ok((out, lmap))
    }

    fn parse_quoted_scalar(&mut self, raw: &str, line_no: u32) -> Result<YamlNode, YamlError> {
        let quote = raw.as_bytes()[0];
        let mut segs: Vec<(u32, String)> = Vec::new();
        let mut esc = false;
        let mut cur_line = line_no;
        let mut cur_text = raw.to_owned();
        let mut start_pos = 1usize;
        self.idx += 1;
        loop {
            let (end_opt, next_esc) = Self::scan_quote_line(&cur_text, start_pos, quote, esc);
            esc = next_esc;
            if let Some(end) = end_opt {
                let tail = strip_comment(&cur_text[end + 1..]).trim_matches([' ', '\t']);
                if !tail.is_empty() {
                    return Err(YamlError::new("yaml-syntax", cur_line, "trailing text after quoted scalar"));
                }
                segs.push((cur_line, cur_text[start_pos..end].to_owned()));
                break;
            }
            segs.push((cur_line, cur_text[start_pos..].to_owned()));
            if self.idx >= self.lines.len() {
                return Err(YamlError::broken(line_no, "unterminated quoted scalar"));
            }
            self.refuse_document_mark()?;
            self.indent_of(self.idx)?;
            cur_line = self.idx as u32 + 1;
            cur_text = self.lines[self.idx].clone();
            start_pos = 0;
            self.idx += 1;
        }
        let (val, lmap) = Self::fold_quoted_segs(&segs, quote)?;
        Ok(YamlNode::scalar(line_no, val, true, lmap))
    }
}

pub fn parse_yaml_subset(raw: &[u8]) -> Result<YamlNode, YamlError> {
    let (lines, has_trailing_nl) = decode_yaml(raw)?;
    let anchors = BTreeMap::new();
    Parser { lines, has_trailing_nl, idx: 0, saw_content: false, saw_doc_start: false, anchors, copied: 0 }.parse_root()
}
