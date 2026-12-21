#![forbid(unsafe_code)]
//! Strict fail-closed YAML subset parser for GitHub Actions workflows (100% parity with `yaml_subset.py`).

use std::collections::BTreeSet;

pub const MAX_YAML_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_YAML_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    pub cause: &'static str,
    pub line: u32,
    pub detail: String,
}

impl YamlError {
    pub(crate) fn new(cause: &'static str, line: u32, detail: impl Into<String>) -> Self {
        Self {
            cause,
            line: line.max(1),
            detail: detail.into(),
        }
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
    if raw.contains(&0) {
        return Err(YamlError::new("yaml-encoding", 1, "NUL byte in YAML"));
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let text = std::str::from_utf8(body)
        .map_err(|e| YamlError::new("yaml-encoding", 1, format!("invalid UTF-8: {e}")))?;
    let owned;
    let normalized = if text.contains('\r') {
        owned = text.replace("\r\n", "\n");
        if let Some(pos) = owned.find('\r') {
            let line = owned[..pos].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
            return Err(YamlError::new("yaml-encoding", line, "bare CR in YAML"));
        }
        owned.as_str()
    } else {
        text
    };
    if normalized.is_empty() {
        return Ok((Vec::new(), false));
    }
    let has_nl = normalized.ends_with('\n');
    let trimmed = if has_nl { &normalized[..normalized.len() - 1] } else { normalized };
    Ok((trimmed.split('\n').map(str::to_owned).collect(), has_nl))
}

fn strip_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let (mut in_sq, mut in_dq, mut i) = (false, false, 0);
    while i < b.len() {
        let c = b[i];
        if in_sq {
            if c == b'\'' {
                if i + 1 < b.len() && b[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
        } else if in_dq {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_dq = false;
            }
        } else if c == b'\'' {
            in_sq = true;
        } else if c == b'"' {
            in_dq = true;
        } else if c == b'#' && (i == 0 || matches!(b[i - 1], b' ' | b'\t')) {
            return s[..i].trim_end_matches([' ', '\t']);
        }
        i += 1;
    }
    s.trim_end_matches([' ', '\t'])
}

fn check_forbidden_prefix(s: &str, line: u32) -> Result<(), YamlError> {
    match s.as_bytes().first().copied() {
        Some(b'&') => Err(YamlError::new("yaml-anchor", line, "YAML anchors (&) are forbidden")),
        Some(b'*') => Err(YamlError::new("yaml-alias", line, "YAML aliases (*) are forbidden")),
        Some(b'!') => Err(YamlError::new("yaml-tag", line, "YAML explicit tags (!) are forbidden")),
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
            b'\n' => {
                i += 1;
                while i < b.len() && matches!(b[i], b' ' | b'\t') {
                    i += 1;
                }
            }
            b'x' | b'u' | b'U' => {
                let width = match b[i] { b'x' => 2, b'u' => 4, _ => 8 };
                if i + 1 + width > b.len() {
                    return Err(YamlError::new("yaml-syntax", line, "invalid unicode escape"));
                }
                let hex = &s[i + 1..i + 1 + width];
                if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(YamlError::new("yaml-syntax", line, "invalid unicode escape"));
                }
                let code = u32::from_str_radix(hex, 16)
                    .map_err(|_| YamlError::new("yaml-syntax", line, "invalid unicode escape"))?;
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

fn find_mapping_colon(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let (mut in_sq, mut in_dq, mut flow, mut i) = (false, false, 0usize, 0);
    while i < b.len() {
        let c = b[i];
        if in_sq {
            if c == b'\'' {
                if i + 1 < b.len() && b[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
        } else if in_dq {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_dq = false;
            }
        } else {
            match c {
                b'\'' => in_sq = true,
                b'"' => in_dq = true,
                b'[' | b'{' => flow += 1,
                b']' | b'}' => flow = flow.saturating_sub(1),
                b'#' if i == 0 || matches!(b[i - 1], b' ' | b'\t') => return None,
                b':' if flow == 0 && (i + 1 == b.len() || matches!(b[i + 1], b' ' | b'\t')) => {
                    return Some(i);
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_key_text(raw: &str, line: u32) -> Result<String, YamlError> {
    let s = raw.trim_matches([' ', '\t']);
    if s.is_empty() {
        return Err(YamlError::new("yaml-syntax", line, "empty mapping key"));
    }
    check_forbidden_prefix(s, line)?;
    if s.starts_with('\'') {
        if s.len() < 2 || !s.ends_with('\'') {
            return Err(YamlError::new("yaml-syntax", line, "unterminated single-quoted key"));
        }
        return Ok(s[1..s.len() - 1].replace("''", "'"));
    }
    if s.starts_with('"') {
        if s.len() < 2 || !s.ends_with('"') {
            return Err(YamlError::new("yaml-syntax", line, "unterminated double-quoted key"));
        }
        return unescape_dq(&s[1..s.len() - 1], line);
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
            return Err(YamlError::new("yaml-syntax", self.line(), "unexpected end of flow collection"));
        }
        let line = self.line();
        match self.bytes[self.pos] {
            b'&' | b'*' | b'!' => {
                check_forbidden_prefix(&self.text[self.pos..self.pos + 1], line)?;
                unreachable!()
            }
            b'[' => self.parse_seq(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'\'' => self.parse_sq(),
            b'"' => self.parse_dq(),
            _ => Ok(self.parse_plain()),
        }
    }

    fn parse_sq(&mut self) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        self.pos += 1;
        let mut buf = String::new();
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'\'' {
                if self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1] == b'\'' {
                    buf.push('\'');
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                return Ok(YamlNode::scalar(start_line, buf, true, vec![start_line]));
            }
            let ch = self.text[self.pos..].chars().next().unwrap();
            buf.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(YamlError::new("yaml-syntax", start_line, "unterminated single-quoted string"))
    }

    fn parse_dq(&mut self) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let c = self.bytes[self.pos];
            if c == b'\\' {
                self.pos += 2;
                continue;
            }
            if c == b'"' {
                let raw = &self.text[start..self.pos];
                self.pos += 1;
                let val = unescape_dq(raw, start_line)?;
                let nlines = val.bytes().filter(|&b| b == b'\n').count() + 1;
                return Ok(YamlNode::scalar(start_line, val, true, vec![start_line; nlines]));
            }
            self.pos += 1;
        }
        Err(YamlError::new("yaml-syntax", start_line, "unterminated double-quoted string"))
    }

    fn parse_plain(&mut self) -> YamlNode {
        let start_line = self.line();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let c = self.bytes[self.pos];
            if matches!(c, b',' | b']' | b'}' | b'\n') {
                break;
            }
            if c == b':'
                && (self.pos + 1 >= self.bytes.len()
                    || matches!(self.bytes[self.pos + 1], b' ' | b'\t' | b'\n' | b',' | b']' | b'}'))
            {
                break;
            }
            if c == b'#' && self.pos > start && matches!(self.bytes[self.pos - 1], b' ' | b'\t') {
                break;
            }
            self.pos += 1;
        }
        let val = self.text[start..self.pos].trim_matches([' ', '\t']);
        if matches!(val, "" | "null" | "Null" | "NULL" | "~") {
            YamlNode::null(start_line)
        } else {
            YamlNode::scalar(start_line, val.to_owned(), false, vec![start_line])
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.line();
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(YamlError::new("yaml-syntax", start_line, "unterminated flow sequence"));
            }
            if self.bytes[self.pos] == b']' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Seq(items) });
            }
            items.push(self.parse(depth)?);
            self.skip_ws();
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                self.pos += 1;
                continue;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Seq(items) });
            }
            return Err(YamlError::new("yaml-syntax", self.line(), "expected ',' or ']' in flow sequence"));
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
                return Err(YamlError::new("yaml-syntax", start_line, "unterminated flow mapping"));
            }
            if self.bytes[self.pos] == b'}' {
                self.pos += 1;
                return Ok(YamlNode { line: start_line, kind: YamlKind::Map(entries) });
            }
            let kline = self.line();
            let knode = self.parse(depth)?;
            let YamlKind::Scalar { value: key, quoted, .. } = knode.kind else {
                return Err(YamlError::new("yaml-syntax", kline, "flow mapping key must be a scalar"));
            };
            if key == "<<" && !quoted {
                return Err(YamlError::new("yaml-merge-key", kline, "YAML merge key (<<) is forbidden"));
            }
            if !seen.insert(key.clone()) {
                return Err(YamlError::new("yaml-duplicate-key", kline, format!("duplicate mapping key `{key}`")));
            }
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err(YamlError::new("yaml-syntax", self.line(), "expected ':' in flow mapping"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b',' | b'}') {
                YamlNode::null(kline)
            } else {
                self.parse(depth)?
            };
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
            return Err(YamlError::new("yaml-syntax", self.line(), "expected ',' or '}' in flow mapping"));
        }
    }
}

struct Parser {
    lines: Vec<String>,
    has_trailing_nl: bool,
    idx: usize,
    saw_content: bool,
    saw_doc_start: bool,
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
            if s == "---" || s.starts_with("--- ") || s.starts_with("---\t") {
                if self.saw_content || self.saw_doc_start {
                    return Err(YamlError::new("yaml-multi-doc", self.idx as u32 + 1, "multi-document YAML is forbidden"));
                }
                if !strip_comment(&s[3..]).trim_matches([' ', '\t']).is_empty() {
                    return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "inline content on document start marker is forbidden"));
                }
                self.saw_doc_start = true;
                self.idx += 1;
                continue;
            }
            if s == "..." || s.starts_with("... ") || s.starts_with("...\t") {
                if !strip_comment(&s[3..]).trim_matches([' ', '\t']).is_empty() {
                    return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "inline content on document end marker is forbidden"));
                }
                self.idx += 1;
                while self.idx < self.lines.len() {
                    if !self.is_blank_or_comment(self.idx) {
                        return Err(YamlError::new("yaml-multi-doc", self.idx as u32 + 1, "content after document end marker is forbidden"));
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
        let node = self.parse_block(indent, 0)?;
        self.skip_ignorable()?;
        if self.idx < self.lines.len() {
            return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "unexpected trailing YAML content"));
        }
        Ok(node)
    }

    fn parse_block(&mut self, min_indent: usize, depth: usize) -> Result<YamlNode, YamlError> {
        if depth > MAX_YAML_DEPTH {
            return Err(YamlError::new("yaml-nesting", self.idx as u32 + 1, "YAML nesting exceeds 64"));
        }
        self.skip_ignorable()?;
        if self.idx >= self.lines.len() {
            return Ok(YamlNode::null(self.lines.len().max(1) as u32));
        }
        let indent = self.indent_of(self.idx)?;
        if indent < min_indent {
            return Ok(YamlNode::null(self.idx as u32 + 1));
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
        if find_mapping_colon(&content).is_some() {
            return self.parse_map(indent, depth);
        }
        self.parse_scalar_value(&content, line_no, indent)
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
                return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "unexpected indentation in sequence"));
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
            if rest.is_empty() || rest.starts_with('#') {
                self.idx += 1;
                self.skip_ignorable()?;
                if self.idx < self.lines.len() && self.indent_of(self.idx)? > seq_indent {
                    let next_ind = self.indent_of(self.idx)?;
                    items.push(self.parse_block(next_ind, depth + 1)?);
                } else {
                    items.push(YamlNode::null(line_no));
                }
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
                return Err(YamlError::new("yaml-syntax", self.idx as u32 + 1, "unexpected indentation in mapping"));
            }
            let content = self.lines[self.idx][indent..].to_owned();
            let line_no = self.idx as u32 + 1;
            if content == "-" || content.starts_with("- ") || content.starts_with("-\t") {
                break;
            }
            check_forbidden_prefix(&content, line_no)?;
            let Some(colon) = find_mapping_colon(&content) else {
                return Err(YamlError::new("yaml-syntax", line_no, "expected ':' in mapping entry"));
            };
            let key = parse_key_text(&content[..colon], line_no)?;
            if !seen.insert(key.clone()) {
                return Err(YamlError::new("yaml-duplicate-key", line_no, format!("duplicate mapping key `{key}`")));
            }
            let rest = content[colon + 1..].trim_start_matches([' ', '\t']);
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
                        self.parse_block(nxt_ind, depth + 1)?
                    } else {
                        YamlNode::null(line_no)
                    }
                } else {
                    YamlNode::null(line_no)
                };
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
            let sp = ln.bytes().take_while(|&b| b == b' ').count();
            if let Some(bi) = block_indent {
                if sp < bi {
                    break;
                }
            } else if sp <= parent_indent {
                if ln.as_bytes().get(sp) == Some(&b'\t') {
                    return Err(YamlError::new("yaml-tab-indent", self.idx as u32 + 1, "tab indentation in block scalar"));
                }
                break;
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
        let ended_with_nl = self.idx < self.lines.len() || trail > 0 || self.has_trailing_nl;
        if raw_lines.is_empty() {
            let text = if chomp == b'+' && (self.idx < self.lines.len() || self.has_trailing_nl) {
                "\n".repeat(trail)
            } else {
                String::new()
            };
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

    fn scan_flow_chunk(s: &str, state: &mut (bool, bool, bool, i32, bool)) {
        let (in_sq, in_dq, esc, depth, done) = state;
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() && !*done {
            let c = b[i];
            if *in_sq {
                if c == b'\'' {
                    if i + 1 < b.len() && b[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    *in_sq = false;
                }
            } else if *in_dq {
                if *esc {
                    *esc = false;
                } else if c == b'\\' {
                    *esc = true;
                } else if c == b'"' {
                    *in_dq = false;
                }
            } else if c == b'\'' {
                *in_sq = true;
            } else if c == b'"' {
                *in_dq = true;
            } else if c == b'#' && (i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n')) {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            } else if c == b'[' || c == b'{' {
                *depth += 1;
            } else if c == b']' || c == b'}' {
                *depth -= 1;
                if *depth <= 0 {
                    *done = *depth == 0;
                    break;
                }
            }
            i += 1;
        }
    }

    fn parse_flow_starting_at(&mut self, first: &str, start_line: u32, depth: usize) -> Result<YamlNode, YamlError> {
        let mut joined = first.to_owned();
        let mut line_of = vec![start_line; first.len()];
        let mut state = (false, false, false, 0i32, false);
        Self::scan_flow_chunk(first, &mut state);
        self.idx += 1;
        while !state.4 {
            if self.idx >= self.lines.len() {
                return Err(YamlError::new("yaml-syntax", start_line, "unterminated flow collection"));
            }
            self.indent_of(self.idx)?;
            let ln_no = self.idx as u32 + 1;
            joined.push('\n');
            line_of.push(ln_no);
            let ln = &self.lines[self.idx];
            joined.push_str(ln);
            line_of.extend(std::iter::repeat_n(ln_no, ln.len()));
            Self::scan_flow_chunk("\n", &mut state);
            Self::scan_flow_chunk(ln, &mut state);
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
        self.idx += 1;
        let mut parts = vec![first.to_owned()];
        while self.idx < self.lines.len() {
            if self.is_blank_or_comment(self.idx) {
                break;
            }
            let nxt_ind = self.indent_of(self.idx)?;
            if nxt_ind <= parent_indent {
                break;
            }
            let nxt = &self.lines[self.idx][nxt_ind..];
            if nxt == "-" || nxt.starts_with("- ") || find_mapping_colon(nxt).is_some() {
                break;
            }
            parts.push(strip_comment(nxt).to_owned());
            self.idx += 1;
        }
        let val = parts.join(" ");
        if matches!(val.as_str(), "null" | "Null" | "NULL" | "~") {
            Ok(YamlNode::null(line_no))
        } else {
            Ok(YamlNode::scalar(line_no, val, false, vec![line_no]))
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
            if bs_cont {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j + 1 < m && segs[j].1.trim_matches([' ', '\t']).is_empty() {
                j += 1;
            }
            let blanks = j - (i + 1);
            if blanks == 0 {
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
                return Err(YamlError::new("yaml-syntax", line_no, "unterminated quoted scalar"));
            }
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
    Parser { lines, has_trailing_nl, idx: 0, saw_content: false, saw_doc_start: false }.parse_root()
}
