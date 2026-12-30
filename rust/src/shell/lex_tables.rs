#![forbid(unsafe_code)]
//! Bash/POSIX shell lexer tables, matchers, and ANSI-C unescaper.

#[cfg(test)]
thread_local! {
    /// Steps in shell scanning, status evaluation and variable expansion, so tests check scaling without a clock.
    pub(crate) static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn work(n: usize) {
    #[cfg(test)]
    WORK.set(WORK.get() + n as u64);
    #[cfg(not(test))]
    let _ = n;
}

pub(crate) const OPS: &[&str] = &[
    "<<<", "&>>", ";;&", "<<-", "||", "&&", ";;", ";&", "|&", "<<", ">>", "<&", ">&", "<>", ">|",
    "&>", ";", "&", "|", "<", ">",
];

pub fn is_sep(s: &str) -> bool {
    matches!(s, "||" | "&&" | ";" | "&" | "|" | "|&" | "\n" | ";;" | ";&" | ";;&" | "(" | ")")
}

pub(crate) fn is_cmdpos_word(s: &str) -> bool {
    matches!(s, "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!" | "time" | "{" | "coproc")
}

pub(crate) fn is_res_word(s: &str) -> bool {
    is_cmdpos_word(s) || matches!(s, "fi" | "done" | "esac" | "}" | "function" | "for" | "select" | "case" | "[[")
}

pub(crate) fn is_break(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>')
}

pub(crate) fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

pub(crate) fn is_name_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(crate) fn match_name(s: &str, start: usize) -> Option<&str> {
    let b = s.as_bytes();
    if start >= b.len() || !is_name_start(b[start]) {
        return None;
    }
    let mut j = start + 1;
    while j < b.len() && is_name_cont(b[j]) {
        j += 1;
    }
    Some(&s[start..j])
}

pub fn match_assign_prefix(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() || !is_name_start(b[0]) {
        return None;
    }
    let mut i = 1;
    while i < b.len() && is_name_cont(b[i]) {
        i += 1;
    }
    if i < b.len() && b[i] == b'[' {
        i += 1;
        while i < b.len() && b[i] != b']' {
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        i += 1;
    }
    if i < b.len() && b[i] == b'+' {
        i += 1;
    }
    (i < b.len() && b[i] == b'=').then_some(i + 1)
}

pub(crate) fn match_param_head(s: &str, start: usize) -> (String, usize) {
    let b = s.as_bytes();
    let mut i = start;
    if i < b.len() && matches!(b[i], b'!' | b'#') {
        i += 1;
    }
    let ns = i;
    let mut name = String::new();
    if i < b.len() {
        if is_name_start(b[i]) {
            i += 1;
            while i < b.len() && is_name_cont(b[i]) {
                i += 1;
            }
            name.push_str(&s[ns..i]);
        } else if b[i].is_ascii_digit() {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            name.push_str(&s[ns..i]);
        } else if matches!(b[i], b'@' | b'*' | b'#' | b'?' | b'$' | b'!' | b'-') {
            name.push(b[i] as char);
            i += 1;
        }
    }
    if i < b.len() && b[i] == b'[' {
        let mut j = i + 1;
        while j < b.len() && !matches!(b[j], b']' | b'$' | b'`' | b'"' | b'\'') {
            j += 1;
        }
        if j < b.len() && b[j] == b']' {
            i = j + 1;
        }
    }
    (name, i)
}

pub fn next_pos(s: &str, i: usize) -> usize {
    if i >= s.len() {
        s.len()
    } else {
        i + s[i..].chars().next().map_or(0, char::len_utf8)
    }
}

pub fn unescape_ansi(body: &str) -> (String, bool) {
    let mut out = String::with_capacity(body.len());
    let (b, n) = (body.as_bytes(), body.len());
    let (mut i, mut bad) = (0, false);
    while i < n {
        if b[i] == 0 {
            break;
        }
        if b[i] != b'\\' || i + 1 >= n {
            let nxt = next_pos(body, i);
            out.push_str(&body[i..nxt]);
            i = nxt;
            continue;
        }
        let c = b[i + 1];
        if let Some(ch) = match c {
            b'a' => Some('\x07'),
            b'b' => Some('\x08'),
            b'e' | b'E' => Some('\x1b'),
            b'f' => Some('\x0c'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'v' => Some('\x0b'),
            b'\\' => Some('\\'),
            b'\'' => Some('\''),
            b'"' => Some('"'),
            b'?' => Some('?'),
            _ => None,
        } {
            out.push(ch);
            i += 2;
        } else if matches!(c, b'x' | b'u' | b'U') {
            let lim = if c == b'x' { 2 } else if c == b'u' { 4 } else { 8 };
            let mut j = i + 2;
            while j < n && j < i + 2 + lim && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j > i + 2 {
                let val = u32::from_str_radix(&body[i + 2..j], 16).unwrap_or(0);
                if val == 0 {
                    break;
                }
                if let Some(ch) = char::from_u32(val) {
                    out.push(ch);
                } else {
                    bad = true;
                }
                i = j;
            } else {
                out.push('\\');
                out.push(c as char);
                i += 2;
            }
        } else if (b'0'..=b'7').contains(&c) {
            let mut j = i + 1;
            while j < n && j < i + 4 && (b'0'..=b'7').contains(&b[j]) {
                j += 1;
            }
            let val = u32::from_str_radix(&body[i + 1..j], 8).unwrap_or(0) & 0xff;
            if val == 0 {
                break;
            }
            if let Some(ch) = char::from_u32(val) {
                out.push(ch);
            }
            i = j;
        } else if c == b'c' && i + 2 < n {
            let nxt = next_pos(body, i + 2);
            let ch = body[i + 2..nxt].chars().next().unwrap_or('\0').to_ascii_uppercase() as u32;
            let ctrl_val = ch ^ 0x40;
            if ctrl_val == 0 {
                break;
            }
            if let Some(ctrl) = char::from_u32(ctrl_val) {
                out.push(ctrl);
            }
            i = nxt;
        } else {
            let nxt = next_pos(body, i + 1);
            out.push('\\');
            out.push_str(&body[i + 1..nxt]);
            i = nxt;
        }
    }
    (out, bad)
}

pub(crate) fn find_byte(s: &str, needle: u8, start: usize) -> Option<usize> {
    (start < s.len()).then(|| memchr::memchr(needle, &s.as_bytes()[start..]).map(|o| start + o)).flatten()
}
