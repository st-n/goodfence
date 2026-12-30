#![forbid(unsafe_code)]
//! Local counts table: allowlists, canonical text, and month arithmetic (parity with `impact.py`).

use std::collections::BTreeMap;

pub const RULES: [&str; 18] = [
    "goodfence-test-skip-added", "goodfence-layer-forbidden", "goodfence-layer-unresolved", "goodfence-cycle-new",
    "goodfence-clone-new", "goodfence-clone-grown", "goodfence-suppression-grown", "goodfence-file-size-limit",
    "goodfence-gate-bypass-added", "goodfence-script-suppression-widened", "goodfence-parse-limit",
    "goodfence-function-size-limit", "goodfence-test-gutted", "goodfence-test-surface-dropped",
    "goodfence-test-oracle-touched", "goodfence-test-unexecuted", "goodfence-ci-gate-removed",
    "goodfence-ci-required-missing",
];
pub const LANGS: [&str; 13] = [
    "cpp", "csharp", "jsts", "kotlin", "python", "rust", "swift", "unknown", "wgsl", "hlsl", "gdshader", "shell",
    "powershell",
];
pub const EVENTS: [&str; 2] = ["blocked", "fixed"];
pub const COUNT_MAX: u64 = 2_147_483_647;
pub const ROWS_CAP: usize = 12 * LANGS.len() * RULES.len() * EVENTS.len();
pub const COUNTS_CAP: u64 = 390 * 1024;

/// The text is not the canonical counts file.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid;

/// `(month, lang, rule, event) -> n`; tuple order is the canonical row order.
pub type Counts = BTreeMap<(String, String, String, String), u64>;

pub fn month_index(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    if b.len() != 7 || b[4] != b'-' || !digits(&b[..4]) || !digits(&b[5..]) { return None; }
    let (year, month) = (text[..4].parse::<i64>().ok()?, text[5..].parse::<i64>().ok()?);
    ((1..=12).contains(&month) && year >= 1).then_some(year * 12 + month - 1)
}

pub fn month_str(idx: i64) -> String { format!("{:04}-{:02}", idx.div_euclid(12), idx.rem_euclid(12) + 1) }

/// Months since year 0 for a UTC Unix time (civil-from-days, proleptic Gregorian).
pub fn month_of_unix(secs: i64) -> i64 {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    year * 12 + month - 1
}

pub fn current_month() -> i64 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    month_of_unix(i64::try_from(secs).unwrap_or(0))
}

pub fn dump(counts: &Counts) -> String {
    let mut out = String::from("[");
    for (i, ((month, lang, rule, event), n)) in counts.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&format!("[\"{month}\",1,\"{lang}\",\"{rule}\",\"{event}\",{n}]"));
    }
    out.push_str("]\n");
    out
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn eat(&mut self, lit: &str) -> Option<()> {
        self.0 = self.0.strip_prefix(lit.as_bytes())?;
        Some(())
    }
    fn quoted(&mut self) -> Option<&'a str> {
        self.eat("\"")?;
        let end = self.0.iter().position(|&b| b == b'"')?;
        let (head, tail) = self.0.split_at(end);
        self.0 = &tail[1..];
        std::str::from_utf8(head).ok()
    }
    fn number(&mut self) -> Option<u64> {
        let len = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
        let (head, tail) = self.0.split_at(len);
        if len == 0 || len > 10 || (head[0] == b'0') { return None; }
        self.0 = tail;
        std::str::from_utf8(head).ok()?.parse().ok()
    }
}

fn row(cur: &mut Cursor<'_>) -> Option<((String, String, String, String), u64)> {
    cur.eat("[")?;
    let month = cur.quoted()?;
    month_index(month)?;
    cur.eat(",1,")?;
    let lang = cur.quoted().filter(|s| LANGS.contains(s))?;
    cur.eat(",")?;
    let rule = cur.quoted().filter(|s| RULES.contains(s))?;
    cur.eat(",")?;
    let event = cur.quoted().filter(|s| EVENTS.contains(s))?;
    cur.eat(",")?;
    let n = cur.number().filter(|n| (1..=COUNT_MAX).contains(n))?;
    cur.eat("]")?;
    Some(((month.to_owned(), lang.to_owned(), rule.to_owned(), event.to_owned()), n))
}

/// Parse a whole counts file. Only the canonical text parses: sorted, unique, compact, ASCII, LF-terminated.
/// `None` is a missing file. Anything else invalid is `Err`, and the caller must never overwrite it.
pub fn parse(text: Option<&[u8]>) -> Result<Counts, Invalid> {
    let Some(text) = text else { return Ok(Counts::new()) };
    if text.len() as u64 > COUNTS_CAP || !text.is_ascii() { return Err(Invalid); }
    let mut cur = Cursor(text);
    let mut counts = Counts::new();
    cur.eat("[").ok_or(Invalid)?;
    if cur.eat("]\n").is_none() {
        loop {
            let (key, n) = row(&mut cur).ok_or(Invalid)?;
            if counts.last_key_value().is_some_and(|(last, _)| *last >= key) || counts.len() >= ROWS_CAP { return Err(Invalid); }
            counts.insert(key, n);
            if cur.eat(",").is_none() { break; }
        }
        cur.eat("]\n").ok_or(Invalid)?;
    }
    if cur.0.is_empty() && dump(&counts).as_bytes() == text { Ok(counts) } else { Err(Invalid) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(m: &str, l: &str, r: &str, e: &str) -> (String, String, String, String) {
        (m.into(), l.into(), r.into(), e.into())
    }

    #[test]
    fn caps_match_python() {
        assert_eq!(ROWS_CAP, 5616);
        assert_eq!(COUNTS_CAP, 399_360);
    }

    #[test]
    fn canonical_text_round_trips_and_noncanonical_is_refused() {
        let mut c = Counts::new();
        c.insert(key("2026-02", "rust", RULES[3], "fixed"), 7);
        c.insert(key("2026-01", "cpp", RULES[0], "blocked"), COUNT_MAX);
        let text = dump(&c);
        assert_eq!(parse(Some(text.as_bytes())), Ok(c));
        assert_eq!(parse(None), Ok(Counts::new()));
        assert_eq!(parse(Some(b"[]\n")), Ok(Counts::new()));
        let good = r#"[["2026-01",1,"cpp","goodfence-test-skip-added","blocked",3]]"#;
        assert!(parse(Some(format!("{good}\n").as_bytes())).is_ok());
        let swap = |from: &str, to: &str| format!("{}\n", good.replace(from, to));
        for bad in [
            good.to_owned(), format!("{good}\r\n"), format!(" {good}\n"), format!("{good}\n\n"), String::new(), "[]".into(),
            swap(",3]", ",03]"), swap(",3]", ",0]"), swap(",3]", ",2147483648]"), swap(",3]", ",3.0]"),
            swap("\"cpp\"", "\"c\\u0070p\""), swap("2026-01", "0000-01"), swap("2026-01", "2026-13"),
            swap(",1,", ",true,"), swap("cpp", "COBOL"), swap(",3]", ", 3]"), swap("[[", "[ ["),
        ] {
            assert!(parse(Some(bad.as_bytes())).is_err(), "{bad:?}");
        }
        let row = |m: &str| format!(r#"["{m}",1,"cpp","goodfence-test-skip-added","blocked",3]"#);
        assert!(parse(Some(format!("[{},{}]\n", row("2026-01"), row("2026-02")).as_bytes())).is_ok());
        assert!(parse(Some(format!("[{},{}]\n", row("2026-02"), row("2026-01")).as_bytes())).is_err());
        assert!(parse(Some(format!("[{},{}]\n", row("2026-01"), row("2026-01")).as_bytes())).is_err());
        assert!(parse(Some("[]\n\u{e9}".as_bytes())).is_err());
    }

    #[test]
    fn months_and_calendar() {
        assert_eq!(month_index("2026-12"), Some(2026 * 12 + 11));
        assert_eq!(month_str(2026 * 12 + 11), "2026-12");
        assert_eq!(month_index("0000-12"), None);
        assert_eq!(month_of_unix(0), 1970 * 12);
        assert_eq!(month_of_unix(951_782_400), 2000 * 12 + 1); // 2000-02-29
        assert_eq!(month_of_unix(1_798_675_200), 2026 * 12 + 11); // 2026-12-31
        assert_eq!(month_of_unix(-1), 1969 * 12 + 11);
    }
}
