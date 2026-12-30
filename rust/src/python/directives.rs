use super::tokenize::{Kind::*, Token};
use crate::borders::{PyText, is_space};
use crate::cfamily::tokens::py_is_alnum;
use crate::facts_types::DirectiveFact;
use rustc_hash::{FxHashMap, FxHashSet};
use unicode_normalization::UnicodeNormalization;

pub(super) fn suppressions(comment: &str, line: u32, out: &mut Vec<DirectiveFact>) {
    for rule in ["# noqa", "# type: ignore", "# pylint: disable"] {
        for (i, _) in comment.match_indices('#') {
            let mut s = comment[i + 1..].py_trim_start();
            let prefix =
                |s: &str, p: &str| s.get(..p.len()).is_some_and(|v| v.eq_ignore_ascii_case(p));
            if rule == "# noqa" {
                for tool in ["ruff", "flake8"] {
                    if prefix(s, tool)
                        && let Some(rest) = s[tool.len()..].py_trim_start().strip_prefix(':')
                    {
                        s = rest.py_trim_start();
                        break;
                    }
                }
            }
            let mut tag = &rule[2..];
            if let Some((tool, word)) = tag.split_once(": ") {
                if !prefix(s, tool) {
                    continue;
                }
                let Some(rest) = s[tool.len()..].strip_prefix(':') else {
                    continue;
                };
                s = rest.py_trim_start();
                tag = word;
            }
            if !prefix(s, tag) {
                continue;
            }
            s = &s[tag.len()..];
            if s.starts_with(|c: char| py_is_alnum(c) || c == '_') {
                continue;
            }
            if tag == "disable" {
                let Some(rest) = s.py_trim_start().strip_prefix('=') else {
                    continue;
                };
                s = rest
                    .py_trim_start()
                    .split(|c: char| is_space(c) || c == '#')
                    .next()
                    .unwrap_or("");
                if s.is_empty() {
                    continue;
                }
            }
            let detail = s.trim_matches([' ', ':', '[', ']', '(', ')']);
            out.push(DirectiveFact {
                kind: "suppression".into(),
                rule: rule.into(),
                line,
                end_line: 0,
                detail: if detail.is_empty() { rule } else { detail }.into(),
            });
            break;
        }
    }
}

fn chain<'a>(t: &[Token<'a>], start: usize) -> (Vec<&'a str>, usize) {
    let mut end = start;
    let mut names = vec![];
    while let Some(tok) = t.get(end).filter(|v| v.kind == Name) {
        names.push(tok.raw);
        end += 1;
        if t.get(end).is_none_or(|v| v.raw != ".") || t.get(end + 1).is_none_or(|v| v.kind != Name)
        {
            break;
        }
        end += 1;
    }
    (names, end)
}

fn is_py_prefix_kw(w: &str) -> bool {
    matches!(
        w,
        "return"
            | "raise"
            | "yield"
            | "await"
            | "assert"
            | "if"
            | "elif"
            | "else"
            | "for"
            | "in"
            | "while"
            | "with"
            | "and"
            | "or"
            | "not"
            | "lambda"
            | "del"
            | "as"
    )
}

fn read_py_callee<'a>(
    t: &[Token<'a>],
    start: usize,
    limit: usize,
    closes: &FxHashMap<usize, usize>,
) -> Option<(Vec<&'a str>, usize)> {
    let mut frames: Vec<(usize, usize)> = Vec::new();
    let (mut cur, mut hi) = (start, limit);
    while cur < hi && t[cur].raw == "(" {
        let &cp = closes.get(&cur)?;
        if cp >= hi {
            return None;
        }
        frames.push((cp, hi));
        cur += 1;
        hi = cp;
    }
    if cur >= hi || t[cur].kind != Name {
        return None;
    }
    let name = t[cur].raw;
    let mut pos = cur + 1;
    if name == "super"
        && pos < hi
        && t[pos].raw == "("
        && let Some(&cp) = closes.get(&pos)
        && cp < hi
    {
        pos = cp + 1;
    }
    let mut names = vec![name];
    loop {
        while pos + 1 < hi && t[pos].raw == "." && t[pos + 1].kind == Name {
            names.push(t[pos + 1].raw);
            pos += 2;
        }
        let Some((cp, outer_hi)) = frames.pop() else {
            return Some((names, pos));
        };
        if pos != cp {
            return None;
        }
        pos = cp + 1;
        hi = outer_hi;
    }
}

fn decorator(names: &[&str]) -> bool {
    matches!(
        names,
        [.., "mark", "skip" | "skipif" | "xfail"]
            | [
                ..,
                "unittest",
                "skip" | "skipIf" | "skipUnless" | "expectedFailure"
            ]
    )
}

pub(super) fn skips(tokens: &[Token], out: &mut Vec<DirectiveFact>) {
    let mut t: Vec<_> = tokens
        .iter()
        .copied()
        .filter(|v| !v.kind.layout())
        .collect();
    // Keep the original spellings for diagnostics. Both passes share the
    // normalized names, including the binding side of an alias.
    let normalized: Vec<(usize, String)> = t
        .iter()
        .enumerate()
        .filter(|(_, tok)| tok.kind == Name && !tok.raw.is_ascii())
        .map(|(index, tok)| (index, tok.raw.nfkc().collect()))
        .collect();
    let original = (!normalized.is_empty()).then(|| t.clone());
    for (index, name) in &normalized {
        t[*index].raw = name;
    }
    let original = original.as_deref().unwrap_or(&t);
    let raw = |i| t.get(i).map_or("", |v: &Token| v.raw);
    let mut aliases = FxHashMap::default();
    let mut imports = FxHashSet::default();
    let mut stack = vec![];
    let mut closes = FxHashMap::default();
    for (i, v) in t.iter().enumerate() {
        match v.raw {
            "(" => stack.push(i),
            ")" => {
                if let Some(open) = stack.pop() {
                    closes.insert(open, i);
                }
            }
            "from" => {
                let mut j = i + 1;
                while raw(j) == "." {
                    j += 1
                }
                let (module, k) = chain(&t, j);
                if raw(k) != "import" {
                    continue;
                }
                j = k + 1;
                let parens = raw(j) == "(";
                j += parens as usize;
                while t.get(j).is_some_and(|v| v.kind == Name) {
                    let name = raw(j);
                    j += 1;
                    let local = if raw(j) == "as" {
                        j += 2;
                        raw(j - 1)
                    } else {
                        name
                    };
                    match (module.first().copied(), name) {
                        (Some("pytest"), "skip" | "xfail") => {
                            aliases.insert(local, "call");
                        }
                        (Some("pytest"), "mark") => {
                            aliases.insert(local, "mark");
                        }
                        (Some("unittest"), "SkipTest") => {
                            aliases.insert(local, "exception");
                        }
                        (
                            Some("unittest"),
                            "skip" | "skipIf" | "skipUnless" | "expectedFailure",
                        ) => {
                            aliases.insert(local, "decorator");
                        }
                        _ => (),
                    }
                    if raw(j) != "," {
                        break;
                    }
                    j += 1;
                }
                imports.extend(i..j + parens as usize);
            }
            _ if v.kind == Name && raw(i + 1) == "=" => {
                let (rhs, end) = chain(&t, i + 2);
                if decorator(&rhs) && raw(end) != "(" {
                    aliases.insert(v.raw, "decorator");
                }
            }
            _ => (),
        }
    }
    let mut i = 0;
    while i < t.len() {
        let start = i;
        i += 1;
        let prefix = matches!(raw(start), "@" | "raise");
        if imports.contains(&start) {
            continue;
        }
        if !prefix && start > 0 {
            if raw(start - 1) == "." {
                continue;
            }
            if raw(start) == "("
                && (matches!(raw(start - 1), ")" | "]")
                    || matches!(t[start - 1].kind, Str | FMiddle)
                    || (t[start - 1].kind == Name && !is_py_prefix_kw(raw(start - 1))))
            {
                continue;
            }
        }
        let Some((names, j)) = read_py_callee(&t, start + prefix as usize, t.len(), &closes)
        else {
            continue;
        };
        let Some(last) = names.last() else { continue };
        let alias = if names.len() == 1 {
            aliases.get(last).copied()
        } else {
            None
        };
        let dec = decorator(&names)
            || matches!(&*names, [.., m, "skip" | "skipif" | "xfail"] if aliases.get(m) == Some(&"mark"));
        let call = raw(j) == "(";
        let is_exc = matches!(&*names, ["pytest", "skip" | "xfail", "Exception"])
            || matches!(&*names, [c, "Exception"] if aliases.get(c) == Some(&"call"));
        let direct = call
            && (matches!(
                &*names,
                ["pytest", "skip" | "xfail"] | [.., _, "skipTest" | "SkipTest"]
            ) || matches!(alias, Some("call" | "exception")));
        let label = match raw(start) {
            "raise" if *last == "SkipTest" || alias == Some("exception") => {
                "Python unittest.SkipTest"
            }
            "raise" if is_exc => "Python pytest.skip()",
            "@" if dec || alias == Some("decorator") => "Python pytest/unittest skip",
            "raise" | "@" => continue,
            _ if direct && names == ["pytest", "xfail"] => "Python pytest.xfail()",
            _ if direct => "Python pytest.skip()",
            _ if dec => "Python pytest/unittest skip",
            _ => continue,
        };
        let end = if call {
            closes.get(&j).copied().unwrap_or(t.len() - 1) + 1
        } else {
            j
        };
        // A skip among the arguments runs too.
        i = if call { j + 1 } else { j };
        let exempt = call
            && end > j + 2
            && t[j + 1..end - 1].iter().any(|v| {
                matches!(v.kind, Str | FMiddle)
                    && crate::cfamily::brace_replay::contains_reproducer_ci(v.raw)
            });
        let snippet = original[start..end]
            .iter()
            .map(|v| v.raw)
            .collect::<Vec<_>>()
            .join(" ");
        let end_line = t[start..end]
            .iter()
            .map(|v| v.end)
            .max()
            .unwrap_or(t[start].line);
        out.push(DirectiveFact {
            kind: "skip".into(),
            rule: if exempt {
                "goodfence-test-skip-exempt"
            } else {
                "goodfence-test-skip-added"
            }
            .into(),
            line: t[start].line,
            end_line,
            detail: format!("{label}\0{}", snippet.chars().take(80).collect::<String>()),
        });
    }
}
