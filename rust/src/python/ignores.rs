//! Every comment that silences a linter or a type checker, with all codes in full.
use std::collections::{BTreeMap, BTreeSet};

use super::tokenize::{Kind, Lex};
use crate::cfamily::reach::{Reach, Tracker, lines};
use crate::cfamily::tokens::py_is_alnum;
use crate::facts_types::IgnoreFact;

/// The text behind `word`, if the comment has it here in any case and not as the beginning of another word.
fn after<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let rest = text.get(word.len()..).filter(|_| text[..word.len()].eq_ignore_ascii_case(word))?;
    (!rest.starts_with(|c: char| py_is_alnum(c) || c == '_' || c == '-')).then_some(rest)
}

fn begins(text: &str, word: &str) -> bool {
    text.get(..word.len()).is_some_and(|start| start.eq_ignore_ascii_case(word))
}

/// The text behind `tool:`.
fn told<'a>(text: &'a str, tool: &str) -> Option<&'a str> {
    after(text, tool)?.trim_start().strip_prefix(':').map(str::trim_start)
}

fn codes(list: &str) -> Vec<String> {
    list.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).map(String::from).collect()
}

/// `a, b` up to the first word that no comma announces: from there on it is a reason.
fn listed(list: &str) -> Vec<String> {
    let mut found = Vec::new();
    for item in list.split(',') {
        let mut words = item.split_whitespace();
        found.extend(words.next().map(String::from));
        if words.next().is_some() {
            break;
        }
    }
    found
}

/// `[a, b]`. Without brackets the comment names no code.
fn bracketed(rest: &str) -> Vec<String> {
    rest.trim_start().strip_prefix('[').map_or(Vec::new(), |list| codes(list.split(']').next().unwrap_or("")))
}

/// The text behind `tool:`, for a tool that takes its name in this way of writing alone.
fn told_exactly<'a>(text: &'a str, tool: &str) -> Option<&'a str> {
    text.strip_prefix(tool)?.strip_prefix(':').map(str::trim_start)
}

/// `[a, b]` of ruff. One entry that is no name makes it refuse the whole list; a comma may stand at the end.
fn closed(rest: &str) -> Option<Vec<String>> {
    let (list, _) = rest.trim_start().strip_prefix('[')?.split_once(']')?;
    let list = list.trim_end();
    let names: Vec<&str> = list.strip_suffix(',').unwrap_or(list).split(',').map(str::trim).collect();
    let is_name = |name: &&str| name.starts_with(char::is_alphabetic) && name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-');
    names.iter().all(is_name).then(|| names.iter().map(|name| (*name).to_owned()).collect())
}

/// What stands behind `ignore` for a type checker. None: they refuse it.
fn typed(rest: &str) -> Option<Vec<String>> {
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        return Some(bracketed(rest));
    }
    let (list, _) = rest.strip_prefix('[')?.split_once(']')?;
    list.chars().all(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '_' | '-' | ',')).then(|| codes(list))
}

/// What stands behind `noqa` for ruff. None: it refuses that. Codes have large letters, and a comma can stand anywhere.
fn ruff_codes(rest: &str) -> Option<Vec<String>> {
    let Some(mut list) = rest.trim_start().strip_prefix(':') else {
        return (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(Vec::new);
    };
    let mut found = Vec::new();
    loop {
        list = list.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        let letters = list.bytes().take_while(u8::is_ascii_uppercase).count();
        let digits = list.bytes().skip(letters).take_while(u8::is_ascii_digit).count();
        if letters == 0 || digits == 0 {
            return (!found.is_empty()).then_some(found);
        }
        found.push(list[..letters + digits].to_owned());
        list = &list[letters + digits..];
        if list.starts_with(|c: char| c != ',' && !c.is_whitespace() && !c.is_ascii_uppercase()) {
            return None;
        }
    }
}

/// What stands behind `# noqa` for flake8, or for ruff, whoever is silent for more. A code with small letters is none.
fn line_codes(rest: &str) -> Option<Vec<String>> {
    let mut found = after_colon(rest);
    let is_blanket = found.is_empty();
    found.retain(|code| !code.contains(|c: char| c.is_ascii_lowercase()));
    (is_blanket || !found.is_empty()).then_some(found)
}

/// `: a, b` or `: a b`, with one space at most behind the colon. Written in another way, or without a code at the front,
/// the linter is silent for all. What follows the last code is a reason.
fn after_colon(rest: &str) -> Vec<String> {
    let Some(mut list) = rest.strip_prefix(':') else { return Vec::new() };
    list = list.strip_prefix(char::is_whitespace).unwrap_or(list);
    let mut found = Vec::new();
    loop {
        let letters = list.bytes().take_while(u8::is_ascii_alphabetic).count();
        let digits = list.bytes().skip(letters).take_while(u8::is_ascii_digit).count();
        // `E` stands for all codes that begin with it.
        let is_group = letters > 0 && list[..letters].bytes().all(|b| b.is_ascii_uppercase())
            && !list[letters..].starts_with(|c: char| c != ',' && !c.is_whitespace());
        if letters == 0 || digits == 0 && !is_group {
            return found;
        }
        found.push(list[..letters + digits].to_owned());
        list = list[letters + digits..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
    }
}

/// What a comment tells a tool.
struct Order {
    tool: &'static str,
    codes: Vec<String>,
    whole: bool,
    step: Step,
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    /// It holds in one place, or for the whole file.
    Once,
    /// It holds for the next line, also if code stands in front of it.
    Next,
    /// It holds until another order ends it.
    Begin,
    End,
}

fn once(tool: &'static str, codes: Vec<String>, whole: bool) -> Vec<Order> {
    vec![Order { tool, codes, whole, step: Step::Once }]
}

/// Where a comment stands.
#[derive(Clone, Copy)]
struct Place {
    /// At the left edge, where it belongs to no statement.
    alone: bool,
    /// In front of the first statement.
    top: bool,
}

/// Every order of a comment, from the text after a `#` up to the next one. `settings` goes on to the end where the whole
/// comment is one order: pyright takes what stands behind a further `#` too. `spaced`: one space
/// stands behind the `#`.
fn read(text: &str, settings: &str, spaced: bool, place: Place) -> Vec<Order> {
    if let Some(rest) = after(text, "noqa") {
        // Flake8 looks for one space in front of the word.
        let codes = if spaced { line_codes(rest) } else { ruff_codes(rest) };
        return codes.map_or(Vec::new(), |codes| once("noqa", codes, false));
    }
    if spaced && begins(text, "noqa") {
        // For flake8 the word can go on.
        return once("noqa", Vec::new(), false);
    }
    // One linter takes `=` for the colon here.
    let flake8 = told(text, "flake8").or_else(|| after(text, "flake8")?.strip_prefix('=').map(str::trim_start));
    if let Some(order) = flake8 {
        // It takes no codes here, and looks at nothing that follows.
        return if begins(order, "noqa") { once("flake8: noqa", Vec::new(), true) } else { Vec::new() };
    }
    if let Some(order) = told(text, "ruff").filter(|_| text.starts_with("ruff")) {
        let tool = "ruff: noqa";
        if let Some(rest) = after(order, "noqa") {
            return ruff_codes(rest).map_or(Vec::new(), |codes| once(tool, codes, true));
        }
        let steps = [("file-ignore", true, Step::Once), ("ignore", false, Step::Once), ("disable", false, Step::Begin), ("enable", false, Step::End)];
        let one = |(word, whole, step)| Some(Order { tool, codes: closed(order.strip_prefix(word)?)?, whole, step });
        return steps.into_iter().find_map(one).into_iter().collect();
    }
    if let Some(rest) = told_exactly(text, "type").and_then(|order| after(order, "ignore")) {
        // Type checkers take the file for ignored, one of them even if codes are named.
        return typed(rest).map_or(Vec::new(), |codes| once("type", codes, place.top));
    }
    if let Some(rest) = told_exactly(text, "pyright").and_then(|order| after(order, "ignore")) {
        // Here an empty list names nothing.
        let codes = typed(rest).filter(|codes| !codes.is_empty() || !rest.trim_start().starts_with('['));
        // Two words between commas are one name, which no rule has.
        let codes = codes.filter(|codes| codes.len() <= rest.split(',').count());
        return codes.map_or(Vec::new(), |codes| once("pyright", codes, false));
    }
    for tool in ["ty", "pyrefly"] {
        if let Some(rest) = told(text, tool).and_then(|order| after(order, "ignore")) {
            return once(tool, bracketed(rest), false);
        }
    }
    if let Some(order) = told_exactly(settings, "pyright") {
        let is_strict = order.split(',').any(|setting| setting.trim() == "strict");
        let rules: Vec<String> = order.split(',').filter_map(|setting| match setting.split_once('=') {
            Some((rule, value)) => matches!(value.trim(), "false" | "none").then_some(rule),
            // A set of rules in place of the one that is configured.
            None => (!is_strict && matches!(setting.trim(), "basic" | "standard")).then_some(setting),
        }).map(|rule| rule.trim().to_owned()).collect();
        return if rules.is_empty() { Vec::new() } else { once("pyright", rules, true) };
    }
    if let Some(order) = behind_words(text) {
        return pylint(order, place.alone);
    }
    for tool in ["pyre-ignore", "pyre-fixme"] {
        if let Some(rest) = after(text, tool) {
            return once(tool, bracketed(rest), false);
        }
    }
    if let Some(rest) = after(text, "nosec") {
        let named = codes(rest.trim_start_matches([':', ' '])).into_iter().take_while(|c| c.starts_with('B'));
        return once("nosec", named.collect(), false);
    }
    if let Some(rest) = after(text, "nosemgrep") {
        return once("nosemgrep", rest.trim_start().strip_prefix(':').map_or(Vec::new(), listed), false);
    }
    if let Some(rest) = after(text, "noinspection") {
        return once("noinspection", listed(rest), false);
    }
    after(text, "NOSONAR").map_or(Vec::new(), |_| once("NOSONAR", Vec::new(), false))
}

/// Settings of mypy that find more when they are on.
const STRICT: &[&str] = &[
    "check_unreachable", "check_untyped_defs", "disable_bytearray_promotion", "disable_memoryview_promotion",
    "disallow_any_decorated", "disallow_any_explicit", "disallow_any_expr", "disallow_any_generics",
    "disallow_any_unimported", "disallow_incomplete_defs", "disallow_subclassing_any", "disallow_untyped_calls",
    "disallow_untyped_decorators", "disallow_untyped_defs", "extra_checks", "local_partial_types", "strict_bytes",
    "strict_concatenate", "strict_equality", "strict_equality_for_none", "strict_optional", "warn_no_return",
    "warn_return_any", "warn_unreachable", "warn_unused_ignores",
];
/// Settings of mypy that find less when they are on.
const LOOSE: &[&str] = &[
    "allow_redefinition", "allow_redefinition_new", "allow_redefinition_old", "allow_untyped_globals", "ignore_errors",
    "ignore_missing_imports", "implicit_optional", "implicit_reexport",
];

/// The settings of mypy, which stand between commas in any order. Quotes hold a list together. The codes are those that
/// are switched off and the names of the settings that make it find less. A code that is no name ends its run with an
/// error, so then nothing is ignored.
fn mypy(text: &str) -> Vec<Order> {
    let (mut settings, mut setting) = (Vec::new(), String::new());
    // Behind a quote that stays open, mypy reads nothing.
    let parts: Vec<&str> = text.split('"').collect();
    let closed = parts.len() - usize::from(parts.len().is_multiple_of(2));
    for (n, part) in parts[..closed].iter().enumerate() {
        let mut pieces = part.split(',');
        if n % 2 == 1 {
            setting += part;
            continue;
        }
        setting += pieces.next().unwrap_or("");
        for piece in pieces {
            settings.push(std::mem::replace(&mut setting, piece.to_owned()));
        }
    }
    settings.extend((closed == parts.len()).then_some(setting));

    let mut found = Vec::new();
    let mut off = Vec::new();
    for setting in &settings {
        let (name, value) = setting.split_once('=').unwrap_or((setting, "true"));
        let name = name.trim().replace('-', "_").to_ascii_lowercase();
        let value = value.trim().to_ascii_lowercase();
        match &*name {
            "disable_error_code" => {
                let list = setting.split_once('=').map_or("", |(_, list)| list).trim();
                let refused = |code: &str| code.trim().is_empty() || code.trim().contains(|c: char| c.is_whitespace() || c.is_uppercase() || "'[]".contains(c));
                if list.strip_suffix(',').unwrap_or(list).split(',').any(refused) {
                    return Vec::new();
                }
                off.extend(list.split(',').map(|code| code.trim().to_owned()).filter(|code| !code.is_empty()));
                continue;
            }
            "follow_imports" if matches!(&*value, "silent" | "skip") => off.push(name),
            // Code behind such a name counts as unreachable, and nobody checks it.
            "always_true" | "always_false" => off.push(name),
            _ => {
                let mut on = match &*value {
                    "1" | "yes" | "true" | "on" => true,
                    "0" | "no" | "false" | "off" => false,
                    _ => continue,
                };
                let known = |name: &str| STRICT.contains(&name) || LOOSE.contains(&name);
                let mut option = name.clone();
                if !known(&option) {
                    option = match name.strip_prefix("no_") {
                        Some(rest) => rest.to_owned(),
                        None if name.starts_with("allow") => format!("dis{name}"),
                        None => name.strip_prefix("dis").unwrap_or(&name).to_owned(),
                    };
                    on = !on;
                }
                if on && option == "ignore_errors" {
                    found.extend(once("mypy", Vec::new(), true));
                } else if if on { LOOSE } else { STRICT }.contains(&&*option) {
                    off.push(option);
                }
            }
        }
    }
    if !off.is_empty() {
        found.extend(once("mypy", off, true));
    }
    found
}

/// Pylint finds its orders behind other words of the comment too.
fn behind_words(text: &str) -> Option<&str> {
    let is_word = |c: char| py_is_alnum(c) || c == '_';
    text.match_indices("pylint:").find(|(at, _)| !text[..*at].ends_with(is_word)).map(|(at, word)| &text[at + word.len()..])
}

/// Every action of a pylint comment, up to a semicolon. All words behind an action are codes, with a comma or without.
fn pylint(text: &str, alone: bool) -> Vec<Order> {
    let text = text.split(';').next().unwrap_or("");
    let mut found: Vec<Order> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        rest = &rest[at..];
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).unwrap_or(rest.len());
        let word;
        (word, rest) = rest.split_at(end);
        let (whole, step) = match word {
            // A value where none belongs, or a second one: pylint refuses the whole order.
            "skip-file" | "disable-all" if rest.trim_start().starts_with('=') => break,
            "skip-file" | "disable-all" => {
                found.extend(once("pylint", Vec::new(), true));
                continue;
            }
            "disable" | "disable-msg" => (alone, Step::Begin),
            "disable-next" => (false, Step::Next),
            "enable" | "enable-msg" => (false, Step::End),
            _ if rest.trim_start().starts_with('=') => {
                found.pop();
                break;
            }
            _ => {
                if let Some(order) = found.last_mut() {
                    order.codes.push(word.to_owned());
                }
                continue;
            }
        };
        if !rest.trim_start().starts_with('=') {
            break;
        }
        found.push(Order { tool: "pylint", codes: Vec::new(), whole, step });
    }
    // An action without a code is an error, and pylint does nothing.
    found.retain(|order| !order.codes.is_empty() || order.whole && order.step == Step::Once);
    found
}

/// The first line behind the block in which a comment on `line` stands, if there is one. Behind code, a comment holds
/// for the block that this line opens, or for this line alone.
fn block_end(starts: &[(u32, usize)], outer: &[usize], line: u32, column: usize, own: bool) -> Option<u32> {
    let mut at = starts.partition_point(|start| start.0 <= line);
    if !own && starts.get(at).is_none_or(|next| next.1 <= column) {
        return Some(line + 1);
    }
    loop {
        let start = starts.get(at)?;
        if start.1 < column || !own && start.1 == column {
            return Some(start.0);
        }
        at = outer[at];
    }
}

/// For each statement the next one that stands further left.
fn outer(starts: &[(u32, usize)]) -> Vec<usize> {
    let mut outer = vec![starts.len(); starts.len()];
    for at in (0..starts.len()).rev() {
        let mut next = at + 1;
        while next < starts.len() && starts[next].1 >= starts[at].1 {
            next = outer[next];
        }
        outer[at] = next;
    }
    outer
}

/// What flake8 obeys outside of comments, and all orders for mypy: both search the lines themselves, so an order in a string
/// holds too. For a line flake8 takes the first order of the whole statement. A docstring line that begins with an order for the file
/// silences all.
fn in_lines(lex: &Lex<'_>, source: &str) -> Vec<IgnoreFact> {
    let mut found = Vec::new();
    let mut comments = lex.comments.iter().peekable();
    let mut ends = lex.tokens.iter().filter(|token| matches!(token.kind, Kind::Newline | Kind::Nl)).map(|token| token.line).peekable();
    // The last line of the statement whose order is known.
    let (mut known, mut whole) = (0, false);
    for (text, line) in source.split('\n').zip(1u32..) {
        while comments.next_if(|comment| comment.0 < line).is_some() {}
        while ends.next_if(|end| *end < line).is_some() {}
        let code = comments.peek().filter(|comment| comment.0 == line).map_or(text.len(), |comment| text.len().saturating_sub(comment.1.len()));
        let start = text.len() - text.trim_start().len();
        let order = text[start..].strip_prefix("# ").filter(|order| begins(order, "flake8")).map(|order| &order["flake8".len()..]);
        if !whole && start < code && order.and_then(|order| order.strip_prefix([':', '='])).is_some_and(|order| begins(order.trim_start(), "noqa")) {
            whole = true;
            found.push(IgnoreFact { line, over: line, end: 0, tool: "flake8: noqa".into(), codes: Vec::new(), whole, group: true });
        }
        if let Some(settings) = text.strip_prefix("# mypy: ") {
            let fact = |order: Order| IgnoreFact { line, over: line, end: 0, tool: order.tool.into(), group: order.codes.is_empty(), codes: order.codes, whole: true };
            found.extend(mypy(settings).into_iter().map(fact));
        }
        if line <= known {
            continue;
        }
        if let Some((at, _)) = text.match_indices("# ").find(|(at, _)| begins(&text[at + 2..], "noqa")) {
            // A file that does not end its statements is read line by line.
            known = ends.peek().copied().filter(|_| !lex.invalid).unwrap_or(line);
            if at < code && let Some(codes) = line_codes(&text[at + "# noqa".len()..]) {
                found.push(IgnoreFact { line, over: line, end: line + 1, tool: "noqa".into(), group: codes.is_empty(), codes, whole: false });
            }
        }
    }
    found
}

pub(super) fn ignores(lex: &Lex<'_>, source: &str) -> (Vec<IgnoreFact>, Reach) {
    let mut out: Vec<IgnoreFact> = Vec::new();
    let mut texts = source.split('\n').zip(1u32..);
    // Each statement begins with a line and a column.
    let first = |i: usize| i == 0 || lex.tokens[i - 1].kind.layout() && lex.tokens[i - 1].kind != Kind::Nl;
    let starts: Vec<_> = (0..lex.tokens.len()).filter(|&i| !lex.tokens[i].kind.layout() && first(i)).map(|i| (lex.tokens[i].line, lex.tokens[i].column)).collect();
    let first_code = lex.tokens.iter().find(|token| !token.kind.layout()).map(|token| token.line);
    let outer = outer(&starts);
    // The first line behind a block, and the ignore that ends there.
    let mut blocks: BTreeSet<(u32, usize)> = BTreeSet::new();
    // What ruff has not ended yet: its order ends only the last one with the same list.
    let mut begun: BTreeMap<Vec<String>, Vec<usize>> = BTreeMap::new();
    let mut silent = Tracker::default();
    for &(line, comment) in &lex.comments {
        let text = texts.find(|(_, number)| *number == line).map_or("", |(text, _)| text);
        // A comment at the left edge belongs to no statement and to no block.
        let alone = text.starts_with('#');
        let own = text.trim_start().starts_with('#');
        while let Some(&(end, id)) = blocks.first().filter(|block| block.0 <= line) {
            silent.end_one(&out[id].tool, &out[id].codes, id, end);
            begun.entry(out[id].codes.clone()).or_default().pop_if(|last| *last == id);
            blocks.pop_first();
        }
        let settings = comment.split_once('#').map_or("", |(_, settings)| settings.trim_start());
        // Behind words that are no ignore, on a line of its own, an ignore stands on code that somebody made a comment.
        let mut is_off = false;
        // Nothing but further marks stands in front, so the comment itself is one.
        let mut is_bare = own;
        for (n, text_of_one) in comment.split('#').skip(1).enumerate() {
            let spaced = text_of_one.starts_with(' ') && !text_of_one[1..].starts_with(char::is_whitespace);
            let text_of_one = text_of_one.trim_start();
            let place = Place { alone: alone && !is_off, top: !is_off && first_code.is_none_or(|code| line < code) };
            let orders = read(text_of_one, if n == 0 { settings } else { text_of_one }, spaced, place);
            is_off |= own && orders.is_empty() && text_of_one.contains(char::is_alphanumeric);
            let is_twice = is_bare && n > 0;
            is_bare &= text_of_one.is_empty();
            for Order { tool, codes, whole, step } in orders {
                if step == Step::End {
                    if tool == "pylint" {
                        silent.end(tool, &codes, line);
                    } else if let Some(id) = begun.get_mut(&codes).and_then(Vec::pop) {
                        silent.end_one(tool, &codes, id, line);
                    }
                    continue;
                }
                if step == Step::Begin && !is_off {
                    let column = text.len() - text.trim_start().len();
                    silent.start(tool, &codes, line, out.len());
                    begun.entry(codes.clone()).or_default().push(out.len());
                    blocks.extend(block_end(&starts, &outer, line, column, own).map(|end| (end, out.len())));
                }
                // `E` of flake8 and `W` of pylint stand for all codes that begin with them.
                let is_letters = |c: &str| !c.is_empty() && c.bytes().all(|b| b.is_ascii_uppercase());
                let group = codes.is_empty() || codes.iter().any(|c| c.eq_ignore_ascii_case("all") || is_letters(c));
                // The others hold for the next code if nothing else is on their line.
                let is_own = !own || is_off || matches!(tool, "noqa" | "NOSONAR" | "type" | "pyright" | "nosec");
                let is_next = step == Step::Next && !is_twice;
                let over = line + u32::from(is_next);
                out.push(IgnoreFact { line, over, end: if !is_next && (is_own || is_twice && step == Step::Next) { line + 1 } else { 0 }, tool: tool.into(), codes, whole, group });
            }
        }
    }
    for (end, id) in blocks {
        silent.end_one(&out[id].tool, &out[id].codes, id, end);
    }
    out.extend(in_lines(lex, source));
    out.sort_by_key(|ignore| ignore.line);
    let code = lex.tokens.iter().filter(|token| !token.kind.layout());
    let (reach, _) = silent.finish(lines(code.map(|token| (token.line, token.raw))));
    (out, reach)
}

#[cfg(test)]
mod tests {
    use super::super::tokenize::Lex;
    use super::*;

    #[test]
    fn every_form_gives_its_codes_and_its_reach() {
        for (source, expected) in [
            ("x = 1  # noqa", "noqa wide "),
            ("x = 1  # noqa: E501, F401 why", "noqa E501,F401"),
            ("x = 1  # NOQA:E501", "noqa E501"),
            // The linter reads no code here and is silent for all.
            ("x = 1  # noqa E501", "noqa wide "),
            ("# ruff: noqa: E501", "ruff: noqa wide E501"),
            ("# flake8: noqa", "flake8: noqa wide "),
            ("x = 1  # ruff: ignore[E501]", "ruff: noqa E501"),
            ("x = 1  # type: ignore[arg-type, misc]", "type arg-type,misc"),
            ("x = 1  # type: ignore # noqa: E1", "type wide ; noqa E1"),
            ("x = 1  # pyright: ignore[a]", "pyright a"),
            // The bracket of the first order stays open. Ruff obeys the second one.
            ("x = 1  # ruff: ignore[A1 # ruff: ignore[B1]", "ruff: noqa B1"),
            ("x = 1  # ruff: ignore[A1] # ruff: ignore[B1,]", "ruff: noqa A1; ruff: noqa B1"),
            ("x = 1  # ruff: ignore\n# ruff: disable[A1 B1]\n# ruff: file-ignore[]", ""),
            // No linter reads a code behind a `#`, but pyright and mypy read their settings to the end of the line.
            ("x = 1  # pylint: disable=a,#b", "pylint a"),
            ("# pyright: a=true#,b=false", "pyright wide b"),
            ("# mypy: disable-error-code=\"a#, b\"", "mypy wide a#,b"),
            ("# pyright: reportA=false, reportB=true", "pyright wide reportA"),
            ("# pyright: strict", ""),
            ("# pyright: basic, reportA=none, reportB=warning", "pyright wide basic,reportA"),
            // In front of the first statement it holds for the whole file, behind it for one line.
            ("# why\n# type: ignore\nx = 1", "type wide "),
            ("# type: ignore[a]\nx = 1", "type wide a"),
            ("'doc'\n# type: ignore[a]\nx = 1", "type a"),
            ("x = 1  # noqa: E501 F401,E741F841 why E1", "noqa E501,F401,E741,F841"),
            ("x = 1  # noqa: why E501", "noqa wide "),
            ("x = 1  # noqa : E501", "noqa wide "),
            ("# flake8=noqa", "flake8: noqa wide "),
            // Each setting counts, in any order and in each way of writing it.
            ("# mypy: strict-equality, ignore-errors", "mypy wide "),
            ("# mypy: Ignore_Errors = On", "mypy wide "),
            ("# mypy: \"ignore-errors\"", "mypy wide "),
            ("# mypy: no-ignore-errors=0", "mypy wide "),
            ("# mypy: ignore-errors=False, strict-optional, no-allow-untyped-defs", ""),
            ("# mypy: allow-untyped-defs, disable_error_code = \"a, b\", no-strict-optional", "mypy wide disallow_untyped_defs,a,b,strict_optional"),
            ("# mypy: disallow_any_generics=false, ignore-missing-imports, follow-imports=skip, always-false=X", "mypy wide disallow_any_generics,ignore_missing_imports,follow_imports,always_false"),
            ("# mypy: disable-error-code=a, enable-error-code=b, disable-error-code=c", "mypy wide a,c"),
            // Behind an open quote nothing is read.
            ("# mypy: ignore-missing-imports, disable-error-code=\"a, ignore-errors", "mypy wide ignore_missing_imports"),
            // What a tool refuses is no ignore. Otherwise the same list in the right form would be nothing new.
            ("x = 1  # ruff: ignore[A1,,B1]\nx = 1  # ruff: ignore[,A1]\nx = 1  # ruff: ignore[A1,B1,,]", ""),
            ("x = 1  # ruff: ignore[A1,1B]\nx = 1  # ruff: ignore[A1;B1]\nx = 1  # ruff: ignore['A1']\nx = 1  # Ruff: ignore[A1]\nx = 1  # ruff: Ignore[A1]", ""),
            ("x = 1  # ruff : ignore [ A1 , B1 , ] why", "ruff: noqa A1,B1"),
            ("# ruff: noqa: why\n# ruff: noqa: a1\n# ruff: noqa[A1]\n# ruff: noqa: A1;B1\n# ruff: noqa:\n# RUFF: noqa", ""),
            ("# ruff: noqa: ,A1,,B1 why", "ruff: noqa wide A1,B1"),
            ("# ruff: noqa why", "ruff: noqa wide "),
            ("x = 1  # noqa: a1\nx = 1  #noqa: why\nx = 1  #noqa[A1]", ""),
            ("x = 1  # noqa: a1, B1\nx = 1  # noqa[A1]", "noqa B1; noqa wide "),
            ("x = 1  # Type: ignore\nx = 1  # type : ignore\nx = 1  # type: ignore(a)\nx = 1  # type: ignore[a\nx = 1  # type: ignore['a']\nx = 1  # type: ignore;", ""),
            ("x = 1  # type: ignore why\nx = 1  # type: ignore[]", "type wide ; type wide "),
            ("x = 1  # pyright: ignore[]\nx = 1  # pyright: ignore[a b]\nx = 1  # pyright: ignore[*]\nx = 1  # Pyright: ignore\n# pyright : basic", ""),
            ("x = 1  # pyright: ignore[a,,b,]", "pyright a,b"),
            ("# pyright: basic, strict", ""),
            ("x = 1  # Pylint: disable=a\nx = 1  # pylint : disable=a\nx = 1  # pylint: disable=a=b\nx = 1  # pylint: disable-line=a\n# pylint: skip-file=1", ""),
            ("# mypy: disable-error-code=\"a,,b\"\n# mypy: disable-error-code=\"a b\"\n# mypy: disable-error-code=A, ignore-errors\n#mypy: ignore-errors\n#  mypy: ignore-errors\n # mypy: ignore-errors", ""),
            ("x = 1  # mypy: ignore-errors", ""),
            // Mypy searches the lines and not the comments.
            ("'''\n# mypy: ignore-errors\n# mypy: disable-error-code=\"a,\"\n'''", "mypy wide ; mypy wide a"),
            ("'''\n # mypy: ignore-errors\n# mypy: ignore-errors'''", ""),
            ("x = 1  # pylint: disable=a disable=b", "pylint a; pylint b"),
            ("x = 1  # pylint: enable=c, disable=a b, d", "pylint a,b,d"),
            ("x = 1  # why pylint: disable=a; disable=b", "pylint a"),
            ("x = 1  # xpylint: disable=a", ""),
            ("x = 1  # pylint: disable=a, skip-file", "pylint a; pylint wide "),
            ("x = 1  # pylint: disable-all", "pylint wide "),
            ("x = 1  # pylint: disable-msg=a", "pylint a"),
            ("x = 1  # pylint: disable-next=a, b c", "pylint a,b,c"),
            ("# mypy: ignore-errors", "mypy wide "),
            ("# mypy: disable-error-code=\"a, b\"", "mypy wide a,b"),
            ("x = 1  # pylint: disable=a,b", "pylint a,b"),
            ("# pylint: disable=a", "pylint wide a"),
            ("# pylint: disable-next=a", "pylint a"),
            ("def f():\n    # pylint: disable=all\n    pass", "pylint wide all"),
            ("# pylint: skip-file", "pylint wide "),
            ("x = 1  # nosec B101, B102", "nosec B101,B102"),
            ("x = 1  # nosec because", "nosec wide "),
            ("x = 1  #noqa-not, noqaE501, ignore, type: int", ""),
            // Flake8 looks no further than these letters, and it searches strings too.
            ("x = 1  # noqa-not, noqaE501", "noqa wide "),
            ("# flake8: noqa: E501", "flake8: noqa wide "),
            ("x = '# noqa'", "noqa wide "),
            ("x = '#noqa', 'noqa', '#  noqa', '# flake8: noqa'", ""),
            ("x = 'a # NOQA: E501, F401 why'", "noqa E501,F401"),
            ("x = f'{1} # noqa'", "noqa wide "),
            ("x = '''\n# noqa: E1\n# noqa: E2\n'''  # noqa: E3", "noqa E1; noqa E3"),
            ("x = ('a',\n  '# noqa')\ny = '# noqa: E1'", "noqa wide ; noqa E1"),
            ("'''\n  # flake8= noqa x\n# flake8: noqa\nx # flake8: noqa\n'''\nx = 1", "flake8: noqa wide "),
            ("'''\n# ruff: noqa\n'''\nx = 1", ""),
            ("x = 1  # é", ""),
        ] {
            let lex = Lex::scan(source);
            let one = |i: &IgnoreFact| format!("{}{}{}", i.tool, if i.reach() > 0 { " wide " } else { " " }, i.codes.join(","));
            let found: Vec<String> = ignores(&lex, source).0.iter().map(one).collect();
            assert_eq!(found.join("; "), expected, "{source}");
        }
    }
}
