//! The name that a line of program text defines. Each line is judged alone and without a parser: the choice of names is
//! part of the format of a pack, so it stays that of version 0.18.0.

const MODIFIERS: &str = " pub export default async static final abstract public private protected internal open override \
    inline constexpr extern virtual unsafe const ";
const KEYWORDS: &str =
    " def class fn struct enum trait interface type protocol func fun function namespace object record mod ";
/// What stands before a call in a C++ statement, and never before a name that is declared.
const CPP_STATEMENTS: &str = " return co_return throw new delete case ";
/// Names that every program has.
const COMMON: &str = " self this None True False true false init main test ";
/// Shorter names occur everywhere.
const MIN_LENGTH: usize = 4;

fn listed(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split(' ').any(|item| item == word)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn skip_space(text: &str) -> &str {
    text.trim_start_matches(is_space)
}

/// What follows if there is space here.
fn after_space(text: &str) -> Option<&str> {
    Some(skip_space(text)).filter(|rest| rest.len() < text.len())
}

/// A word and the rest. A word does not begin with a digit or with a letter outside of ASCII.
fn word(text: &str) -> Option<(&str, &str)> {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_').then(|| text.split_at(text.find(|c| !is_word(c)).unwrap_or(text.len())))
}

/// `fn name`, `class Name`, with modifiers before it.
fn by_keyword(line: &str) -> Option<&str> {
    let mut rest = skip_space(line);
    loop {
        let (first, mut after) = word(rest)?;
        if first == "pub" && let Some((_, end)) = after.strip_prefix('(').and_then(|inner| inner.split_once(')')) {
            after = end;
        }
        rest = after_space(after)?;
        if listed(KEYWORDS, first) {
            return word(rest).map(|(name, _)| name).filter(|name| name.is_ascii());
        }
        if !listed(MODIFIERS, first) {
            return None;
        }
    }
}

/// `const name =`
fn by_assignment(line: &str) -> Option<&str> {
    let (mut first, mut after) = word(skip_space(line))?;
    if first == "export" {
        (first, after) = word(after_space(after)?)?;
    }
    let (name, after) = word(after_space(after)?).filter(|_| listed(" const let var ", first))?;
    (name.is_ascii() && skip_space(after).starts_with('=')).then_some(name)
}

/// `static int *name (`
fn by_cpp_type(line: &str) -> Option<&str> {
    let (first, mut rest) = word(skip_space(line))?;
    if listed(CPP_STATEMENTS, first) {
        return None;
    }
    loop {
        let next = rest.trim_start_matches([' ', '\t', '*', '&']);
        let gap = &rest[..rest.len() - next.len()];
        let (name, after) = word(next).filter(|_| !gap.is_empty())?;
        if skip_space(after).starts_with('(') {
            return Some(name);
        }
        // After a `*` or `&` comes the name itself.
        if gap.contains(['*', '&']) {
            return None;
        }
        rest = after;
    }
}

pub fn defined<'a>(line: &'a str, language: &str) -> Option<&'a str> {
    let usable = |name: &&str| name.chars().count() >= MIN_LENGTH;
    by_keyword(line).filter(usable)
        .or_else(|| by_assignment(line).filter(usable))
        .or_else(|| by_cpp_type(line).filter(|name| usable(name) && language == "cpp"))
        .filter(|name| !listed(COMMON, name))
}

#[test]
fn definitions_are_those_of_version_0_18() {
    for (line, language, name) in [
        ("def compute_score(x):", "python", Some("compute_score")),
        ("  pub(in crate::a) async fn read_all() {", "rust", Some("read_all")),
        ("pub(crate)fn read_all() {", "rust", None),
        ("export const makeThing = () => 1", "jsts", Some("makeThing")),
        ("export default class makeThing", "jsts", Some("makeThing")),
        ("let total == 3", "jsts", Some("total")),
        ("let total: u8 = 3", "rust", None),
        ("static int *count_all (void)", "cpp", Some("count_all")),
        ("static int count_all(void)", "csharp", None),
        ("int *a count_all(void)", "cpp", None),
        ("count_all(void)", "cpp", None),
        ("return compute_all(1);", "cpp", None),
        ("returned compute_all(1);", "cpp", Some("compute_all")),
        ("Type größe(1);", "cpp", Some("größe")),
        ("Type maß(1);", "cpp", None),
        ("def main():", "python", None),
        ("def abc():", "python", None),
        ("def größe_x():", "python", None),
        ("def 1abcd():", "python", None),
    ] {
        assert_eq!(defined(line, language), name, "{line}");
    }
}
