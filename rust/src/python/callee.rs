//! What a call calls, read backwards from its parenthesis. Python ignores parentheses around a name.
use super::tokenize::{Kind, Token};

/// `name(...)`, or `name.member(...)`.
pub(super) struct Callee<'a> {
    /// Index of the token `name`.
    pub site: usize,
    pub name: Token<'a>,
    pub member: Option<Token<'a>>,
    /// The first token of the expression. `(name).member` begins at its parenthesis.
    pub start: Token<'a>,
}

/// Takes the tokens before the opening parenthesis of the call. Returns `None` for any other callee.
pub(super) fn callee<'a>(before: &[Token<'a>]) -> Option<Callee<'a>> {
    let (rest, closed) = strip_closing(before);
    let (&last, rest) = rest.split_last()?;
    let (site, member, start) = match rest {
        [base @ .., dot] if dot.raw == "." => {
            let (base, closed) = strip_closing(base);
            let site = base.len().checked_sub(1)?;
            (site, Some(last), strip_opening(before, site, closed)?)
        }
        _ => (rest.len(), None, rest.len()),
    };
    let first = strip_opening(before, start, closed)?;
    let name = before[site];
    let whole = first.checked_sub(1).is_none_or(|i| before[i].raw != "." && (first == site || !ends_value(&before[i])));
    (name.kind == Kind::Name && last.kind == Kind::Name && whole).then(|| Callee { site, name, member, start: before[start] })
}

fn strip_closing<'t, 'a>(tokens: &'t [Token<'a>]) -> (&'t [Token<'a>], usize) {
    let closed = tokens.iter().rev().take_while(|t| t.raw == ")").count();
    (&tokens[..tokens.len() - closed], closed)
}

/// Walks from `at` over `count` opening parentheses to the left.
fn strip_opening(tokens: &[Token], at: usize, count: usize) -> Option<usize> {
    let start = at.checked_sub(count)?;
    tokens[start..at].iter().all(|t| t.raw == "(").then_some(start)
}

/// A parenthesis after such a token holds arguments and does not group.
fn ends_value(token: &Token) -> bool {
    match token.kind {
        Kind::Name => token.is_identifier() || matches!(token.raw, "None" | "True" | "False"),
        Kind::Op => matches!(token.raw, ")" | "]" | "}" | "..."),
        Kind::Str | Kind::End | Kind::Number => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::tokenize::Lex;
    use super::*;

    #[test]
    fn parentheses_around_a_name_do_not_hide_it() {
        for (source, expected) in [
            ("load(", Some("load - load")),
            ("il.load(", Some("il load il")),
            ("(load)(", Some("load - load")),
            ("return (il.load)(", Some("il load il")),
            ("((il).load)(", Some("il load (")),
            ("x = ((il)).load(", Some("il load (")),
            ("f(a, (il.load)(", Some("il load il")),
            ("not (load)(", Some("load - load")),
            // A call, an item or a string before the parenthesis: its content is an argument.
            ("f(il.load)(", None),
            ("f(il).load(", None),
            ("a[0](load)(", None),
            ("f()(load)(", None),
            ("'x'(load)(", None),
            ("a.il.load(", None),
            ("a.load(b).load(", None),
            ("(a, load)(", None),
            ("(a or il.load)(", None),
            ("[load](", None),
            (")(", None),
            ("(", None),
        ] {
            let tokens = Lex::scan(source).tokens;
            let open = tokens.iter().rposition(|t| t.raw == "(").unwrap();
            let found = callee(&tokens[..open])
                .map(|c| format!("{} {} {}", c.name.raw, c.member.map_or("-", |m| m.raw), c.start.raw));
            assert_eq!(found.as_deref(), expected, "{source}");
        }
    }
}
