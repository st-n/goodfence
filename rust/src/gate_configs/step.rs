#![forbid(unsafe_code)]
//! What a step of a workflow says: its texts, and the targets that its checks compare with.

use super::{
    common::{EXPRESSION, find_gha_expr_end, strip_gha_braces},
    yaml::{YamlKind, YamlNode},
};
use crate::git::admin::is_other_name_of_head;
use std::collections::BTreeSet;

pub(super) fn nested<'n>(node: &'n YamlNode, path: &[&str]) -> Option<&'n YamlNode> {
    path.iter().try_fold(node, |node, key| node.get(key))
}

pub(super) fn text<'n>(node: &'n YamlNode, path: &[&str]) -> Option<&'n str> {
    nested(node, path)?.as_str()
}

/// Without the spaces inside of its expressions.
pub(super) fn compact(text: &str) -> String {
    let mut parts = text.split("${{");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (inner, rest) = part.split_once("}}").unwrap_or((part, ""));
        out += &format!("${{{{{}}}}}{rest}", inner.split_whitespace().collect::<String>());
    }
    out
}

pub(super) const TARGET: &[&str] = &["--target", "--base"];

/// The value of an option of our own check. The last one counts, as in the check itself.
pub(super) fn option<'w>(command: &'w [String], names: &[&str]) -> Option<&'w str> {
    let words = command.iter().flat_map(|word| match word.split_once('=') {
        Some((name, value)) if name.starts_with("--") => vec![name, value],
        _ => vec![word.as_str()],
    });
    words.collect::<Vec<_>>().windows(2).filter(|pair| names.contains(&pair[0])).map(|pair| pair[1]).next_back()
}

/// The values of `${{ matrix.<path> }}`, or None if only GitHub knows them all.
pub(super) fn matrix_values<'n>(job: &'n YamlNode, expr: &str) -> Option<Vec<&'n YamlNode>> {
    let mut path = strip_gha_braces(expr)?.trim().strip_prefix("matrix.")?.split('.');
    let axis = path.next()?;
    let rest: Vec<&str> = path.collect();
    let matrix = job.get("strategy")?.get("matrix")?;
    let YamlKind::Map(axes) = &matrix.kind else { return None };
    let mut found = Vec::new();
    for (name, _, rows) in axes {
        let YamlKind::Seq(rows) = &rows.kind else { return None };
        match name.as_str() {
            // It can take the row of a check away.
            "exclude" => return None,
            "include" => found.extend(rows.iter().filter_map(|row| row.get(axis))),
            _ if name == axis => found.extend(rows),
            _ => {}
        }
    }
    let end = |row| rest.iter().try_fold(row, |node: &YamlNode, key| node.get(key));
    let values: Vec<_> = found.into_iter().map(end).collect::<Option<_>>()?;
    let literal = |node: &&YamlNode| node.as_str().is_some_and(|text| !text.contains("${{"));
    (!values.is_empty() && values.iter().all(literal)).then_some(values)
}

/// The change itself, then the target of a request by its name and by its commit, and what a push has replaced.
const CHANGE: &str = "__GF_CHANGE__";
/// The commit that the workflow starts with, and the one in the folder of the script. Mostly both are the change.
const START: &str = "__GF_START__";
const HERE: &str = "__GF_HERE__";
pub(super) const BASE: &str = "__GF_BASE__";
pub(super) const BASE_COMMIT: &str = "__GF_BASE_COMMIT__";
pub(super) const BEFORE: &str = "__GF_BEFORE__";
/// How GitHub calls them, in expressions and in variables.
const NAMES: [(&str, &[&str]); 6] = [
    (START, &["github.sha", "GITHUB_SHA"]),
    (CHANGE, &["github.ref", "github.head_ref", "GITHUB_HEAD_REF"]),
    (CHANGE, &["github.event.pull_request.head.sha", "github.event.pull_request.head.ref"]),
    (BASE, &["github.base_ref", "GITHUB_BASE_REF"]),
    (BASE_COMMIT, &["github.event.pull_request.base.sha"]),
    (BEFORE, &["github.event.before"]),
];

/// The name of the variable or the expression at the start of a text, and the length of the whole. None with an operator,
/// which can give another value.
fn name_at(text: &str) -> Option<(String, usize)> {
    const FORMS: [(&str, &str); 2] = [("${", "}"), ("$", "")];
    if text.starts_with("${{") {
        let end = find_gha_expr_end(text, 3)?;
        let name = text[3..end].replace("['", ".").replace("']", "").replace(['(', ')'], "");
        return Some((name.trim().to_owned(), end + 2));
    }
    FORMS.iter().find_map(|(open, close)| {
        let rest = text.strip_prefix(open)?;
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
        (end > 0 && rest[end..].starts_with(close)).then(|| (rest[..end].to_owned(), open.len() + end + close.len()))
    })
}

/// The variables that the script itself gives a value to.
pub(super) fn set_in(script: &str) -> BTreeSet<String> {
    const ENDS: [char; 9] = [' ', '\t', ';', '&', '|', '(', '{', '"', '\''];
    let lines = script.lines().filter(|line| !line.trim_start().starts_with('#'));
    lines.flat_map(|line| line.split(ENDS).filter_map(|word| Some(word.split_once('=')?.0.to_owned())).collect::<Vec<_>>()).collect()
}

/// The text with the values that the workflow gives to its names: in the `env` of one of the nodes `around`, from the inside
/// out, and in the matrix of the job. What is unclear stays, such as a variable that is in `set`, because the script sets it.
/// Without a `set` no variable is followed: PowerShell has more ways to write and to set one than are read here.
pub(super) fn followed(raw: &str, set: Option<&BTreeSet<String>>, job: &YamlNode, around: &[&YamlNode]) -> String {
    let value = |name: &str, is_expression: bool| {
        if !is_expression && set.is_none_or(|set| set.contains(name)) {
            return None;
        }
        if let Some((word, _)) = NAMES.iter().find(|(_, names)| names.iter().any(|known| known.eq_ignore_ascii_case(name))) {
            return Some((*word).to_owned());
        }
        if let Some(rows) = matrix_values(job, &format!("${{{{{name}}}}}")).filter(|_| is_expression) {
            // Each row runs, so one that compares the change with itself is enough.
            let rows: Vec<String> = rows.iter().filter_map(|row| row.as_str()).map(|row| followed(row, set, job, &[])).collect();
            return rows.iter().find(|row| row.split([' ', '=']).any(is_own)).or(rows.first()).cloned();
        }
        let name = name.strip_prefix("env.").unwrap_or(name);
        let (at, value) = around.iter().enumerate().find_map(|(at, node)| Some((at, text(node, &["env", name])?.trim())))?;
        // It can use only what stands further out, so this ends. No target is that long.
        (value.len() < 200).then(|| followed(value, set, job, &around[at + 1..]))
    };
    let (mut out, mut rest) = (String::new(), raw);
    while let Some(at) = rest.find('$') {
        out += &rest[..at];
        rest = &rest[at..];
        let (name, len) = name_at(rest).unwrap_or_else(|| (String::new(), 1));
        out += value(&name, rest.starts_with("${{")).as_deref().unwrap_or(&rest[..len]);
        rest = &rest[len..];
    }
    out += rest;
    let own = ["$(git rev-parse HEAD)", "$(git rev-parse @)", "`git rev-parse HEAD`", "`git rev-parse @`"];
    own.iter().fold(out, |out, command| out.replace(command, HERE))
}

/// Whether a target is the change itself, so that nothing is compared. `HEAD^` is not: in the merge that GitHub makes for a
/// pull request it is the target.
fn is_own(target: &str) -> bool {
    let target = target.replace(START, CHANGE).replace(HERE, CHANGE);
    let name = target.strip_prefix("refs/remotes/").unwrap_or(&target);
    let name = name.strip_prefix("origin/").filter(|name| name.starts_with(CHANGE)).unwrap_or(name);
    let name = name.replace(CHANGE, "HEAD");
    name.eq_ignore_ascii_case("HEAD") || is_other_name_of_head(&name)
}

/// Whether a check of our own compares the change with itself. Not with the commit of the start unless that
/// `is_of_change`, and not with the commit in the folder of the script if it checks another one: that can be a second
/// checkout. With `--ci` a good `--base` does not make up for it, because the check takes only `--target` there.
pub(super) fn compares_itself(words: &[String], is_of_change: bool) -> bool {
    let is_folder = |part: &str| !["", ".", "..", "$", EXPRESSION].contains(&part);
    let is_elsewhere = option(words, &["--root"]).is_some_and(|root| root.split(['/', '\\']).any(is_folder));
    let is_other = |target: &str| !is_of_change && target.contains(START) || is_elsewhere && target.contains(HERE);
    let is_itself = |names| option(words, names).is_some_and(|target| is_own(target) && !is_other(target));
    is_itself(TARGET) || words.iter().any(|word| word == "--ci") && is_itself(&["--target"])
}

#[cfg(test)]
mod tests {
    use super::{TARGET, option};

    #[test]
    fn an_option_has_the_value_that_the_check_takes() {
        let parts = &["--target a", "--target=b", "--base c", "--base=d", "--root e", "--root=f", "--json", "--target", "--root="];
        let mut read = 0;
        for line in parts.iter().flat_map(move |a| parts.iter().flat_map(move |b| parts.iter().map(move |c| format!("{a} {b} {c}")))) {
            let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
            // A command that it refuses compares nothing and passes nothing.
            let Ok(check) = crate::check::options::parse(&words) else { continue };
            read += 1;
            assert_eq!(check.args.target.as_deref(), option(&words, TARGET), "{line}");
            assert!(option(&words, &["--root"]).is_none_or(|root| check.args.root.ends_with(root)), "{line}");
        }
        assert!(read > 300, "{read}");
    }
}
