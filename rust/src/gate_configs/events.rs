//! The names and filters in the `on:` of a workflow.

use super::yaml::{YamlKind, YamlNode};

/// One name or a list of them. `None` if it is something else.
pub(super) fn names(node: Option<&YamlNode>) -> Option<Vec<&str>> {
    let Some(node) = node else { return Some(vec![]) };
    match &node.kind {
        YamlKind::Seq(items) => items.iter().map(YamlNode::as_str).collect(),
        _ => Some(vec![node.as_str()?]),
    }
}

/// Whether the filter of an event lets a branch through. The last pattern that fits decides. `None` if nobody can tell.
pub(super) fn takes_branch(filter: Option<&YamlNode>, branch: &str) -> Option<bool> {
    let list = |key| filter.and_then(|filter| filter.get(key));
    let mut taken = Some(list("branches").is_none());
    let ignored = names(list("branches-ignore"))?.into_iter().map(|pattern| (pattern, false));
    for (pattern, takes) in names(list("branches"))?.into_iter().map(|p| p.strip_prefix('!').map_or((p, true), |not| (not, false))).chain(ignored) {
        match matches(pattern, branch) {
            Some(true) => taken = Some(takes),
            None if taken != Some(takes) => taken = None,
            _ => {}
        }
    }
    taken
}

/// `*` stands for anything but a slash and `**` for anything. `None` for the other signs that GitHub knows, and for more
/// stars than a branch needs, because each of them multiplies the work.
fn matches(pattern: &str, name: &str) -> Option<bool> {
    fn rest(pattern: &[u8], name: &[u8]) -> bool {
        match pattern {
            [] => name.is_empty(),
            [b'*', b'*', after @ ..] => (0..=name.len()).any(|at| rest(after, &name[at..])),
            [b'*', after @ ..] => {
                let end = name.iter().position(|byte| *byte == b'/').unwrap_or(name.len());
                (0..=end).any(|at| rest(after, &name[at..]))
            }
            [byte, after @ ..] => name.split_first().is_some_and(|(first, name)| first == byte && rest(after, name)),
        }
    }
    let plain = !pattern.contains(['?', '+', '[', ']', '\\']) && pattern.matches('*').count() <= 4;
    plain.then(|| rest(pattern.as_bytes(), name.as_bytes()))
}

/// The content of a node without its lines.
pub(super) fn content(node: &YamlNode) -> String {
    match &node.kind {
        YamlKind::Null => "~".to_owned(),
        YamlKind::Scalar { value, .. } => format!("{value:?}"),
        YamlKind::Seq(items) => format!("[{}]", items.iter().map(content).collect::<Vec<_>>().join(",")),
        YamlKind::Map(entries) => content_except(entries, ""),
    }
}

pub(super) fn content_except(entries: &[(String, u32, YamlNode)], left_out: &str) -> String {
    let kept = entries.iter().filter(|(key, _, _)| key != left_out);
    format!("{{{}}}", kept.map(|(key, _, value)| format!("{key:?}:{}", content(value))).collect::<Vec<_>>().join(","))
}

/// The conditions that all have to hold, or none if `||` joins them.
pub(super) fn conjuncts(condition: &str) -> Vec<&str> {
    let (mut parts, mut start, mut depth, mut quoted) = (Vec::new(), 0, 0i32, false);
    let bytes = condition.as_bytes();
    for (at, &c) in bytes.iter().enumerate() {
        match c {
            b'\'' => quoted = !quoted,
            _ if quoted => {}
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'|' if depth == 0 => return Vec::new(),
            b'&' if depth == 0 => {
                parts.push(condition[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(condition[start..].trim());
    parts
}
