//! Assemblies of a Unity project: which one owns a script, and the role that it gives to the script.
mod descriptor;
mod project;
mod similar;
mod transition;

use super::{
    ctx::{Ctx, UnityIndex},
    layout::LayerError,
};
use crate::types::{FenceResult, Problem};
use descriptor::Stop;
use std::collections::BTreeSet;

/// Runs before the imports of C# are resolved. `None`: Unity could not use the project, and `errors` tells why.
pub fn index(ctx: &Ctx<'_>, errors: &mut BTreeSet<LayerError>) -> FenceResult<Option<UnityIndex>> {
    let (path, cause, detail) = match project::index(ctx) {
        Ok(index) => return Ok(Some(index)),
        Err(Stop::Refused(err)) => return Err(err),
        Err(Stop::Broken { path, cause, detail }) => (path, cause, detail),
    };
    let rules = ctx.cfg.forbid.iter().filter(|rule| rule.langs.iter().any(|lang| lang == "csharp"));
    errors.extend(rules.map(|rule| LayerError {
        path: path.clone(),
        lang: "csharp".into(),
        rule: rule.id.clone(),
        cause: cause.clone(),
        line: None,
        detail: detail.clone(),
    }));
    Ok(None)
}

/// Scripts that lose a role between `base` and `new`, both under the settings of the target. Runs before the scan, so
/// `files` is empty. `changed` has every path that differs. Findings end the check. The other list holds notices.
pub fn check(
    base: &Ctx<'_>,
    new: &Ctx<'_>,
    commit: &str,
    changed: &BTreeSet<String>,
) -> FenceResult<(Vec<Problem>, Vec<String>)> {
    let before = match project::index(base) {
        Err(Stop::Refused(err)) => return Err(err),
        before => before.ok(),
    };
    let after = match project::index(new) {
        Ok(after) => after,
        Err(Stop::Refused(err)) => return Err(err),
        Err(Stop::Broken { path, cause, .. }) => return Ok((vec![invalid_metadata(path, cause)], vec![])),
    };
    match before {
        Some(before) => transition::judge(base, new, [&before, &after], commit, changed),
        None => Ok(transition::repair(changed)),
    }
}

fn invalid_metadata(file: String, cause: String) -> Problem {
    let symbol = crate::graph::ascii(&serde_json::json!(["", "csharp", file, cause]).to_string());
    Problem {
        blocks: true,
        rule: "goodfence-layer-input-integrity".into(),
        file,
        line: 1,
        anchor: symbol.clone(),
        symbol,
        expected: "valid Unity metadata".into(),
        actual: cause,
        detail: String::new(),
    }
}

#[cfg(test)]
mod tests;
