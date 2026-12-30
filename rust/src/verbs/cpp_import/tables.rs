//! Tables for the policy, always written the same way, so that a person can compare two proposals.
use crate::{authority::{layers::cpp::{CppLayers, CppSearch}, quote}, graph::{Role, Rule}};

pub fn array(values: &[String]) -> String {
    let values: Vec<String> = values.iter().map(|value| quote(value)).collect();
    format!("[{}]", values.join(", "))
}

/// `[[layers.cpp.search]]` for each profile, without a line end behind the last one.
pub fn search(profiles: &[CppSearch]) -> String {
    let table = |profile: &CppSearch| {
        let mut lines = vec!["[[layers.cpp.search]]".into(), format!("id = {}", quote(&profile.id)), format!("from = {}", array(&profile.from))];
        for (key, roots) in [("quote_roots", &profile.quote_roots), ("include_roots", &profile.include_roots), ("system_roots", &profile.system_roots)] {
            // The policy wants this one even if it is empty.
            if !roots.is_empty() || key == "include_roots" {
                lines.push(format!("{key} = {}", array(roots)));
            }
        }
        lines.extend(profile.entry_root.iter().map(|root| format!("entry_root = {}", quote(root))));
        lines.join("\n")
    };
    profiles.iter().map(table).collect::<Vec<_>>().join("\n\n")
}

/// `[layers.cpp]` with its profiles, without a line end behind the last one.
pub fn cpp(cpp: &CppLayers) -> String {
    let mut lines = vec!["[layers.cpp]".into()];
    let lists = [("include_roots", &cpp.include_roots), ("internal_headers", &cpp.internal_headers), ("external_headers", &cpp.external_headers)];
    lines.extend(lists.map(|(key, values)| format!("{key} = {}", array(values))));
    if !cpp.generated_headers.is_empty() {
        lines.push(format!("generated_headers = {}", array(&cpp.generated_headers)));
    }
    if cpp.uht_generated_headers {
        lines.push("uht_generated_headers = true".into());
    }
    [lines.join("\n"), search(&cpp.search)].join("\n\n")
}

/// `[[layers.forbid]]` for each rule, without a line end behind the last one.
pub fn rules(rules: &[Rule]) -> String {
    let table = |rule: &Rule| {
        let mut lines = vec!["[[layers.forbid]]".into(), format!("id = {}", quote(&rule.id))];
        for (key, values) in [("langs", &rule.langs), ("from", &rule.from), ("to", &rule.to), ("to_external", &rule.to_external)] {
            if !values.is_empty() {
                lines.push(format!("{key} = {}", array(values)));
            }
        }
        let role = |key: &str, role: Option<Role>| role.map(|role| format!("{key} = {}", quote(role.name())));
        lines.extend(role("from_role", rule.from_role));
        lines.extend(role("to_role", rule.to_role));
        if !rule.except_from.is_empty() {
            lines.push(format!("except_from = {}", array(&rule.except_from)));
        }
        lines.extend((!rule.dev).then(|| "dev = false".into()));
        lines.extend(rule.waivable.then(|| "waivable = true".into()));
        lines.push(format!("reason = {}", quote(&rule.reason)));
        lines.join("\n")
    };
    rules.iter().map(table).collect::<Vec<_>>().join("\n\n")
}
