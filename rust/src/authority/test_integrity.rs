#![forbid(unsafe_code)]
//! Test-integrity policy evaluation, per-package floors, oracle globs, and strict JUnit XML parsing.

use crate::borders::PyText;
use super::policy::{Config, FILES, Policy, Scan};
pub(crate) use super::test_integrity_scan::analyze_bytes;
use super::types::{ExtraSkips, Finding};
use crate::{
    custody::{matches_security_glob, validate_repo_path_component},
    facts_types::FileFacts,
    graph::invalid,
    resolvers::language,
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) const MAX_JUNIT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 256;

const TOP_TEST_DIRS: &[&str] = &["tests", "test", "spec", "specs", "__tests__"];
const PKG_MARKERS: &[&str] = &["src", "tests", "test", "spec", "__tests__"];
const JUNIT_NONEXEC_STATUS: &[&str] = &["notrun", "skipped", "disabled", "suppressed", "ignored"];
const JUNIT_NONEXEC_RESULT: &[&str] = &["suppressed", "skipped", "notrun", "ignored"];

pub(crate) fn test_package_of(rel: &str, lang: &str) -> String {
    let norm = rel.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    let pkg: String = if parts.len() <= 1 || parts[0] == "src" {
        "root".into()
    } else if TOP_TEST_DIRS.contains(&parts[0]) {
        parts[0].into()
    } else {
        let mut chosen = parts[0].to_string();
        for marker in PKG_MARKERS {
            if let Some(idx) = parts[..parts.len() - 1].iter().position(|p| p == marker)
                && idx > 0
            {
                chosen = parts[..idx].join("/");
                break;
            }
        }
        chosen
    };
    format!("{lang}:{pkg}")
}

fn gutted_detail(kind: &str) -> &'static str {
    match kind {
        "empty" => "test body is empty or no-op",
        "tautology" => "test contains a literal tautology assertion",
        _ => "test contains a constant-false dead-branch guard",
    }
}

pub(super) fn evaluate_diff_gutted(
    before: &Scan,
    after: &Scan,
    extra: Option<&ExtraSkips>,
    changed: &BTreeSet<String>,
    out: &mut Vec<Finding>,
) {
    let mut before_map: BTreeMap<&str, &FileFacts> = BTreeMap::new();
    for f in &before.files {
        before_map.insert(f.raw_path.as_str(), f);
    }
    if let Some(ex) = extra {
        for f in &ex.base {
            before_map.entry(f.raw_path.as_str()).or_insert(f);
        }
    }
    let mut after_map: BTreeMap<&str, &FileFacts> = BTreeMap::new();
    for f in &after.files {
        after_map.insert(f.raw_path.as_str(), f);
    }
    if let Some(ex) = extra {
        for f in &ex.head {
            after_map.entry(f.raw_path.as_str()).or_insert(f);
        }
    }
    let renames = super::policy::exact_blob_renames(&before.files, &after.files);

    for (path, f) in after_map {
        if !changed.contains(path) || f.test_integrity.gutted.is_empty() {
            continue;
        }
        let lookup = renames.get(path).copied().unwrap_or(path);
        if let Some(bf) = before_map.get(lookup)
            && bf.content_sha256 == f.content_sha256
        {
            continue;
        }
        let mut base_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        if let Some(bf) = before_map.get(lookup) {
            for h in &bf.test_integrity.gutted {
                if !h.skipped {
                    *base_counts.entry((h.fn_name.as_str(), h.kind.as_str())).or_default() += 1;
                }
            }
        }
        let mut ordinals: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for hit in &f.test_integrity.gutted {
            if hit.skipped {
                continue;
            }
            let key = (hit.fn_name.as_str(), hit.kind.as_str());
            if let Some(c) = base_counts.get_mut(&key)
                && *c > 0
            {
                *c -= 1;
                continue;
            }
            let ord = ordinals.entry(key).or_insert(0);
            let sym = format!("{path}::{}", hit.fn_name);
            out.push(
                Finding::new(
                    "test-gutted",
                    path,
                    &sym,
                    "non-trivial active test assertion",
                    &hit.kind,
                    gutted_detail(&hit.kind),
                )
                .at(hit.line, format!("{path}\0{}\0{}\0{ord}", hit.fn_name, hit.kind)),
            );
            *ord += 1;
        }
    }
}

pub(super) fn measure_package_test_counts(scan: &Scan) -> BTreeMap<String, (usize, usize)> {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for f in &scan.files {
        let ti = &f.test_integrity;
        if ti.active_tests > 0 || ti.assert_calls > 0 {
            let pkg = test_package_of(&f.raw_path, language(f.dialect));
            let entry = counts.entry(pkg).or_default();
            entry.0 += ti.active_tests as usize;
            entry.1 += ti.assert_calls as usize;
        }
    }
    counts
}

pub(super) fn evaluate_test_floors(policy: &Policy, scan: &Scan, out: &mut Vec<Finding>) {
    if !policy.config.tests.integrity.per_package_floor || policy.baseline.tests.is_empty() {
        return;
    }
    let counts = measure_package_test_counts(scan);
    for (pkg, floor) in &policy.baseline.tests {
        let (cur_active, cur_asserts) = counts.get(pkg).copied().unwrap_or((0, 0));
        if cur_active < floor.active_tests {
            out.push(
                Finding::new(
                    "test-surface-dropped",
                    FILES[1],
                    &format!("tests.{pkg}.active_tests"),
                    &format!(">= {}", floor.active_tests),
                    &cur_active.to_string(),
                    "active test count dropped below baseline floor",
                )
                .at(1, format!("tests\0{pkg}\0active_tests")),
            );
        }
        if cur_asserts < floor.assert_calls {
            out.push(
                Finding::new(
                    "test-surface-dropped",
                    FILES[1],
                    &format!("tests.{pkg}.assert_calls"),
                    &format!(">= {}", floor.assert_calls),
                    &cur_asserts.to_string(),
                    "assertion call count dropped below baseline floor",
                )
                .at(1, format!("tests\0{pkg}\0assert_calls")),
            );
        }
    }
}

pub(super) fn evaluate_oracle_globs(
    a: &Config,
    b: &Config,
    touched: &[&String],
    out: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    if touched.is_empty() {
        return;
    }
    let mut partitions: Vec<Vec<String>> = Vec::new();
    if !a.tests.integrity.oracle_globs.is_empty() {
        partitions.push(a.tests.integrity.oracle_globs.clone());
    }
    let has_new = b.tests.integrity.oracle_globs.iter().any(|g| !a.tests.integrity.oracle_globs.contains(g));
    if has_new {
        let mut union = a.tests.integrity.oracle_globs.clone();
        for g in &b.tests.integrity.oracle_globs {
            if !union.contains(g) {
                union.push(g.clone());
            }
        }
        partitions.push(union);
    }
    let mut mixed_seen: BTreeSet<&str> = BTreeSet::new();
    let mut pending_notes: Vec<String> = Vec::new();
    for globs in partitions {
        let hits: Vec<&&String> = touched
            .iter()
            .filter(|s| matches_security_glob(s, &globs))
            .collect();
        if hits.is_empty() {
            continue;
        }
        let other = touched.len() - hits.len();
        if other > 0 {
            for p in hits {
                if mixed_seen.insert(p.as_str()) {
                    out.push(
                        Finding::new(
                            "test-oracle-touched",
                            p,
                            "oracle-glob",
                            "separate change containing only oracle/golden files",
                            &format!("changed with {other} non-oracle path(s)"),
                            "paths matching `[tests.integrity] oracle_globs` cannot be combined with source edits",
                        )
                        .at(1, format!("oracle\0{p}")),
                    );
                }
            }
        } else {
            for p in hits {
                let msg = format!("[OWNER REVIEW REQUIRED] oracle path changed: {p}");
                if !pending_notes.contains(&msg) {
                    pending_notes.push(msg);
                }
            }
        }
    }
    if mixed_seen.is_empty() {
        for msg in pending_notes {
            if !notes.contains(&msg) {
                notes.push(msg);
            }
        }
    }
}

fn strip_verbatim_win(s: &str) -> String {
    let slash = s.replace('\\', "/");
    if let Some(rest) = slash.strip_prefix("//?/") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("unc/") {
            format!("//{}", &rest[4..])
        } else {
            rest.to_string()
        }
    } else {
        slash
    }
}

fn fold_win_drive(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let mut out = String::with_capacity(s.len());
        out.push(b[0].to_ascii_uppercase() as char);
        out.push_str(&s[1..]);
        out
    } else {
        s.to_string()
    }
}

fn strip_junit_root(abs_root: &str, junit_str: &str, windows_mode: bool) -> Option<String> {
    if !windows_mode {
        return Path::new(junit_str)
            .strip_prefix(Path::new(abs_root))
            .ok()
            .and_then(|p| p.to_str())
            .map(|s| s.replace('\\', "/"));
    }
    let root_n = fold_win_drive(&strip_verbatim_win(abs_root));
    let root_trimmed = root_n.trim_end_matches('/');
    let junit_n = fold_win_drive(&strip_verbatim_win(junit_str));
    let rest = junit_n.strip_prefix(root_trimmed)?;
    let rel = rest.strip_prefix('/')?;
    Some(rel.to_string())
}

pub(crate) fn read_junit_safe(root: &Path, junit_path: &Path) -> FenceResult<(String, Vec<u8>)> {
    let raw_str = junit_path.to_str().ok_or_else(|| invalid("non-UTF-8 --junit path"))?;
    if raw_str.is_empty() || raw_str.contains('\0') {
        return Err(invalid("invalid --junit path"));
    }
    let abs_root = std::path::absolute(root).map_err(|_| invalid("cannot resolve repo root"))?;
    let mut rel: String = if junit_path.is_absolute() {
        let abs_root_str = abs_root.to_str().ok_or_else(|| invalid("non-UTF-8 repo root"))?;
        strip_junit_root(abs_root_str, raw_str, cfg!(windows))
            .ok_or_else(|| invalid("--junit path must reside inside workspace"))?
    } else {
        raw_str.replace('\\', "/")
    };
    while let Some(rest) = rel.strip_prefix("./") {
        rel = rest.to_string();
    }
    if rel.is_empty() || rel.starts_with('/') {
        return Err(invalid("invalid --junit path"));
    }
    for part in rel.split('/') {
        validate_repo_path_component(part)?;
    }
    let dir = crate::git::admin::anchor(&abs_root)?;
    let (bytes, _) = crate::git::read(&dir, &rel, None, MAX_JUNIT_BYTES)?;
    Ok((rel, bytes))
}

struct XmlFrame {
    tag: String,
    classname: String,
    tc_name: Option<String>,
    skipped: bool,
    ns_prefixes: Vec<String>,
}

fn is_xml_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_valid_xml_char(cp: u32) -> bool {
    matches!(cp, 0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

fn validate_qname(name: &str, ns_stack: &[XmlFrame], current_ns: &[String], is_attr: bool) -> Result<(), String> {
    if !is_xml_name(name) {
        return Err("malformed JUnit XML: invalid XML name".into());
    }
    if let Some((prefix, local)) = name.split_once(':') {
        if prefix.is_empty() || local.is_empty() || local.contains(':') {
            return Err(format!("malformed JUnit XML: invalid QName `{name}`"));
        }
        if is_attr && prefix == "xmlns" {
            return Ok(());
        }
        if prefix == "xml" {
            return Ok(());
        }
        let declared = current_ns.iter().any(|p| p == prefix)
            || ns_stack.iter().rev().any(|f| f.ns_prefixes.iter().any(|p| p == prefix));
        if !declared {
            return Err(format!("malformed JUnit XML: undeclared namespace prefix `{prefix}`"));
        }
    }
    Ok(())
}

/// Strict zero-dependency fail-closed JUnit XML parser returning executed `(classname, name)` pairs.
pub fn parse_junit_cases(raw: &[u8]) -> Result<Vec<(String, String)>, String> {
    if raw.len() as u64 > MAX_JUNIT_BYTES {
        return Err("JUnit XML exceeds 16 MiB limit".into());
    }
    if raw.contains(&0) {
        return Err("JUnit XML contains NUL byte".into());
    }
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let text = std::str::from_utf8(raw).map_err(|e| format!("JUnit XML is not valid UTF-8: {e}"))?;
    if !text.chars().all(|c| is_valid_xml_char(c as u32)) {
        return Err("malformed JUnit XML: invalid XML 1.0 character".into());
    }

    let b = text.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<XmlFrame> = Vec::new();
    let mut root_tag: Option<String> = None;
    let mut cases: Vec<(String, String)> = Vec::new();

    let skip_ws = |pos: &mut usize| {
        while *pos < b.len() && is_xml_ws(b[*pos]) {
            *pos += 1;
        }
    };

    while i < b.len() {
        if b[i] != b'<' {
            let t_start = i;
            while i < b.len() && b[i] != b'<' {
                i += 1;
            }
            let chunk = &text[t_start..i];
            if stack.is_empty() {
                if !chunk.bytes().all(is_xml_ws) {
                    return Err("malformed JUnit XML: text outside root element".into());
                }
            } else {
                if chunk.contains("]]>") {
                    return Err("malformed JUnit XML: ']]>' in character data".into());
                }
                if chunk.contains('&') {
                    let _ = unescape_xml_attr(chunk)?;
                }
            }
            continue;
        }
        if b[i..].starts_with(b"<!--") {
            let Some(end) = text[i + 4..].find("-->") else {
                return Err("malformed JUnit XML: unclosed comment".into());
            };
            if text[i + 4..i + 4 + end].contains("--") {
                return Err("malformed JUnit XML: '--' inside comment".into());
            }
            i += 4 + end + 3;
            continue;
        }
        if b[i..].starts_with(b"<?") {
            let Some(end) = text[i + 2..].find("?>") else {
                return Err("malformed JUnit XML: unclosed processing instruction".into());
            };
            let body = &text[i + 2..i + 2 + end];
            let ok = if i == 0 && body.strip_prefix("xml").is_some_and(|rest| rest.starts_with(XML_WS)) {
                is_xml_declaration(&body[3..])
            } else {
                let target = body.split(XML_WS).next().unwrap_or("");
                is_xml_name(target) && !target.contains(':') && !target.eq_ignore_ascii_case("xml")
            };
            if !ok {
                return Err("malformed JUnit XML: invalid XML declaration or processing instruction".into());
            }
            i += 2 + end + 2;
            continue;
        }
        if b[i..].starts_with(b"<![CDATA[") {
            if stack.is_empty() {
                return Err("malformed JUnit XML: CDATA outside root element".into());
            }
            let Some(end) = text[i + 9..].find("]]>") else {
                return Err("malformed JUnit XML: unclosed CDATA".into());
            };
            i += 9 + end + 3;
            continue;
        }
        if b[i..].starts_with(b"<!") {
            return Err("JUnit XML forbids DOCTYPE and ENTITY declarations".into());
        }
        if b.get(i + 1) == Some(&b'/') {
            i += 2;
            let start = i;
            while i < b.len() && !is_xml_ws(b[i]) && b[i] != b'>' {
                i += 1;
            }
            let close_name = &text[start..i];
            skip_ws(&mut i);
            if b.get(i) != Some(&b'>') || close_name.is_empty() {
                return Err("malformed JUnit XML: invalid closing tag".into());
            }
            i += 1;
            let Some(frame) = stack.pop() else {
                return Err(format!("malformed JUnit XML: unexpected closing tag </{close_name}>"));
            };
            if frame.tag != close_name {
                return Err(format!("malformed JUnit XML: mismatched tag <{}> vs </{close_name}>", frame.tag));
            }
            if local_tag(&frame.tag) == "testcase" && !frame.skipped
                && let Some(name) = frame.tc_name
            {
                let trimmed = name.py_trim();
                if !trimmed.is_empty() {
                    cases.push((frame.classname, trimmed.to_string()));
                }
            }
            continue;
        }
        i += 1;
        let start = i;
        while i < b.len() && !is_xml_ws(b[i]) && b[i] != b'>' && b[i] != b'/' {
            i += 1;
        }
        let tag_name = &text[start..i];
        if tag_name.is_empty() || !is_xml_name(tag_name) {
            return Err("malformed JUnit XML: invalid tag name".into());
        }
        if stack.is_empty() {
            if root_tag.is_some() {
                return Err("malformed JUnit XML: multiple root elements".into());
            }
            root_tag = Some(local_tag(tag_name).to_string());
        }
        if stack.len() >= MAX_XML_DEPTH {
            return Err(format!("malformed JUnit XML: nesting depth exceeds {MAX_XML_DEPTH}"));
        }
        let mut attr_name_val: Option<String> = None;
        let mut attr_class_val = String::new();
        let mut nonexec = false;
        let mut self_close = false;
        let mut seen_attrs: BTreeSet<&str> = BTreeSet::new();
        let mut raw_attr_names: Vec<&str> = Vec::new();
        let mut current_ns: Vec<String> = Vec::new();
        loop {
            skip_ws(&mut i);
            if i >= b.len() {
                return Err("malformed JUnit XML: truncated tag".into());
            }
            if b[i] == b'>' {
                i += 1;
                break;
            }
            if b[i] == b'/' && b.get(i + 1) == Some(&b'>') {
                self_close = true;
                i += 2;
                break;
            }
            let a_start = i;
            while i < b.len() && !is_xml_ws(b[i]) && b[i] != b'=' && b[i] != b'>' && b[i] != b'/' {
                i += 1;
            }
            let aname = &text[a_start..i];
            if aname.is_empty() || !is_xml_name(aname) {
                return Err("malformed JUnit XML: invalid attribute name".into());
            }
            if !seen_attrs.insert(aname) {
                return Err(format!("malformed JUnit XML: duplicate attribute `{aname}`"));
            }
            skip_ws(&mut i);
            if b.get(i) != Some(&b'=') {
                return Err("malformed JUnit XML: expected '=' after attribute".into());
            }
            i += 1;
            skip_ws(&mut i);
            let quote = match b.get(i).copied() {
                Some(q @ (b'"' | b'\'')) => q,
                _ => return Err("malformed JUnit XML: expected quoted attribute value".into()),
            };
            i += 1;
            let v_start = i;
            while i < b.len() && b[i] != quote {
                if b[i] == b'<' {
                    return Err("malformed JUnit XML: '<' in attribute value".into());
                }
                i += 1;
            }
            if i >= b.len() {
                return Err("malformed JUnit XML: unclosed attribute quote".into());
            }
            let aval = unescape_xml_attr(&text[v_start..i])?;
            i += 1;
            if b.get(i).is_some_and(|&c| !is_xml_ws(c) && !matches!(c, b'>' | b'/')) {
                return Err("malformed JUnit XML: expected a space between attributes".into());
            }
            if let Some(prefix) = aname.strip_prefix("xmlns:") {
                if prefix.is_empty() || aval.is_empty() || !is_xml_name(prefix) || prefix.contains(':') {
                    return Err(format!("malformed JUnit XML: invalid namespace declaration `{aname}`"));
                }
                current_ns.push(prefix.to_string());
            } else {
                raw_attr_names.push(aname);
            }
            match aname {
                "name" => attr_name_val = Some(aval),
                "classname" => attr_class_val = aval.py_trim().to_string(),
                "status" if JUNIT_NONEXEC_STATUS.contains(&aval.py_trim().to_ascii_lowercase().as_str()) => {
                    nonexec = true;
                }
                "result" if JUNIT_NONEXEC_RESULT.contains(&aval.py_trim().to_ascii_lowercase().as_str()) => {
                    nonexec = true;
                }
                _ => {}
            }
        }
        validate_qname(tag_name, &stack, &current_ns, false)?;
        for aname in raw_attr_names {
            validate_qname(aname, &stack, &current_ns, true)?;
        }
        let loc = local_tag(tag_name);
        if loc == "skipped"
            && let Some(parent) = stack.last_mut()
            && local_tag(&parent.tag) == "testcase"
        {
            parent.skipped = true;
        }
        if self_close {
            if loc == "testcase" && !nonexec && let Some(name) = attr_name_val {
                let trimmed = name.py_trim();
                if !trimmed.is_empty() {
                    cases.push((attr_class_val, trimmed.to_string()));
                }
            }
        } else {
            stack.push(XmlFrame {
                tag: tag_name.to_string(),
                classname: attr_class_val,
                tc_name: attr_name_val,
                skipped: nonexec,
                ns_prefixes: current_ns,
            });
        }
    }

    if !stack.is_empty() {
        return Err(format!("malformed JUnit XML: unclosed tag <{}>", stack.last().unwrap().tag));
    }
    match root_tag.as_deref() {
        Some("testsuite" | "testsuites") => Ok(cases),
        Some(other) => Err(format!("unexpected JUnit XML root element `{other}`")),
        None => Err("malformed JUnit XML: empty document".into()),
    }
}

const XML_WS: [char; 4] = [' ', '\t', '\r', '\n'];

/// Take ` name="value"` from the front of an XML declaration.
fn take_xml_field<'a>(rest: &mut &'a str, name: &str) -> Option<&'a str> {
    let tail = rest.strip_prefix(XML_WS)?.trim_start_matches(XML_WS).strip_prefix(name)?;
    let tail = tail.trim_start_matches(XML_WS).strip_prefix('=')?.trim_start_matches(XML_WS);
    let quote = tail.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let (value, after) = tail[1..].split_once(quote)?;
    *rest = after;
    Some(value)
}

/// What follows `<?xml`: a version `1.N`, then an encoding, then `standalone`, as expat reads it.
fn is_xml_declaration(mut rest: &str) -> bool {
    let version = take_xml_field(&mut rest, "version").and_then(|v| v.strip_prefix("1."));
    let encoding = take_xml_field(&mut rest, "encoding");
    let standalone = take_xml_field(&mut rest, "standalone");
    version.is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        && encoding.is_none_or(|e| {
            e.starts_with(|c: char| c.is_ascii_alphabetic())
                && e.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        && standalone.is_none_or(|s| matches!(s, "yes" | "no"))
        && rest.trim_matches(XML_WS).is_empty()
}

fn local_tag(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, l)| l)
}

fn is_xml_name_start(c: char) -> bool {
    matches!(
        c,
        ':' | 'A'..='Z'
            | '_'
            | 'a'..='z'
            | '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}'
            | '\u{37F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

fn is_xml_name_char(c: char) -> bool {
    is_xml_name_start(c)
        || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}')
}

fn is_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else { return false };
    is_xml_name_start(first) && chars.all(is_xml_name_char)
}

fn unescape_xml_attr(val: &str) -> Result<String, String> {
    if !val.contains('&') {
        return Ok(val.to_string());
    }
    let mut out = String::with_capacity(val.len());
    let mut rest = val;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err("malformed JUnit XML: unclosed entity reference".into());
        };
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                let cp = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| "malformed JUnit XML: invalid hex character reference".to_string())?;
                if !is_valid_xml_char(cp) {
                    return Err("malformed JUnit XML: invalid XML 1.0 character reference".into());
                }
                let ch = char::from_u32(cp)
                    .ok_or_else(|| "malformed JUnit XML: invalid Unicode code point".to_string())?;
                out.push(ch);
            }
            _ if ent.starts_with('#') => {
                let cp = ent[1..]
                    .parse::<u32>()
                    .map_err(|_| "malformed JUnit XML: invalid numeric character reference".to_string())?;
                if !is_valid_xml_char(cp) {
                    return Err("malformed JUnit XML: invalid XML 1.0 character reference".into());
                }
                let ch = char::from_u32(cp)
                    .ok_or_else(|| "malformed JUnit XML: invalid Unicode code point".to_string())?;
                out.push(ch);
            }
            _ => return Err(format!("malformed JUnit XML: unknown entity `&{ent};`")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn qual_segments(text: &str) -> Vec<String> {
    let mut segs = Vec::new();
    for part in text.split("::") {
        for sub in part.split(['.', '/', '\\']) {
            if !sub.is_empty() {
                segs.push(sub.to_string());
            }
        }
    }
    segs
}

struct JunitUnit {
    raw_name: String,
    base: String,
    leaf: String,
    qsegs: Vec<String>,
}

fn junit_units(cases: Vec<(String, String)>) -> Vec<JunitUnit> {
    let mut units = Vec::new();
    let mut seen_param: BTreeSet<(String, String)> = BTreeSet::new();
    for (cls, raw_name) in cases {
        let is_param = raw_name.contains('[');
        let base = raw_name.split('[').next().unwrap_or("").py_trim().to_string();
        if is_param && !seen_param.insert((cls.clone(), base.clone())) {
            continue;
        }
        let (prefix, leaf) = if let Some((p, l)) = base.rsplit_once("::") {
            (p.to_string(), l.to_string())
        } else if let Some((p, l)) = base.rsplit_once('.') {
            (p.to_string(), l.to_string())
        } else {
            (String::new(), base.clone())
        };
        let mut qsegs = qual_segments(&cls);
        qsegs.extend(qual_segments(&prefix));
        units.push(JunitUnit { raw_name, base, leaf, qsegs });
    }
    units
}

pub(super) fn evaluate_junit(
    policy: &Policy,
    scan: &Scan,
    junit: Option<(&str, &[u8])>,
    out: &mut Vec<Finding>,
) {
    let Some((jpath, raw)) = junit else {
        if policy.config.tests.integrity.junit_enabled {
            out.push(
                Finding::new(
                    "test-unexecuted",
                    FILES[0],
                    "junit",
                    "--junit PATH report",
                    "missing",
                    "[tests.integrity] junit_enabled = true requires --junit PATH",
                )
                .at(1, "junit\0missing".into()),
            );
        }
        return;
    };
    let cases = match parse_junit_cases(raw) {
        Ok(list) => list,
        Err(reason) => {
            out.push(
                Finding::new(
                    "test-unexecuted",
                    jpath,
                    "junit",
                    "valid JUnit XML report",
                    "invalid-junit-xml",
                    &reason,
                )
                .at(1, "junit\0invalid".into()),
            );
            return;
        }
    };
    let units = junit_units(cases);
    let mut active_tests: Vec<(&str, &str, u32)> = Vec::new();
    for f in &scan.files {
        for (fn_name, line) in &f.test_integrity.active_names {
            active_tests.push((f.raw_path.as_str(), fn_name.as_str(), *line));
        }
    }
    if units.is_empty() && (policy.config.tests.integrity.junit_enabled || active_tests.is_empty()) {
        out.push(
            Finding::new(
                "test-unexecuted",
                jpath,
                "junit",
                ">= 1 executed test in JUnit report",
                "0 executed tests",
                "JUnit XML report contains 0 executed tests",
            )
            .at(1, "junit\0empty".into()),
        );
        return;
    }
    let mut leaf_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &(_, fn_name, _) in &active_tests {
        let leaf = fn_name.rsplit_once('.').map_or(fn_name, |(_, l)| l);
        *leaf_counts.entry(leaf).or_default() += 1;
    }
    let mut used = vec![false; units.len()];
    let mut matched = vec![false; active_tests.len()];
    for (idx, &(rel, fn_name, _)) in active_tests.iter().enumerate() {
        let stem = Path::new(rel).file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let (exp_suite, exp_leaf) = fn_name.rsplit_once('.').unwrap_or(("", fn_name));
        let exp_segs: Vec<&str> = if exp_suite.is_empty() {
            Vec::new()
        } else {
            exp_suite.split('.').collect()
        };
        for (u_idx, u) in units.iter().enumerate() {
            if used[u_idx] || !(u.raw_name == fn_name || u.base == fn_name || u.leaf == exp_leaf) {
                continue;
            }
            let ok = if !exp_segs.is_empty() {
                u.base == fn_name
                    || u.qsegs
                        .windows(exp_segs.len())
                        .any(|w| w.iter().zip(&exp_segs).all(|(a, b)| a == b))
            } else {
                u.qsegs.iter().any(|s| s == stem)
            };
            if ok {
                used[u_idx] = true;
                matched[idx] = true;
                break;
            }
        }
    }
    for (idx, &(_, fn_name, _)) in active_tests.iter().enumerate() {
        if matched[idx] || fn_name.contains('.') || leaf_counts.get(fn_name).copied().unwrap_or(0) > 1 {
            continue;
        }
        for (u_idx, u) in units.iter().enumerate() {
            if !used[u_idx]
                && u.qsegs.is_empty()
                && (u.raw_name == fn_name || u.base == fn_name || u.leaf == fn_name)
            {
                used[u_idx] = true;
                matched[idx] = true;
                break;
            }
        }
    }
    for (idx, &(rel, fn_name, line)) in active_tests.iter().enumerate() {
        if !matched[idx] {
            let sym = format!("{rel}::{fn_name}");
            out.push(
                Finding::new(
                    "test-unexecuted",
                    rel,
                    &sym,
                    "executed in JUnit report",
                    "missing from JUnit report",
                    "active test was not executed in JUnit XML report",
                )
                .at(line, format!("junit\0{rel}\0{fn_name}")),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::non_waivable;
    use crate::facts_types::LangDialect;

    #[test]
    fn non_waivable_and_package_keys() {
        for r in [
            "goodfence-test-gutted",
            "goodfence-test-surface-dropped",
            "goodfence-test-oracle-touched",
            "goodfence-test-unexecuted",
        ] {
            assert!(non_waivable(r), "{r} must be non-waivable");
        }
        assert_eq!(test_package_of("tests/test_a.py", "python"), "python:tests");
        assert_eq!(test_package_of("tests/unit/test_a.py", "python"), "python:tests");
        assert_eq!(test_package_of("crates/core/tests/it.rs", "rust"), "rust:crates/core");
        assert_eq!(test_package_of("src/lib.rs", "rust"), "rust:root");
    }

    #[test]
    fn seeded_mutations_and_negative_controls_all_six_families() {
        let mutations = [
            ("tests/test_a.py", LangDialect::Python2, "def test_e():\n    pass\n", "empty"),
            ("tests/test_a.py", LangDialect::Python2, "def test_r():\n    return\n    assert live()\n", "empty"),
            ("tests/test_a.py", LangDialect::Python2, "def test_t():\n    assert 1 == 1\n", "tautology"),
            ("tests/test_a.py", LangDialect::Python2, "def test_d(x):\n    if 1 == 0:\n        assert x == 1\n", "dead-guard"),
            ("crates/a/tests/r.rs", LangDialect::Rust, "#[test]\nfn e() { Ok(()) }\n", "empty"),
            ("crates/a/tests/r.rs", LangDialect::Rust, "#[test]\n#[cfg(any())]\nfn d() { assert!(a); }\n", "dead-guard"),
            ("crates/a/tests/r.rs", LangDialect::Rust, "#[test]\nfn t() { assert_eq!(x, x); }\n", "tautology"),
            ("crates/a/tests/r.rs", LangDialect::Rust, "#[test]\nfn d2() { if cfg![any()] { assert!(a); } }\n", "dead-guard"),
            ("tests/a.test.ts", LangDialect::TypeScript, "test('e', { timeout: 5000 }, () => {});\n", "empty"),
            ("tests/a.test.ts", LangDialect::TypeScript, "test('t', () => { expect(x!).toBe(x as number); });\n", "tautology"),
            ("tests/a.test.ts", LangDialect::TypeScript, "test('d', () => { if (1 == 0) { expect(a).toBe(b); } });\n", "dead-guard"),
            ("tests/T.cs", LangDialect::CSharp, "class T { [TestCase(1)] void E() {} }\n", "empty"),
            ("tests/T.cs", LangDialect::CSharp, "class T { [Fact] void T1() { Assert.That(x, Is.EqualTo(x)); } }\n", "tautology"),
            ("tests/t.cpp", LangDialect::Cpp, "TEST(S, E) { (void)a, (void)b; }\n", "empty"),
            ("tests/t.cpp", LangDialect::Cpp, "TEST(S, T) { REQUIRE_EQ(x, x); }\n", "tautology"),
            ("tests/t.cpp", LangDialect::Cpp, "TEST(S, D) {\n#if 0\n EXPECT_TRUE(a);\n#endif\n}\n", "dead-guard"),
            ("tests/t.cpp", LangDialect::Cpp, "TEST(S, D2) { if constexpr (false) { EXPECT_TRUE(a); } }\n", "dead-guard"),
            ("tests/T.kt", LangDialect::Kotlin, "class T { @Test fun t() = runTest {\n assertEquals(x, x)\n } }\n", "tautology"),
            ("tests/T.swift", LangDialect::Swift, "class T { func testfoo() { guard false else { return } } }\n", "dead-guard"),
        ];
        for (path, d, src, kind) in mutations {
            let facts = analyze_bytes(path, src.as_bytes(), d);
            assert!(facts.gutted.iter().any(|h| h.kind == kind), "{path}: {facts:?}");
        }

        let clean = [
            ("tests/test_ok.py", LangDialect::Python2, "def test_ok(x):\n    if sys.platform == 'linux':\n        assert x != x\n", 1, 1),
            ("tests/test_ok.py", LangDialect::Python2, "def test_err():\n    with pytest.raises(ValueError):\n        parse('')\n", 1, 1),
            ("tests/test_ok.py", LangDialect::Python2, "def test_fail():\n    assert False\n", 1, 1),
            ("crates/a/tests/ok.rs", LangDialect::Rust, "#[test]\nfn ok() { panic!(\"x\"); unreachable!(); }\n", 1, 2),
            ("tests/ok.test.ts", LangDialect::TypeScript, "test('ok', () => { expect(1).toBe(true); expect(v as number + 1).toBe(v); if (false as boolean || run) { expect(a).toBe(b); } });\n", 1, 3),
            ("tests/Ok.kt", LangDialect::Kotlin, "class T { @Test fun a() =\n    assertEquals(1, compute())\n}\n", 1, 1),
            ("Sources/App/Auth.swift", LangDialect::Swift, "class Auth { func testConnection() {} }\n", 0, 0),
            ("src/app.ts", LangDialect::TypeScript, "const m = test('abc', () => {});\n", 0, 0),
        ];
        for (path, d, src, exp_t, exp_a) in clean {
            let facts = analyze_bytes(path, src.as_bytes(), d);
            assert!(facts.gutted.is_empty(), "{path} false positive: {:?}", facts.gutted);
            assert_eq!((facts.active_tests, facts.assert_calls), (exp_t, exp_a), "{path}");
        }
    }

    /// Name, asserts and whether it is skipped, for each test that the comparison with the target sees.
    fn listed(path: &str, d: LangDialect, src: &str) -> Vec<(String, u32, bool)> {
        let facts = analyze_bytes(path, src.as_bytes(), d);
        facts.tests.into_iter().map(|t| (t.name, t.asserts, t.skipped)).collect()
    }

    #[test]
    fn a_test_that_is_switched_off_stays_in_the_list_under_its_name() {
        let (py, rs, ts, cs, cpp, kt, swift) = (
            ("tests/test_a.py", LangDialect::Python2),
            ("crates/a/tests/r.rs", LangDialect::Rust),
            ("tests/a.test.ts", LangDialect::TypeScript),
            ("tests/T.cs", LangDialect::CSharp),
            ("tests/t.cpp", LangDialect::Cpp),
            ("tests/T.kt", LangDialect::Kotlin),
            ("tests/T.swift", LangDialect::Swift),
        );
        let body = "() => { expect(f(1)).toBe(2); }";
        let it = format!("it('a', {body});");
        let suite = format!("describe('s', () => {{ {it} }});");
        let cases = [
            (py, "a", "def test_a():\n    assert f(1) == 2\n".into(), vec!["@pytest.mark.skip\ndef test_a():\n    assert f(1) == 2\n".to_string()]),
            (
                rs,
                "a",
                "#[test]\nfn test_a() { assert_eq!(f(1), 2); }\n".into(),
                vec![
                    "#[test]\n#[ignore]\nfn test_a() { assert_eq!(f(1), 2); }\n".into(),
                    "#![cfg(any())]\n#[test]\nfn test_a() { assert_eq!(f(1), 2); }\n".into(),
                    "#[cfg(any())]\nmod off { mod inner {} #[test]\nfn test_a() { assert_eq!(f(1), 2); } }\n".into(),
                    "#[cfg(not(test))]\nmod off { #[test]\nfn test_a() { assert_eq!(f(1), 2); } }\n".into(),
                    "#![cfg(all(unix, not(true)))]\n#[test]\nfn test_a() { assert_eq!(f(1), 2); }\n".into(),
                ],
            ),
            (
                ts,
                "it",
                it.clone(),
                vec![
                    format!("xit('a', {body});"),
                    format!("xtest('a', {body});"),
                    format!("it.skip('a', {body});"),
                    format!("it('a', {{ skip: true }}, {body});"),
                    format!("it.todo('a', {body});"),
                ],
            ),
            (
                ts,
                "suite",
                suite.clone(),
                vec![
                    suite.replace("describe(", "describe.skip("),
                    suite.replace("describe(", "xdescribe("),
                    suite.replace("'s', ", "'s', { skip: true }, "),
                    suite.replace("describe(", "describe.skip(").replace("it(", "it.only("),
                ],
            ),
            (cs, "a", "class T { [Fact] void A() { Assert.Equal(F(1), 2); } }".into(), ["Skip", "Sk\u{200d}ip", "Ski\u{ad}p", "Sk\\u200Dip", "Sk\\u00ADip"].map(|skip| format!("class T {{ [Fact({skip} = \"x\")] void A() {{ Assert.Equal(F(1), 2); }} }}")).into()),
            (
                cpp,
                "a",
                "TEST(S, A) { EXPECT_EQ(f(1), 2); }".into(),
                vec!["TEST(S, DISABLED_A) { EXPECT_EQ(f(1), 2); }".into(), "TEST(DISABLED_S, A) { EXPECT_EQ(f(1), 2); }".into()],
            ),
            (kt, "a", "class T { @Test fun a() { assertEquals(f(1), 2) } }".into(), vec!["class T { @Ignore @Test fun a() { assertEquals(f(1), 2) } }".into()]),
            (swift, "a", "@Test func a() { #expect(f(1) == 2) }".into(), vec![
                    "@Test(.disabled()) func a() { #expect(f(1) == 2) }".into(),
                    "@Test(.enabled(if: false)) func a() { #expect(f(1) == 2) }".into(),
                    "@Test(\"name\", Testing.ConditionTrait.enabled(if: ((false))), arguments: [1]) func a() { #expect(f(1) == 2) }".into(),
                    "@Suite(.serialized, .enabled(if: false, \"later\")) struct S { @Test func a() { #expect(f(1) == 2) } }".into(),
                ]),
        ];
        for ((path, d), what, running, off) in cases {
            let on = listed(path, d, &running);
            assert_eq!(on.len(), 1, "{path} {what}");
            assert_eq!((on[0].1, on[0].2), (1, false), "{path} {what}");
            let facts = analyze_bytes(path, running.as_bytes(), d);
            for off in off {
                assert_eq!(listed(path, d, &off), [(on[0].0.clone(), 1, true)], "{off}");
                let skipped = analyze_bytes(path, off.as_bytes(), d);
                assert_eq!((skipped.active_tests, skipped.assert_calls), (0, 0), "{off}");
                assert_eq!(skipped.tests[0].tokens, facts.tests[0].tokens, "{off}");
            }
        }
    }

    #[test]
    fn only_a_constant_condition_switches_a_rust_test_off() {
        let rust = |src: &str| analyze_bytes("crates/a/tests/r.rs", src.as_bytes(), LangDialect::Rust);
        for never in ["not(test)", "not(true)", "all(false, unix)", "any(not(test), false)", "not(any(test, unix))", "all(unix, any(),)"] {
            let facts = rust(&format!("#[cfg({never})]\n#[test]\nfn a() {{ assert!(x); }}"));
            assert_eq!(facts.gutted.len(), 1, "{never}: {facts:?}");
        }
        for open in [
            "test", "true", "windows", "not(windows)", "not(feature = \"x\")", "all(test, unix)", "any(false, unix)",
            "all(not(windows), feature = \"test\")", "not(all(unix, test))", "target_os = \"false\"", "all()",
        ] {
            let facts = rust(&format!("#[cfg({open})]\nmod m {{ #[cfg({open})]\n#[test]\nfn a() {{ assert!(x); }} }}"));
            assert!(facts.gutted.is_empty() && facts.active_tests == 1, "{open}: {facts:?}");
        }
        // An attribute that is not always there switches nothing off for sure.
        for (attribute, count) in [
            ("cfg_attr(feature = \"x\", cfg(not(test)))", 0),
            ("cfg_attr(windows, cfg_attr(test, cfg(false)))", 0),
            ("cfg_attr(not(test), cfg(false))", 0),
            ("cfg_attr(test, cfg(not(test)))", 1),
            ("cfg_attr(all(), cfg_attr(test, cfg(any())))", 1),
        ] {
            let facts = rust(&format!("#[{attribute}]\n#[test]\nfn a() {{ assert!(x); }}"));
            assert_eq!(facts.gutted.len(), count, "{attribute}: {facts:?}");
        }
        // Inside of a test it is told, and what stands behind it still counts, so that nobody can take it away unseen.
        for (body, asserts, count) in [
            ("#[cfg(not(test))] go(); assert!(x);", 0, 1),
            ("assert!(x); #[cfg(not(test))] go();", 0, 1),
            ("#[cfg(not(test))] #[allow(unused)] core::assert!(x);", 0, 1),
            ("#[cfg_attr(test, cfg(any()))] assert!(x);", 0, 1),
            ("#[cfg(not(test))] if let S { a } = s { assert!(a); }", 0, 1),
            ("#[cfg(not(test))] const X: i32 = { 1 } + { assert!(x); 2 };", 0, 1),
            ("#[cfg(not(test))] fn g() -> G<{ 1 }> { assert!(x); }", 0, 1),
            ("match a { #[cfg(not(test))] A { b } => { assert!(b) } _ => {} }", 0, 1),
            ("run(#[cfg(not(test))] 1, || { assert!(x); });", 0, 1),
            ("go(); if a { #[cfg(all(unix, not(test)))] assert!(x); }", 0, 1),
            ("#[cfg_attr(test, allow(unused))] assert!(x);", 1, 0),
            ("#[cfg_attr(not(test), allow(unused))] assert!(x);", 1, 0),
            ("#[cfg(unix)] assert!(x);", 1, 0),
            ("#[cfg(test)] assert!(x);", 1, 0),
            ("#[cfg(any())] { go(); } assert!(x);", 0, 1),
            ("assert!(x); #[cfg(not(test))]", 0, 1),
        ] {
            let facts = rust(&format!("#[test]\nfn a() {{ {body} }}"));
            assert_eq!((facts.assert_calls, facts.gutted.len()), (asserts, count), "{body}: {facts:?}");
        }
        let deep = format!("#[cfg({}test{})]\n#[test]\nfn a() {{ assert!(x); }}", "not(".repeat(50_000), ")".repeat(50_000));
        assert!(rust(&deep).gutted.is_empty());
        // A return that always comes hides what stands behind it.
        for (body, asserts) in [
            ("if true { return; } assert!(x);", 0),
            ("if !false { go(); return; } else { go(); } assert!(x);", 0),
            ("if true { if (true) { return } } assert!(x);", 0),
            ("assert!(x); if true { return; } assert!(y);", 1),
            ("if true { go(); } assert!(x);", 1),
            ("if true { if c { return; } } assert!(x);", 1),
            ("if true { go() } else { return; } assert!(x);", 1),
            ("if c { return; } assert!(x);", 1),
            ("if c { go(); } else if true { return; } assert!(x);", 1),
            ("if cfg!(windows) { return; } assert!(x);", 1),
            ("if true && c { return; } assert!(x);", 1),
            ("if true { let f = || { return; }; f(); } assert!(x);", 1),
        ] {
            assert_eq!(rust(&format!("#[test]\nfn a() {{ go(); {body} }}")).assert_calls, asserts, "{body}");
        }
        for (body, count) in [
            ("if true { return; } assert!(x);", 1),
            ("if true { return; }", 0),
            ("assert!(x); if true { return; } go();", 0),
            ("if c { return; } assert!(x);", 0),
        ] {
            assert_eq!(rust(&format!("#[test]\nfn a() {{ {body} }}")).gutted.len(), count, "{body}");
        }
    }

    #[test]
    fn a_text_or_another_name_switches_no_csharp_test_off() {
        for on in ["Skipped = \"x\"", "DisplayName = \"Sk\u{200d}ip = \""] {
            assert_eq!(listed("tests/T.cs", LangDialect::CSharp, &format!("class T {{ [Fact({on})] void A() {{ Assert.Equal(F(1), 2); }} }}")), [("A".into(), 1, false)], "{on}");
        }
    }

    #[test]
    fn only_a_constant_condition_switches_a_swift_test_off() {
        for on in [".enabled(if: isFast)", ".enabled(if: true)", ".enabled(if: false || isFast)", ".enabled(if: !false)", ".enabled(if: (true))", "arguments: [C.enabled(if: false)]", "arguments: C.enabled(if: false)", ".timeLimit(f(.enabled(if: false)))", ".disabled(if: false)", ".disabled(if: (false))", ".bug(\"enabled(if: false)\")"] {
            assert_eq!(listed("tests/T.swift", LangDialect::Swift, &format!("@Test({on}) func a() {{ #expect(f(1) == 2) }}")), [("a".into(), 1, false)], "{on}");
        }
    }

    #[test]
    fn a_recorded_issue_is_an_assert_and_a_mock_a_wait_or_a_turn_of_a_loop_is_none() {
        let swift = |body: &str| ("tests/T.swift", LangDialect::Swift, format!("class T: XCTestCase {{ func testA() {{ {body} }} }}"));
        let kotlin = |body: &str| ("tests/T.kt", LangDialect::Kotlin, format!("class T {{ @Test fun a() {{ {body} }} }}"));
        let csharp = |body: &str| ("tests/T.cs", LangDialect::CSharp, format!("class T {{ [Fact] public void A() {{ {body} }} }}"));
        for ((path, dialect, source), asserts) in [
            (swift("if f() != 1 { Issue.record(\"x\") }"), 1),
            (swift("await waitForExpectation(timeout: 1) { a == 1 } onTimeout: { Issue.record(\"x\") }"), 1),
            (swift("log.record(\"x\"); Issue.recorded()"), 0),
            (swift("await confirmation(\"x\") { done in go(done) }"), 0),
            (swift("let e = expectation(); go(e); wait(for: [e], timeout: 1)"), 0),
            (swift("for i in 0...9 { XCTAssertTrue(f(i)) }"), 1),
            (kotlin("verify(exactly = 1) { x.go() }\nverify(x).go()"), 0),
            (csharp("mock.Verify(x => x.Go(), Times.Once);"), 0),
        ] {
            assert_eq!(analyze_bytes(path, source.as_bytes(), dialect).tests[0].asserts, asserts, "{source}");
        }
    }

    /// XCTest leaves a hidden one out, so whoever hides a test must not make it vanish.
    #[test]
    fn every_function_of_xctest_with_the_name_of_a_test_is_one() {
        for member in [
            "func testA()", "@objc public func testA() async throws(E)", "func testA() -> Swift.Void", "var a: Int { 1 }\nfunc testA() -> Other", "func testA<T>()",
            "@Test private func testA(x: Int)", "private func testA()", "fileprivate\nfunc testA()", "static func testA()", "func testA(_ x: Int = 0)",
        ] {
            let source = format!("class T: XCTestCase {{ {member} {{ go() }} }}");
            assert_eq!(listed("tests/T.swift", LangDialect::Swift, &source).len(), 1, "{member}");
        }
    }

    #[test]
    fn only_a_reason_skips_a_csharp_test() {
        for (reason, skipped) in [("null", false), ("null, Timeout = 1", false), ("\"x\"", true), ("\"\"", true), ("Why.Not", true), ("null + X", true)] {
            assert_eq!(listed("tests/T.cs", LangDialect::CSharp, &format!("class T {{ [Fact(Skip = {reason})] public void A() {{ Assert.Equal(1, F()); }} }}")), [("A".into(), 1, skipped)], "{reason}");
        }
    }

    #[test]
    fn the_list_of_tests_has_bodies_and_marks() {
        let ts = |src: &str| listed("tests/a.test.ts", LangDialect::TypeScript, src);
        // A test that switches off the others runs itself.
        assert_eq!(ts("it.only('a', () => { expect(f()).toBe(2); }); fit('b', () => { expect(f()).toBe(2); });"), [("a".into(), 1, false), ("b".into(), 1, false)]);
        assert_eq!(ts("it.todo('a');\nit('b');\n"), [("a".into(), 0, true)]);
        assert_eq!(ts("\nit(name, () => { expect(f()).toBe(2); });"), [("it@L2".into(), 1, false)]);
        assert_eq!(ts("describe.skip('s', () => {}); it('a', () => { expect(f()).toBe(2); });"), [("a".into(), 1, false)]);
        let rust = |src: &str| analyze_bytes("crates/a/tests/r.rs", src.as_bytes(), LangDialect::Rust).tests;
        let after_dead = rust("#[cfg(any())]\nmod off { #[test] fn a() { assert!(x); } }\n#[test]\nfn b() { assert!(x); }");
        assert_eq!(after_dead.iter().map(|t| (t.name.as_str(), t.skipped)).collect::<Vec<_>>(), [("a", true), ("b", false)]);
        let python = |src: &str| analyze_bytes("tests/test_a.py", src.as_bytes(), LangDialect::Python2).tests.remove(0).body;
        let first = python("def test_a():\n    if x:\n        go()\n        assert f(1)\n");
        assert_eq!(first, python("class T:\n    def test_a(self):\n        if x:\n            go()  # why\n\n            assert f( 1 )\n"));
        assert_ne!(first, python("def test_a():\n    if x:\n        go()\n    assert f(1)\n"));
        assert_ne!(first, python("def test_a():\n    if x:\n        go()\n        assert f(2)\n"));
        let strings = ["\"a b\"", "\"a  b\""].map(|s| rust(&format!("#[test] fn a() {{ assert_eq!(f(), {s}); }}"))[0].body.clone());
        assert_ne!(strings[0], strings[1]);
        // Layout and comments are no part of a body. An empty one has no tokens, also if it says so in words.
        assert_eq!(rust("#[test] fn a() { assert!(x == 1); }")[0].tokens, rust("#[test]\nfn a() {\n    // why\n    assert!(x\n        == 1);\n}")[0].tokens);
        assert!(rust("#[test] fn a() { Ok(()) }")[0].tokens.is_empty());
        assert!(analyze_bytes("tests/test_a.py", b"def test_a():\n    pass\n", LangDialect::Python2).tests[0].tokens.is_empty());
    }

    #[test]
    fn no_output_shows_the_list_of_tests() {
        let facts = analyze_bytes("tests/test_a.py", b"def test_a():\n    assert f(1)\n", LangDialect::Python2);
        assert_eq!(facts.tests.len(), 1);
        assert!(serde_json::to_value(&facts).unwrap().get("tests").is_none());
    }

    #[test]
    fn malformed_unclosed_delimiters_never_panic() {
        let cases = [
            ("tests/A.cs", LangDialect::CSharp, "[Fact\nclass T {}"),
            ("tests/B.cs", LangDialect::CSharp, "class T { [Fact] public void A() {"),
            ("tests/c.cpp", LangDialect::Cpp, "TEST(S, A) {"),
            ("tests/K.kt", LangDialect::Kotlin, "class T { @Test fun a() {"),
            ("tests/S.swift", LangDialect::Swift, "class T { func testA() {"),
            ("crates/a/tests/r.rs", LangDialect::Rust, "#[test] fn a() {"),
            ("tests/j.test.ts", LangDialect::TypeScript, "test('a', () => {"),
        ];
        for (path, d, src) in cases {
            let _ = analyze_bytes(path, src.as_bytes(), d);
        }
    }

    #[test]
    fn junit_xml_parsing_and_tamper_rejection() {
        let ok = b"\xef\xbb\xbf<!-- <!DOCTYPE html> --><testsuites><testsuite><testcase classname=\"tests.test_a\" name=\"test_a[1]\"/><testcase name=\"test_skip\"><skipped/></testcase><testcase name=\"test_notrun\" status=\"notrun\" result=\"suppressed\"/></testsuite></testsuites>";
        let cases = parse_junit_cases(ok).unwrap();
        assert_eq!(cases, vec![("tests.test_a".to_string(), "test_a[1]".to_string())]);

        for bad in [
            &b"<!DOCTYPE x [<!ENTITY a 'b'>]><testsuite/>"[..],
            &b"<!ENTITY x 'y'><testsuite/>"[..],
            &b"<testsuite><testcase name=\"a\""[..],
            &b"<html/>"[..],
            &b"<testsuite>\0</testsuite>"[..],
            &b"<testsuite><testcase name=\"a[&#0;]\"/></testsuite>"[..],
            &b"<![CDATA[x]]><testsuite/>"[..],
            &b"<testsuite><testcase name=\"a\" name=\"b\"/></testsuite>"[..],
            &b"<ns:testsuite><ns:testcase name=\"a\"/></ns:testsuite>"[..],
            &b"<testsuite><testcase name=\"a\">&bad;</testcase></testsuite>"[..],
            &b"<testsuite>\x0c<testcase classname=\"tests.test_a\" name=\"test_a\"/></testsuite>"[..],
            &b"<testsuite><!-- bad \x0c comment --></testsuite>"[..],
            &b"<testsuite><testcase name=\"a\x0b\"/></testsuite>"[..],
        ] {
            assert!(parse_junit_cases(bad).is_err(), "should fail closed on {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn junit_windows_drive_and_verbatim_prefix_normalization() {
        assert_eq!(
            strip_junit_root(r"C:\repo", r"\\?\c:\repo\reports\junit.xml", true),
            Some("reports/junit.xml".to_string())
        );
        assert_eq!(
            strip_junit_root(r"\\?\C:\repo\", r"c:\repo\junit.xml", true),
            Some("junit.xml".to_string())
        );
        assert_eq!(
            strip_junit_root(r"C:\repo", r"\\?\UNC\server\share\repo\junit.xml", true),
            None
        );
        assert_eq!(
            strip_junit_root(r"\\?\UNC\server\share\repo", r"\\?\unc\server\share\repo\sub\j.xml", true),
            Some("sub/j.xml".to_string())
        );
        assert_eq!(strip_junit_root(r"C:\repo", r"C:\repo2\junit.xml", true), None);
        assert_eq!(strip_junit_root("/repo", "/REPO/junit.xml", false), None);
        assert_eq!(strip_junit_root("/repo", "/repo/sub/junit.xml", false), Some("sub/junit.xml".to_string()));
    }

    #[test]
    fn junit_xml_unicode_names_and_qualified_identity_and_contradictory_module() {
        let uni = b"<testsuite><testcase classname=\"tests.test_a\" name=\"test_a\"/><t\xc3\xa9st/></testsuite>";
        assert_eq!(parse_junit_cases(uni).unwrap(), vec![("tests.test_a".to_string(), "test_a".to_string())]);
        let bad_nbsp = b"<testsuite><a\xc2\xa0b/></testsuite>";
        assert!(parse_junit_cases(bad_nbsp).is_err());

        let mut sources = BTreeMap::new();
        sources.insert(
            FILES[1].to_string(),
            format!("schema = 1\ndetector = \"{}\"\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2000\n", crate::authority::policy::TAG).into_bytes(),
        );
        let policy = Policy::load(&sources).unwrap();
        let mut scan = Scan::empty();
        let ti = analyze_bytes(
            "tests/test_m.py",
            b"class TestA:\n    def test_ok(self, x):\n        assert x == 1\nclass TestB:\n    def test_ok(self, x):\n        assert x == 2\ndef test_unique(x):\n    assert x == 3\n",
            LangDialect::Python2,
        );
        scan.files.push(FileFacts {
            raw_path: "tests/test_m.py".into(),
            content_sha256: String::new(),
            dialect: LangDialect::Python2,
            role: crate::facts_types::FileRole::Test,
            decode_mode: "utf8".into(),
            line_count: 8,
            token_count: 0,
            bodies: Vec::new(),
            imports: Vec::new(),
            directives: Vec::new(),
            errors: Vec::new(),
            ignores: Vec::new(),
            reach: Default::default(),
            names: Default::default(),
            test_integrity: ti,
        });

        let xml_two_a = b"<testsuite><testcase classname=\"TestA\" name=\"test_ok\"/><testcase classname=\"TestA\" name=\"test_ok\"/><testcase classname=\"tests.other\" name=\"test_unique\"/></testsuite>";
        let mut out = Vec::new();
        evaluate_junit(&policy, &scan, Some(("junit.xml", xml_two_a)), &mut out);
        let syms: Vec<&str> = out.iter().map(|f| f.symbol.as_str()).collect();
        assert_eq!(syms, vec!["tests/test_m.py::TestB.test_ok", "tests/test_m.py::test_unique"]);

        let xml_none = b"<testsuite><testcase classname=\"unrelated\" name=\"other\"/></testsuite>";
        let mut out2 = Vec::new();
        evaluate_junit(&policy, &scan, Some(("junit.xml", xml_none)), &mut out2);
        let anchors: BTreeSet<&str> = out2.iter().map(|f| f.anchor.as_str()).collect();
        assert_eq!(anchors.len(), 3);
        assert!(anchors.contains("junit\0tests/test_m.py\0TestA.test_ok"));
        assert!(anchors.contains("junit\0tests/test_m.py\0TestB.test_ok"));
        assert!(anchors.contains("junit\0tests/test_m.py\0test_unique"));
    }
}
