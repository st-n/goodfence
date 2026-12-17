#![forbid(unsafe_code)]
//! Snapshot-bound batch evaluation. No subprocesses, policy writes or fallback.
pub(crate) mod commit;
pub(crate) mod facts;
mod objects;
use crate::{
    authority::{self, Config, Outcome, Policy, Scan},
    cache::{Cache, Entry, Key},
    facts_types::{FileFacts, FileRole, LangDialect as D, PaddedSource},
    git::frame,
    graph::{
        ascii,
        clones::{Function, detect_clones},
        invalid, sha256,
    },
    resolvers::{self, Sources, classify_source as classify, language},
    types::{ErrorKind, FenceError, FenceResult},
};
use authority::script::ScriptFile;
pub use facts::encode;
use rayon::prelude::*;
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug)]
pub struct CheckArgs {
    pub root: PathBuf,
    pub target: Option<String>,
    pub as_of: Option<String>,
    pub ci: bool,
    pub json: bool,
    pub no_cache: bool,
    pub workers: Option<usize>,
}
#[derive(Debug)]
pub struct Checked {
    pub outcome: Outcome,
    pub receipt_blake3: String,
    pub advisory: bool,
}

pub(super) fn extract(source: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    if source.dialect == D::Python2 {
        let mut f = crate::python::extract_python_v2(source)?;
        crate::python::active::bind_python(source.data, &mut f);
        Ok(f)
    } else {
        crate::cfamily::extract::extract_bound(source)
    }
}
pub(super) fn workers(count: Option<usize>) -> FenceResult<rayon::ThreadPool> {
    let n = count.unwrap_or(2);
    if !(1..=256).contains(&n) {
        return Err(invalid("workers must be in 1..256"));
    }
    rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .build()
        .map_err(|e| invalid(e.to_string()))
}

type Extractor = fn(&PaddedSource<'_>) -> FenceResult<FileFacts>;
pub(super) fn extract_one(
    buf: &mut Vec<u8>,
    path: &str,
    raw: &[u8],
    d: D,
    role: FileRole,
    extractor: Extractor,
) -> FenceResult<FileFacts> {
    buf.clear();
    buf.extend_from_slice(raw);
    let source = PaddedSource::from_vec(path, d, role, buf);
    let facts = extractor(&source)?;
    if facts.raw_path != path
        || facts.role != role
        || facts.dialect != d
        || facts.content_sha256 != sha256(raw)
    {
        return Err(invalid(format!("extractor input mismatch at {path}")));
    }
    Ok(facts)
}

#[cfg(test)]
fn batch(
    data: &Sources,
    cfg: &Config,
    count: Option<usize>,
    extractor: Extractor,
) -> FenceResult<Vec<FileFacts>> {
    let enabled = cfg.languages();
    let inputs: Vec<_> = data
        .iter()
        .filter_map(|(p, raw)| {
            let (d, r) = classify(p)?;
            (enabled.contains(language(d)) && cfg.includes(p)).then_some((p, raw, d, r))
        })
        .collect();
    workers(count)?.install(|| {
        inputs
            .par_iter()
            .map_init(Vec::new, |buf, &(p, raw, d, r)| {
                extract_one(buf, p, raw, d, r, extractor)
            })
            .collect()
    })
}

pub(super) fn bind(mut file: FileFacts, path: &str) -> FileFacts {
    if file.raw_path != path {
        file.raw_path = path.into();
        if file.dialect == D::Python2 {
            for directive in &mut file.directives {
                if directive.rule == "goodfence-bare-cr" {
                    directive.detail = format!("{path}\0bare carriage return");
                }
            }
        }
    }
    file
}

// Plan all policy projections together. Consume the last use by move, so
// the common clean case never clones a normalized statement stream.
fn project<const N: usize>(
    scans: [(&objects::Snapshot, &Config); N],
    mut hits: BTreeMap<Key, FileFacts>,
    pool: &rayon::ThreadPool,
    mut cache: Cache,
) -> FenceResult<[Vec<FileFacts>; N]> {
    // A rename or staged edit can give the very same bytes an OID in
    // one view and a raw SHA in the other. Coalesce by the receipt digest
    // in memory, retaining separate dialects and roles.
    let mut identities = rustc_hash::FxHashMap::default();
    let mut counts = rustc_hash::FxHashMap::default();
    let mut jobs = Vec::new();
    let mut plans = Vec::new();
    for (snapshot, cfg) in scans {
        let enabled = cfg.languages();
        let mut plan = Vec::new();
        for (p, raw) in &snapshot.data {
            let Some((d, r)) = classify(p) else {
                continue;
            };
            if !enabled.contains(language(d)) || !cfg.includes(p) {
                continue;
            }
            let digest = snapshot.records[p].1;
            let key = *identities.entry((digest, d, r)).or_insert(snapshot.keys[p]);
            let count = counts.entry(key).or_insert(0usize);
            if *count == 0 && !hits.contains_key(&key) {
                jobs.push((key, p, raw, d, r, digest));
            }
            *count += 1;
            plan.push((key, p));
        }
        plans.push(plan);
    }
    let save = cache.dir.is_some();
    let results: Vec<_> = pool.install(|| {
        jobs.par_iter()
            .map_init(Vec::new, |buf, &(key, p, raw, d, r, digest)| {
                #[cfg(feature = "failpoints")]
                crate::failpoints::hit("fact_extract");
                let facts = extract_one(buf, p, raw, d, r, extract)?;
                let (offsets, declarations) = if save {
                    resolvers::lexical(&facts, raw)
                } else {
                    Default::default()
                };
                Ok((
                    key,
                    Entry {
                        digest,
                        size: raw.len() as u32,
                        facts,
                        offsets,
                        declarations,
                    },
                ))
            })
            .collect()
    });
    for result in results {
        let (key, entry) = result?;
        cache.add(key, &entry);
        hits.insert(key, entry.facts);
    }
    cache.publish();
    let mut output = std::array::from_fn(|_| Vec::new());
    for (plan, files) in plans.into_iter().zip(&mut output) {
        for (key, path) in plan {
            let n = counts.get_mut(&key).ok_or_else(|| invalid("missing fact key"))?;
            *n -= 1;
            let f = if *n == 0 {
                hits.remove(&key)
            } else {
                hits.get(&key).cloned()
            };
            files.push(bind(f.ok_or_else(|| invalid("missing extracted file"))?, path));
        }
    }
    // I2-53: Compute base active declarations only for changed files whose head has
    // an explained (`reproducer:`) group skip directive.
    if N >= 2 {
        let base_snap = scans[0].0;
        let mut need_active = std::collections::BTreeSet::new();
        for view_idx in 1..N {
            let cand_snap = scans[view_idx].0;
            for f in &output[view_idx] {
                if base_snap.records.get(&f.raw_path) != cand_snap.records.get(&f.raw_path)
                    && f.directives.iter().any(|d| d.rule == "goodfence-test-skip-exempt")
                {
                    need_active.insert(f.raw_path.clone());
                }
            }
        }
        if !need_active.is_empty() {
            for base_f in &mut output[0] {
                if !need_active.contains(&base_f.raw_path) {
                    continue;
                }
                let Some(raw) = base_snap.raw_bytes(&base_f.raw_path) else {
                    continue;
                };
                let sigs = if base_f.dialect == D::Python2 {
                    crate::python::active::python_active_signatures(raw, &base_f.raw_path, base_f.role)
                } else {
                    crate::cfamily::brace_replay::cfamily_active_signatures(raw, base_f.dialect)
                };
                if !sigs.is_empty() {
                    let mut d = crate::facts_types::DirectiveFact {
                        kind: "skip".into(),
                        rule: "goodfence-base-active".into(),
                        line: 0,
                        end_line: 0,
                        detail: String::new(),
                    };
                    crate::facts_types::snapshot::DirectiveFact {
                        reproducer: false,
                        identity: sigs,
                        lines: vec![],
                    }
                    .attach(&mut d);
                    base_f.directives.push(d);
                }
            }
        }
    }
    Ok(output)
}

pub(super) fn collect_scripts<'a>(data: &Sources, paths: impl Iterator<Item = &'a str>, cfg: &Config) -> Vec<ScriptFile> {
    let enabled = cfg.languages();
    if !enabled.contains("shell") && !enabled.contains("powershell") {
        return vec![];
    }
    let index = authority::script::Paths::new(paths.filter(|p| cfg.includes(p)), enabled.contains("powershell"));
    data.iter()
        .filter_map(|(path, raw)| {
            let (dialect, role) = resolvers::classify(path)?;
            let lang = dialect.script()?;
            if !enabled.contains(lang) || !cfg.includes(path) {
                return None;
            }
            let facts = if lang == "shell" {
                crate::shell::scan(raw, path, &cfg.shell, |p| index.lookup(p, false))
            } else {
                crate::pwsh::scan(raw, path, &cfg.powershell, |p| index.lookup(p, true))
            };
            Some(ScriptFile::new(path, raw, lang, role, facts))
        })
        .collect()
}

fn snapshot_scripts(s: &objects::Snapshot, cfg: &Config) -> Vec<ScriptFile> {
    collect_scripts(
        &s.data,
        s.records
            .iter()
            .filter(|(_, (mode, _))| matches!(mode, 0o100644 | 0o100755))
            .map(|(p, _)| p.as_str()),
        cfg,
    )
}

/// Move each normalized stream into the reducer once. Replay may instead
/// supply an external stream, verified against the frozen body metadata.
pub fn reduce(
    files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
) -> FenceResult<Scan> {
    let scripts = collect_scripts(data, data.keys().map(String::as_str), config);
    reduce_with_offsets(files, data, config, normalized, &resolvers::Offsets::new(), scripts)
}

pub(super) fn reduce_with_offsets(
    mut files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
    offsets: &resolvers::Offsets,
    mut scripts: Vec<ScriptFile>,
) -> FenceResult<Scan> {
    let mut resolution = resolvers::with_offsets(&files, data, config.rules(), config.wgsl(), offsets)?;
    resolvers::script_edges(&scripts, config.rules(), &mut resolution)?;
    let mut functions = Vec::new();
    for f in &mut files {
        for b in &mut f.bodies {
            let member = format!("{}{}", f.raw_path, b.symbol);
            let lang = language(f.dialect);
            let statements = if let Some(fs) = normalized {
                let row = fs
                    .get(functions.len())
                    .ok_or_else(|| invalid("missing function"))?;
                if row.member != member
                    || row.language != lang
                    || row.digest != b.body_digest
                    || row.weight != b.clone_weight
                {
                    return Err(invalid("replay function mismatch"));
                }
                row.statements.clone()
            } else {
                std::mem::take(&mut b.statements)
            };
            if !b.valid_stream(&statements) {
                return Err(invalid("statement stream does not match extracted functions"));
            }
            functions.push(Function {
                member,
                language: lang.into(),
                digest: b.body_digest.clone(),
                weight: b.clone_weight,
                statements,
            });
        }
    }
    for file in &mut scripts {
        for body in &mut file.bodies {
            let statements = std::mem::take(&mut body.statements);
            if !body.valid_stream(&statements) {
                return Err(invalid("invalid script statement stream"));
            }
            functions.push(Function {
                member: format!("{}{}", file.path, body.symbol),
                language: file.lang.into(),
                digest: body.body_digest.clone(),
                weight: body.clone_weight,
                statements,
            });
        }
    }
    if normalized.is_some_and(|fs| fs.len() != functions.len()) {
        return Err(invalid("unexpected replay function"));
    }
    Ok(Scan {
        files,
        scripts,
        prior_scripts: None,
        resolution,
        families: detect_clones(&functions)?,
        lockfiles: data
            .iter()
            .filter(|(p, _)| objects::cargo_lock(p))
            .map(|(p, bytes)| (p.clone(), bytes.clone()))
            .collect(),
    })
}

pub(super) fn today() -> FenceResult<String> {
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("clock before epoch"))?
        .as_secs()
        / 86400;
    let mut remaining = days;
    for year in 1970..=9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let months = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        for (month, len) in months.into_iter().enumerate() {
            if remaining < len {
                return Ok(format!("{year:04}-{:02}-{:02}", month + 1, remaining + 1));
            }
            remaining -= len;
        }
    }
    Err(invalid("clock outside supported dates"))
}

fn receipt(inputs: &objects::Inputs, day: &str, ci: bool, policies: [&Policy; 2]) -> String {
    let mut h = blake3::Hasher::new();
    let mode = if ci { "immutable" } else { "advisory" };
    for s in [
        "goodfence/check/1",
        mode,
        env!("CARGO_PKG_VERSION"),
        &inputs.target,
        &inputs.head,
        day,
        &policies[0].digest,
        &policies[1].digest,
    ] {
        frame(&mut h, s.as_bytes());
    }
    frame(&mut h, &inputs.controls);
    let prospective = &inputs.candidate.records;
    for (tag, records) in [
        ("T", &inputs.base.records),
        ("CAND", inputs.head_records.as_ref().unwrap_or(prospective)),
        ("P", prospective),
    ] {
        frame(&mut h, tag.as_bytes());
        frame(&mut h, &(records.len() as u64).to_be_bytes());
        for (path, (mode, digest)) in records {
            let kind: &[u8] = match mode {
                0o160000 => b"gitlink",
                0o120000 => b"link",
                _ => b"file",
            };
            for part in [path.as_bytes(), kind, &mode.to_be_bytes(), digest] {
                frame(&mut h, part);
            }
        }
    }
    h.finalize().to_hex().to_string()
}
#[cfg(test)]
fn load(args: &CheckArgs) -> FenceResult<objects::Inputs> {
    acquire(args, &workers(args.workers)?, &mut Cache::default())
}

fn acquire(args: &CheckArgs, pool: &rayon::ThreadPool, cache: &mut Cache) -> FenceResult<objects::Inputs> {
    let enabled = !args.no_cache && !args.ci;
    let target = match args.target.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(s),
        None if !args.ci => None,
        _ => return Err(invalid("explicit --target required")),
    };
    objects::load(&args.root, target, args.ci, pool, cache, enabled)
}

fn scan(files: Vec<FileFacts>, s: &objects::Snapshot, policy: &Policy) -> FenceResult<Scan> {
    reduce_with_offsets(
        files,
        &s.data,
        &policy.config,
        None,
        &s.offsets,
        snapshot_scripts(s, &policy.config),
    )
}

pub fn check(args: &CheckArgs) -> FenceResult<Checked> {
    evaluate(args).map(|(checked, _)| checked)
}

fn blocked_outcome(rule: &str, file: &str, detail: &str) -> Outcome {
    let finding = authority::Finding {
        severity: "HARD FAIL".into(),
        rule: rule.into(),
        file: file.into(),
        line: 1,
        symbol: file.into(),
        expected: "valid policy".into(),
        actual: detail.into(),
        detail: detail.into(),
        anchor: file.into(),
    };
    Outcome {
        ok: false,
        mode: "team".into(),
        policy_digest: String::new(),
        hard_fail: 1,
        warn: 0,
        waived: vec![],
        notices: vec![],
        advisory: vec![],
        findings: vec![finding],
        files_by_lang: BTreeMap::new(),
        unresolved_edges: BTreeMap::new(),
    }
}

pub(super) fn evaluate(args: &CheckArgs) -> FenceResult<(Checked, Scan)> {
    let day = args.as_of.clone().map_or_else(today, Ok)?;
    authority::date(&day)?;
    let pool = workers(args.workers)?;
    let mut cache = Cache::default();
    let input = match acquire(args, &pool, &mut cache) {
        Ok(v) => v,
        Err(err) if Policy::is_selector_error(&err) => {
            let outcome = blocked_outcome("goodfence-baseline-invalid", authority::FILES[0], &err.message);
            return Ok((
                Checked {
                    outcome,
                    receipt_blake3: String::new(),
                    advisory: !args.ci,
                },
                Scan::empty(),
            ));
        }
        Err(err) => return Err(err),
    };
    evaluate_inputs(input, Some(&args.root), &day, &pool, cache, args.ci)
}

pub(super) struct ExtraSkipLookup<'a> {
    pub cand_bytes: &'a dyn Fn(&str) -> Option<&'a [u8]>,
    pub base_bytes: &'a dyn Fn(&str) -> Option<&'a [u8]>,
    pub new_is_reg: &'a dyn Fn(&str) -> bool,
    pub old_is_reg: &'a dyn Fn(&str) -> bool,
    pub old_contains: &'a dyn Fn(&str) -> bool,
}

pub(super) fn is_reg_mode(mode: u32) -> bool {
    matches!(mode, 0o100644 | 0o100755)
}

pub(super) fn collect_extra_skips_core(
    changed: &std::collections::BTreeSet<String>,
    scans: (&Scan, &Scan, Option<&Scan>),
    added_lines: &mut BTreeMap<String, std::collections::BTreeSet<u32>>,
    lookup: &ExtraSkipLookup<'_>,
) -> authority::ExtraSkips {
    use crate::authority::skips;
    let (before, after, protected) = scans;
    let mut extra = authority::ExtraSkips::default();
    if changed.is_empty() {
        return extra;
    }
    let in_after: std::collections::BTreeSet<&str> = after.files.iter().map(|f| f.raw_path.as_str()).collect();
    let in_prot: std::collections::BTreeSet<&str> = protected.into_iter().flat_map(|s| s.files.iter().map(|f| f.raw_path.as_str())).collect();
    let in_before: std::collections::BTreeSet<&str> = before.files.iter().map(|f| f.raw_path.as_str()).collect();
    let in_scripts: std::collections::BTreeSet<&str> = after.scripts.iter().map(|f| f.path.as_str()).collect();
    for p in changed {
        let lexed = resolvers::classify_source(p).filter(|&(d, _)| skips::is_lexed_skip_file(p, d));
        if (lookup.new_is_reg)(p) && let Some(raw) = (lookup.cand_bytes)(p) {
            if let Some((dialect, role)) = lexed {
                if !in_after.contains(p.as_str()) || (protected.is_some() && !in_prot.contains(p.as_str())) {
                    let ff = skips::extract_skip_only(p, raw, dialect, role);
                    if !added_lines.contains_key(p) && (lookup.old_contains)(p) && ff.directives.iter().any(|d| d.kind == "skip") {
                        let added = (lookup.base_bytes)(p).map_or_else(|| (1..=ff.line_count.max(1)).collect(), |b| authority::added_line_numbers(b, raw));
                        added_lines.insert(p.clone(), added);
                    }
                    extra.head.push(ff);
                }
            } else if !in_scripts.contains(p.as_str()) && skips::is_text_bare_cr(raw) {
                extra.bare_cr.insert(p.clone());
            }
        }
        if let Some((dialect, role)) = lexed
            && !in_before.contains(p.as_str())
            && (lookup.old_is_reg)(p)
            && let Some(raw) = (lookup.base_bytes)(p)
        {
            extra.base.push(skips::extract_skip_only(p, raw, dialect, role));
        }
    }
    let any_exempt = after.files.iter().chain(protected.into_iter().flat_map(|s| s.files.iter())).chain(&extra.head)
        .any(|f| changed.contains(&f.raw_path) && f.directives.iter().any(|d| d.rule == "goodfence-test-skip-exempt"));
    if any_exempt {
        let active_sigs = |raw: &[u8], path: &str, d: D, r: FileRole| -> Vec<String> {
            if d == D::Python2 {
                crate::python::active::python_active_signatures(raw, path, r)
            } else {
                crate::cfamily::brace_replay::cfamily_active_signatures(raw, d)
            }
        };
        for p in changed {
            let Some((dialect, role)) = resolvers::classify_source(p).filter(|&(d, _)| skips::is_lexed_skip_file(p, d)) else { continue };
            let Some(b_raw) = (lookup.base_bytes)(p) else { continue };
            let b_sigs = active_sigs(b_raw, p, dialect, role);
            if b_sigs.is_empty() { continue; }
            if let Some(bf) = extra.base.iter_mut().find(|f| f.raw_path == *p) {
                let mut d = crate::facts_types::DirectiveFact { kind: "skip".into(), rule: "goodfence-base-active".into(), line: 0, end_line: 0, detail: String::new() };
                crate::facts_types::snapshot::DirectiveFact { reproducer: false, identity: b_sigs.clone(), lines: vec![] }.attach(&mut d);
                bf.directives.push(d);
            }
            let h_sigs: std::collections::BTreeSet<String> = (lookup.cand_bytes)(p).map(|raw| active_sigs(raw, p, dialect, role).into_iter().collect()).unwrap_or_default();
            extra.removed_active.extend(b_sigs.into_iter().filter(|s| !h_sigs.contains(s)));
        }
    }
    extra
}

fn collect_extra_skips(
    root: Option<&Path>,
    ci: bool,
    input: &objects::Inputs,
    changed: &std::collections::BTreeSet<String>,
    scans: (&Scan, &Scan, Option<&Scan>),
    added_lines: &mut BTreeMap<String, std::collections::BTreeSet<u32>>,
) -> authority::ExtraSkips {
    use crate::authority::skips;
    if changed.is_empty() {
        return authority::ExtraSkips::default();
    }
    let (mut need_cand, mut need_base) = (vec![], vec![]);
    for p in changed {
        if let Some(&(m, d)) = input.candidate.records.get(p) && is_reg_mode(m) && input.candidate.raw_bytes(p).is_none() {
            need_cand.push((p.as_str(), d));
        }
        if let Some(&(m, _)) = input.base.records.get(p)
            && is_reg_mode(m)
            && input.base.raw_bytes(p).is_none()
            && resolvers::classify_source(p).is_some_and(|(d, _)| skips::is_lexed_skip_file(p, d))
        {
            need_base.push(p.as_str());
        }
    }
    let fetched_cand = root.map_or_else(BTreeMap::new, |r| skips::read_extra_candidate_bytes(r, ci, &input.target, &input.head, &need_cand));
    let fetched_base = root.map_or_else(BTreeMap::new, |r| skips::read_extra_base_bytes(r, &input.target, &need_base));
    let cand_bytes = |p: &str| input.candidate.raw_bytes(p).or_else(|| fetched_cand.get(p).map(Vec::as_slice));
    let base_bytes = |p: &str| input.base.raw_bytes(p).or_else(|| fetched_base.get(p).map(Vec::as_slice));
    let new_is_reg = |p: &str| input.candidate.records.get(p).is_some_and(|&(m, _)| is_reg_mode(m));
    let old_is_reg = |p: &str| input.base.records.get(p).is_some_and(|&(m, _)| is_reg_mode(m));
    let old_contains = |p: &str| input.base.records.contains_key(p);
    collect_extra_skips_core(
        changed,
        scans,
        added_lines,
        &ExtraSkipLookup {
            cand_bytes: &cand_bytes,
            base_bytes: &base_bytes,
            new_is_reg: &new_is_reg,
            old_is_reg: &old_is_reg,
            old_contains: &old_contains,
        },
    )
}

// Shared with object-only pre-push evaluation. No worktree reads below this boundary.
fn evaluate_inputs(
    mut input: objects::Inputs,
    root: Option<&Path>,
    day: &str,
    pool: &rayon::ThreadPool,
    cache: Cache,
    ci: bool,
) -> FenceResult<(Checked, Scan)> {
    let hits = input.take_hits();
    let base = &input.base;
    let candidate = &input.candidate;
    let (old, new) = (&input.base.records, &input.candidate.records);
    let changed: std::collections::BTreeSet<String> = old
        .keys()
        .chain(new.keys())
        .filter(|p| old.get(*p) != new.get(*p))
        .cloned()
        .collect();
    let policy_only = !changed.iter().any(|p| !authority::FILES.contains(&p.as_str()));
    let proposal = match Policy::load(&candidate.data) {
        Ok(p) => p,
        Err(err) if Policy::is_selector_error(&err) => {
            let outcome = blocked_outcome("goodfence-baseline-invalid", authority::FILES[0], &err.message);
            return Ok((
                Checked {
                    outcome,
                    receipt_blake3: String::new(),
                    advisory: !ci,
                },
                Scan::empty(),
            ));
        }
        Err(err) => return Err(err),
    };
    let base_has_goodfence = base.records.keys().any(|p| p.starts_with(".goodfence/"));
    if authority::bootstrap::is_bootstrap(&base.data, base_has_goodfence) {
        let (distinct_base, after) = if base.records == candidate.records {
            let [files] = project([(candidate, &proposal.config)], hits, pool, cache)?;
            (None, scan(files, candidate, &proposal)?)
        } else {
            let [a, b] = project([(base, &proposal.config), (candidate, &proposal.config)], hits, pool, cache)?;
            (Some(scan(a, base, &proposal)?), scan(b, candidate, &proposal)?)
        };
        let before = distinct_base.as_ref().unwrap_or(&after);
        let mut added_lines = authority::added_lines_for(
            after.files.iter(), &changed, |p| old.contains_key(p), |p| base.raw_bytes(p), |p| candidate.raw_bytes(p),
        );
        let extra_skips = collect_extra_skips(root, ci, &input, &changed, (before, &after, None), &mut added_lines);
        if let Some(outcome) = authority::bootstrap::evaluate(
            &base.data, &proposal, before, &after,
            authority::DiffLines { changed: &changed, added: &added_lines },
            Some(&extra_skips), day,
        )? {
            let receipt_blake3 = receipt(&input, day, ci, [&proposal, &proposal]);
            return Ok((Checked { outcome, receipt_blake3, advisory: !ci }, after));
        }
        return Err(invalid("bootstrap evaluation declined"));
    }
    let target = match Policy::load(&base.data) {
        Ok(t) => t,
        Err(err) if Policy::is_selector_error(&err) => {
            if !policy_only || proposal.config.mode != "team" {
                let outcome = blocked_outcome("goodfence-baseline-invalid", authority::FILES[0], &err.message);
                return Ok((
                    Checked {
                        outcome,
                        receipt_blake3: String::new(),
                        advisory: !ci,
                    },
                    Scan::empty(),
                ));
            }
            let [files] = project([(candidate, &proposal.config)], hits, pool, cache)?;
            let after = scan(files, candidate, &proposal)?;
            let outcome = Outcome::repair(&proposal, &after, day, &changed)?;
            let receipt_blake3 = receipt(&input, day, ci, [&proposal, &proposal]);
            return Ok((
                Checked {
                    outcome,
                    receipt_blake3,
                    advisory: !ci,
                },
                after,
            ));
        }
        Err(err) => return Err(err),
    };
    if target.config.mode != "team" || proposal.config.mode != "team" {
        return Err(invalid("local pin verification unavailable"));
    }
    let old_view = (base, &target.config);
    let new_view = (candidate, &proposal.config);
    let (distinct_base, mut after, protected) = if base.records == candidate.records {
        let [files] = project([new_view], hits, pool, cache)?;
        (None, scan(files, candidate, &proposal)?, None)
    } else if target.config == proposal.config {
        let [a, b] = project([old_view, new_view], hits, pool, cache)?;
        (
            Some(scan(a, base, &target)?),
            scan(b, candidate, &proposal)?,
            None,
        )
    } else {
        let [a, b, c] = project([old_view, new_view, (candidate, &target.config)], hits, pool, cache)?;
        (
            Some(scan(a, base, &target)?),
            scan(b, candidate, &proposal)?,
            Some(scan(c, candidate, &target)?),
        )
    };
    // Compare like for like even when a language or a gate was just enabled.
    // The protected pass continues to use the original target configuration.
    if protected.is_some() {
        after.prior_scripts = Some(snapshot_scripts(base, &proposal.config));
    }
    let before = distinct_base.as_ref().unwrap_or(&after);
    let under_target = protected.as_ref().unwrap_or(&after);
    let mut added_lines = authority::added_lines_for(
        after.files.iter().chain(protected.iter().flat_map(|s| s.files.iter())),
        &changed, |p| old.contains_key(p), |p| input.base.raw_bytes(p), |p| input.candidate.raw_bytes(p),
    );
    let extra_skips = collect_extra_skips(
        root,
        ci,
        &input,
        &changed,
        (before, &after, protected.as_ref()),
        &mut added_lines,
    );
    let outcome = authority::compare_with_skips(
        &target,
        &proposal,
        authority::CompareScans {
            before,
            after: &after,
            under_target,
        },
        authority::DiffLines {
            changed: &changed,
            added: &added_lines,
        },
        Some(&extra_skips),
        day,
    )?;
    let receipt_blake3 = receipt(&input, day, ci, [&target, &proposal]);
    let checked = Checked {
        outcome,
        receipt_blake3,
        advisory: !ci,
    };
    Ok((checked, after))
}
fn write(bytes: &[u8]) -> FenceResult<()> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| FenceError::new(ErrorKind::IoRefusal, "goodfence-output", e.to_string()))
}
pub fn run_check(args: &CheckArgs) -> FenceResult<i32> {
    let out = check(args)?.outcome;
    let text = if args.json {
        ascii(&serde_json::to_string_pretty(&out).map_err(|e| invalid(e.to_string()))?) + "\n"
    } else {
        let status = if out.ok { "OK" } else { "FAIL" };
        let mut lines = out.notices.clone();
        lines.push(format!(
            "goodfence check: {status} (hard_fail={}, warn={}, waived={})",
            out.hard_fail,
            out.warn,
            out.waived.len()
        ));
        lines.extend(out.waived);
        lines.extend(
            out.findings
                .iter()
                .map(|f| format!("{} {} {}:{} {}", f.severity, f.rule, f.file, f.line, f.symbol)),
        );
        lines.join("\n") + "\n"
    };
    write(text.as_bytes())?;
    Ok(i32::from(!out.ok))
}
pub fn run_facts_jsonl(root: &Path, tree: Option<&str>) -> FenceResult<String> {
    facts_jsonl(root, tree, None, true)
}
fn facts_jsonl(root: &Path, tree: Option<&str>, count: Option<usize>, enabled: bool) -> FenceResult<String> {
    let pool = workers(count)?;
    let mut cache = Cache::default();
    let mut snapshot = objects::facts_sources(root, tree, &pool, &mut cache, enabled)?;
    let hits = std::mem::take(&mut snapshot.hits);
    let cfg = Config::parse(&snapshot.data)?;
    let [files] = project([(&snapshot, &cfg)], hits, &pool, cache)?;
    let mut resolved = resolvers::with_offsets(&files, &snapshot.data, cfg.rules(), cfg.wgsl(), &snapshot.offsets)?;
    let scripts = snapshot_scripts(&snapshot, &cfg);
    resolvers::script_edges(&scripts, cfg.rules(), &mut resolved)?;
    facts::encode_snapshot(&files, &scripts, &resolved, &cfg.mode, None)
}

/// Integration entry point for the dispatcher's check, facts and rekey arms.
pub fn dispatch(argv: &[String]) -> FenceResult<i32> {
    dispatch_with_cache_policy(argv, false)
}

pub(crate) fn dispatch_with_cache_policy(argv: &[String], no_cache: bool) -> FenceResult<i32> {
    let mut it = argv.iter().map(String::as_str);
    let command = it.next().ok_or_else(|| invalid("missing command"))?;
    let mut args = CheckArgs {
        root: ".".into(),
        target: None,
        as_of: None,
        ci: false,
        json: false,
        no_cache,
        workers: None,
    };
    let mut tree = None;
    let mut with_check = false;
    let mut preview = false;
    let mut format_set = false;
    let mut caps = BTreeMap::new();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .filter(|s| !s.is_empty() && !s.starts_with("--"))
                .ok_or_else(|| invalid(format!("missing value for {flag}")))
        };
        match flag {
            "--root" => args.root = value()?.into(),
            "--target" => args.target = Some(value()?.into()),
            "--as-of" => args.as_of = Some(authority::date(value()?)?.into()),
            "--workers" => args.workers = Some(value()?.parse().map_err(|_| invalid("invalid workers"))?),
            "--ci" => args.ci = true,
            "--no-cache" => args.no_cache = true,
            "--json" if matches!(command, "check" | "rekey") && !format_set => {
                args.json = true;
                format_set = true;
            }
            "--format" if command == "check" && !format_set => {
                args.json = match value()? {
                    "json" => true,
                    "text" => false,
                    _ => return Err(invalid("expected --format json or text")),
                };
                format_set = true;
            }
            "--jsonl" if command == "facts" => args.json = true,
            "--tree" if command == "facts" => tree = Some(value()?),
            "--check" if command == "facts" => with_check = true,
            "--preview" if command == "rekey" => preview = true,
            "--cap" if command == "rekey" => {
                let (id, n) = value()?
                    .split_once('=')
                    .ok_or_else(|| invalid("expected ID=cap"))?;
                if caps
                    .insert(id.into(), n.parse().map_err(|_| invalid("invalid cap"))?)
                    .is_some()
                {
                    return Err(invalid("duplicate cap"));
                }
            }
            _ => return Err(invalid(format!("unsupported argument {flag}"))),
        }
    }
    if command == "facts" && !with_check && (args.target.is_some() || args.ci || args.as_of.is_some()) {
        return Err(invalid(
            "use facts --tree for a revision or --check for policy options",
        ));
    }
    match command {
        "check" => run_check(&args),
        "facts" if args.json => {
            let raw = if with_check {
                if tree.is_some() {
                    return Err(invalid("--tree and --check require the same candidate"));
                }
                let (checked, scan) = evaluate(&args)?;
                facts::encode_snapshot(
                    &scan.files,
                    &scan.scripts,
                    &scan.resolution,
                    &checked.outcome.mode,
                    Some(&checked.outcome),
                )?
            } else {
                facts_jsonl(&args.root, tree, args.workers, !args.no_cache)?
            };
            write(raw.as_bytes())?;
            Ok(0)
        }
        "rekey" if preview => {
            let pool = workers(args.workers)?;
            let mut cache = Cache::default();
            let mut input = acquire(&args, &pool, &mut cache)?;
            let hits = input.take_hits();
            let target = Policy::load(&input.base.data)?;
            let [a, b] = project(
                [(&input.base, &target.config), (&input.candidate, &target.config)],
                hits,
                &pool,
                cache,
            )?;
            let before = scan(a, &input.base, &target)?;
            let after = scan(b, &input.candidate, &target)?;
            let preview = authority::rekey_preview(&target, &before, &after, &caps)?;
            if args.json {
                let baseline = str::from_utf8(&preview).map_err(|_| invalid("invalid preview"))?;
                let result = serde_json::json!({ "baseline": baseline, "families": after.families });
                write(format!("{result}\n").as_bytes())?;
            } else {
                write(&preview)?;
            }
            Ok(0)
        }
        _ => Err(invalid("expected check, facts --jsonl or rekey --preview")),
    }
}

#[cfg(test)]
#[path = "../../../tests/ng/C/native.rs"]
mod native;
