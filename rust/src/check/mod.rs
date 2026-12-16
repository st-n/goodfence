#![forbid(unsafe_code)]
//! Snapshot-bound batch evaluation. No subprocesses, policy writes or fallback.
mod facts;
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
    resolvers::{self, Sources, classify, language},
    types::{ErrorKind, FenceError, FenceResult},
};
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

fn extract(source: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    if source.dialect == D::Python2 {
        crate::python::extract_python_v2(source)
    } else {
        crate::cfamily::extract_cfamily(source)
    }
}
fn workers(count: Option<usize>) -> FenceResult<rayon::ThreadPool> {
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
fn extract_one(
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

fn bind(mut file: FileFacts, path: &str) -> FileFacts {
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
    Ok(output)
}

/// Move each normalized stream into the reducer once. Replay may instead
/// supply an external stream, verified against the frozen body metadata.
pub fn reduce(
    files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
) -> FenceResult<Scan> {
    reduce_with_offsets(files, data, config, normalized, &resolvers::Offsets::new())
}

fn reduce_with_offsets(
    mut files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
    offsets: &resolvers::Offsets,
) -> FenceResult<Scan> {
    let resolution = resolvers::with_offsets(&files, data, config.rules(), config.wgsl(), offsets)?;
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
    if normalized.is_some_and(|fs| fs.len() != functions.len()) {
        return Err(invalid("unexpected replay function"));
    }
    Ok(Scan {
        files,
        resolution,
        families: detect_clones(&functions)?,
        lockfiles: data
            .iter()
            .filter(|(p, _)| objects::cargo_lock(p))
            .map(|(p, bytes)| (p.clone(), bytes.clone()))
            .collect(),
    })
}

fn today() -> FenceResult<String> {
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
    reduce_with_offsets(files, &s.data, &policy.config, None, &s.offsets)
}

pub fn check(args: &CheckArgs) -> FenceResult<Checked> {
    evaluate(args).map(|(checked, _)| checked)
}

fn evaluate(args: &CheckArgs) -> FenceResult<(Checked, Scan)> {
    let day = args.as_of.clone().map_or_else(today, Ok)?;
    authority::date(&day)?;
    let pool = workers(args.workers)?;
    let mut cache = Cache::default();
    let mut input = acquire(args, &pool, &mut cache)?;
    let hits = input.take_hits();
    let base = &input.base;
    let candidate = &input.candidate;
    let target = Policy::load(&base.data)?;
    let proposal = Policy::load(&candidate.data)?;
    if target.config.mode != "team" || proposal.config.mode != "team" {
        return Err(invalid("local pin verification unavailable"));
    }
    let old_view = (base, &target.config);
    let new_view = (candidate, &proposal.config);
    let (distinct_base, after, protected) = if base.records == candidate.records {
        let [files] = project([new_view], hits, &pool, cache)?;
        (None, scan(files, candidate, &proposal)?, None)
    } else if target.config == proposal.config {
        let [a, b] = project([old_view, new_view], hits, &pool, cache)?;
        (
            Some(scan(a, base, &target)?),
            scan(b, candidate, &proposal)?,
            None,
        )
    } else {
        let [a, b, c] = project(
            [old_view, new_view, (candidate, &target.config)],
            hits,
            &pool,
            cache,
        )?;
        (
            Some(scan(a, base, &target)?),
            scan(b, candidate, &proposal)?,
            Some(scan(c, candidate, &target)?),
        )
    };
    let before = distinct_base.as_ref().unwrap_or(&after);
    let under_target = protected.as_ref().unwrap_or(&after);
    let (old, new) = (&input.base.records, &input.candidate.records);
    let changed: std::collections::BTreeSet<String> = old
        .keys()
        .chain(new.keys())
        .filter(|p| old.get(*p) != new.get(*p))
        .cloned()
        .collect();
    let mut added_lines = BTreeMap::new();
    for f in after
        .files
        .iter()
        .chain(protected.iter().flat_map(|s| s.files.iter()))
    {
        let p = &f.raw_path;
        if added_lines.contains_key(p)
            || !changed.contains(p)
            || !old.contains_key(p)
            || !f.directives.iter().any(|d| d.kind == "skip")
        {
            continue;
        }
        let added = match (input.base.raw_bytes(p), input.candidate.raw_bytes(p)) {
            (Some(old_b), Some(new_b)) => authority::added_line_numbers(old_b, new_b),
            _ => (1..=f.line_count.max(1)).collect(),
        };
        added_lines.insert(p.clone(), added);
    }
    let outcome = authority::compare_with_added(
        &target,
        &proposal,
        before,
        &after,
        under_target,
        authority::DiffLines {
            changed: &changed,
            added: &added_lines,
        },
        &day,
    )?;
    let receipt_blake3 = receipt(&input, &day, args.ci, [&target, &proposal]);
    let checked = Checked {
        outcome,
        receipt_blake3,
        advisory: !args.ci,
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
    let resolved =
        resolvers::with_offsets(&files, &snapshot.data, cfg.rules(), cfg.wgsl(), &snapshot.offsets)?;
    encode(&files, &resolved, &cfg.mode, None)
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
                encode(
                    &scan.files,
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
