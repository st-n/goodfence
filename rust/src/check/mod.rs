#![forbid(unsafe_code)]
//! Snapshot-bound batch evaluation. No subprocesses, policy writes or fallback.
pub(crate) mod commit;
pub(crate) mod facts;
pub(crate) mod fresh;
mod extra_skips;
mod hidden_tests;
mod local;
mod objects;
pub mod options;
mod prior_lines;
pub mod publish;
mod read;
mod scripts;
pub mod render;
pub mod report;
mod sides;
pub(crate) mod target;
mod tree_source;
pub(crate) mod unjudged;
use crate::custody::open::{Custody, Role};
use crate::{
    authority::{self, Config, Outcome, Policy, Scan},
    cache::{Cache, Entry, Key},
    cfamily::extract::CALLS_TESTS,
    facts_types::{FileFacts, FileRole, LangDialect as D, PaddedSource, ParseErrorFact, Statement, source_text},
    graph::{
        clones::{Function, detect_clones},
        invalid, sha256,
    },
    law, lease,
    packed::Tokens,
    resolvers::{self, Sources, TestNames, classify_source as classify, ctx::Ctx, language},
    types::{EntryKind, FenceError, FenceResult},
};
use crate::gate_configs::takeover::{LINK, is_takeover_path};
use authority::script::ScriptFile;
use extra_skips::{ExtraSource, SnapshotSource, collect_extra_skips};
pub(crate) use options::split_options;
pub use options::CheckArgs;
use options::{CheckOptions, Options};
use read::Read;
use scripts::Scripts;
use report::{Channel, Report};
use sides::{Asked, Pair, Side};
use prior_lines::prior_lines;
use rayon::prelude::*;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug)]
pub struct Checked {
    pub outcome: Outcome,
    /// The commit that was checked, or the one below the work tree. Empty if the policy itself is the finding.
    pub commit: String,
    /// The commit of the target that it was compared with, if it was compared.
    pub base: Option<String>,
    /// The empty files, if a commit was checked. The work tree may have something else in their place.
    pub empty: Option<BTreeSet<String>>,
}

impl Checked {
    /// Without a usable policy no other rule can be asked.
    fn stopped(outcome: Outcome) -> (Self, Scan) {
        let checked = Self { outcome, commit: String::new(), base: None, empty: None };
        (checked, Scan::empty())
    }
}

pub(super) fn extract(source: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    let mut tests = None;
    let mut f = if source.dialect == D::Python2 {
        let mut py = crate::python::extract_python_v2(source)?;
        crate::python::active::bind_python(source.data, &mut py);
        py
    } else {
        crate::cfamily::extract::extract_with_rust_tokens(source, |code, text| {
            // A lone CR, for example, is normalized differently by the two readers.
            if text.as_bytes() == source.data && !source.raw_path.ends_with("/Cargo.toml") && source.raw_path != "Cargo.toml" {
                tests = Some(authority::test_integrity_scan::rust_tests(code, text));
            }
        })?
    };
    f.test_integrity = tests.unwrap_or_else(|| {
        authority::test_integrity::analyze_bytes(source.raw_path, source.data, source.dialect)
    });
    Ok(f)
}
pub(super) fn workers(count: Option<usize>) -> FenceResult<rayon::ThreadPool> {
    if count.is_some_and(|n| !(1..=256).contains(&n)) {
        return Err(invalid("`--workers`: must be 1 to 256; leave it out to use the usual number"));
    }
    crate::threads::first(count).map_err(invalid)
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
    let text = source_text(raw, d);
    buf.clear();
    buf.extend_from_slice(&text);
    let source = PaddedSource::from_vec(path, d, role, buf);
    let mut facts = extractor(&source)?;
    if facts.raw_path != path
        || facts.role != role
        || facts.dialect != d
        || facts.content_sha256 != sha256(&text)
    {
        return Err(invalid(format!("extractor input mismatch at {path}")));
    }
    if *text != *raw {
        facts.content_sha256 = sha256(raw);
    }
    if d == D::Rust && role != FileRole::Manifest && let Some(cause) = resolvers::unread_by_rustc(raw) {
        facts.errors.push(ParseErrorFact { cause: cause.into(), line: 0, rule: String::new(), detail: String::new() });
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

/// The names of tests under the law that judges these trees, which is the new one if any of them has its policy.
fn test_names(trees: &[&objects::Snapshot]) -> TestNames {
    if trees.iter().any(|tree| law::takes(&tree.data)) { TestNames::All } else { TestNames::Schema1 }
}

// Plan all policy projections together. Consume the last use by move, so
// the common clean case never clones a normalized statement stream.
fn project<const N: usize>(
    scans: [(&objects::Snapshot, &Config); N],
    names: TestNames,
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
            let test_path = crate::authority::test_integrity_scan::path_is_test(p, d);
            let key = *identities.entry((digest, d, r, test_path)).or_insert(snapshot.keys[p]);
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
    let results: Vec<_> = crate::threads::for_files(jobs.len(), pool).install(|| {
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
                    p.as_str(),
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
        let (key, path, entry) = result?;
        // The settings of a gate are read from the source each time. To store them too would write the whole cache anew.
        if !crate::gate_configs::is_gate_config_path(path) {
            cache.add(key, &entry);
        }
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
    for ((snapshot, _), files) in scans.iter().zip(&mut output) {
        resolvers::settle_roles(files, &snapshot.data, names)?;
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
                let sigs = extra_skips::active_sigs(raw, &base_f.raw_path, base_f.dialect, base_f.role);
                if !sigs.is_empty() {
                    let mut d = crate::facts_types::DirectiveFact {
                        kind: "skip".into(),
                        rule: "goodfence-base-active".into(),
                        line: 0,
                        end_line: 0,
                        detail: String::new(),
                    };
                    crate::facts_types::snapshot::DirectiveFact {
                        identity: sigs,
                        ..Default::default()
                    }
                    .attach(&mut d);
                    base_f.directives.push(d);
                }
            }
        }
    }
    Ok(output)
}

fn scan(files: Vec<FileFacts>, s: &objects::Snapshot, cfg: &Config, side: Side<'_>, scripts: &Scripts) -> FenceResult<Scan> {
    let resolution = sides::resolve(&files, s, cfg, side)?;
    reduce_side(files, s, cfg, resolution, scripts)
}

fn reduce_side(files: Vec<FileFacts>, s: &objects::Snapshot, cfg: &Config, resolution: resolvers::Resolution, scripts: &Scripts) -> FenceResult<Scan> {
    let mut out = reduce_resolved(files, &s.data, cfg, None, resolution, scripts.of_snapshot(s, cfg))?;
    out.paths = s.records.keys().cloned().collect();
    out.large_lockfiles = s.large_lockfiles();
    let links = s.links.iter().filter(|(path, _)| !crate::gate_configs::must_be_file(path));
    out.gate_configs.extend(links.map(|(path, target)| (path.clone(), [&[LINK], target.as_slice()].concat())));
    Ok(out)
}

fn drop_hidden(
    scan: &mut Scan,
    changed: &BTreeSet<String>,
    target: &objects::Snapshot,
    source: &dyn ExtraSource,
) -> FenceResult<()> {
    hidden_tests::drop_hidden_tests(scan.files.iter_mut(), changed, target.records.keys(), source)
}

/// The names that an import can have for a file: of `a/b.h`, `a\b.h` and `a.b` that is `b`.
fn last_names(spec: &str) -> [&str; 2] {
    let name = spec.trim_matches(['"', '\'', '<', '>']).rsplit(['/', '\\']).next().unwrap_or(spec);
    [name.split('.').next().unwrap_or(name), name.rsplit('.').next().unwrap_or(name)]
}

/// A test, a sample or a benchmark that code loads is code, and so is what it loads itself. Such a file is read again,
/// because nobody keeps the functions of a test. Some languages keep no imports of a test either. Those that the loaded
/// ones name lend theirs, so that the resolver follows a whole chain at once. Their text comes from `source`, because the
/// scan keeps none of a file whose facts are in the cache.
pub(crate) fn settle_loaded(files: &mut [FileFacts], source: &dyn resolvers::ctx::Read, offsets: &resolvers::Offsets, resolve: impl Fn(&[FileFacts], &resolvers::Offsets) -> FenceResult<resolvers::Resolution>) -> FenceResult<resolvers::Resolution> {
    let mut offsets = Cow::Borrowed(offsets);
    let mut buf = Vec::new();
    let mut loaded = BTreeSet::new();
    let mut read = BTreeMap::<usize, (FileFacts, Vec<u32>)>::new();
    let mut lent = BTreeSet::new();
    let is_blind = |f: &FileFacts| f.role == FileRole::Test && !matches!(language(f.dialect), "python" | "jsts" | "rust");
    let mut by_name = BTreeMap::<(&str, String), Vec<usize>>::new();
    loop {
        let mut resolution = resolve(files, &offsets)?;
        let turned: Vec<usize> = (0..files.len()).filter(|at| files[*at].role == FileRole::Test && resolution.imported_tests.contains(&files[*at].raw_path)).collect();
        if turned.is_empty() && lent.is_empty() {
            resolution.imported_tests.extend(loaded);
            return Ok(resolution);
        }
        if turned.is_empty() {
            // They stay tests, which have no imports.
            std::mem::take(&mut lent).into_iter().for_each(|at: usize| files[at].imports.clear());
            continue;
        }
        if by_name.is_empty() {
            for (at, file) in files.iter().enumerate().filter(|(_, file)| is_blind(file)) {
                let name = last_names(&file.raw_path)[0].to_owned();
                by_name.entry((language(file.dialect), name)).or_default().push(at);
            }
        }
        let mut open = turned.clone();
        while let Some(at) = open.pop() {
            let file = &files[at];
            if read.contains_key(&at) || file.role != FileRole::Test {
                continue;
            }
            let raw = source.read(&[&file.raw_path])?.pop().flatten().ok_or_else(|| invalid("missing source"))?;
            let code = extract_one(&mut buf, &file.raw_path, &raw, file.dialect, FileRole::Production, extract)?;
            if is_blind(file) {
                open.extend(code.imports.iter().flat_map(|import| last_names(&import.raw_spec).map(str::to_owned)).filter_map(|name| by_name.get(&(language(file.dialect), name))).flatten());
                lent.insert(at);
            }
            let (sites, _) = resolvers::lexical(&code, &raw);
            read.insert(at, (code, sites));
        }
        for at in turned {
            let (mut code, sites) = read.remove(&at).ok_or_else(|| invalid("a file was not read"))?;
            let file = &mut files[at];
            lent.remove(&at);
            code.directives.retain(|d| d.kind != CALLS_TESTS);
            code.directives.extend(file.directives.drain(..).filter(|d| d.rule == "goodfence-base-active"));
            loaded.insert(file.raw_path.clone());
            offsets.to_mut().insert(file.raw_path.clone(), sites);
            *file = code;
        }
        for at in &lent {
            // A name that a file gives itself is no import.
            let is_import = |import: &crate::facts_types::ImportFact| !matches!(import.kind.as_str(), "namespace" | "package" | "type" | "ue_marker");
            let (code, sites) = &read[at];
            let (imports, sites) = code.imports.iter().cloned().zip(sites).filter(|(import, _)| is_import(import)).unzip();
            files[*at].imports = imports;
            offsets.to_mut().insert(code.raw_path.clone(), sites);
        }
    }
}

/// Both sides of the law, which chooses the policies. Almost every file is the same on both, so they are read together.
struct Scans<'a> {
    /// The target and the change.
    sides: [&'a objects::Snapshot; 2],
    pool: &'a rayon::ThreadPool,
    known: Mutex<Known>,
    scripts: Scripts,
}

#[derive(Default)]
struct Known {
    hits: BTreeMap<Key, FileFacts>,
    cache: Cache,
    /// The files of the change under the policy that the target was just scanned with.
    change: Option<(Config, Vec<FileFacts>)>,
}

impl<'a> Scans<'a> {
    fn new(sides: [&'a objects::Snapshot; 2], hits: BTreeMap<Key, FileFacts>, cache: Cache, pool: &'a rayon::ThreadPool) -> Self {
        Self { sides, pool, known: Mutex::new(Known { hits, cache, change: None }), scripts: Scripts::default() }
    }

    fn files(&self, s: &objects::Snapshot, cfg: &Config) -> FenceResult<Vec<FileFacts>> {
        let mut known = self.known.lock().map_err(|_| invalid("a scan has failed"))?;
        let [target, change] = self.sides;
        if !std::ptr::eq(s, target)
            && let Some((_, files)) = known.change.take_if(|(policy, _)| policy == cfg)
        {
            return Ok(files);
        }
        let is_same = target.records == change.records;
        if is_same && !std::ptr::eq(s, target) {
            // The files of the target were given away, and what the cache left in memory is only a part of each.
            return Err(invalid("both sides are the same, and still the change was scanned"));
        }
        let names = test_names(&self.sides);
        // Another policy asks for the same files once more.
        let [old, new] = self.sides.map(|side| side.data.get(authority::FILES[0]));
        let hits = if old == new { std::mem::take(&mut known.hits) } else { known.hits.clone() };
        let cache = std::mem::take(&mut known.cache);
        if !std::ptr::eq(s, target) {
            let [files] = project([(s, cfg)], names, hits, self.pool, cache)?;
            return Ok(files);
        }
        if is_same {
            return project([(target, cfg)], names, hits, self.pool, cache).map(|[files]| files);
        }
        let [files, next] = project([(target, cfg), (change, cfg)], names, hits, self.pool, cache)?;
        known.change = Some((cfg.clone(), next));
        Ok(files)
    }

    fn scan(&self, ctx: &Ctx<'_>, s: &objects::Snapshot, cfg: &Config) -> FenceResult<Scan> {
        let mut files = self.files(s, cfg)?;
        let resolve = |files: &[FileFacts], offsets: &resolvers::Offsets| resolvers::in_tree(Ctx { files, cfg: cfg.layers(), includes: &|path| cfg.includes(path), ..*ctx }, &s.data, offsets);
        let resolution = settle_loaded(&mut files, ctx.read, &s.offsets, resolve)?;
        reduce_side(files, s, cfg, resolution, &self.scripts)
    }
}

/// Move each normalized stream into the reducer once. Replay may instead
/// supply an external stream, verified against the frozen body metadata.
pub fn reduce(
    files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
) -> FenceResult<Scan> {
    let scripts = Scripts::default().collect(data, data.keys().map(String::as_str), config);
    reduce_with_offsets(files, data, config, normalized, &resolvers::Offsets::new(), scripts)
}

pub(super) fn reduce_with_offsets(
    files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
    offsets: &resolvers::Offsets,
    scripts: Vec<ScriptFile>,
) -> FenceResult<Scan> {
    let resolution = resolvers::with_offsets(&files, data, config.layers(), offsets, &|path| config.includes(path))?;
    reduce_resolved(files, data, config, normalized, resolution, scripts)
}

/// The statements without their tokens, which take most of the memory and which only the search for copies needs.
fn weights(statements: &[Statement]) -> Vec<Statement> {
    let none = Tokens::default();
    statements.iter().map(|one| Statement { tokens: none.clone(), ..*one }).collect()
}

fn reduce_resolved(
    mut files: Vec<FileFacts>,
    data: &Sources,
    config: &Config,
    normalized: Option<&[Function]>,
    mut resolution: resolvers::Resolution,
    mut scripts: Vec<ScriptFile>,
) -> FenceResult<Scan> {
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
            b.statements = weights(&statements);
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
            body.statements = weights(&statements);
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
        prior_lines: BTreeMap::new(),
        large_lockfiles: BTreeMap::new(),
        not_lockfiles: Default::default(),
        resolution,
        families: detect_clones(&functions)?,
        lockfiles: data
            .iter()
            .filter(|(p, _)| objects::cargo_lock(p))
            .map(|(p, bytes)| (p.clone(), bytes.clone()))
            .collect(),
        gate_configs: data
            .iter()
            .filter(|(p, _)| crate::gate_configs::is_gate_config_path(p) || is_takeover_path(p))
            .map(|(p, bytes)| (p.clone(), bytes.clone()))
            .collect(),
        paths: vec![],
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

#[cfg(test)]
fn load(args: &CheckArgs) -> FenceResult<objects::Inputs> {
    Ok(acquire(args, &workers(args.workers)?, &mut Cache::default())?.named_elsewhere())
}

fn acquire(args: &CheckArgs, pool: &rayon::ThreadPool, cache: &mut Cache) -> FenceResult<Read<objects::Inputs>> {
    let enabled = !args.no_cache && !args.ci;
    let target = match args.target.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(s),
        _ if args.ci => return Err(target::target_error(
            "`--ci` requires an explicit `--target <ref>` (cannot trust PR-controlled config target)",
        )),
        None => None,
        _ => return Err(invalid("`--target`: is empty; name a branch, tag or commit")),
    };
    objects::load(&args.root, target, args.ci, pool, cache, enabled)?.map(|input| {
        if input.head.bytes().all(|digit| digit == b'0') {
            return Err(crate::git::undecided("there is no commit yet, so there is nothing to compare with: commit your files first"));
        }
        Ok(input)
    })
}

pub fn check(args: &CheckArgs) -> FenceResult<Checked> {
    evaluate(args, Custody::of(Role::Check)).map(|(checked, _)| checked)
}

const POLICY_ENTRY: &str = "only plain files may be in `.goodfence/`, no folders and no links: if this is your policy, put a plain file with its settings in its place, else delete it; then commit what changed";

/// A second spelling of a policy file that is in no commit yet. The walk of the files only says that two names collide.
fn alias_on_disk(root: &Path) -> Option<FenceError> {
    let names = std::fs::read_dir(root.join(".goodfence")).ok()?.flatten().map(|file| format!(".goodfence/{}", file.file_name().to_string_lossy()));
    let is_alias = |path: &String| !authority::FILES.contains(&path.as_str()) && authority::FILES.contains(&crate::custody::paths::fold_key(path).as_str());
    let path = { names }.find(is_alias)?;
    let message = format!("`{path}`: {}", crate::prepush::search::alias_way(&path));
    Some(FenceError::new(crate::types::ErrorKind::UnsafeConfig, "goodfence-policy-alias", message))
}

/// A link in place of a policy file is no finding: without its policy nothing can be judged, and the reader refuses it.
fn is_linked_policy(path: &str, mode: u32) -> bool {
    mode == 0o120_000 && authority::FILES.contains(&path)
}

/// What is in `.goodfence/` of a tree and is no regular file. A proposal may only remove one, never add or keep it.
fn odd_policy_entry<'a>(mut entries: impl Iterator<Item = (&'a String, u32)>) -> Option<&'a str> {
    entries.find_map(|(path, mode)| {
        let rest = path.strip_prefix(".goodfence/")?;
        match rest.find('/') {
            Some(end) => path.get(..path.len() - rest.len() + end),
            None => (!matches!(mode, 0o100_644 | 0o100_755) && !is_linked_policy(path, mode)).then_some(path.as_str()),
        }
    })
}

/// The answer to it. Version 0.18 made the fingerprint from this anchor, and a list of alerts knows it by that.
fn blocked_by_entry(path: &str) -> Outcome {
    let mut outcome = Outcome::blocked("goodfence-policy-alias", path, POLICY_ENTRY);
    outcome.findings[0].anchor = format!("nonreg\0{path}");
    outcome
}

/// The same for the folder on disk. It has to be read itself: a walk of the tree leaves out what Git does not list,
/// such as an empty or ignored folder and a repository inside.
fn odd_live_policy_entry(root: &Path) -> FenceResult<Option<String>> {
    let root = crate::git::admin::anchor(root)?;
    match crate::git::entry(&root, ".goodfence")? {
        Some(folder) if folder.kind == EntryKind::Dir => {}
        _ => return Ok(None), // Missing, or refused with the other policy paths.
    }
    let entries = root.open_child_dir(".goodfence")?.read_dir_entries()?;
    Ok(entries.iter().filter(|e| e.kind != EntryKind::File)
        .map(|e| (format!(".goodfence/{}", String::from_utf8_lossy(&e.raw_name)), e.kind == EntryKind::Symlink))
        .find_map(|(path, link)| (!link || !is_linked_policy(&path, 0o120_000)).then_some(path)))
}

fn judge_with_base_policy(input: &mut objects::Inputs) {
    let policy = |path: &String| authority::FILES.contains(&crate::custody::paths::fold_key(path).as_str());
    let (base, candidate) = (&input.base, &mut input.candidate);
    for path in base.records.keys().chain(&candidate.records.keys().cloned().collect::<Vec<_>>()).filter(|path| policy(path)) {
        candidate.keep_record_in_git(path);
    }
    candidate.data.retain(|path, _| !policy(path));
    candidate.records.retain(|path, _| !policy(path));
    candidate.data.extend(base.data.iter().filter(|(path, _)| policy(path)).map(|(p, bytes)| (p.clone(), bytes.clone())));
    candidate.records.extend(base.records.iter().filter(|(path, _)| policy(path)).map(|(p, record)| (p.clone(), *record)));
    if let Some(states) = &mut input.states {
        states.candidate.clone_from(&states.base);
    }
}

/// As in Python, a local check cannot decide with a wrong config.toml in the work tree (exit 2).
/// With `--ci`, and for the other policy files, the mistake is a finding (exit 1).
fn is_finding(err: &FenceError, ci: bool) -> bool {
    Policy::is_wrong(err) && (ci || authority::FILES[1..].iter().any(|f| err.message.starts_with(f)))
}

fn wrong_policy(err: &FenceError) -> Outcome {
    let file = authority::FILES.into_iter().find(|f| err.message.starts_with(f));
    let file = file.unwrap_or(authority::FILES[0]);
    let mut outcome = Outcome::blocked("goodfence-baseline-invalid", file, &err.message);
    // The mark that 0.18.0 gave it, so that an open alert is known again.
    let step = if file == authority::FILES[3] { "toml" } else { "parse" };
    outcome.findings[0].anchor = format!("{file}\0{step}");
    outcome
}

/// Whether the change goes from one counting to the other, and its numbers do not hold. That is no mistake that somebody
/// made by hand: every number has another unit.
fn is_other_counting(err: &FenceError, base: &Sources, candidate: &Sources) -> bool {
    let is_about_numbers = authority::FILES[1..3].iter().any(|file| err.message.starts_with(file));
    is_about_numbers && Policy::has_older_numbers(base).zip(Policy::has_older_numbers(candidate)).is_some_and(|(old, new)| old != new)
}

/// A policy of version 1 that says it belongs to one clone.
fn is_older_local(policy: &Sources) -> bool {
    !law::takes(policy) && law::settings(policy).is_ok_and(|config| config.mode == "local")
}

fn other_counting() -> Outcome {
    let mut outcome = Outcome::blocked("goodfence-detector-migration", authority::FILES[1], "numbers of two countings, which nobody can compare");
    let finding = &mut outcome.findings[0];
    finding.symbol = "detector".into();
    finding.expected = "numbers of one counting".into();
    finding.detail = "run `goodfence migrate --write` in this change, which takes the stored numbers away, and commit it; change nothing else in the same PR".into();
    finding.anchor = format!("migration\0{}\0detector", authority::FILES[1]);
    outcome
}

pub(crate) fn evaluate(args: &CheckArgs, custody: Custody) -> FenceResult<(Checked, Scan)> {
    let day = args.as_of.clone().map_or_else(today, Ok)?;
    authority::date(&day)?;
    let pool = workers(args.workers)?;
    let mut cache = Cache::default();
    if !args.ci && let Some(path) = odd_live_policy_entry(&args.root)? {
        return Ok(Checked::stopped(blocked_by_entry(&path)));
    }
    // With `--base-policy` the protected branch has the policy, whatever the work tree says.
    let own = if args.ci || args.base_policy { local::Local::Absent } else { local::read(&args.root, custody)? };
    let own = match own {
        local::Local::Changed(changes) => {
            let mut outcome = Outcome::blocked("goodfence-policy-drift", authority::FILES[0], changes.as_ref().err().copied().unwrap_or_default());
            if let Ok(findings) = changes {
                (outcome.hard_fail, outcome.findings) = (findings.len(), findings);
            }
            outcome.mode = "local".into();
            return Ok(Checked::stopped(outcome));
        }
        own => own,
    };
    let named = if args.target.is_none() { own.target()? } else { None };
    let args = &CheckArgs { target: named.or_else(|| args.target.clone()), ..args.clone() };
    let request = args.approvals.as_deref().map(law::request::Request::read).transpose()?;
    let mut layer_issues = Vec::new();
    let read = match acquire(args, &pool, &mut cache) {
        Ok(read) => read.map(|mut input| {
            input.request = request;
            input.with_facts = args.with_facts;
            if args.base_policy {
                judge_with_base_policy(&mut input);
            }
            own.judge_with(&mut input)?;
            if !input.candidate.layer_issues.is_empty() && custody.checks_layers()
                && [&input.base.data, &input.candidate.data].into_iter().any(|policy| law::settings(policy).is_ok_and(|cfg| !cfg.rules().is_empty()))
            {
                layer_issues = std::mem::take(&mut input.candidate.layer_issues);
            }
            Ok(input)
        })?,
        Err(err) if !args.with_facts && is_finding(&err, args.ci) => {
            let outcome = wrong_policy(&err);
            return Ok(Checked::stopped(outcome));
        }
        Err(err) => {
            // Two spellings of the policy folder cannot both be read, so this comes before every other answer.
            let Some((file, spelled)) = objects::policy_alias(&args.root).ok().flatten() else {
                return Err(alias_on_disk(&args.root).unwrap_or(err));
            };
            let mut outcome = Outcome::blocked("goodfence-policy-alias", &file, &crate::prepush::search::alias_way(&file));
            // Whoever has a list of alerts knows this one from version 0.18 by the spelling that is wrong, a file by its path.
            outcome.findings[0].anchor = format!("alias\0{}", if file.starts_with(".goodfence/") { &file } else { &spelled });
            outcome.findings[0].symbol = spelled;
            return Ok(Checked::stopped(outcome));
        }
    };
    let junit_loaded = match &args.junit {
        Some(p) => {
            let (label, bytes) = authority::test_integrity::read_junit_safe(&args.root, p)?;
            Some((label, bytes))
        }
        None => None,
    };
    let junit_ref = junit_loaded.as_ref().map(|(s, b)| (s.as_str(), b.as_slice()));
    let mut judged = read.named(|input| judge(args, input, &day, &pool, cache, junit_ref, 0), |judged| &mut judged.0.outcome)?;
    if !layer_issues.is_empty() { judged.0.outcome.name_unreadable(&layer_issues); }
    own.recheck(&args.root, custody)?;
    if matches!(own, local::Local::Own(_)) {
        judged.0.outcome.mode = "local".into();
    }
    Ok(judged)
}

/// The verdict on what `acquire` has read, with everything that a check of the files alone would leave out.
fn judge(
    args: &CheckArgs,
    mut input: objects::Inputs,
    day: &str,
    pool: &rayon::ThreadPool,
    cache: Cache,
    junit: Option<(&str, &[u8])>,
    depth: usize,
) -> FenceResult<(Checked, Scan)> {
    let mut notices: Vec<String> = objects::not_compared(&input).into_iter().collect();
    let policy = &input.candidate.data;
    if let Ok(config) = law::settings(policy) {
        notices.extend(unjudged::line(input.candidate.records.keys(), &config));
    }
    let is_own = args.ci && is_older_local(&input.base.data) && !law::takes(policy);
    if is_own {
        notices.push(authority::OLDER_LOCAL_JUDGED.into());
    }
    let is_older = !is_own && [&input.base.data, policy].iter().all(|files| files.contains_key(authority::FILES[1]) && !law::takes(files));
    notices.append(&mut input.warnings);
    let submodules = if args.ci { Vec::new() } else { input.candidate.checkouts(&args.root) };
    // The files of a submodule are not in the records, so nothing can say that they are the same.
    let tree = if args.for_stop && submodules.is_empty() { input.candidate.fingerprint() } else { String::new() };
    let first = Policy::load_target(&input.base.data)
        .is_err_and(|err| !args.base_policy && !law::takes(&input.base.data) && Policy::is_repairable(&err, &input.base.data))
        .then(|| (input.target.clone(), input.head.clone()));
    // The test report is no part of the commit.
    let is_report = |path: &String| junit.is_some_and(|(label, _)| label == path);
    let report = junit.filter(|(_, bytes)| bytes.is_empty()).map(|(label, _)| label.to_owned());
    let empty = args.ci.then(|| input.candidate.empty_files().filter(|path| !is_report(path)).chain(report).collect());
    let (mut checked, mut scan) = evaluate_inputs(input, Some(&args.root), day, pool, cache, args.channel(), junit)?;
    if let Some((target, head)) = first.filter(|_| checked.outcome.ok) {
        for lost in objects::lost_policies(&args.root, &target, &head)? {
            let mut cache = Cache::default();
            // The same work tree as above, so its gaps stand in this answer already.
            let input = objects::load(&args.root, Some(&lost.last.to_string()), args.ci, pool, &mut cache, false)?.named_elsewhere();
            let mut now = evaluate_inputs(input, Some(&args.root), day, pool, cache, args.channel(), junit)?;
            // If nothing was worse when there was a policy again, the gap hides nothing. What came later belongs to
            // the policy that is judged above.
            let mut hidden = lost.again.is_empty();
            for again in lost.again.iter().filter(|_| !now.0.outcome.ok) {
                let input = objects::between(&args.root, lost.last, *again, pool)?.named_elsewhere();
                hidden |= !evaluate_inputs(input, Some(&args.root), day, pool, Cache::default(), Channel::Ci, None)?.0.outcome.ok;
            }
            if !now.0.outcome.ok && hidden {
                now.0.outcome.notices.push(lost.notice());
                (checked, scan) = now;
                break;
            }
        }
    }
    checked.outcome.notices.extend(notices);
    let mut inner = Vec::new();
    for path in submodules {
        inner.extend(submodule(args, &path, day, pool, depth + 1));
    }
    checked.outcome.include(inner);
    checked.outcome.is_older = is_older;
    checked.outcome.tree = tree;
    checked.empty = empty;
    Ok((checked, scan))
}

/// This repository records only a commit of a submodule. Its changed files are checked with its own policy, against its
/// own commit. Where that cannot be done, a warning says that there are changes.
fn submodule(args: &CheckArgs, path: &str, day: &str, pool: &rayon::ThreadPool, depth: usize) -> Vec<authority::Finding> {
    let warn = |what: &str| vec![authority::Finding::submodule(path, what)];
    if depth > 8 {
        return warn("it is nested too deeply to be checked");
    }
    let args = CheckArgs {
        root: args.root.join(path),
        target: Some("HEAD".into()),
        no_cache: true,
        junit: None,
        ..args.clone()
    };
    let look = |input: objects::Inputs| {
        let (changed, inner) = (input.changed(), input.candidate.checkouts(&args.root));
        if input.base.data.contains_key(authority::FILES[1]) || law::takes(&input.base.data) {
            let (checked, _) = judge(&args, input, day, pool, Cache::default(), None, depth)?;
            return Ok((checked.outcome, changed, None));
        }
        let what = "it has changes that are not committed there, and no goodfence policy to check them";
        let mut findings = if inner.is_empty() && !changed.is_empty() { warn(what) } else { Vec::new() };
        findings.extend(inner.iter().flat_map(|path| submodule(&args, path, day, pool, depth + 1)));
        Ok((Outcome::of("team", findings), changed, Some(inner.is_empty())))
    };
    let read = acquire(&args, pool, &mut Cache::default());
    let (outcome, changed, unchecked) = match read.and_then(|read| read.named(look, |(outcome, ..)| outcome)) {
        Ok(answer) => answer,
        Err(e) => return warn(&format!("it cannot be checked: {}", e.message)),
    };
    let mut found = outcome.findings;
    // An old problem of the submodule is not the matter here. Nobody knows whether a gap is one.
    let is_gap = |f: &authority::Finding| f.rule == authority::UNREADABLE;
    if unchecked.is_none() {
        found.retain(|f| f.hard() && (changed.contains(&f.file) || is_gap(f)) || f.rule == authority::SUBMODULE);
    } else {
        // Without a policy, nothing there blocks.
        found = found.into_iter().map(|f| if is_gap(&f) { f.warn() } else { f }).collect();
    }
    if unchecked == Some(true) {
        found.iter_mut().filter(|f| is_gap(f)).for_each(|f| f.file = format!("{path}/{}", f.file));
        return found;
    }
    for f in &mut found {
        f.file = format!("{path}/{}", f.file);
        // The same file can stand in this repository too. An empty anchor already goes by the file.
        if !f.anchor.is_empty() {
            f.anchor = format!("{path}\0{}", f.anchor);
        }
    }
    if !changed.is_empty() && !found.iter().any(authority::Finding::hard) {
        found.extend(warn("it has changes that are not committed there"));
    }
    found
}

/// Something stands there, or in place of a folder above it, that is neither a file nor a link.
fn is_no_file(path: &Path) -> bool {
    match path.symlink_metadata() {
        Ok(found) => !found.is_file() && !found.is_symlink(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

// Shared with object-only pre-push evaluation. No worktree reads below this boundary.
fn evaluate_inputs(
    mut input: objects::Inputs,
    root: Option<&Path>,
    day: &str,
    pool: &rayon::ThreadPool,
    cache: Cache,
    channel: Channel,
    junit: Option<(&str, &[u8])>,
) -> FenceResult<(Checked, Scan)> {
    let ci = channel == Channel::Ci;
    let hits = input.take_hits();
    let base = &input.base;
    let candidate = &input.candidate;
    let old = &input.base.records;
    let changed = input.changed();
    let mut sources = SnapshotSource::new(root, ci, &input);
    let scripts = Scripts::default();
    if let Some(path) = odd_policy_entry(candidate.records.iter().map(|(path, record)| (path, record.0))) {
        return Ok(Checked::stopped(blocked_by_entry(path)));
    }
    if [&base.data, &candidate.data].into_iter().any(law::takes)
        && let Some(root) = root
    {
        let admin = crate::git::admin::Admin::objects(root)?;
        let db = crate::git::pack::Database::load(&admin.common, admin.cfg.hash)?;
        let tip = input.moved.map_or_else(|| objects::parse(&input.target), Ok)?;
        // In CI only the comments count, and not the memory of that computer.
        let grounds = match &input.request {
            Some(request) => law::states::requested(&db, &base.data, tip, request)?,
            None if ci => Default::default(),
            None => law::states::grounds(&admin, &db, &base.data, tip)?,
        };
        // The law scans under the policies that it chooses and keeps none of these scans.
        let facts = if input.with_facts {
            let cfg = law::settings(&candidate.data)?;
            let [files] = project([(candidate, &cfg)], test_names(&[base, candidate]), hits.clone(), pool, Cache::default())?;
            scan(files, candidate, &cfg, Side::Candidate(&mut sources), &scripts)?
        } else {
            Scan::empty()
        };
        let asked = Asked { channel, changed: &changed, is_step: false, day, junit, grounds: &grounds, branch: None, drop_hidden };
        let sources = [SnapshotSource::new(Some(root), ci, &input), SnapshotSource::new(Some(root), ci, &input)];
        let scans = Scans::new([base, candidate], hits, cache, pool);
        let outcome = (Pair { base, candidate, sources }).judge(asked, |side, s, cfg| scans.scan(side, s, cfg))?;
        let mut outcome = outcome.ok_or_else(|| invalid("the law gave no answer"))?;
        let head = objects::parse(&input.head)?;
        // Without our hook a push notes nothing. Only what is committed can be merged as it is judged here.
        if !ci && !outcome.waived.is_empty() && input.work.as_ref() == Some(&crate::git::status::tree(&db, head)?) {
            // The answer is right without the note.
            let _ = law::states::note_use(&admin, &db, tip, head, &outcome.waived, law::approval::CHECKED);
        }
        if !ci && !outcome.ok {
            outcome.notices.extend(law::states::ahead(&admin, &db, tip, head)?);
        }
        let (commit, target) = (input.head.clone(), Some(input.target.clone()));
        return Ok((Checked { outcome, commit, base: target, empty: None }, facts));
    }
    let proposal = match Policy::load(&candidate.data) {
        Ok(p) => p,
        // Nothing says which files count, and an empty list would look like an answer.
        Err(err) if input.with_facts => return Err(err),
        Err(err) if is_other_counting(&err, &base.data, &candidate.data) => return Ok(Checked::stopped(other_counting())),
        Err(err) if is_finding(&err, ci) => {
            let gone = !candidate.data.contains_key(authority::FILES[1]) && base.data.contains_key(authority::FILES[1]);
            let no_policy = !candidate.data.contains_key(authority::FILES[0]) && !candidate.data.contains_key(authority::FILES[1]);
            let local_only = ci
                && no_policy
                && root.and_then(|r| local::read(r, Custody::of(Role::Read)).ok()).is_some_and(|l| !matches!(l, local::Local::Absent));
            let neither = !authority::bootstrap::has_policy(old.keys().map(String::as_str))
                && !authority::bootstrap::has_policy(candidate.records.keys().map(String::as_str));
            if neither && !local_only {
                return Err(target::target_error(if input.shallow {
                    "this repository is a shallow clone and has no policy yet: run `git fetch --unshallow`, then `goodfence init`"
                } else {
                    "this repository has no policy yet: run `goodfence init`"
                }));
            }
            let outcome = if gone {
                let way = format!("{0} is gone; bring it back: git checkout HEAD -- {0}", authority::FILES[1]);
                Outcome::blocked("goodfence-baseline-invalid", authority::FILES[1], &way)
            } else if local_only {
                let way = "--ci checks committed rules only and ignores this clone's local policy (`mode = \"local\"`); commit .goodfence/config.toml with `mode = \"team\"` to use --ci";
                let mut outcome = Outcome::blocked("goodfence-baseline-invalid", authority::FILES[0], way);
                outcome.findings[0].anchor = format!("{}\0parse", authority::FILES[0]);
                outcome
            } else {
                wrong_policy(&err)
            };
            return Ok(Checked::stopped(outcome));
        }
        Err(err) => return Err(err),
    };
    let proposal = match &input.states {
        Some(states) => proposal.on_state(&states.candidate, &states.base)?,
        None => proposal,
    };
    if !authority::bootstrap::has_policy(old.keys().map(String::as_str)) {
        let (distinct_base, mut after) = if base.records == candidate.records {
            let [files] = project([(candidate, &proposal.config)], TestNames::Schema1, hits, pool, cache)?;
            (None, scan(files, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?)
        } else {
            let [a, b] = project([(base, &proposal.config), (candidate, &proposal.config)], TestNames::Schema1, hits, pool, cache)?;
            (Some(scan(a, base, &proposal.config, Side::Base(&mut sources), &scripts)?), scan(b, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?)
        };
        let limit = proposal.size_limits()[1];
        after.prior_lines = prior_lines(limit, &changed, distinct_base.as_ref().unwrap_or(&after), &[&after], &sources)?;
        let before = distinct_base.as_ref().unwrap_or(&after);
        let mut added_lines = extra_skips::added_lines(
            after.files.iter(), &changed, |p| old.contains_key(p), base, candidate,
        );
        let extra_skips = collect_extra_skips(&changed, (before, &after, None), &mut added_lines, &sources)?;
        if let Some(outcome) = authority::bootstrap::evaluate(
            &proposal, before, &after,
            authority::DiffLines { changed: &changed, added: &added_lines },
            authority::EvalExtras { skips: Some(&extra_skips), junit, enforce_junit: true, branches: None }, day,
        )? {
            let (commit, base) = (input.head.clone(), Some(input.target.clone()));
            return Ok((Checked { outcome, commit, base, empty: None }, after));
        }
        return Err(invalid("bootstrap evaluation declined"));
    }
    let is_repair = authority::is_policy_only(&changed) && proposal.config.mode == "team";
    let target = match Policy::load_target(&base.data) {
        Ok(t) => t,
        // A change that repairs the settings, and nothing else, must be able to pass, whatever is wrong with them.
        Err(err) if Policy::is_wrong(&err) || is_repair && Policy::is_repairable(&err, &base.data) => {
            if !is_repair {
                if input.with_facts {
                    return Err(err);
                }
                let outcome = wrong_policy(&err);
                return Ok(Checked::stopped(outcome));
            }
            let [files] = project([(candidate, &proposal.config)], TestNames::Schema1, hits, pool, cache)?;
            let mut after = scan(files, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?;
            // Only policy files changed, so every other file is what it was.
            after.prior_lines = prior_lines::unchanged(proposal.size_limits()[1], &after);
            let outcome = Outcome::repair(&proposal, &after, day, &changed, junit, true)?;
            return Ok((
                Checked {
                    outcome,
                    commit: input.head.clone(),
                    base: Some(input.target.clone()),
                    empty: None,
                },
                after,
            ));
        }
        Err(err) => return Err(err),
    };
    let target = match &input.states {
        Some(states) => target.on_state(&states.base, &states.base)?,
        None => target,
    };
    // CI judges by a private policy that the target has. A change that brings one in would take the team's rules away.
    let is_refused = if target.config.mode == "team" { proposal.config.mode != "team" } else { !ci };
    if !input.local && is_refused {
        return Err(authority::not_carried_out(authority::OLDER_LOCAL.into()));
    }
    let pair = [SnapshotSource::new(root, ci, &input), SnapshotSource::new(root, ci, &input)];
    let (lost, engine_notices) = Pair { base, candidate, sources: pair }.transition(&target, &input.target, &changed)?;
    if !lost.is_empty() {
        let mut outcome = Outcome::blocked("", "", "");
        outcome.findings.clear();
        outcome.notices = engine_notices;
        outcome.include(lost);
        return Ok(Checked::stopped(outcome));
    }
    let old_view = (base, &target.config);
    let new_view = (candidate, &proposal.config);
    let (distinct_base, mut after, mut protected) = if base.records == candidate.records {
        let [files] = project([new_view], TestNames::Schema1, hits, pool, cache)?;
        (None, scan(files, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?, None)
    } else if target.config == proposal.config {
        let [a, b] = project([old_view, new_view], TestNames::Schema1, hits, pool, cache)?;
        (
            Some(scan(a, base, &target.config, Side::Base(&mut sources), &scripts)?),
            scan(b, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?,
            None,
        )
    } else {
        let [a, b, c] = project([old_view, new_view, (candidate, &target.config)], TestNames::Schema1, hits, pool, cache)?;
        (
            Some(scan(a, base, &target.config, Side::Base(&mut sources), &scripts)?),
            scan(b, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?,
            Some(scan(c, candidate, &target.config, Side::Candidate(&mut sources), &scripts)?),
        )
    };
    // Compare like for like even when a language or a gate was just enabled.
    // The protected pass continues to use the original target configuration.
    if protected.is_some() {
        after.prior_scripts = Some(scripts.of_snapshot(base, &proposal.config));
    }
    hidden_tests::drop_hidden_tests(
        after.files.iter_mut().chain(protected.iter_mut().flat_map(|s| s.files.iter_mut())),
        &changed,
        base.records.keys(),
        &sources,
    )?;
    let limit = target.size_limits()[1].min(proposal.size_limits()[1]);
    let views: Vec<&Scan> = std::iter::once(&after).chain(&protected).collect();
    let lines = prior_lines(limit, &changed, distinct_base.as_ref().unwrap_or(&after), &views, &sources)?;
    if let Some(scan) = &mut protected {
        scan.prior_lines.clone_from(&lines);
    }
    after.prior_lines = lines;
    if let Some(root) = root.filter(|_| !ci) {
        after.not_lockfiles = target.lockfile_paths().iter().filter(|path| is_no_file(&root.join(path))).cloned().collect();
    }
    let before = distinct_base.as_ref().unwrap_or(&after);
    let under_target = protected.as_ref().unwrap_or(&after);
    let mut added_lines = extra_skips::added_lines(
        after.files.iter().chain(protected.iter().flat_map(|s| s.files.iter())),
        &changed, |p| old.contains_key(p), &input.base, &input.candidate,
    );
    let extra_skips = collect_extra_skips(&changed, (before, &after, protected.as_ref()), &mut added_lines, &sources)?;
    let mut outcome = authority::compare_with_skips_and_junit(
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
        authority::EvalExtras { skips: Some(&extra_skips), junit, enforce_junit: true, branches: None },
        day,
    )?;
    outcome.notices.extend(engine_notices);
    outcome.notices.extend(after.resolution.notices.iter().cloned());
    let compressed = authority::compression(&proposal, &changed, [before, &after], [&|path| sources.base(path), &|path| sources.cand(path)], false)?;
    if !compressed.is_empty() {
        outcome.include(compressed);
    }
    if let Some(states) = &input.states {
        // What the new rules find in the old state is not the work of this branch.
        let none = std::collections::BTreeSet::new();
        let known = authority::compare_with_skips_and_junit(
            &target,
            &target,
            authority::CompareScans { before, after: before, under_target: before },
            authority::DiffLines { changed: &none, added: &BTreeMap::new() },
            authority::EvalExtras::default(),
            day,
        )?;
        outcome.known_before(&known.findings, &changed, &states.moved);
    }
    let checked = Checked {
        outcome,
        commit: input.head.clone(),
        base: Some(input.target.clone()),
        empty: None,
    };
    Ok((checked, after))
}

pub fn run_check(options: &CheckOptions) -> FenceResult<i32> {
    let args = &options.args;
    // With `--ci` only what is committed counts. Everything else is read from the folder itself.
    #[cfg(unix)]
    let is_fit = if args.ci { Ok(()) } else { Custody::of(Role::Check).project(&args.root) };
    #[cfg(not(unix))]
    let is_fit = Ok(());
    let (result, commit, base, empty) = match is_fit.and_then(|()| check(args)) {
        Ok(Checked { outcome, commit, base, empty }) => (Ok(outcome), commit, base, empty),
        Err(err) if err.code == objects::POLICY_DELETED => {
            let mut outcome = Outcome::blocked("goodfence-baseline-invalid", &err.message, "deleted policy");
            outcome.findings[0].detail = "Bring the file back: git checkout HEAD -- .goodfence".into();
            (Ok(outcome), String::new(), None, None)
        }
        Err(err) => (Err(err), String::new(), None, None),
    };
    let mut report = Report::new(result, args.root.clone(), args.channel(), !commit.is_empty());
    (report.base, report.empty) = (base, empty);
    if let Some(lease) = &options.lease {
        lease::verdict::join(&mut report, lease, args.target.as_deref());
    }
    let code = render::emit(&report, options.format, options.output.as_ref());
    if let Ok(outcome) = &report.result {
        if code == 1 {
            crate::impact::observe_check(&args.root, args.ci, &outcome.findings);
        }
        crate::impact::observe_run(&report, &commit);
    }
    Ok(code)
}

fn facts_jsonl(root: &Path, tree: Option<&str>, count: Option<usize>, enabled: bool) -> FenceResult<String> {
    let pool = workers(count)?;
    let mut cache = Cache::default();
    let (objects::Found { mut snapshot, stored, warnings }, unread) = local::found(root, tree, &pool, &mut cache, enabled)?.whole(objects::monitored)?;
    for warning in warnings.into_iter().chain(unread) {
        render::note("facts", &warning);
    }
    let hits = std::mem::take(&mut snapshot.hits);
    let cfg = law::settings(&snapshot.data)?;
    let [files] = project([(&snapshot, &cfg)], test_names(&[&snapshot]), hits, &pool, cache)?;
    let mut resolved = match &stored {
        Some((db, tree)) => {
            let mut source = tree_source::TreeSource::new(db, (tree, tree), (&snapshot, &snapshot));
            sides::resolve(&files, &snapshot, &cfg, Side::Candidate(&mut source))?
        }
        None => sides::resolve(&files, &snapshot, &cfg, Side::Candidate(&mut SnapshotSource::live(root, &snapshot)))?,
    };
    let scripts = Scripts::default().of_snapshot(&snapshot, &cfg);
    resolvers::script_edges(&scripts, cfg.rules(), &mut resolved)?;
    facts::encode_snapshot(&files, &scripts, &resolved, &cfg.mode, None)
}

/// Integration entry point for the dispatcher's check and facts arms.
pub fn dispatch(argv: &[String]) -> FenceResult<i32> {
    dispatch_with_cache_policy(argv, false)
}

/// What `goodfence facts` prints. `argv` begins with `facts`.
pub(crate) fn facts_stream(argv: &[String], no_cache: bool) -> FenceResult<String> {
    let mut options = Options::new();
    options.check.args.no_cache = no_cache;
    options.read("facts", split_options(argv).skip(1))?;
    let Options { check: CheckOptions { args, .. }, tree, with_check, .. } = options;
    if !args.json {
        return Err(invalid("expected check or facts --jsonl"));
    }
    if !with_check {
        return facts_jsonl(&args.root, tree.as_deref(), args.workers, !args.no_cache);
    }
    if tree.is_some() {
        return Err(invalid("--tree and --check require the same candidate"));
    }
    let (checked, scan) = evaluate(&args, Custody::of(Role::Check))?;
    facts::encode_snapshot(&scan.files, &scan.scripts, &scan.resolution, &checked.outcome.mode, Some(&checked.outcome))
}

pub(crate) fn dispatch_with_cache_policy(argv: &[String], no_cache: bool) -> FenceResult<i32> {
    let mut it = split_options(argv);
    let command = it.next().ok_or_else(|| invalid("missing command"))?;
    if command == "check" {
        return match options::parse(&argv[1..]) {
            Ok(mut options) => {
                options.args.no_cache |= no_cache;
                run_check(&options)
            }
            Err(usage) => Ok(render::emit(&usage.report(), usage.format, usage.output.as_ref())),
        };
    }
    if command == "facts" {
        render::print(facts_stream(argv, no_cache)?.as_bytes())?;
        return Ok(0);
    }
    Err(invalid("expected check or facts --jsonl"))
}

#[test]
fn rust_extraction_agrees_with_the_independent_skip_and_test_readers() {
    let path = "tests/attributes.rs";
    for raw in [
        b"#[tokio::test] fn t() { assert!(x); }".as_slice(),
        b"#[test] #[cfg_attr(test, r#ignore)] fn t() { assert!(x); }",
        b"macro_rules! m { (#[ignore] fn example()) => {} }",
        b"fn f() { r#stringify!(#[test] fn t() { assert!(true); }); }",
        b"// comment\r#[test] fn t() { assert!(true); }",
        b"#[test]\r\nfn t() { assert!(x); }",
        b"// \xff\n#[test] fn t() { assert!(x); }",
    ] {
        let mut buf = raw.to_vec();
        let source = PaddedSource::from_vec(path, D::Rust, FileRole::Test, &mut buf);
        let facts = extract(&source).unwrap();
        assert_eq!(facts.test_integrity, authority::test_integrity::analyze_bytes(path, raw, D::Rust));
        let skips = crate::cfamily::brace_replay::scan_skips(raw, D::Rust);
        assert_eq!(facts.directives, skips);
    }
}

#[cfg(test)]
#[path = "../../../tests/ng/C/native.rs"]
mod native;
