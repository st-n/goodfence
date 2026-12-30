//! What the fuzz targets may call. Part of the engine only with the feature `fuzzing`,
//! because most readers are private to the crate.
use crate::{
    authority::{
        self, Policy, Scan,
        layers::{Layers, csharp::Csharp},
        script::ScriptConfig,
    },
    cfamily, check,
    facts_types::{FileFacts, FileRole, LangDialect, PaddedSource},
    gate_configs::{self, GateEvalConfig, GateReport},
    git::{admin, index::Index, merge::merge3, pack::Database, status},
    jsonsplice, law,
    lease::{LeaseCheckArgs, run_lease_check},
    prepush, pwsh, python,
    resolvers::{
        self, Offsets, Sources,
        ctx::{self, Ctx, Listing},
    },
    review::secrets,
    shell::{self, Match, ScriptFacts},
    stop,
    types::FenceResult,
    verbs::{
        cpp_import::{compdb, unreal},
        import_session::{self, Purpose},
        migrate, unity_import,
    },
};
use flate2::{Compression, write::ZlibEncoder};
use gix_hash::{Kind as Hash, ObjectId as Id};
use gix_object::Kind;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{Debug, Write as _},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

/// What a reader says about one input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// Everything, for comparing two readings of the same bytes.
    pub all: String,
    /// The part that formatting must not change: no lines, digests of the file, or snippets.
    pub counts: String,
    /// False if the reader reported that it did not read the whole file.
    pub complete: bool,
}

fn whole(value: impl Debug, complete: bool) -> Answer {
    let all = format!("{value:?}");
    Answer { counts: all.clone(), all, complete }
}

fn outcome<T: Debug, E: Debug>(value: Result<T, E>) -> Answer {
    let complete = value.is_ok();
    whole(value, complete)
}

fn sorted(rows: impl Iterator<Item = String>) -> Vec<String> {
    let mut rows: Vec<_> = rows.collect();
    rows.sort();
    rows
}

fn fact_counts(f: &FileFacts) -> String {
    let imports = sorted(f.imports.iter().map(|i| {
        format!("{} {} {:?} {} {}", i.raw_spec, i.kind.as_str(), i.scope(), i.is_type_only, i.kind.argument)
    }));
    let directives = sorted(f.directives.iter().map(|d| format!("{} {}", d.kind, d.rule)));
    let bodies: Vec<_> = f
        .bodies
        .iter()
        .map(|b| (&b.symbol, b.statement_count, b.body_tokens, b.clone_weight, &b.body_digest))
        .collect();
    let errors = sorted(f.errors.iter().map(|e| format!("{} {}", e.cause, e.rule)));
    let t = &f.test_integrity;
    let gutted = sorted(t.gutted.iter().map(|g| format!("{} {} {}", g.fn_name, g.kind, g.skipped)));
    let names = sorted(t.active_names.iter().map(|n| n.0.clone()));
    format!(
        "tokens={} imports={imports:?} directives={directives:?} bodies={bodies:?} errors={errors:?} \
         tests={} asserts={} gutted={gutted:?} names={names:?}",
        f.token_count, t.active_tests, t.assert_calls
    )
}

/// The facts, the declarations and the signatures that `check` takes from one source file.
pub fn source(path: &str, data: &[u8]) -> Answer {
    let (dialect, role) = resolvers::classify_source(path).expect("a source path");
    let mut buf = data.to_vec();
    let facts = check::extract(&PaddedSource::from_vec(path, dialect, role, &mut buf));
    let Ok(facts) = facts else { return whole(facts, false) };
    let active = if dialect == LangDialect::Python2 {
        python::active::python_active_signatures(data, path, role)
    } else {
        cfamily::brace_replay::cfamily_active_signatures(data, dialect)
    };
    let (_, declarations) = resolvers::lexical(&facts, data);
    let sources = Sources::from([(path.to_owned(), data.to_vec())]);
    let scan = check::reduce(vec![facts.clone()], &sources, &authority::Config::default(), None);
    let scan = scan.map(|s| (s.families, s.resolution.packages, s.resolution.layers, s.resolution.layer_errors));
    Answer {
        counts: format!("{} active={active:?}", fact_counts(&facts)),
        complete: facts.errors.is_empty(),
        all: format!("{facts:?} {active:?} {declarations:?} {scan:?}"),
    }
}

/// `source` as JSON, for the comparison with recorded or computed facts of the other engine.
pub fn facts_json(path: &str, data: &[u8]) -> String {
    let (dialect, role) = resolvers::classify_source(path).expect("a source path");
    let mut buf = data.to_vec();
    let facts = check::extract(&PaddedSource::from_vec(path, dialect, role, &mut buf));
    facts.map_or_else(|e| e.code.to_string(), |f| serde_json::to_string(&f).expect("plain facts"))
}

fn script(facts: ScriptFacts) -> Answer {
    let functions: Vec<_> = facts.functions.iter().map(|f| (&f.name, f.body_tokens, f.statements.len())).collect();
    let suppressions = sorted(facts.suppressions.iter().map(|s| format!("{} {} {}", s.kind, s.lint, s.target)));
    let bypasses = sorted(
        facts.bypasses.iter().map(|b| format!("{} {} {} {}", b.kind, b.gate, b.enclosing_function, b.rule)),
    );
    let edges = sorted(facts.edges.iter().map(|e| format!("{} {} {:?} {:?}", e.raw, e.kind, e.target, e.status)));
    let limit = facts.limit.as_ref().map(|l| &l.cause);
    Answer {
        counts: format!(
            "tokens={} functions={functions:?} suppressions={suppressions:?} bypasses={bypasses:?} edges={edges:?} limit={limit:?}",
            facts.token_count
        ),
        complete: facts.limit.is_none(),
        all: format!("{facts:?}"),
    }
}

fn script_config() -> ScriptConfig {
    ScriptConfig {
        gate_commands: vec!["my-gate run".into(), "verify.sh".into()],
        source_roots: vec![".".into(), "lib".into()],
        ..ScriptConfig::default()
    }
}

fn lookup(name: &str) -> Match {
    match name.len() % 3 {
        0 => Match::None,
        1 => Match::One(name.into()),
        _ => Match::Many,
    }
}

pub fn shell_script(data: &[u8]) -> Answer {
    script(shell::scan(data, "ci/run.sh", &script_config(), lookup))
}

pub fn powershell_script(path: &str, data: &[u8]) -> Answer {
    script(pwsh::scan(data, path, &script_config(), lookup))
}

/// Configuration files that can hold gates, read as the change from `base` to `data`.
pub fn gate_config(path: &str, base: &[u8], data: &[u8]) -> Answer {
    let (shell, powershell) = (script_config(), script_config());
    let required = ["cargo test".to_owned(), "pytest".to_owned()];
    let paths = [path.to_owned()];
    let cfg = GateEvalConfig {
        workflows: true,
        scripts_json: true,
        makefiles: true,
        config_slices: true,
        required_commands: &required,
        shell: &shell,
        powershell: &powershell,
        includes: &|_| true,
        base_paths: &paths,
        cand_paths: &paths,
        branches: None,
    };
    let touched = BTreeSet::from([path.to_owned()]);
    let one = |raw: &[u8]| Sources::from([(path.to_owned(), raw.to_vec())]);
    let run = |a: &[u8], b: &[u8]| gate_configs::evaluate_gate_configs(&one(a), &one(b), &touched, &cfg);
    let (added, removed) = (run(base, data), run(data, base));
    let rows = |r: &GateReport| {
        let rows = r.findings.iter().chain(&r.unchecked);
        (sorted(rows.map(|f| format!("{} {} {}", f.rule, f.symbol, f.expected))), r.notices.len())
    };
    let every = |r: &GateReport| format!("{:?} {:?} {:?}", r.findings, r.unchecked, r.notices);
    let complete = !added.findings.iter().chain(&added.unchecked).any(|f| f.rule == gate_configs::RULE_PARSE);
    Answer {
        counts: format!("{:?} {:?}", rows(&added), rows(&removed)),
        all: format!("{} {}", every(&added), every(&removed)),
        complete,
    }
}

pub fn yaml(data: &[u8]) -> Answer {
    outcome(gate_configs::yaml::parse_yaml_subset(data))
}

pub fn makefile(path: &str, data: &[u8]) -> Answer {
    outcome(gate_configs::makefile::parse_makefile(path, data))
}

pub fn package_scripts(data: &[u8]) -> Answer {
    outcome(gate_configs::makefile::parse_pkg_scripts(data))
}

pub fn cargo_manifest(data: &[u8]) -> Answer {
    let lib = b"pub mod a;\nuse other::b;\n".to_vec();
    let mut buf = lib.clone();
    let facts = |path: &str, buf: &mut Vec<u8>| {
        check::extract(&PaddedSource::from_vec(path, LangDialect::Rust, FileRole::Production, buf)).expect("facts")
    };
    let files = [facts("src/lib.rs", &mut buf), facts("sub/src/lib.rs", &mut lib.clone())];
    let sources = Sources::from([
        ("Cargo.toml".to_owned(), data.to_vec()),
        ("src/lib.rs".to_owned(), lib.clone()),
        ("sub/Cargo.toml".to_owned(), b"[package]\nname = \"other\"\n".to_vec()),
        ("sub/src/lib.rs".to_owned(), lib),
    ]);
    outcome(resolvers::resolve(&files, &sources, &[]).map(|r| (r.modules, r.packages, r.cross, r.layer_errors)))
}

const POLICY: &str = "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"rust\", \"python\", \"cpp\", \
    \"csharp\", \"jsts\", \"swift\", \"kotlin\", \"wgsl\", \"shell\", \"powershell\"]\n\n[lockfiles.cargo]\n\
    enabled = true\n";
const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n";

fn policy_of(files: [&[u8]; 4]) -> FenceResult<Policy> {
    let present = authority::FILES.into_iter().zip(files).filter(|(_, raw)| !raw.is_empty());
    Policy::load(&present.map(|(path, raw)| (path.to_owned(), raw.to_vec())).collect())
}

/// The four policy files.
pub fn policy(files: [&[u8]; 4]) -> Answer {
    let read = policy_of(files);
    outcome(read.map(|p| (p.digest, p.config.languages(), p.config.includes("src/a.py"), p.config.rules().len())))
}

/// The stored pin of a local policy: what it accepts it must write back in the canonical form.
pub fn local_pin(data: &[u8]) -> Answer {
    let pin = authority::local::LocalPin::decode_typed(data);
    if let Ok(pin) = &pin {
        let bytes = pin.encode().expect("a pin that was read can be written");
        assert!(authority::local::LocalPin::decode(&bytes).is_ok(), "the canonical form of a pin is refused");
    }
    whole(pin.is_ok(), pin.is_ok())
}

/// `Cargo.lock` as the change from `base` to `data`.
pub fn cargo_lock(base: &[u8], data: &[u8]) -> Answer {
    let policy = policy_of([POLICY.as_bytes(), BASELINE.as_bytes(), b"", b""]).expect("the built-in policy");
    let scan = |raw: &[u8]| {
        let mut scan = Scan::empty();
        scan.lockfiles.insert("Cargo.lock".into(), raw.to_vec());
        scan
    };
    let touched = BTreeSet::from(["Cargo.lock".to_owned()]);
    let (before, after) = (scan(base), scan(data));
    outcome(
        authority::compare(&policy, &policy, &before, &after, &after, &touched, "2026-01-01")
            .map(|o| (o.ok, o.findings.iter().map(|f| (f.rule.clone(), f.symbol.clone())).collect::<Vec<_>>())),
    )
}

/// Settings of the host programs: adding the hook twice changes nothing, and removing it undoes it.
pub fn host_settings(host: &str, data: &[u8]) -> Answer {
    let command = format!("/usr/local/bin/goodfence hook stop --host {host}");
    let found = jsonsplice::inspect_hook_config(data, host);
    let applied = jsonsplice::splice_apply(Some(data), host, &command, None);
    if let Ok(done) = &applied {
        let info = jsonsplice::inspect_hook_config(&done.bytes, host).expect("own settings are readable");
        assert!(info.is_some(), "the added hook is not found");
        let again = jsonsplice::splice_apply(Some(&done.bytes), host, &command, None).expect("own settings again");
        assert!(!again.changed, "adding the hook twice changes the file");
        let removed = jsonsplice::splice_remove(&done.bytes, host).expect("own hook can be removed");
        let left = jsonsplice::inspect_hook_config(&removed.bytes, host).expect("settings after removal");
        assert!(left.is_none(), "the hook survives its removal");
    }
    whole((&found, &applied), found.is_ok())
}

pub fn hook_payload(data: &[u8]) -> Answer {
    whole(
        (
            stop::parse_hook_payload(data),
            stop::adapter::parse_antigravity_payload(data),
            stop::adapter::parse_cursor_payload(data),
            stop::adapter::parse_copilot_payload(data),
        ),
        true,
    )
}

pub fn junit(data: &[u8]) -> Answer {
    outcome(authority::test_integrity::parse_junit_cases(data))
}

pub fn push_lines(data: &[u8]) -> Answer {
    whole([Hash::Sha1, Hash::Sha256].map(|k| prepush::refs::parse(data, k)), true)
}

/// Files that have no disk behind them.
struct Tree<'a>(&'a Sources);

impl ctx::Read for Tree<'_> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        Ok(paths.iter().map(|path| self.0.get(*path).cloned()).collect())
    }
}

/// The imports of a whole tree under the layer rules of its own policy, or of `policy` if it has none. A path below
/// `links/` is a symbolic link to its text. `backwards` hands the files over in the other order.
pub fn layers(tree: &BTreeMap<String, &[u8]>, policy: &str, backwards: bool) -> Answer {
    let own = tree.get(authority::FILES[0]).copied().unwrap_or(policy.as_bytes());
    let policy_sources = Sources::from([(authority::FILES[0].to_owned(), own.to_vec())]);
    let cfg = match law::settings(&policy_sources) {
        Ok(cfg) => cfg,
        Err(error) => return whole(error, false),
    };
    let names = if law::takes(&policy_sources) {
        resolvers::TestNames::All
    } else {
        resolvers::TestNames::Schema1
    };
    let (links, data): (Sources, Sources) =
        tree.iter().map(|(path, raw)| (path.clone(), raw.to_vec())).partition(|(path, _)| path.starts_with("links/"));
    let modes = data.keys().map(|path| (path, 0o100_644)).chain(links.keys().map(|path| (path, 0o120_000)));
    let listing = Listing { links: links.clone(), ..Listing::new(modes) };
    let enabled = cfg.languages();
    let mut files = Vec::new();
    for (path, raw) in &data {
        let Some((dialect, role)) = resolvers::classify_source(path) else { continue };
        if enabled.contains(resolvers::language(dialect)) && cfg.includes(path) {
            match check::extract(&PaddedSource::from_vec(path, dialect, role, &mut raw.clone())) {
                Ok(facts) => files.push(facts),
                Err(error) => return whole(error, false),
            }
        }
    }
    if let Err(error) = resolvers::settle_roles(&mut files, &data, names) {
        return whole(error, false);
    }
    if backwards {
        files.reverse();
    }
    let includes = |path: &str| cfg.includes(path);
    let ctx = Ctx { files: &files, cfg: cfg.layers(), listing: &listing, read: &Tree(&data), includes: &includes, unity: None };
    let found = match resolvers::in_tree(ctx, &data, &Offsets::new()) {
        Ok(found) => found,
        Err(error) => return whole(error, false),
    };
    let causes: BTreeSet<_> = found.layer_errors.iter().map(|e| (&e.path, &e.lang, &e.rule, &e.cause)).collect();
    Answer {
        counts: format!("{:?} {causes:?} {:?}", found.layers.keys(), found.packages),
        complete: found.layer_errors.is_empty(),
        all: format!(
            "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            found.layers, found.layer_errors, found.evidence, found.roles, found.counts, found.notices, found.packages,
            found.modules, found.imported_tests
        ),
    }
}

/// Scripts that lose their role between two states of a Unity project.
pub fn unity_change(base: &BTreeMap<String, &[u8]>, new: &BTreeMap<String, &[u8]>) -> Answer {
    let [base, new] = [base, new].map(|tree| tree.iter().map(|(path, raw)| (path.clone(), raw.to_vec())).collect::<Sources>());
    let listings = [&base, &new].map(|tree| Listing::new(tree.keys().map(|path| (path, 0o100_644))));
    let changed = base.keys().chain(new.keys()).filter(|path| base.get(*path) != new.get(*path)).cloned().collect();
    let cfg = Layers { csharp: Some(Csharp { unity: true, ..Csharp::default() }), ..Layers::default() };
    let (from, to) = (Tree(&base), Tree(&new));
    let ctx = |listing, read| Ctx { files: &[], cfg: &cfg, listing, read, includes: &|_| true, unity: None };
    outcome(resolvers::unity::check(&ctx(&listings[0], &from), &ctx(&listings[1], &to), "a", &changed))
}

/// `config.toml` of any version. What is accepted can be written back, says the same then, and allows no more than itself.
pub fn rules(data: &[u8], target: &[u8]) -> Answer {
    let read = |raw: &[u8]| law::policy2::read(&Sources::from([(authority::FILES[0].to_owned(), raw.to_vec())]));
    let rules = read(data);
    let Ok(Some(own)) = &rules else { return outcome(rules) };
    assert!(law::policy2::loosened(own, own).is_ok_and(|found| found.is_empty()), "a policy is looser than itself");
    let text = law::policy2::render(own).expect("a policy that was read can be written");
    let again = read(text.as_bytes()).expect("the written policy is readable").expect("a policy");
    assert!(own.config == again.config && own.owners == again.owners, "the written policy says something else:\n{text}");
    let pair = read(target).ok().flatten().map(|other| (law::policy2::loosened(&other, own), law::policy2::loosened(own, &other)));
    whole((&rules, pair), true)
}

/// A request with its comments as the workflow stores it, and the approvals in them.
pub fn request(file: &Path, data: &[u8]) -> Answer {
    put(file, data);
    let read = law::request::Request::read(file);
    let owners = ["ada".to_owned()];
    let approvals = read.as_ref().ok().map(|r| law::approval::parse(&r.comments, &owners, r.reopened));
    let complete = read.is_ok();
    whole((read, approvals), complete)
}

/// Each secret that is refused has a name that lets it pass.
pub fn secrets(data: &[u8]) -> Answer {
    let names = secrets::names(data);
    let clear = secrets::clear(data, "text", &BTreeSet::new()).is_ok();
    if let Ok(names) = &names {
        assert!(!clear || secrets::clear(data, "text", names).is_ok(), "an allowed name makes a text worse");
    }
    whole((names, clear), true)
}

/// A merge of three texts, also with the two sides exchanged.
pub fn merge(base: &[u8], tip: &[u8], head: &[u8]) -> Answer {
    whole([merge3(base, tip, head), merge3(base, head, tip)], true)
}

/// A small repository that the targets rewrite file by file.
pub struct Repo {
    root: PathBuf,
    base: BTreeMap<String, Vec<u8>>,
    written: BTreeSet<String>,
}

fn checksum(data: &[u8]) -> Vec<u8> {
    let mut hasher = gix_hash::hasher(Hash::Sha1);
    hasher.update(data);
    hasher.try_finalize().expect("sha1").as_slice().to_vec()
}

fn sealed(data: &[u8]) -> Vec<u8> {
    [data, &checksum(data)].concat()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    z.write_all(data).expect("memory");
    z.finish().expect("memory")
}

fn put(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("scratch directory");
    fs::write(path, data).expect("scratch file");
}

fn index_bytes(files: &[(String, Id)]) -> Vec<u8> {
    let mut out = b"DIRC\0\0\0\x02".to_vec();
    out.extend((files.len() as u32).to_be_bytes());
    for (path, id) in files {
        let start = out.len();
        out.extend([0; 24]);
        out.extend(0o100644u32.to_be_bytes());
        out.extend([0; 12]);
        out.extend(id.as_slice());
        out.extend((path.len() as u16).to_be_bytes());
        out.extend(path.as_bytes());
        out.resize(start + (out.len() - start + 8) / 8 * 8, 0);
    }
    sealed(&out)
}

impl Repo {
    /// `files` are committed on `main` and checked out, together with a policy for all languages.
    pub fn new(root: &Path, files: &[(&str, &str)]) -> Self {
        let _ = fs::remove_dir_all(root);
        let policy = [(authority::FILES[0], POLICY), (authority::FILES[1], BASELINE)];
        let base: BTreeMap<_, _> =
            files.iter().chain(&policy).map(|(p, t)| (p.to_string(), t.as_bytes().to_vec())).collect();
        fs::create_dir_all(root.join(".git/objects/pack")).expect("scratch directory");
        let root = root.canonicalize().expect("scratch directory");
        let mut repo = Self { root, base, written: BTreeSet::new() };
        repo.git("config", b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n");
        repo.git("HEAD", b"ref: refs/heads/main\n");
        let ids: Vec<_> = repo.base.iter().map(|(p, raw)| (p.clone(), repo.object(Kind::Blob, raw))).collect();
        let tree = repo.tree(&ids);
        let commit = repo.commit(tree, &[]);
        repo.git("refs/heads/main", format!("{commit}\n").as_bytes());
        repo.git("index", &index_bytes(&ids));
        for (path, raw) in &repo.base {
            put(&repo.root.join(path), raw);
        }
        repo.written.clear();
        repo
    }

    /// Write below `.git`.
    pub fn git(&self, path: &str, data: &[u8]) {
        put(&self.root.join(".git").join(path), data);
    }

    pub fn drop_git(&self, path: &str) {
        let _ = fs::remove_file(self.root.join(".git").join(path));
    }

    fn object(&self, kind: Kind, body: &[u8]) -> Id {
        let id = gix_object::compute_hash(Hash::Sha1, kind, body).expect("sha1");
        let hex = id.to_string();
        let path = self.root.join(".git/objects").join(&hex[..2]).join(&hex[2..]);
        if !path.exists() {
            let head = format!("{kind} {}\0", body.len());
            put(&path, &deflate(&[head.as_bytes(), body].concat()));
        }
        id
    }

    fn drop_object(&self, id: Id) {
        let hex = id.to_string();
        let _ = fs::remove_file(self.root.join(".git/objects").join(&hex[..2]).join(&hex[2..]));
    }

    fn tree(&self, files: &[(String, Id)]) -> Id {
        // Git sorts a directory as if its name ended with a slash.
        type Entries = Vec<(String, Id)>;
        let mut rows: BTreeMap<String, (&str, Entries)> = BTreeMap::new();
        for (path, id) in files {
            match path.split_once('/') {
                Some((dir, rest)) => {
                    rows.entry(format!("{dir}/")).or_insert(("40000", vec![])).1.push((rest.into(), *id));
                }
                None => {
                    rows.insert(path.clone(), ("100644", vec![(String::new(), *id)]));
                }
            }
        }
        let mut body = Vec::new();
        for (name, (mode, children)) in rows {
            let id = if mode == "40000" { self.tree(&children) } else { children[0].1 };
            body.extend(format!("{mode} {}\0", name.trim_end_matches('/')).bytes());
            body.extend(id.as_slice());
        }
        self.object(Kind::Tree, &body)
    }

    fn commit(&self, tree: Id, parents: &[Id]) -> Id {
        let mut text = format!("tree {tree}\n");
        for p in parents {
            let _ = writeln!(text, "parent {p}");
        }
        text += "author a <a@example.invalid> 1700000000 +0000\ncommitter a <a@example.invalid> 1700000000 +0000\n\nm\n";
        self.object(Kind::Commit, text.as_bytes())
    }

    fn admin(&self) -> FenceResult<admin::Admin> {
        admin::Admin::open(&self.root)
    }

    /// The private settings of the repository.
    pub fn config(&self, data: &[u8]) -> Answer {
        self.git("config", data);
        outcome(self.admin().map(|a| {
            let c = &a.cfg;
            let flags = (c.hash, c.filemode, c.autocrlf, c.case_fold);
            let urls = (c.fetch_urls.clone(), c.push_urls.clone(), c.instead_of.clone(), c.push_instead_of.clone());
            (flags, c.remotes.clone(), urls, c.branches.clone())
        }))
    }

    /// The index with a correct checksum, so that the fuzzer gets past it.
    pub fn index(&self, body: &[u8]) -> Answer {
        self.git("index", &sealed(body));
        let admin = self.admin().expect("the repository of the target");
        // A lease takes fewer forms of the index than a live check.
        whole([true, false].map(|live| Index::load(&admin.git, Hash::Sha1, live).map(|i| i.files)), true)
    }

    pub fn refs(&self) -> Answer {
        // Names below `refs/replace/` are refused with the whole repository.
        let admin = match self.admin() {
            Ok(admin) => admin,
            Err(error) => return whole(error, false),
        };
        let names = ["HEAD", "main", "origin/main", "origin/HEAD", "v1", "refs/heads/a", "abcd"];
        whole(
            names.map(|n| admin.try_resolve(n).map(|r| r.map(|r| (r.oid, r.canonical, r.via_origin_head)))),
            true,
        )
    }

    /// One loose object, stored under its right name, and all that is read from it.
    pub fn loose(&self, kind: u8, body: &[u8]) -> Answer {
        let kind = [Kind::Blob, Kind::Tree, Kind::Commit, Kind::Tag][usize::from(kind % 4)];
        let id = self.object(kind, body);
        let mut made = vec![id];
        let top = if kind == Kind::Tree {
            made.push(self.commit(id, &[]));
            made[1]
        } else {
            id
        };
        let admin = self.admin().expect("the repository of the target");
        let db = Database::load(&admin.common, Hash::Sha1).expect("an empty pack directory");
        let stored = db.batch().get(id, kind).expect("an object with its right name");
        assert!(stored == body, "a loose object does not come back");
        let answer = whole(
            (status::tree(&db, top), db.peel(id), admin::Ancestry::new(&db, top).bases(top), db.batch().commit(id)),
            true,
        );
        made.into_iter().for_each(|id| self.drop_object(id));
        answer
    }

    /// Any bytes as a loose object file.
    pub fn loose_file(&self, raw: &[u8]) -> Answer {
        let id = Id::from_hex(&[b'a'; 40]).expect("hex");
        let path = format!("objects/aa/{}", "a".repeat(38));
        self.git(&path, raw);
        let admin = self.admin().expect("the repository of the target");
        let db = Database::load(&admin.common, Hash::Sha1).expect("an empty pack directory");
        let answer = outcome(db.batch().get(id, Kind::Blob));
        self.drop_git(&path);
        answer
    }

    /// Pack files as they are, apart from the checksums at their ends.
    pub fn packed(&self, index: &[u8], pack: &[u8], multi: &[u8], ids: &[Id]) -> Answer {
        let pack = sealed(pack);
        let index = [index, &pack[pack.len() - 20..]].concat();
        self.git("objects/pack/pack-1.pack", &pack);
        self.git("objects/pack/pack-1.idx", &sealed(&index));
        if multi.is_empty() {
            self.drop_git("objects/pack/multi-pack-index");
        } else {
            self.git("objects/pack/multi-pack-index", &sealed(multi));
        }
        let admin = self.admin().expect("the repository of the target");
        let db = Database::load(&admin.common, Hash::Sha1);
        let answer = outcome(db.map(|db| {
            let mut batch = db.batch();
            let kinds = [Kind::Blob, Kind::Tree, Kind::Commit, Kind::Tag];
            let read = |id: &Id| kinds.map(|k| batch.get(*id, k).map_err(|e| e.code));
            let objects: Vec<_> = ids.iter().map(read).collect();
            let peeled: Vec<_> = ids.iter().map(|id| db.peel(*id).map_err(|e| e.code)).collect();
            (objects, peeled)
        }));
        for name in ["pack-1.pack", "pack-1.idx", "multi-pack-index"] {
            self.drop_git(&format!("objects/pack/{name}"));
        }
        answer
    }

    /// Put `files` in place of the committed ones.
    fn lay(&mut self, files: &BTreeMap<String, &[u8]>) {
        for path in std::mem::take(&mut self.written) {
            if files.contains_key(&path) {
                continue;
            }
            match self.base.get(&path) {
                Some(raw) => put(&self.root.join(&path), raw),
                None => {
                    let _ = fs::remove_file(self.root.join(&path));
                    // A later input can have a file where this one had a folder. A folder with files stays.
                    let above = Path::new(&path).ancestors().skip(1).filter(|dir| !dir.as_os_str().is_empty());
                    for dir in above {
                        let _ = fs::remove_dir(self.root.join(dir));
                    }
                }
            }
        }
        for (path, raw) in files {
            put(&self.root.join(path), raw);
            self.written.insert(path.clone());
        }
    }

    /// Whether the commit has the file, or a folder of this name, or a file where this path needs a folder.
    pub fn is_taken(&self, path: &str) -> bool {
        let is_below = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'));
        self.base.keys().any(|known| is_below(known, path) || is_below(path, known))
    }

    /// The proposals for the compile database `build/compile_commands.json` and for the modules of an Unreal project.
    pub fn cpp_import(&mut self, files: &BTreeMap<String, &[u8]>) -> Answer {
        self.lay(files);
        let session = match import_session::open(&self.root, "cpp", Purpose::Propose) {
            Ok(session) => session,
            Err(error) => return whole(error, false),
        };
        let databases = vec![self.root.join("build/compile_commands.json")];
        let mappings = vec![("/w".into(), ".".into())];
        let one = compdb::Request { databases, mappings, ..compdb::Request::default() };
        // The inputs name the file on the disk, and that is another one after each writing.
        let db = compdb::read(&session, &one).map(|found| compdb::DBProposal { inputs: vec![], ..found });
        let modules = unreal::propose(&session, None).map(|found| (found.exit_code, found.tables(), found.lines()));
        whole((db, modules), true)
    }

    /// The proposals for a Unity project.
    pub fn unity_import(&mut self, files: &BTreeMap<String, &[u8]>) -> Answer {
        self.lay(files);
        let found = unity_import::execute(&self.root, Purpose::Propose, || ());
        outcome(found.map(|a| (a.lines, a.tables, a.code)))
    }

    /// Changes the policy to version 2. What is written then must be read as that version, and stay as it is.
    pub fn migrate(&mut self, policy: &[u8]) -> Answer {
        self.lay(&BTreeMap::from([(authority::FILES[0].to_owned(), policy)]));
        // It replaces and deletes the committed files too.
        self.written.extend(authority::FILES.map(str::to_owned));
        let args = |more: &[&str]| -> Vec<String> {
            ["--root", self.root.to_str().expect("a plain path")].iter().chain(more).map(|arg| arg.to_string()).collect()
        };
        let shown = migrate::execute(&args(&[]));
        assert!(fs::read(self.root.join(authority::FILES[0])).is_ok_and(|now| now == policy), "showing changed the policy");
        let done = migrate::execute(&args(&["--write"]));
        if done.is_ok() {
            assert!(shown.is_ok(), "written, but not shown: {shown:?}");
            let again = migrate::execute(&args(&["--write"]));
            assert!(again.as_ref().is_ok_and(|text| text.contains("of version 2 already")), "a second run says {again:?}");
        }
        outcome(shown.and_then(|shown| Ok((shown, done?))))
    }

    /// The limits of a task, against the last commit.
    pub fn lease(&self, data: &[u8]) -> Answer {
        let lease_file = self.root.with_extension("lease");
        put(&lease_file, data);
        let args = LeaseCheckArgs {
            root: self.root.clone(),
            lease_file,
            json: true,
            verify_hash: false,
            strict_host: false,
            no_cache: true,
            snapshot_handle: None,
            snapshot_manifest: None,
        };
        outcome(run_lease_check(&args).map(|o| (o.ok, o.exit_code, o.touched, o.denied, o.warnings, o.problems)))
    }

    /// `check` of the worktree against `HEAD`, with `files` in place of the committed ones.
    pub fn check(&mut self, files: &BTreeMap<String, &[u8]>) -> Answer {
        self.lay(files);
        let args = check::CheckArgs {
            root: self.root.clone(),
            target: Some("HEAD".into()),
            as_of: Some("2026-01-01".into()),
            ci: false,
            json: true,
            no_cache: true,
            workers: Some(1),
            junit: None,
            base_policy: false,
            for_stop: false,
            with_facts: false,
            approvals: None,
        };
        let checked = check::check(&args);
        let complete = checked.as_ref().map_or(true, |c| !c.outcome.ok);
        let text = checked.map(|c| serde_json::to_string(&c.outcome).expect("a plain outcome"));
        Answer { all: format!("{text:?}"), counts: String::new(), complete }
    }
}

/// An object for a pack: whole, or a delta against an earlier entry.
pub enum Packed<'a> {
    Whole(u8, &'a [u8]),
    Offset(usize, &'a [u8]),
    Reference(usize, &'a [u8]),
}

/// Our own reading of a Git delta, to hold the engine against.
fn apply(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut rest = delta.iter().copied();
    let mut size = || {
        let (mut n, mut shift) = (0usize, 0);
        loop {
            let b = rest.next()?;
            n |= usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Some(n);
            }
            if shift > 21 {
                return None;
            }
        }
    };
    let (from, to) = (size()?, size()?);
    let mut out = Vec::new();
    while let Some(op) = rest.next() {
        if op == 0 {
            return None;
        } else if op & 0x80 == 0 {
            for _ in 0..op {
                out.push(rest.next()?);
            }
        } else {
            let mut field = |bits: std::ops::Range<u32>| {
                let mut v = 0usize;
                for (i, bit) in bits.enumerate() {
                    if op & (1 << bit) != 0 {
                        v |= usize::from(rest.next()?) << (8 * i);
                    }
                }
                Some(v)
            };
            let (at, n) = (field(0..4)?, field(4..7)?);
            out.extend(base.get(at..at.checked_add(if n == 0 { 0x10000 } else { n })?)?);
        }
        if out.len() > to {
            return None;
        }
    }
    (from == base.len() && to == out.len()).then_some(out)
}

fn entry_header(kind: u8, mut size: usize) -> Vec<u8> {
    let mut out = vec![kind << 4 | (size & 15) as u8];
    size >>= 4;
    while size > 0 {
        *out.last_mut().expect("one byte") |= 0x80;
        out.push((size & 0x7f) as u8);
        size >>= 7;
    }
    out
}

fn distance(mut n: usize) -> Vec<u8> {
    let mut out = vec![(n & 0x7f) as u8];
    while n > 0x7f {
        n = (n >> 7) - 1;
        out.insert(0, 0x80 | (n & 0x7f) as u8);
    }
    out
}

impl Repo {
    /// A well-formed pack of `entries`. Each object that our own reading accepts must come back.
    pub fn pack(&self, entries: &[Packed<'_>]) -> Answer {
        let mut pack = b"PACK\0\0\0\x02".to_vec();
        pack.extend((entries.len() as u32).to_be_bytes());
        type Object = (Kind, Vec<u8>);
        let mut made: Vec<(Id, usize, Option<Object>)> = Vec::new();
        for (n, entry) in entries.iter().enumerate() {
            let at = pack.len();
            let (head, raw, object) = match *entry {
                Packed::Whole(k, raw) => {
                    let (code, kind) =
                        [(3, Kind::Blob), (2, Kind::Tree), (1, Kind::Commit), (4, Kind::Tag)][usize::from(k % 4)];
                    (entry_header(code, raw.len()), raw, Some((kind, raw.to_vec())))
                }
                Packed::Offset(b, raw) | Packed::Reference(b, raw) if n > 0 => {
                    let (id, start, base) = &made[b % n];
                    let object = base.as_ref().and_then(|(k, data)| Some((*k, apply(data, raw)?)));
                    let head = if matches!(entry, Packed::Offset(..)) {
                        [entry_header(6, raw.len()), distance(at - start)].concat()
                    } else {
                        [&entry_header(7, raw.len())[..], id.as_slice()].concat()
                    };
                    (head, raw, object)
                }
                Packed::Offset(_, raw) | Packed::Reference(_, raw) => {
                    (entry_header(3, raw.len()), raw, Some((Kind::Blob, raw.to_vec())))
                }
            };
            pack.extend(head);
            pack.extend(deflate(raw));
            let id = match &object {
                Some((kind, data)) => gix_object::compute_hash(Hash::Sha1, *kind, data).expect("sha1"),
                None => Id::try_from(&checksum(&at.to_be_bytes())[..]).expect("20 bytes"),
            };
            made.push((id, at, object));
        }
        let rows: BTreeMap<Id, usize> = made.iter().map(|(id, at, _)| (*id, *at)).collect();
        // Two entries with one name make the pack invalid, which the other mode covers.
        if rows.len() != made.len() {
            return Answer::default();
        }
        let mut index = b"\xfftOc\0\0\0\x02".to_vec();
        for byte in 0..=255u8 {
            let n = rows.keys().filter(|id| id.as_slice()[0] <= byte).count() as u32;
            index.extend(n.to_be_bytes());
        }
        rows.keys().for_each(|id| index.extend(id.as_slice()));
        index.extend(vec![0; 4 * rows.len()]);
        rows.values().for_each(|at| index.extend((*at as u32).to_be_bytes()));
        let ids: Vec<_> = made.iter().map(|m| m.0).collect();
        let answer = self.packed(&index, &pack, b"", &ids);
        assert!(answer.complete, "a well-formed pack is refused: {}", answer.all);
        self.git("objects/pack/pack-1.pack", &sealed(&pack));
        self.git("objects/pack/pack-1.idx", &sealed(&[&index[..], &checksum(&pack)].concat()));
        let admin = self.admin().expect("the repository of the target");
        let db = Database::load(&admin.common, Hash::Sha1).expect("a well-formed pack");
        for (id, _, object) in &made {
            if let Some((kind, data)) = object {
                let read = db.batch().get(*id, *kind);
                assert!(read.as_ref().is_ok_and(|r| r == data), "object {id} differs: {read:?} is not {data:?}");
            }
        }
        for name in ["pack-1.pack", "pack-1.idx"] {
            self.drop_git(&format!("objects/pack/{name}"));
        }
        answer
    }
}

/// An object name from its 20 bytes.
pub fn name(raw: &[u8]) -> Option<Id> {
    Id::try_from(raw).ok()
}
