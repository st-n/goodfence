//! The `settle_batch` command: read the inputs, settle once, write both state copies, verify purges,
//! publish the board and delete processed objects, in that order. A crash at any step is safe to re-run:
//! replayed `jti`s change nothing, and objects are deleted only after the new state is durable.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::claims::Policy;
use crate::encode::is_lower_hex;
use crate::export;
use crate::jwks::Keyring;
use crate::settle::{self, Config, Verdict};
use crate::store;

const USAGE: &str = "usage: settle_batch --inbox DIR --manifest FILE --state-dir DIR --keyring FILE --policy FILE --secret-file FILE [--now UNIX] [--export FILE] [--dry-run]";

#[derive(Default)]
struct Opts {
    inbox: PathBuf,
    manifest: PathBuf,
    state_dir: PathBuf,
    keyring: PathBuf,
    policy: PathBuf,
    secret_file: PathBuf,
    now: Option<i64>,
    export: Option<PathBuf>,
    dry_run: bool,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let (mut opts, mut it) = (Opts::default(), args.iter());
    while let Some(flag) = it.next() {
        if flag == "--dry-run" {
            opts.dry_run = true;
            continue;
        }
        let value = it.next().ok_or_else(|| format!("missing value for {flag}\n{USAGE}"))?;
        match flag.as_str() {
            "--inbox" => opts.inbox = value.into(),
            "--manifest" => opts.manifest = value.into(),
            "--state-dir" => opts.state_dir = value.into(),
            "--keyring" => opts.keyring = value.into(),
            "--policy" => opts.policy = value.into(),
            "--secret-file" => opts.secret_file = value.into(),
            "--export" => opts.export = Some(value.into()),
            "--now" => opts.now = Some(value.parse().map_err(|_| "--now must be unix seconds".to_string())?),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    let required = [&opts.inbox, &opts.manifest, &opts.state_dir, &opts.keyring, &opts.policy, &opts.secret_file];
    if required.iter().any(|p| p.as_os_str().is_empty()) {
        return Err(USAGE.into());
    }
    Ok(opts)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

#[derive(Deserialize)]
struct Manifest {
    objects: BTreeMap<String, i64>,
}

#[derive(Deserialize)]
struct Fetch {
    fetched_at: i64,
    jwks: Value,
}

#[derive(Deserialize)]
struct KeyringFile {
    fetches: Vec<Fetch>,
}

#[derive(Deserialize)]
struct PolicyFile {
    workflow_shas: Vec<String>,
}

fn load_policy(path: &Path) -> Result<Policy, String> {
    let file: PolicyFile = read_json(path)?;
    if file.workflow_shas.is_empty() || !file.workflow_shas.iter().all(|s| is_lower_hex(s, &[40])) {
        return Err("policy workflow_shas must be non-empty 40-character lowercase hex commits".into());
    }
    Ok(Policy::new(file.workflow_shas))
}

fn load_ring(path: &Path, now: i64) -> Result<Keyring, String> {
    let file: KeyringFile = read_json(path)?;
    let texts: Vec<(i64, String)> = file.fetches.iter().map(|f| (f.fetched_at, f.jwks.to_string())).collect();
    Ok(Keyring::from_fetches(texts.iter().map(|(t, s)| (*t, s.as_str())), now))
}

fn now_unix() -> Result<i64, String> {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    i64::try_from(secs).map_err(|e| e.to_string())
}

/// 32 bytes per possible new row, read up front so the settle core stays free of I/O.
fn key_pool(rows: usize) -> Result<Vec<u8>, String> {
    let mut pool = vec![0u8; rows.max(1) * 32];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut pool)).map_err(|e| format!("random source: {e}"))?;
    Ok(pool)
}

fn summarize(report: &settle::Report) -> Value {
    let mut discarded: BTreeMap<&str, u32> = BTreeMap::new();
    let (mut scored, mut downgraded, mut recorded, mut deferred) = (0, 0, 0, 0);
    for verdict in report.verdicts.values() {
        match verdict {
            Verdict::Scored => scored += 1,
            Verdict::Downgraded => (scored, downgraded) = (scored + 1, downgraded + 1),
            Verdict::Recorded => recorded += 1,
            Verdict::Deferred => deferred += 1,
            Verdict::Discarded(why) => *discarded.entry(why.code()).or_default() += 1,
        }
    }
    json!({"version": report.state.version, "scored": scored, "downgraded_to_anonymous": downgraded, "recorded": recorded, "deferred": deferred,
           "discarded": discarded, "purged": report.purged.len(), "rows": report.state.repos.len()})
}

pub fn run(args: &[String]) -> Result<String, String> {
    let opts = parse_args(args)?;
    let now = opts.now.map_or_else(now_unix, Ok)?;
    let secret = fs::read(&opts.secret_file).map_err(|e| format!("read secret: {e}"))?;
    if secret.len() < 32 {
        return Err("the server secret must be at least 32 bytes".into());
    }
    let manifest: Manifest = read_json(&opts.manifest)?;
    let objects = store::read_inbox(&opts.inbox, &|name| manifest.objects.get(name).copied())?;
    let cfg = Config { policy: load_policy(&opts.policy)?, secret, now };
    let old = store::load_state(&opts.state_dir)?;
    let pool = key_pool(objects.len())?;
    let mut next = pool.as_chunks::<32>().0.iter().copied();
    let report = settle::settle(&old, &objects, &cfg, &load_ring(&opts.keyring, now)?, &mut || next.next().unwrap_or([0; 32]));
    if !opts.dry_run {
        publish(&opts, &old, &report, &objects)?;
    }
    Ok(summarize(&report).to_string())
}

fn publish(opts: &Opts, old: &crate::state::State, report: &settle::Report, objects: &[crate::settle::Object]) -> Result<(), String> {
    store::write_two_copies(&opts.state_dir, &report.previous, &report.state, old.version)?;
    store::verify_purged(&opts.state_dir, &report.purged)?;
    if let Some(path) = &opts.export {
        let board = serde_json::to_vec(&export::export(&report.state)).map_err(|e| e.to_string())?;
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        store::write_atomic(dir, &path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()), &board)?;
    }
    let done: Vec<String> = objects.iter().filter(|o| report.verdicts.get(&o.name) != Some(&Verdict::Deferred)).map(|o| o.name.clone()).collect();
    store::delete_objects(&opts.inbox, &done)
}
