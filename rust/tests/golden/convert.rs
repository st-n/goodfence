//! Converts recorded cases from policy `schema = 1` to `schema = 2` via `goodfence migrate`, commit by commit.
//!
//! Never modifies `tests/golden/` in place: `convert_all` writes converted cases and `by_hand.txt` into a separate
//! folder, classifying every case that stays by hand into `H1` through `H4`.

use crate::case::{self, Run};
use crate::repo::{self, Built};
use goodfence_native::supervisor::{ChildSpec, run_child_with_stdin_and_deadline};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const CONFIG: &str = ".goodfence/config.toml";
const BASELINE: &str = ".goodfence/baseline.toml";
const OLD: [&str; 4] = [CONFIG, BASELINE, ".goodfence/variants.toml", ".goodfence/waivers.toml"];
const PIN: &str = "goodfence-policy-pin.json";
static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hand {
    /// Only files change that version 2 does not have (numbers, exceptions).
    H1,
    /// A policy file is written with special bytes or as a link.
    H2,
    /// The policy is broken on purpose and `goodfence migrate` refuses it.
    H3,
    /// The case asks a removed command (`rekey`).
    H4,
}

impl Hand {
    pub fn code(self) -> &'static str {
        ["H1", "H2", "H3", "H4"][self as usize]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByHand {
    pub group: Hand,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Converted {
    Changed(Vec<String>),
    AlreadyV2,
    NoPolicy,
}

#[derive(Default, Debug)]
pub struct Summary {
    pub converted: usize,
    pub already_v2: usize,
    pub no_policy: usize,
    pub by_hand: BTreeMap<Hand, usize>,
}

type PolicyState = BTreeMap<String, String>;
type MigrateFn<'a> = &'a mut dyn FnMut(Option<&str>, Option<&str>) -> Result<String, String>;

fn is_content(line: &str) -> bool {
    line.starts_with(['|', '*', '~'])
}

fn body_of(line: &str) -> &str {
    line.strip_prefix("| ").unwrap_or(&line[1..])
}

fn is_schema_2(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        t == "schema = 2" || t == "schema=2" || t.starts_with("schema = 2 ")
    })
}

fn swap_mode(text: &str, from: &str, to: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, nl) = line.strip_suffix('\n').map_or((line, ""), |b| (b, "\n"));
        let (body, cr) = body.strip_suffix('\r').map_or((body, ""), |b| (b, "\r"));
        if let Some(val) = body.strip_prefix("mode").and_then(|r| r.trim_start().strip_prefix('=')).map(str::trim)
            && val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"')) || (val.starts_with('\'') && val.ends_with('\'')))
            && &val[1..val.len() - 1] == from
        {
            let _ = write!(out, "mode = {}{to}{}{cr}{nl}", &val[..1], &val[..1]);
            changed = true;
            continue;
        }
        out.push_str(line);
    }
    changed.then_some(out)
}

/// Runs `goodfence migrate --write` once per distinct `(config, baseline)` pair.
pub struct Migrator {
    program: PathBuf,
    cache: BTreeMap<(Option<String>, Option<String>), Result<String, String>>,
}

impl Migrator {
    pub fn new(program: PathBuf) -> Self {
        Self { program, cache: BTreeMap::new() }
    }

    pub fn migrate(&mut self, config: Option<&str>, baseline: Option<&str>) -> Result<String, String> {
        let key = (config.map(str::to_owned), baseline.map(str::to_owned));
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        let result = self.ask(config, baseline);
        self.cache.insert(key, result.clone());
        result
    }

    fn ask(&mut self, config: Option<&str>, baseline: Option<&str>) -> Result<String, String> {
        if let Some(cfg) = config
            && let Some(team) = swap_mode(cfg, "local", "team")
        {
            let migrated = self.migrate(Some(&team), baseline)?;
            return Ok(swap_mode(&migrated, "team", "local").unwrap_or(migrated));
        }
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let top = std::env::temp_dir().join(format!("gf-convert-{}-{seq}", std::process::id()));
        let repo = top.join("repo");
        fs::create_dir_all(repo.join(".goodfence")).expect("create temp repo");
        let run = (|| {
            if let Some(text) = config {
                fs::write(repo.join(CONFIG), text.as_bytes()).expect("write config");
            }
            if let Some(text) = baseline {
                fs::write(repo.join(BASELINE), text.as_bytes()).expect("write baseline");
            }
            let nothing = if cfg!(windows) { "NUL" } else { "/dev/null" };
            let spawn = |bin: &str, args: Vec<String>| {
                let env_overrides = vec![
                    ("HOME".into(), top.to_string_lossy().into_owned()),
                    ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                    ("GIT_CONFIG_GLOBAL".into(), nothing.into()),
                    ("GOODFENCE_NO_LOCAL_METRICS".into(), "1".into()),
                ];
                let spec = ChildSpec {
                    exe: bin.into(),
                    args,
                    cwd: repo.clone(),
                    env_overrides,
                    stdout_limit: 4 << 20,
                    stderr_limit: 1 << 20,
                };
                run_child_with_stdin_and_deadline(&spec, Some(b""), Instant::now() + Duration::from_secs(60))
                    .expect("run child")
            };
            for args in [
                &["init", "-q", "-b", "main"][..],
                &["add", "-A"],
                &["-c", "user.name=r", "-c", "user.email=r@example.invalid", "commit", "-qm", "x"],
            ] {
                let out = spawn("git", args.iter().map(|s| (*s).to_owned()).collect());
                assert_eq!(out.exit_code, Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            }
            let out = spawn(&self.program.to_string_lossy(), vec!["migrate".into(), "--write".into()]);
            if out.exit_code != Some(0) {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let first = stderr.lines().next().unwrap_or("").trim();
                return Err(first.strip_prefix("goodfence migrate: ").unwrap_or(first).to_owned());
            }
            Ok(fs::read_to_string(repo.join(CONFIG)).expect("read migrated config"))
        })();
        let _ = fs::remove_dir_all(&top);
        run
    }
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().fold(String::with_capacity(64), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn emit_lines(text: &str) -> Vec<String> {
    text.lines().map(|row| if row.is_empty() { "|".into() } else { format!("| {row}") }).collect()
}

fn read_policy(flags: &str, rows: &[&str], shared: &BTreeMap<String, String>) -> Result<String, ByHand> {
    if rows.iter().any(|r| !r.starts_with('|')) {
        return Err(ByHand { group: Hand::H2, detail: "a policy file has repeated lines".into() });
    }
    let mut text = if let Some(name) = flags.strip_prefix("shared ") {
        shared.get(name).cloned().unwrap_or_else(|| panic!("unknown shared text `{name}`"))
    } else if flags.is_empty() || flags == "no-newline" {
        String::new()
    } else {
        return Err(ByHand { group: Hand::H2, detail: format!("a policy file is written as [{flags}]") });
    };
    for row in rows {
        text.push_str(body_of(row));
        text.push('\n');
    }
    if flags == "no-newline" {
        text.pop();
    }
    Ok(text)
}

fn migrate_state(state: &PolicyState, migrate: MigrateFn<'_>) -> Result<Option<String>, ByHand> {
    let (config, baseline) = (state.get(CONFIG).map(String::as_str), state.get(BASELINE).map(String::as_str));
    if config.is_none() && baseline.is_none() {
        return Ok(None);
    }
    if let Some(cfg) = config
        && is_schema_2(cfg)
    {
        return Ok(Some(cfg.to_owned()));
    }
    migrate(config, baseline).map(Some).map_err(|err| ByHand { group: Hand::H3, detail: format!("migrate refuses it: {err}") })
}

fn baseline_limits(text: &str) -> [Option<u32>; 2] {
    let Ok(doc) = toml::from_str::<toml::Table>(text) else { return [None, None] };
    let Some(lim) = doc.get("limits").and_then(toml::Value::as_table) else { return [None, None] };
    let get = |k| lim.get(k).and_then(toml::Value::as_integer).and_then(|v| u32::try_from(v).ok());
    [get("warn_lines"), get("hard_fail_lines")]
}

fn set_size_limit(config: &str, key: &str, value: u32) -> String {
    let (mut out, mut in_size, mut wrote) = (String::with_capacity(config.len() + 32), false, false);
    for line in config.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_size && !wrote {
                let _ = writeln!(out, "{key} = {value}");
                wrote = true;
            }
            in_size = trimmed == "[size]";
            out.push_str(line);
        } else if in_size && trimmed.starts_with(key) && trimmed[key.len()..].trim_start().starts_with('=') {
            let nl = if line.ends_with('\n') { "\n" } else { "" };
            let _ = write!(out, "{key} = {value}{nl}");
            wrote = true;
        } else {
            out.push_str(line);
        }
    }
    if !wrote {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !in_size {
            out.push_str("[size]\n");
        }
        let _ = writeln!(out, "{key} = {value}");
    }
    out
}

fn resolve_pin(
    states: &[PolicyState],
    shared: &BTreeMap<String, String>,
    rows: &[&str],
    migrate: MigrateFn<'_>,
) -> Result<Option<String>, ByHand> {
    let body: String = rows.iter().map(|r| format!("{}\n", body_of(r))).collect();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else { return Ok(None) };
    let Some(cfg_sha) = val.get("files").and_then(|f| f.get(CONFIG)).and_then(|v| v["sha256"].as_str()) else {
        return Ok(None);
    };
    for state in states.iter().rev() {
        if state.get(CONFIG).is_some_and(|t| sha256_hex(t) == cfg_sha) {
            return migrate_state(state, migrate);
        }
    }
    for text in shared.values() {
        if sha256_hex(text) == cfg_sha {
            return migrate_state(&PolicyState::from([(CONFIG.into(), text.clone())]), migrate);
        }
    }
    Ok(None)
}

fn has_schema_2(lines: &[&str]) -> bool {
    let mut in_config = false;
    for line in lines {
        if let Some(rest) = line.strip_prefix("+ ") {
            in_config = rest.split(" [").next() == Some(CONFIG);
        } else if is_content(line) {
            if in_config && line.starts_with('|') && is_schema_2(body_of(line)) {
                return true;
            }
        } else {
            in_config = false;
        }
    }
    false
}

/// Converts one case from `schema = 1` to `schema = 2` commit by commit.
pub fn convert_case(lines: &[&str], shared: &BTreeMap<String, String>, migrate: MigrateFn<'_>) -> Result<Converted, ByHand> {
    if lines.iter().any(|l| l.starts_with("-- run rekey")) {
        return Err(ByHand { group: Hand::H4, detail: "it asks a command that goes away".into() });
    }
    if has_schema_2(lines) {
        return Ok(Converted::AlreadyV2);
    }
    let (mut commits, mut refs, mut now) = (Vec::<PolicyState>::new(), BTreeMap::<String, usize>::new(), PolicyState::new());
    let (mut current_commit, mut changed, mut accepted, mut in_index, mut in_meta) = (None, false, None::<String>, false, false);
    let (mut out, mut at) = (Vec::with_capacity(lines.len()), 0);

    while at < lines.len() {
        let line = lines[at];
        if let Some(header) = line.strip_prefix("-- ") {
            (in_index, in_meta, current_commit) = (false, false, None);
            let (kind, rest) = header.split_once(' ').unwrap_or((header, ""));
            match kind {
                "commit" => {
                    let (place, ref_list) = rest.split_once(": ").unwrap_or((rest, ""));
                    let (num_s, parents) = place.split_once(" after ").unwrap_or((place, ""));
                    let num: usize = num_s.parse().expect("commit number");
                    let parent = match parents {
                        "nothing" => 0,
                        "" => commits.len(),
                        p => p.split(' ').next().expect("parent").parse().expect("parent num"),
                    };
                    now = parent.checked_sub(1).map(|p| commits[p].clone()).unwrap_or_default();
                    current_commit = Some(commits.len());
                    commits.push(now.clone());
                    for r in ref_list.split(", ").filter(|r| !r.is_empty()) {
                        refs.insert(r.to_owned(), num);
                    }
                }
                "HEAD" => {
                    let num = rest
                        .strip_prefix("commit ")
                        .map(|n| n.parse::<usize>().expect("commit num"))
                        .unwrap_or_else(|| refs[rest]);
                    now = commits[num - 1].clone();
                }
                "index" => in_index = true,
                "inside" | "outside" => in_meta = true,
                _ => {}
            }
        }
        if !line.starts_with("+ ") && !line.starts_with("- ") {
            if line.starts_with("-- run")
                && let Some(text) = accepted.take()
            {
                out.extend(["-- outside".into(), "+ accepted.toml".into()]);
                out.extend(emit_lines(&text));
            }
            out.push(line.to_owned());
            at += 1;
            continue;
        }
        let mut blocks = Vec::new();
        while at < lines.len() && (lines[at].starts_with("+ ") || lines[at].starts_with("- ")) {
            let head = lines[at];
            at += 1;
            let mut rows = Vec::new();
            while at < lines.len() && is_content(lines[at]) {
                rows.push(lines[at]);
                at += 1;
            }
            let (path, flags) = if let Some(removed) = head.strip_prefix("- ") {
                (removed, None)
            } else if let Some((p, f)) = head[2..].strip_suffix(']').and_then(|r| r.rsplit_once(" [")) {
                (p, Some(f))
            } else {
                (&head[2..], Some(""))
            };
            blocks.push((path, flags, rows));
        }
        let push_raw = |dst: &mut Vec<String>, path: &str, flags: Option<&str>, rows: Vec<&str>| {
            dst.push(match flags {
                None => format!("- {path}"),
                Some("") => format!("+ {path}"),
                Some(f) => format!("+ {path} [{f}]"),
            });
            dst.extend(rows.into_iter().map(str::to_owned));
        };
        if in_meta {
            let mut pin_states = commits.clone();
            pin_states.push(now.clone());
            for (path, flags, rows) in blocks {
                if path == PIN && flags.is_some() {
                    accepted = resolve_pin(&pin_states, shared, &rows, migrate)?;
                    changed = true;
                } else {
                    push_raw(&mut out, path, flags, rows);
                }
            }
            continue;
        }
        let before = now.clone();
        let mut target = if in_index { now.clone() } else { std::mem::take(&mut now) };
        let (mut kept, mut config_edited, mut baseline_edited) = (Vec::new(), false, false);
        for (path, flags, rows) in blocks {
            if !OLD.contains(&path) {
                push_raw(&mut kept, path, flags, rows);
            } else {
                config_edited |= path == CONFIG;
                baseline_edited |= path == BASELINE;
                if let Some(f) = flags {
                    target.insert(path.to_owned(), read_policy(f, &rows, shared)?);
                } else {
                    target.remove(path);
                }
            }
        }
        if !in_index {
            now = target.clone();
            if let Some(idx) = current_commit {
                commits[idx] = now.clone();
            }
        }
        if before == target {
            out.extend(kept);
            continue;
        }
        changed = true;
        let old_v2 = migrate_state(&before, migrate)?;
        let new_v2 = if before.contains_key(CONFIG) && !target.contains_key(CONFIG) {
            None
        } else if config_edited && !baseline_edited && !before.is_empty() {
            // Do not clamp a config.toml edit with an earlier commit's untouched baseline.toml,
            // while keeping a featureless baseline marker if this commit omitted `schema`.
            let mut cfg_only = PolicyState::from([(CONFIG.into(), target[CONFIG].clone())]);
            if before.contains_key(BASELINE) && !target[CONFIG].lines().any(|l| l.trim_start().starts_with("schema")) {
                cfg_only.insert(BASELINE.into(), "schema = 1\ndetector = \"goodfence/2\"\n".into());
            }
            migrate_state(&cfg_only, migrate)?
        } else if baseline_edited && before.contains_key(BASELINE) && target.contains_key(BASELINE) {
            let [bw, bf] = baseline_limits(&before[BASELINE]);
            let [tw, tf] = baseline_limits(&target[BASELINE]);
            if (tw != bw && tw.is_some()) || (tf != bf && tf.is_some()) {
                let mut base_cfg = if let Some(cfg) = target.get(CONFIG) {
                    migrate_state(&PolicyState::from([(CONFIG.into(), cfg.clone())]), migrate)?.unwrap_or_default()
                } else {
                    migrate_state(&target, migrate)?.unwrap_or_default()
                };
                if tw != bw && let Some(w) = tw {
                    base_cfg = set_size_limit(&base_cfg, "warn_lines", w);
                }
                if tf != bf && let Some(f) = tf {
                    base_cfg = set_size_limit(&base_cfg, "fail_lines", f);
                }
                Some(base_cfg)
            } else {
                migrate_state(&target, migrate)?
            }
        } else {
            migrate_state(&target, migrate)?
        };
        match new_v2 {
            None => {
                if old_v2.is_some() {
                    out.push(format!("- {CONFIG}"));
                }
            }
            Some(ref text) if new_v2 != old_v2 => {
                let suffix = if text.ends_with('\n') { "" } else { " [no-newline]" };
                out.push(format!("+ {CONFIG}{suffix}"));
                out.extend(emit_lines(text));
            }
            Some(_) if before.get(CONFIG) != target.get(CONFIG) && before.contains_key(CONFIG) && target.contains_key(CONFIG) => {
                return Err(ByHand {
                    group: Hand::H1,
                    detail: "policy edit only changes a setting that version 2 does not have".into(),
                });
            }
            Some(_) if kept.is_empty() && before.contains_key(BASELINE) => {
                return Err(ByHand { group: Hand::H1, detail: "only files change that version 2 does not have".into() });
            }
            Some(_) => {}
        }
        out.extend(kept);
    }
    Ok(if changed { Converted::Changed(out) } else { Converted::NoPolicy })
}

fn read_shared_text(text: &str) -> BTreeMap<String, String> {
    let (mut shared, mut name) = (BTreeMap::new(), None::<String>);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("+ ") {
            name = Some(rest.to_owned());
            shared.insert(rest.to_owned(), String::new());
        } else if let Some(ref key) = name
            && is_content(line)
        {
            let buf = shared.get_mut(key).expect("inserted");
            buf.push_str(body_of(line));
            buf.push('\n');
        }
    }
    shared
}

/// Converts all `cases/*.txt` under `src_dir` into `dst_dir`, leaving `src_dir` untouched.
pub fn convert_all(src_dir: &Path, dst_dir: &Path, program: &Path) -> (Summary, Vec<(String, usize, String, ByHand)>) {
    fs::create_dir_all(dst_dir.join("cases")).expect("create converted cases dir");
    let shared_text = fs::read_to_string(src_dir.join("shared.txt")).expect("read shared.txt");
    let shared = read_shared_text(&shared_text);
    let mut migrator = Migrator::new(program.to_owned());
    let (mut summary, mut hand_list, mut used_shared) = (Summary::default(), Vec::new(), BTreeSet::new());

    let mut paths: Vec<_> = fs::read_dir(src_dir.join("cases")).expect("read cases").map(|e| e.expect("entry").path()).collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().expect("name").to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).expect("read case file");
        let (mut head, mut cases) = (Vec::new(), Vec::<(usize, Vec<&str>)>::new());
        for (idx, line) in text.lines().enumerate() {
            if line.starts_with("== ") {
                cases.push((idx + 1, vec![line]));
            } else if let Some((_, cur)) = cases.last_mut() {
                cur.push(line);
            } else {
                head.push(line);
            }
        }
        let mut out: Vec<String> = head.into_iter().map(str::to_owned).collect();
        for (start_line, lines) in cases {
            let title = lines[0].strip_prefix("== ").unwrap_or("").to_owned();
            match convert_case(&lines, &shared, &mut |c, b| migrator.migrate(c, b)) {
                Ok(Converted::Changed(new_lines)) => {
                    summary.converted += 1;
                    out.extend(new_lines);
                }
                Ok(Converted::AlreadyV2) => {
                    summary.already_v2 += 1;
                    out.extend(lines.into_iter().map(str::to_owned));
                }
                Ok(Converted::NoPolicy) => {
                    summary.no_policy += 1;
                    out.extend(lines.into_iter().map(str::to_owned));
                }
                Err(why) => {
                    *summary.by_hand.entry(why.group).or_default() += 1;
                    hand_list.push((name.clone(), start_line, title, why));
                    out.extend(lines.into_iter().map(str::to_owned));
                }
            }
        }
        for line in &out {
            if line.starts_with("+ ")
                && let Some((_, tail)) = line.rsplit_once(" [shared ")
                && let Some(key) = tail.strip_suffix(']')
            {
                used_shared.insert(key.to_owned());
            }
        }
        fs::write(dst_dir.join("cases").join(&name), out.join("\n") + "\n").expect("write case file");
    }

    let mut keep = true;
    let shared_out: Vec<&str> = shared_text
        .lines()
        .filter(|line| {
            if let Some(name) = line.strip_prefix("+ ") {
                keep = used_shared.contains(name);
            }
            keep
        })
        .collect();
    fs::write(dst_dir.join("shared.txt"), shared_out.join("\n") + "\n").expect("write shared.txt");
    let mut by_hand_txt = String::new();
    for (file, line, title, why) in &hand_list {
        let _ = writeln!(by_hand_txt, "[{}] {file}:{line} {title}\n    {}", why.group.code(), why.detail);
    }
    fs::write(dst_dir.join("by_hand.txt"), by_hand_txt).expect("write by_hand.txt");
    (summary, hand_list)
}

#[test]
fn convert_commit_by_commit_replaces_v1_policy_and_drops_old_files() {
    let lines = [
        "== simple",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "+ .goodfence/waivers.toml",
        "| schema = 1",
        "+ app.py",
        "| x = 1",
        "-- commit 2: topic",
        "+ app.py",
        "| x = 2",
        "-- HEAD topic",
        "-- run check --ci --target main --json",
        "label same",
        "exit 0",
    ];
    let mut migrator = Migrator::new(PathBuf::from(env!("CARGO_BIN_EXE_goodfence")));
    let Converted::Changed(out) = convert_case(&lines, &BTreeMap::new(), &mut |c, b| migrator.migrate(c, b)).expect("converts") else {
        panic!("expected Changed");
    };
    let joined = out.join("\n");
    assert!(joined.contains("| schema = 2"), "{joined}");
    assert!(!joined.contains("baseline.toml"), "{joined}");
    assert!(!joined.contains("waivers.toml"), "{joined}");
    assert!(joined.contains("+ app.py\n| x = 2"), "{joined}");
}

#[test]
fn convert_classifies_h1_h2_h3_h4_and_already_v2_and_no_policy() {
    let stub = &mut |cfg: Option<&str>, _base: Option<&str>| -> Result<String, String> {
        let cfg = cfg.unwrap_or("");
        if cfg.contains("bad =") {
            return Err("syntax error".into());
        }
        Ok(cfg.replace("schema = 1", "schema = 2"))
    };

    let h1 = [
        "== only-old",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "-- commit 2: topic",
        "+ .goodfence/waivers.toml",
        "| schema = 1",
        "-- HEAD topic",
        "-- run check --json",
        "label same",
        "exit 0",
    ];
    assert_eq!(convert_case(&h1, &BTreeMap::new(), stub).unwrap_err().group, Hand::H1);

    for flag in ["hex", "link", "escaped"] {
        let head = format!("+ .goodfence/config.toml [{flag}]");
        let h2 = ["== special", "-- commit 1: main", &head, "| 7363", "-- HEAD main", "-- run check", "label same", "exit 1"];
        assert_eq!(convert_case(&h2, &BTreeMap::new(), stub).unwrap_err().group, Hand::H2);
    }

    let h3 = [
        "== broken",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| bad =",
        "-- HEAD main",
        "-- run check",
        "label same",
        "exit 1",
    ];
    assert_eq!(convert_case(&h3, &BTreeMap::new(), stub).unwrap_err().group, Hand::H3);

    let h4 = ["== rekey", "-- commit 1: main", "+ a.py", "-- HEAD main", "-- run rekey --preview", "label same", "exit 2 (the command is gone)"];
    assert_eq!(convert_case(&h4, &BTreeMap::new(), stub).unwrap_err().group, Hand::H4);

    let v2 = [
        "== already",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 2",
        "| target = \"main\"",
        "-- HEAD main",
        "-- run check",
        "label same",
        "exit 0",
    ];
    assert_eq!(convert_case(&v2, &BTreeMap::new(), stub).unwrap(), Converted::AlreadyV2);

    let no_pol = ["== none", "-- commit 1: main", "+ a.py", "| x = 1", "-- HEAD main", "-- run check", "label same", "exit 2 (no policy)"];
    assert_eq!(convert_case(&no_pol, &BTreeMap::new(), stub).unwrap(), Converted::NoPolicy);
}

#[test]
fn convert_local_pin_and_index_isolation() {
    let cfg = "schema = 1\nmode = \"local\"\ntarget = \"main\"\n";
    let base = "schema = 1\ndetector = \"goodfence/2\"\n";
    let pin = serde_json::json!({
        "files": {
            ".goodfence/config.toml": { "sha256": sha256_hex(cfg) },
            ".goodfence/baseline.toml": { "sha256": sha256_hex(base) },
        }
    })
    .to_string();
    let pin_line = format!("| {pin}");
    let lines = [
        "== local-pin",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"local\"",
        "| target = \"main\"",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "-- HEAD main",
        "-- index",
        "- .goodfence/config.toml",
        "-- worktree",
        "+ a.py",
        "| x = 1",
        "-- inside .git",
        "+ goodfence-policy-pin.json",
        &pin_line,
        "-- run check --json",
        "label same",
        "exit 0",
    ];
    let mut migrator = Migrator::new(PathBuf::from(env!("CARGO_BIN_EXE_goodfence")));
    let Converted::Changed(out) = convert_case(&lines, &BTreeMap::new(), &mut |c, b| migrator.migrate(c, b)).expect("converts") else {
        panic!("expected Changed");
    };
    let joined = out.join("\n");
    assert!(joined.contains("-- outside\n+ accepted.toml\n| schema = 2"), "{joined}");
    assert!(joined.contains("| mode = \"local\""), "{joined}");
    assert!(!joined.contains("goodfence-policy-pin.json"), "{joined}");
    assert!(joined.contains("-- index\n- .goodfence/config.toml"), "{joined}");
}

#[test]
fn convert_all_writes_folder_without_touching_source() {
    let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("gf-convert-all-{}-{seq}", std::process::id()));
    let (src, dst) = (root.join("src"), root.join("dst"));
    fs::create_dir_all(src.join("cases")).expect("src dir");
    fs::write(src.join("shared.txt"), "+ p\n| schema = 1\n| mode = \"team\"\n| target = \"main\"\n").expect("shared");
    let case_src = "\
== ok
-- commit 1: main
+ .goodfence/config.toml [shared p]
+ a.py
| x = 1
-- HEAD main
-- run check --json
label same
exit 0

== broken
-- commit 1: main
+ .goodfence/config.toml [hex]
| ff
-- HEAD main
-- run check --json
label same
exit 1
";
    fs::write(src.join("cases/sample.txt"), case_src).expect("case");
    let (summary, hand) = convert_all(&src, &dst, Path::new(env!("CARGO_BIN_EXE_goodfence")));
    assert_eq!((summary.converted, summary.by_hand.get(&Hand::H2).copied()), (1, Some(1)));
    assert_eq!(hand.len(), 1);
    assert_eq!(fs::read_to_string(src.join("cases/sample.txt")).expect("src untouched"), case_src);
    let converted = fs::read_to_string(dst.join("cases/sample.txt")).expect("converted");
    assert!(converted.contains("| schema = 2"), "{converted}");
    let by_hand = fs::read_to_string(dst.join("by_hand.txt")).expect("by_hand");
    assert!(by_hand.contains("[H2] sample.txt:11 broken"), "{by_hand}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn convert_preserves_size_loosenings_missing_target_pin_and_dropped_setting() {
    let mut migrator = Migrator::new(PathBuf::from(env!("CARGO_BIN_EXE_goodfence")));
    let mut mig = |c: Option<&str>, b: Option<&str>| migrator.migrate(c, b);

    // 1. Deleting [size] in commit 3 must not be clamped by commit 2's baseline.toml (400/800).
    let widen_cfg = [
        "== widen-cfg",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "| [size]",
        "| warn_lines = 400",
        "| fail_lines = 800",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "| [limits]",
        "| warn_lines = 400",
        "| hard_fail_lines = 800",
        "-- commit 2: topic",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "-- HEAD topic",
        "-- run check --ci --target main --json",
        "label same",
        "exit 1",
    ];
    let Converted::Changed(out) = convert_case(&widen_cfg, &BTreeMap::new(), &mut mig).expect("converts") else {
        panic!("expected Changed");
    };
    let text = out.join("\n");
    let (_, commit2) = text.split_once("-- commit 2: topic").expect("commit 2");
    assert!(!commit2.contains("warn_lines = 400"), "{commit2}");
    assert!(!commit2.contains("fail_lines = 800"), "{commit2}");

    // 2. Raising hard_fail_lines in baseline.toml propagates to v2 [size] fail_lines.
    let widen_base = [
        "== widen-base",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "| [size]",
        "| warn_lines = 1200",
        "| fail_lines = 2500",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "| [limits]",
        "| warn_lines = 1200",
        "| hard_fail_lines = 2500",
        "-- commit 2: topic",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "| [limits]",
        "| warn_lines = 1200",
        "| hard_fail_lines = 5000",
        "-- HEAD topic",
        "-- run check --ci --target main --json",
        "label same",
        "exit 1",
    ];
    let Converted::Changed(out) = convert_case(&widen_base, &BTreeMap::new(), &mut mig).expect("converts") else {
        panic!("expected Changed");
    };
    assert!(out.join("\n").contains("fail_lines = 5000"), "{}", out.join("\n"));

    // 3. No config.toml (no target) must not synthesize target = "main".
    let no_target = [
        "== no-target",
        "-- commit 1: main",
        "+ .goodfence/baseline.toml",
        "| schema = 1",
        "| detector = \"goodfence/2\"",
        "-- HEAD main",
        "-- run check --json",
        "label same",
        "exit 2 (no protected target)",
    ];
    let Converted::Changed(out) = convert_case(&no_target, &BTreeMap::new(), &mut mig).expect("converts") else {
        panic!("expected Changed");
    };
    assert!(!out.join("\n").contains("target = \"main\""), "{}", out.join("\n"));

    // 4. Editing only a v1-only setting (waivable) alongside code goes to H1 instead of dropping silently.
    let drop_waivable = [
        "== drop-waivable",
        "-- commit 1: main",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "| [[layers.forbid]]",
        "| id = \"b\"",
        "| langs = [\"python\"]",
        "| from = [\"a/**\"]",
        "| to = [\"b/**\"]",
        "| waivable = false",
        "| reason = \"x\"",
        "-- commit 2: topic",
        "+ .goodfence/config.toml",
        "| schema = 1",
        "| mode = \"team\"",
        "| target = \"main\"",
        "| [[layers.forbid]]",
        "| id = \"b\"",
        "| langs = [\"python\"]",
        "| from = [\"a/**\"]",
        "| to = [\"b/**\"]",
        "| waivable = true",
        "| reason = \"x\"",
        "+ notes.txt",
        "| hi",
        "-- HEAD topic",
        "-- run check --ci --target main --json",
        "label same",
        "exit 1",
    ];
    assert_eq!(convert_case(&drop_waivable, &BTreeMap::new(), &mut mig).unwrap_err().group, Hand::H1);
}

#[test]
fn finding_records_amount_for_v2_counted_findings_only() {
    let v1_json = serde_json::json!({
        "severity": "HARD FAIL", "rule": "goodfence-suppression-grown",
        "file": "a.py", "line": 1, "symbol": "suppressions.python:pkg",
        "expected": "<= 0", "actual": "3"
    });
    assert_eq!(repo::finding(&v1_json), "HARD FAIL goodfence-suppression-grown a.py:1 suppressions.python:pkg");

    let v2_one = serde_json::json!({
        "severity": "HARD FAIL", "rule": "goodfence-suppression-grown",
        "file": "a.py", "line": 1, "symbol": "ignored codes python",
        "expected": "<= 0", "actual": "1"
    });
    assert_eq!(repo::finding(&v2_one), "HARD FAIL goodfence-suppression-grown a.py:1 ignored codes python");

    let v2_many = serde_json::json!({
        "severity": "HARD FAIL", "rule": "goodfence-layer-forbidden",
        "file": "a.ts", "line": 1, "symbol": "layer imports jsts",
        "expected": "<= 0", "actual": "604"
    });
    assert_eq!(repo::finding(&v2_many), "HARD FAIL goodfence-layer-forbidden a.ts:1 layer imports jsts +604");

    let v2_sarif = serde_json::json!({
        "level": "error", "ruleId": "goodfence-layer-forbidden",
        "message": { "text": "layer imports jsts: expected <= 0, actual 4 (details)" },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "a.ts" }, "region": { "startLine": 1 } } }]
    });
    assert_eq!(repo::finding(&v2_sarif), "error goodfence-layer-forbidden a.ts:1 +4");
}

fn dump_folder(dir: &Path, engine: &[String], workers: usize) -> Vec<serde_json::Value> {
    let shared = case::read_shared(&dir.join("shared.txt"));
    let mut paths: Vec<_> = fs::read_dir(dir.join("cases")).expect("cases").map(|e| e.expect("e").path()).collect();
    paths.sort();
    let mut cases = Vec::new();
    for path in paths {
        let name = path.file_name().expect("n").to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).expect("t");
        cases.extend(case::read_cases(&name, &text, &shared));
    }
    let scratch = std::env::temp_dir().join(format!("gf-v2-run-{}", std::process::id()));
    fs::create_dir_all(&scratch).expect("scratch");
    let next = AtomicUsize::new(0);
    let rows = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(c) = cases.get(i) else { break };
                    let repo_dir = scratch.join(i.to_string());
                    let built = Built::new(c, repo_dir.clone());
                    let out: Vec<_> = c
                        .runs
                        .iter()
                        .enumerate()
                        .map(|(run_idx, run): (usize, &Run)| {
                            let (answer, reason) = built.ask(engine, run);
                            serde_json::json!({
                                "file": c.file, "title": c.title, "run_idx": run_idx,
                                "line": run.line, "args": run.args, "label": run.label,
                                "answer": answer, "reason": reason,
                            })
                        })
                        .collect();
                    let _ = fs::remove_dir_all(&repo_dir);
                    rows.lock().expect("lock").insert(i, out);
                }
            });
        }
    });
    let _ = fs::remove_dir_all(&scratch);
    rows.into_inner().expect("lock").into_values().flatten().collect()
}

#[test]
#[ignore = "reproducer: GOLDEN_ENGINE=<bin> GOLDEN_V2_OUT=<dir> cargo test --manifest-path rust/Cargo.toml --locked --test golden -- --ignored --nocapture convert_and_diff"]
fn convert_and_diff() {
    let out_dir = PathBuf::from(std::env::var("GOLDEN_V2_OUT").expect("set GOLDEN_V2_OUT"));
    let engine_bin = std::env::var("GOLDEN_ENGINE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/golden");
    let converted_dir = out_dir.join("converted");
    if converted_dir.exists() {
        fs::remove_dir_all(&converted_dir).expect("clear old converted dir");
    }
    let (summary, hand_list) = convert_all(&src_dir, &converted_dir, Path::new(&engine_bin));
    let engine = vec![engine_bin.clone()];
    let before = dump_folder(&src_dir, &engine, 3);
    let after = dump_folder(&converted_dir, &engine, 3);
    let write_jsonl = |path: PathBuf, rows: &[serde_json::Value]| {
        fs::write(path, rows.iter().map(|r| r.to_string() + "\n").collect::<String>()).expect("write jsonl");
    };
    write_jsonl(out_dir.join("before.jsonl"), &before);
    write_jsonl(out_dir.join("after.jsonl"), &after);

    let mut turned: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (b, a) in before.iter().zip(&after) {
        if b["answer"] != a["answer"] {
            let key = format!("{}:{} {}", b["file"].as_str().unwrap_or(""), b["line"], b["title"].as_str().unwrap_or(""));
            turned.insert(key, serde_json::json!({ "before": b["answer"], "after": a["answer"], "reason": a["reason"] }));
        }
    }
    let snap = serde_json::json!({
        "engine": engine_bin,
        "converted": summary.converted, "already_v2": summary.already_v2, "no_policy": summary.no_policy,
        "by_hand": {
            "H1": summary.by_hand.get(&Hand::H1).copied().unwrap_or(0),
            "H2": summary.by_hand.get(&Hand::H2).copied().unwrap_or(0),
            "H3": summary.by_hand.get(&Hand::H3).copied().unwrap_or(0),
            "H4": summary.by_hand.get(&Hand::H4).copied().unwrap_or(0),
        },
        "by_hand_cases": hand_list.iter().map(|(f, l, t, w)| format!("[{}] {f}:{l} {t}: {}", w.group.code(), w.detail)).collect::<Vec<_>>(),
        "runs": before.len(), "same": before.len() - turned.len(), "turned": turned,
    });
    let snap_path = out_dir.join("snapshot.json");
    let prev_path = std::env::var("GOLDEN_V2_PREV").map(PathBuf::from).unwrap_or_else(|_| snap_path.clone());
    let prev: Option<serde_json::Value> = fs::read_to_string(&prev_path).ok().and_then(|s| serde_json::from_str(&s).ok());
    fs::write(&snap_path, serde_json::to_string_pretty(&snap).expect("json")).expect("write snapshot");
    println!(
        "v2-diff engine={engine_bin} converted={} already_v2={} no_policy={} by_hand={:?} runs={} same={} turned={}",
        summary.converted, summary.already_v2, summary.no_policy, summary.by_hand, before.len(), before.len() - turned.len(), turned.len()
    );
    if let Some(prev) = prev {
        let old = prev["turned"].as_object().cloned().unwrap_or_default();
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        for (k, v) in &turned {
            match old.get(k) {
                None => added.push((k, v)),
                Some(ov) if ov["after"] != v["after"] || ov["before"] != v["before"] => changed.push((k, ov, v)),
                _ => {}
            }
        }
        for (k, ov) in &old {
            if !turned.contains_key(k) {
                removed.push((k, ov));
            }
        }
        println!("diff vs prev ({}): +{} added, -{} removed, ~{} changed", prev["engine"], added.len(), removed.len(), changed.len());
        for (k, v) in added {
            println!("  + {k}\n      before: {}\n      after:  {}", v["before"], v["after"]);
        }
        for (k, ov) in removed {
            println!("  - {k}\n      was:    {}", ov["after"]);
        }
        for (k, ov, v) in changed {
            println!("  ~ {k}\n      prev:   {}\n      now:    {}", ov["after"], v["after"]);
        }
    }
}
