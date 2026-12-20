#![forbid(unsafe_code)]
//! Read-only historical `policy status` renderer and repository-structure boundary checks.
//! Strictly decoupled from policy discovery, selection, and authority mutation.

use crate::authority::FILES;
use crate::custody::paths::fold_key;
use crate::git::{self, Dir, admin::Admin};
use crate::graph::sha256;
use crate::stop::{authority::discover_git_toplevel, safe_display_text};
use crate::supervisor::parse_strict_json;
use crate::types::{DirEntryMeta, EntryKind, FileIdentity};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

pub const PIN_FILE: &str = "goodfence-policy-pin.json";
pub const USAGE: &str = "usage: goodfence policy status [-h] --root ROOT";
const MAX_HEAD_BYTES: u64 = 8192;
const MAX_PIN_BYTES: u64 = 1 << 20;
const MAX_POLICY_BYTES: u64 = 16 << 20;

/// One document row inside a schema-1 local policy pin record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinEntry {
    pub present: bool,
    pub mode: Option<String>,
    pub sha256: Option<String>,
}

impl PinEntry {
    /// Format matching Python's `policy_pins.py` drift summary (`mode=... sha=...`).
    pub fn summary(&self) -> String {
        let mode = self.mode.as_deref().unwrap_or("None");
        let sha = self
            .sha256
            .as_deref()
            .map_or("absent", |hex| &hex[..hex.len().min(12)]);
        format!("mode={mode} sha={sha}")
    }
}

/// Strictly decoded schema-1 local policy pin record (`goodfence-policy-pin.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPolicyPin {
    pub schema: u64,
    pub files: BTreeMap<String, PinEntry>,
}

impl LocalPolicyPin {
    /// Rejects non-UTF-8, duplicate keys, trailing bytes, unknown/missing keys,
    /// non-integer schema (including booleans/floats), invalid modes, and bad hashes.
    pub fn decode_strict(raw: &[u8]) -> Result<Self, &'static str> {
        let Value::Object(root) = parse_strict_json(raw).map_err(|_| "invalid JSON record")? else {
            return Err("record must be a JSON object");
        };
        if root.len() != 2 {
            return Err("record must contain exact schema and files fields");
        }
        let schema = match root.get("schema") {
            Some(Value::Number(n)) if n.as_u64() == Some(1) => 1,
            _ => return Err("unsupported or missing schema version"),
        };
        let Some(Value::Object(raw_files)) = root.get("files") else {
            return Err("missing or invalid files object");
        };
        if raw_files.len() != FILES.len() {
            return Err("files object must name exactly four policy documents");
        }
        let mut files = BTreeMap::new();
        for &path in &FILES {
            let Some(Value::Object(row)) = raw_files.get(path) else {
                return Err("missing or invalid policy document entry");
            };
            if row.len() != 3 {
                return Err("policy document entry must have exact present, mode, sha256 fields");
            }
            let Some(Value::Bool(present)) = row.get("present") else {
                return Err("entry present field must be boolean");
            };
            let mode = match row.get("mode") {
                Some(Value::Null) => None,
                Some(Value::String(s)) if matches!(s.as_str(), "100644" | "100755") => {
                    Some(s.clone())
                }
                _ => return Err("invalid entry mode"),
            };
            let digest = match row.get("sha256") {
                Some(Value::Null) => None,
                Some(Value::String(s)) if is_lower_sha256_hex(s) => Some(s.clone()),
                _ => return Err("invalid entry sha256"),
            };
            if *present != mode.is_some() || *present != digest.is_some() {
                return Err("inconsistent entry presence metadata");
            }
            files.insert(
                path.to_owned(),
                PinEntry {
                    present: *present,
                    mode,
                    sha256: digest,
                },
            );
        }
        Ok(Self { schema, files })
    }
}

/// One differing policy file observed against the recorded pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftRow {
    pub path: &'static str,
    pub expected: PinEntry,
    pub actual: PinEntry,
}

/// Complete read-only observation snapshot ready for pure display rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusObservation {
    pub pin_display_path: String,
    pub drift: Vec<DriftRow>,
    identities: Vec<FileIdentity>,
}

/// Pure output bundle (stdout, stderr, exit code) without performing I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Classified CLI arguments for `goodfence policy status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatusCliAction<'a> {
    Help,
    Usage,
    Unsupported(&'a str),
    Run(&'a str),
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_unborn_head(head: &[u8]) -> bool {
    let Some(rest) = head.strip_prefix(b"ref: refs/heads/") else {
        return false;
    };
    let rest = rest
        .strip_suffix(b"\r\n")
        .or_else(|| rest.strip_suffix(b"\n"))
        .unwrap_or(rest);
    let Ok(branch) = std::str::from_utf8(rest) else {
        return false;
    };
    !branch.is_empty()
        && !branch.contains("..")
        && !branch.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn lookup_entry(
    rows: &[DirEntryMeta],
    name: &str,
    kind: EntryKind,
) -> Result<Option<FileIdentity>, &'static str> {
    let wanted_fold = fold_key(name);
    let mut found = None;
    for row in rows {
        let Ok(entry_name) = std::str::from_utf8(&row.raw_name) else {
            continue;
        };
        if fold_key(entry_name) != wanted_fold {
            continue;
        }
        if entry_name != name {
            return Err("ambiguous or case-clashing entry");
        }
        if row.kind != kind {
            return Err("ambiguous or linked entry");
        }
        if found.replace(row.identity).is_some() {
            return Err("duplicate directory entry");
        }
    }
    Ok(found)
}

fn read_single_regular(
    dir: &Dir,
    rows: &[DirEntryMeta],
    name: &str,
    limit: u64,
) -> Result<(Vec<u8>, FileIdentity), &'static str> {
    let id = lookup_entry(rows, name, EntryKind::File)?.ok_or("absent file")?;
    let (data, observed) =
        git::read(dir, name, Some(&id), limit).map_err(|_| "unreadable or changed file")?;
    verify_unlinked_regular(dir, name, &observed)?;
    Ok((data, observed))
}

#[cfg(unix)]
fn verify_unlinked_regular(
    dir: &Dir,
    name: &str,
    observed: &FileIdentity,
) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    let st = dir
        .path()
        .join(name)
        .symlink_metadata()
        .map_err(|_| "lost file")?;
    if st.nlink() != 1
        || !st.is_file()
        || u128::from(st.dev()) != observed.volume_id
        || u128::from(st.ino()) != observed.file_id
    {
        return Err("linked or replaced file");
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_unlinked_regular(
    _dir: &Dir,
    _name: &str,
    _observed: &FileIdentity,
) -> Result<(), &'static str> {
    Err("unsupported platform link verification")
}

/// Observe one checkout root purely read-only without selecting or mutating authority.
pub fn observe_root(root: &Path) -> Result<StatusObservation, &'static str> {
    let top = discover_git_toplevel(root).map_err(|_| "unsupported or missing folder")?;
    let parent = root.parent().ok_or("repository required")?;
    if top.as_deref() != Some(root)
        || discover_git_toplevel(parent)
            .map_err(|_| "uncertain ancestry")?
            .is_some()
    {
        return Err("expected an unambiguous top-level checkout");
    }
    let admin = Admin::open(root).map_err(|_| "unsupported repository binding")?;
    if !admin.matches_environment() || admin.git.path() != root.join(".git") {
        return Err("expected own same-directory repository");
    }
    let contents = admin
        .root
        .read_dir_entries()
        .map_err(|_| "unreadable root")?;
    let dir_id = |name| {
        lookup_entry(&contents, name, EntryKind::Dir)?.ok_or("missing directory")
    };
    let gf_dir = admin
        .root
        .open_child_dir(".goodfence")
        .map_err(|_| "missing or linked document folder")?;
    let mut ids = vec![admin.root.dir_identity().map_err(|_| "lost root")?];
    for (name, handle) in [(".git", &admin.git), (".goodfence", &gf_dir)] {
        let id = dir_id(name)?;
        if id != handle.dir_identity().map_err(|_| "lost directory")? {
            return Err("changed folder");
        }
        ids.push(id);
    }
    let slots = admin
        .git
        .read_dir_entries()
        .map_err(|_| "unreadable slot directory")?;
    // A .git marker alone does not establish a checkout. Unborn branches remain
    // valid symbolic HEADs; their target is never used to select a policy.
    for name in ["refs", "objects"] {
        ids.push(lookup_entry(&slots, name, EntryKind::Dir)?.ok_or("incomplete repository")?);
    }
    let (head, head_id) =
        read_single_regular(&admin.git, &slots, "HEAD", MAX_HEAD_BYTES).map_err(|_| "invalid HEAD")?;
    if admin
        .try_resolve("HEAD")
        .map_err(|_| "unreadable HEAD")?
        .is_none()
        && !is_valid_unborn_head(&head)
    {
        return Err("invalid HEAD");
    }
    ids.push(head_id);
    let (pin_bytes, pin_id) = read_single_regular(&admin.git, &slots, PIN_FILE, MAX_PIN_BYTES)
        .map_err(|_| "missing, unreadable or ambiguous own record")?;
    ids.push(pin_id);
    let pin = LocalPolicyPin::decode_strict(&pin_bytes).map_err(|_| "invalid typed record")?;
    let documents = gf_dir
        .read_dir_entries()
        .map_err(|_| "unreadable document folder")?;
    let mut drift = Vec::new();
    for &path in &FILES {
        let expected = pin.files.get(path).ok_or("incomplete record")?;
        if expected.sha256.is_none() {
            return Err("record must name four regular files");
        }
        let name = path.strip_prefix(".goodfence/").ok_or("unknown document")?;
        let (data, doc_id) = read_single_regular(&gf_dir, &documents, name, MAX_POLICY_BYTES)?;
        let mode = match doc_id.mode {
            0o100644 => "100644",
            0o100755 => "100755",
            _ => return Err("invalid mode"),
        };
        let actual = PinEntry {
            present: true,
            mode: Some(mode.into()),
            sha256: Some(sha256(&data)),
        };
        if &actual != expected {
            drift.push(DriftRow {
                path,
                expected: expected.clone(),
                actual,
            });
        }
        ids.push(doc_id);
    }
    let pin_path = root.join(".git").join(PIN_FILE);
    let pin_display_path = safe_display_text(pin_path.to_str().ok_or("nontext path")?);
    Ok(StatusObservation {
        pin_display_path,
        drift,
        identities: ids,
    })
}

/// Pure renderer turning an already-observed snapshot into exact historical status text.
pub fn render_observation(obs: &StatusObservation) -> StatusOutput {
    if obs.drift.is_empty() {
        return StatusOutput {
            exit_code: 0,
            stdout: format!(
                "goodfence policy status: OK (pin matches at {})\n",
                obs.pin_display_path
            ),
            stderr: String::new(),
        };
    }
    let mut out = format!(
        "goodfence policy status: DRIFT ({} file(s) differ from pin)\n",
        obs.drift.len()
    );
    for row in &obs.drift {
        out.push_str(&format!(
            "  - {}: expected {}, actual {}\n",
            row.path,
            row.expected.summary(),
            row.actual.summary()
        ));
    }
    StatusOutput {
        exit_code: 1,
        stdout: out,
        stderr: String::new(),
    }
}

/// Pure renderer for fail-closed refusals.
pub fn render_refusal(reason: &str) -> StatusOutput {
    StatusOutput {
        exit_code: 2,
        stdout: String::new(),
        stderr: format!(
            "goodfence policy status: refused {}\n",
            safe_display_text(reason)
        ),
    }
}

/// Observe twice to reject concurrent churn during display, then render purely.
pub fn status_for_path(path: &str) -> StatusOutput {
    let Ok(root) = std::path::absolute(path) else {
        return render_refusal("invalid root");
    };
    let first = match observe_root(&root) {
        Ok(obs) => obs,
        Err(reason) => return render_refusal(reason),
    };
    let second = match observe_root(&root) {
        Ok(obs) => obs,
        Err(reason) => return render_refusal(reason),
    };
    if first != second {
        return render_refusal("changed during display");
    }
    render_observation(&first)
}

/// Classify `goodfence policy status ...` argv slices without performing I/O.
pub fn parse_status_args(args: &[String]) -> StatusCliAction<'_> {
    let [verb, sub, tail @ ..] = args else {
        return StatusCliAction::Usage;
    };
    if verb != "policy" || sub != "status" {
        return StatusCliAction::Unsupported(verb.as_str());
    }
    let path = match tail {
        [h] if h == "-h" || h == "--help" => return StatusCliAction::Help,
        [opt, val] if opt == "--root" && !val.starts_with('-') => Some(val.as_str()),
        [single] => single.strip_prefix("--root="),
        _ => None,
    };
    match path.filter(|s| !s.is_empty()) {
        Some(p) => StatusCliAction::Run(p),
        None => StatusCliAction::Usage,
    }
}

/// UTF-8-strict wrapper over `OsString` argv slices (refuses raw non-UTF-8 bytes).
pub fn status_for_os_args(args: &[OsString]) -> StatusOutput {
    let mut decoded = Vec::with_capacity(args.len());
    for raw in args {
        let Some(s) = raw.to_str() else {
            return render_refusal("non-UTF-8 argument");
        };
        decoded.push(s.to_owned());
    }
    match parse_status_args(&decoded) {
        StatusCliAction::Help => StatusOutput {
            exit_code: 0,
            stdout: format!("{USAGE}\n"),
            stderr: String::new(),
        },
        StatusCliAction::Usage => StatusOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("{USAGE}\n"),
        },
        StatusCliAction::Unsupported(verb) => StatusOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "goodfence-unsupported-native: {}\n",
                safe_display_text(verb)
            ),
        },
        StatusCliAction::Run(path) => status_for_path(path),
    }
}

/// Print-and-return entry point matching Snapshot E's CLI surface (ready for integrator wiring).
pub fn dispatch(args: &[String]) -> i32 {
    let output = match parse_status_args(args) {
        StatusCliAction::Help => StatusOutput {
            exit_code: 0,
            stdout: format!("{USAGE}\n"),
            stderr: String::new(),
        },
        StatusCliAction::Usage => StatusOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("{USAGE}\n"),
        },
        StatusCliAction::Unsupported(verb) => StatusOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "goodfence-unsupported-native: {}\n",
                safe_display_text(verb)
            ),
        },
        StatusCliAction::Run(path) => status_for_path(path),
    };
    if !output.stdout.is_empty() {
        print!("{}", output.stdout);
    }
    if !output.stderr.is_empty() {
        eprint!("{}", output.stderr);
    }
    output.exit_code
}
