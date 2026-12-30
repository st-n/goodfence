//! Data-driven baseline of repository owner and permission answers across all commands, plus healthy twins.
//!
//! Each row records the 0.18.0 answer, today's answer, and whether the row is decided (`d`), an open vote (`v`),
//! or a step back (`b`). The test asserts today's answer and the exact step-back count so later steps flip rows
//! rather than editing test logic.
#![cfg(target_os = "linux")] // Other owners and shared groups are stood in for by a preload.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.

#[path = "support/repo.rs"]
mod support;

use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use support::text;

const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
const CMDS: [&str; 6] = ["attach", "check", "ci", "doctor", "prepush", "stop"];
const WORKERS: usize = 8;
const EXPECTED_STEP_BACKS: usize = 0;

/// `GF_FOREIGN` marks `dev:ino` entries as owned by uid 4242; `GF_SHARED` marks `dev:ino` entries with gid 4242.
const SHIM: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
static int has_id(const char *env, dev_t dev, ino_t ino) {
    char *all = getenv(env), word[64];
    if (!all || !*all) return 0;
    snprintf(word, sizeof word, " %llu:%llu ", (unsigned long long)dev, (unsigned long long)ino);
    return strstr(all, word) != NULL;
}
#define PATCH(dev, ino, u, g) do { \
    if (has_id("GF_FOREIGN", dev, ino)) u = 4242; \
    if (has_id("GF_SHARED", dev, ino)) g = 4242; \
} while (0)
#define WRAP(name, params, args) \
    int name params { \
        static int (*real) params; \
        if (!real) real = dlsym(RTLD_NEXT, #name); \
        int rc = real args; \
        if (rc == 0) PATCH(b->st_dev, b->st_ino, b->st_uid, b->st_gid); \
        return rc; \
    }
#define TRIPLE(name, kind) \
    WRAP(name, (const char *p, struct kind *b), (p, b)) \
    WRAP(l##name, (const char *p, struct kind *b), (p, b)) \
    WRAP(f##name, (int f, struct kind *b), (f, b))
TRIPLE(stat, stat)
TRIPLE(stat64, stat64)
WRAP(fstatat, (int f, const char *p, struct stat *b, int g), (f, p, b, g))
WRAP(fstatat64, (int f, const char *p, struct stat64 *b, int g), (f, p, b, g))
int statx(int f, const char *p, int g, unsigned int mask, struct statx *b) {
    static int (*real)(int, const char *, int, unsigned int, struct statx *);
    if (!real) real = dlsym(RTLD_NEXT, "statx");
    int rc = real(f, p, g, mask, b);
    if (rc == 0) PATCH(makedev(b->stx_dev_major, b->stx_dev_minor), b->stx_ino, b->stx_uid, b->stx_gid);
    return rc;
}
"#;

fn shim() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("owner-rule-shim-{}", std::process::id()));
        let (src, lib) = (base.with_extension("c"), base.with_extension("so"));
        fs::write(&src, SHIM).unwrap();
        let ok = Command::new("cc").args(["-shared", "-fPIC", "-O1", "-o"]).arg(&lib).arg(&src).arg("-ldl").status();
        assert!(ok.is_ok_and(|s| s.success()), "cc builds preload shim");
        lib
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Decided,
    OpenVote,
    StepBack,
}

/// Columns: `[attach, check, ci, doctor, prepush, stop]`.
/// Cell format: `"<0.18.0>><today>:<mark>"` with `<healthy>/<faulty>` pairs, or `"-"` when omitted.
const TABLE: &[(&str, [&str; 6])] = &[
    // A mount includes the Git settings, even where Git itself trusts the checkout.
    ("mount_foreign",             ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("mount_safe_foreign",        ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    // A Git pointer selects a folder. A link in the index contributes only its text.
    ("git_way_link_foreign",      ["2/2>0/2:d", "0/0>0/2:d", "0/0>0/2:d", "0/0>0/1:d", "0/0>0/2:d", "O/O>A/O:d"]),
    ("tracked_link_foreign",      ["0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    // Repository configuration
    ("config_666",                ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("config_foreign",            ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    // Repository and Git directories (sticky and foreign)
    ("checkout_foreign1777",      ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("common_1777",               ["0/0>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/2:d", "A/A>A/O:d"]),
    ("common_foreign1777",        ["0/2>0/2:d", "0/0>0/2:d", "0/0>0/2:d", "0/0>0/1:d", "0/0>0/2:d", "A/O>A/O:d"]),
    ("common_foreign",            ["0/2>0/2:d", "0/0>0/2:d", "0/0>0/2:d", "0/0>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("dotgit_foreign1777",        ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("entry_foreign1777",         ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("info_foreign1777",          ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/A>A/A:v"]),
    ("info_foreign",              ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/A>A/A:v"]),
    ("parent_foreign1777",        ["0/0>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/1:d", "0/0>0/0:d", "A/A>A/O:d"]),
    ("parent_foreign",            ["0/2>0/2:d", "0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("worktrees_foreign1777",     ["0/0>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/1:d", "0/0>0/0:d", "A/A>A/O:d"]),
    ("worktrees_foreign",         ["0/2>0/2:d", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/O>A/O:d"]),
    // Attachment marker, local policy pin, and policy folder/file
    ("marker_666",                ["0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("marker_foreign",            ["0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("pin_666",                   ["2/2>0/0:d", "0/1>0/1:d", "1/1>1/1:d", "0/0>0/0:d", "0/2>2/2:d", "A/B>A/B:d"]),
    ("pin_foreign",               ["2/2>0/0:d", "0/1>0/1:d", "1/1>1/1:d", "0/0>0/0:d", "0/2>2/2:d", "A/B>A/B:d"]),
    ("policydir_777",             ["0/2>0/2:d", "0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/O>A/O:d"]),
    ("policydir_foreign",         ["0/2>0/2:d", "0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/O>A/O:d"]),
    ("policyfile_666",            ["0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("policyfile_foreign",        ["0/2>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    // Written pointer paths that leave an intermediate directory through `..`
    ("commondir_way_777",         ["0/2>0/2:d", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/O>A/O:d"]),
    ("commondir_way_foreign",     ["0/2>0/2:d", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/O>A/O:d"]),
    ("gitfile_way_777",           ["0/2>0/2:d", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/O>A/O:d"]),
    ("gitfile_way_foreign",       ["0/2>0/2:d", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/O>A/O:d"]),
    // Bare repository and user Git configuration
    ("bare_gitconfig_666",        ["2/2>2/2:d", "1/1>2/2:d", "2/2>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/A>A/A:d"]),
    ("bare_gitconfig_foreign",    ["2/2>2/2:d", "1/1>2/2:d", "2/2>0/0:d", "0/0>0/0:d", "0/2>0/2:d", "A/A>A/A:d"]),
    ("user_gitconfig_666",        ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    ("user_gitconfig_foreign",    ["0/2>0/2:d", "0/2>0/2:d", "0/2>0/2:d", "0/1>0/1:d", "0/2>0/2:d", "A/O>A/O:d"]),
    // User-named files, home directory, and linked user configuration
    ("user_attributes_666",       ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "A/A>A/A:v"]),
    ("user_attributes_foreign",   ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "A/A>A/A:v"]),
    ("user_excludes_666",         ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "A/A>A/A:v"]),
    ("user_excludes_foreign",     ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:v", "A/A>A/A:v"]),
    ("home_777",                  ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/A>A/A:v"]),
    ("home_foreign",              ["0/0>0/0:v", "0/0>0/0:v", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:v", "A/A>A/A:v"]),
    ("gitconfig_linkdir_777",     ["2/2>0/2:d", "2/2>0/2:d", "2/2>0/2:d", "1/1>0/1:d", "2/2>0/2:d", "O/O>A/O:d"]),
    ("gitconfig_linkdir_foreign", ["2/2>0/2:d", "2/2>0/2:d", "2/2>0/2:d", "1/1>0/1:d", "2/2>0/2:d", "O/O>A/O:d"]),
    ("gitconfig_link_foreign",    ["2/2>0/2:d", "2/2>0/2:d", "2/2>0/2:d", "1/1>0/1:d", "2/2>0/2:d", "O/O>A/O:d"]),
    // Group-writable checkouts (private group vs shared group)
    ("clone_002",                 ["0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("shared_group",              ["0/0>0/2:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/1:d", "0/0>0/0:d", "A/A>A/O:d"]),
    ("submodule_002",             ["0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("worktree_002",              ["0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    // Source file and inner folder (plain checkout, and with layer rules active)
    ("source_file_666",           ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("source_file_foreign",       ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("inner_dir_777",             ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("inner_dir_foreign",         ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("layer_source_file_666",     ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("layer_source_file_foreign", ["-",         "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/A>A/A:d"]),
    ("layer_inner_dir_777",       ["-",         "0/1>0/1:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/B>A/B:d"]),
    ("layer_inner_dir_foreign",   ["-",         "0/1>0/1:d", "0/0>0/0:d", "0/0>0/0:d", "0/0>0/0:d", "A/B>A/B:d"]),
];

fn parse_cell(cell: &str) -> Option<(&str, &str, Mark)> {
    if cell == "-" {
        return None;
    }
    let (answers, mark) = cell.split_once(':').expect("cell has :mark");
    let (old, today) = answers.split_once('>').expect("cell has old>today");
    let mark = match mark {
        "d" => Mark::Decided,
        "v" => Mark::OpenVote,
        "b" => Mark::StepBack,
        other => panic!("unknown mark {other}"),
    };
    Some((old, today, mark))
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_dir(tag: &str) -> TempDir {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-owner-rule-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    TempDir(base)
}

fn sh_git(cwd: &Path, umask: &str, args: &[&str]) {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &format!("umask {umask}; exec git \"$@\""), "sh"])
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "D")
        .env("GIT_AUTHOR_EMAIL", "d@example.invalid")
        .env("GIT_COMMITTER_NAME", "D")
        .env("GIT_COMMITTER_EMAIL", "d@example.invalid")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("XDG_CONFIG_HOME");
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
}

fn copy_tree(src: &Path, dst: &Path) {
    let out = Command::new("cp").args(["-a"]).arg(src).arg(dst).output().unwrap();
    assert!(out.status.success(), "cp -a: {}", text(&out.stderr));
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn id_word(path: &Path) -> String {
    let st = path.symlink_metadata().unwrap();
    format!(" {}:{} ", st.dev(), st.ino())
}

fn collect_tree_ids(root: &Path, out: &mut String, chmod_gw: bool, setgid_dirs: bool) {
    out.push_str(&id_word(root));
    let meta = root.symlink_metadata().unwrap();
    if chmod_gw && !meta.file_type().is_symlink() {
        let add = if meta.is_dir() && setgid_dirs { 0o2020 } else { 0o0020 };
        set_mode(root, (meta.mode() & 0o7777) | add);
    }
    if meta.is_dir() {
        for entry in fs::read_dir(root).unwrap() {
            collect_tree_ids(&entry.unwrap().path(), out, chmod_gw, setgid_dirs);
        }
    }
}

struct Seeds {
    _root: TempDir,
    team: PathBuf,
    local: PathBuf,
    layers: PathBuf,
}

fn build_seed(root: &Path, name: &str, mode: &str, extra_config: &str) -> PathBuf {
    let repo = root.join(name);
    fs::create_dir_all(repo.join("sub")).unwrap();
    sh_git(&repo, "022", &["init", "-q", "-b", "main"]);
    fs::write(repo.join("app.py"), "x = 1\n").unwrap();
    fs::write(repo.join("sub/mod.py"), "y = 1\n").unwrap();
    sh_git(&repo, "022", &["add", "."]);
    sh_git(&repo, "022", &["commit", "-qm", "base"]);
    fs::create_dir_all(repo.join(".goodfence")).unwrap();
    let cfg = format!("schema = 1\nmode = \"{mode}\"\ntarget = \"main\"\nlanguages = \"auto\"\n{extra_config}");
    fs::write(repo.join(".goodfence/config.toml"), &cfg).unwrap();
    fs::write(repo.join(".goodfence/baseline.toml"), "schema = 1\ndetector = \"goodfence/2\"\n").unwrap();
    if mode == "local" {
        fs::create_dir_all(repo.join(".git/info")).unwrap();
        let mut ex = fs::read_to_string(repo.join(".git/info/exclude")).unwrap_or_default();
        ex.push_str("\n/.goodfence/\n");
        fs::write(repo.join(".git/info/exclude"), ex).unwrap();
        let row = |file: &str| {
            let p = repo.join(".goodfence").join(file);
            if !p.exists() {
                return format!("\".goodfence/{file}\": {{\"mode\": null, \"present\": false, \"sha256\": null}}");
            }
            let hex: String = Sha256::digest(fs::read(&p).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
            format!("\".goodfence/{file}\": {{\"mode\": \"100644\", \"present\": true, \"sha256\": \"{hex}\"}}")
        };
        let rows = ["baseline.toml", "config.toml", "variants.toml", "waivers.toml"].map(row).join(", ");
        fs::write(repo.join(".git/goodfence-policy-pin.json"), format!("{{\"files\": {{{rows}}}, \"schema\": 1}}")).unwrap();
        fs::write(repo.join(".git/goodfence-attached.json"), "{\"mode\":\"local\",\"schema\":1,\"target\":\"main\"}\n").unwrap();
    } else {
        sh_git(&repo, "022", &["add", "-A"]);
        sh_git(&repo, "022", &["commit", "-qm", "policy"]);
        let home = root.join(format!("h_{name}"));
        fs::create_dir_all(&home).unwrap();
        set_mode(&home, 0o700);
        let out = Command::new("/bin/sh")
            .args(["-c", "umask 022; exec \"$@\"", "sh", BIN, "attach", "--target", "main"])
            .current_dir(&repo)
            .env("HOME", &home)
            .env("GOODFENCE_STATE_DIR", root.join(format!("st_{name}")))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(out.status.success(), "seed attach {name}: {}", text(&out.stderr));
    }
    sh_git(&repo, "022", &["checkout", "-qb", "topic"]);
    fs::write(repo.join("app.py"), "x = 2\n").unwrap();
    fs::write(repo.join("sub/mod.py"), "y = 2\n").unwrap();
    sh_git(&repo, "022", &["add", "."]);
    sh_git(&repo, "022", &["commit", "-qm", "topic"]);
    sh_git(&repo, "022", &["update-ref", "refs/remotes/origin/main", "main"]);
    sh_git(&repo, "022", &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    repo
}

fn seeds() -> Seeds {
    let root = fresh_dir("seeds");
    let layer = "\n[[layers.forbid]]\nid = \"no-sub-to-app\"\nlangs = [\"python\"]\nfrom = [\"sub/**\"]\nto = [\"app.py\"]\nreason = \"boundary\"\n";
    let team = build_seed(&root.0, "team", "team", "");
    let local = build_seed(&root.0, "local", "local", "");
    let layers = build_seed(&root.0, "layers", "team", layer);
    Seeds { _root: root, team, local, layers }
}

struct Fixture {
    _dir: TempDir,
    run_at: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    state: PathBuf,
    foreign: String,
    shared: String,
}

fn make_fixture(seeds: &Seeds, case: &str, bad: bool) -> Fixture {
    let dir = fresh_dir("case");
    let b = &dir.0;
    let (home, tmp, state, p) = (b.join("home"), b.join("tmp"), b.join("state"), b.join("p"));
    for (d, mode) in [(&home, 0o700), (&tmp, 0o700), (&p, 0o755)] {
        fs::create_dir_all(d).unwrap();
        set_mode(d, mode);
    }
    fs::write(home.join(".gitconfig"), "[user]\n\tname = D\n").unwrap();
    set_mode(&home.join(".gitconfig"), 0o644);
    let seed = if case.starts_with("pin_") {
        &seeds.local
    } else if case.starts_with("layer_") {
        &seeds.layers
    } else {
        &seeds.team
    };
    let m = p.join("main");
    copy_tree(seed, &m);
    let mut run_at = m.clone();
    let (mut foreign, mut shared) = (String::new(), String::new());
    let how = case.rsplit('_').next().unwrap();
    let mut spoil = |target: &Path| {
        if !bad {
            return;
        }
        match how {
            "foreign" => foreign.push_str(&id_word(target)),
            "foreign1777" => {
                set_mode(target, 0o1777);
                foreign.push_str(&id_word(target));
            }
            "666" => set_mode(target, 0o666),
            "777" => set_mode(target, 0o777),
            "1777" => set_mode(target, 0o1777),
            other => panic!("unexpected spoil kind {other} for {case}"),
        }
    };
    let linked = |m: &Path, p: &Path, umask: &str| -> PathBuf {
        let wt = p.join("wt");
        sh_git(m, umask, &["worktree", "add", "-q", "-b", "wtb", wt.to_str().unwrap(), "topic"]);
        wt
    };

    match case {
        "mount_foreign" | "mount_safe_foreign" => {
            if case == "mount_safe_foreign" {
                fs::write(home.join(".gitconfig"), format!("[safe]\n\tdirectory = {}\n", m.display())).unwrap();
            }
            if bad {
                collect_tree_ids(&m, &mut foreign, false, false);
            }
        }
        "git_way_link_foreign" => {
            run_at = linked(&m, &p, "022");
            symlink("main", p.join("alias")).unwrap();
            fs::write(run_at.join(".git"), "gitdir: ../alias/.git/worktrees/wt\n").unwrap();
            spoil(&p.join("alias"));
        }
        "tracked_link_foreign" => {
            symlink("app.py", m.join("alias")).unwrap();
            sh_git(&m, "022", &["add", "alias"]);
            sh_git(&m, "022", &["commit", "-qm", "track link text"]);
            spoil(&m.join("alias"));
        }
        "config_666" | "config_foreign" => spoil(&m.join(".git/config")),
        "checkout_foreign1777" => spoil(&m),
        "common_1777" | "common_foreign1777" | "common_foreign" => {
            run_at = linked(&m, &p, "022");
            spoil(&m.join(".git"));
        }
        "dotgit_foreign1777" => spoil(&m.join(".git")),
        "entry_foreign1777" => {
            run_at = linked(&m, &p, "022");
            spoil(&m.join(".git/worktrees/wt"));
        }
        "info_foreign1777" | "info_foreign" => {
            fs::create_dir_all(m.join(".git/info")).unwrap();
            fs::write(m.join(".git/info/attributes"), "*.x -text\n").unwrap();
            spoil(&m.join(".git/info"));
        }
        "parent_foreign1777" | "parent_foreign" => spoil(&p),
        "worktrees_foreign1777" | "worktrees_foreign" => {
            run_at = linked(&m, &p, "022");
            spoil(&m.join(".git/worktrees"));
        }
        "marker_666" | "marker_foreign" => spoil(&m.join(".git/goodfence-attached.json")),
        "pin_666" | "pin_foreign" => spoil(&m.join(".git/goodfence-policy-pin.json")),
        "policydir_777" | "policydir_foreign" => spoil(&m.join(".goodfence")),
        "policyfile_666" | "policyfile_foreign" => spoil(&m.join(".goodfence/config.toml")),
        "commondir_way_777" | "commondir_way_foreign" => {
            run_at = linked(&m, &p, "022");
            let way = p.join("way");
            fs::create_dir_all(way.join("sub")).unwrap();
            fs::write(m.join(".git/worktrees/wt/commondir"), format!("{}/sub/../../main/.git\n", way.display())).unwrap();
            spoil(&way);
        }
        "gitfile_way_777" | "gitfile_way_foreign" => {
            run_at = linked(&m, &p, "022");
            let way = p.join("way");
            fs::create_dir_all(way.join("sub")).unwrap();
            fs::write(run_at.join(".git"), format!("gitdir: {}/sub/../../main/.git/worktrees/wt\n", way.display())).unwrap();
            spoil(&way);
        }
        "bare_gitconfig_666" | "bare_gitconfig_foreign" => {
            let bare = p.join("bare.git");
            sh_git(&p, "022", &["clone", "-q", "--bare", m.to_str().unwrap(), bare.to_str().unwrap()]);
            sh_git(&bare, "022", &["symbolic-ref", "HEAD", "refs/heads/topic"]);
            sh_git(&bare, "022", &["update-ref", "refs/remotes/origin/main", "main"]);
            run_at = bare;
            spoil(&home.join(".gitconfig"));
        }
        "user_gitconfig_666" | "user_gitconfig_foreign" => spoil(&home.join(".gitconfig")),
        "user_attributes_666" | "user_attributes_foreign" => {
            let attrs = home.join("attrs");
            fs::write(&attrs, "*.x -text\n").unwrap();
            let mut cfg = fs::read_to_string(home.join(".gitconfig")).unwrap();
            cfg.push_str(&format!("[core]\n\tattributesFile = {}\n", attrs.display()));
            fs::write(home.join(".gitconfig"), cfg).unwrap();
            spoil(&attrs);
        }
        "user_excludes_666" | "user_excludes_foreign" => {
            let ign = home.join("ign");
            fs::write(&ign, "*.x\n").unwrap();
            let mut cfg = fs::read_to_string(home.join(".gitconfig")).unwrap();
            cfg.push_str(&format!("[core]\n\texcludesFile = {}\n", ign.display()));
            fs::write(home.join(".gitconfig"), cfg).unwrap();
            spoil(&ign);
        }
        "home_777" | "home_foreign" => spoil(&home),
        "gitconfig_linkdir_777" | "gitconfig_linkdir_foreign" => {
            let dots = b.join("dots");
            fs::create_dir_all(&dots).unwrap();
            set_mode(&dots, 0o755);
            fs::rename(home.join(".gitconfig"), dots.join("c")).unwrap();
            symlink("../dots/c", home.join(".gitconfig")).unwrap();
            spoil(&dots);
        }
        "gitconfig_link_foreign" => {
            fs::rename(home.join(".gitconfig"), home.join("real")).unwrap();
            symlink("real", home.join(".gitconfig")).unwrap();
            spoil(&home.join(".gitconfig"));
        }
        "clone_002" => {
            if bad {
                let mut unused = String::new();
                collect_tree_ids(&m, &mut unused, true, false);
            }
        }
        "shared_group" => {
            if bad {
                collect_tree_ids(&m, &mut shared, true, true);
            }
        }
        "submodule_002" => {
            let super_dir = p.join("super");
            fs::create_dir_all(&super_dir).unwrap();
            sh_git(&super_dir, "022", &["init", "-q", "-b", "main"]);
            let umask = if bad { "002" } else { "022" };
            sh_git(&super_dir, umask, &["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "-b", "topic", m.to_str().unwrap(), "sub"]);
            sh_git(&super_dir, umask, &["commit", "-qm", "sub"]);
            let sub = super_dir.join("sub");
            sh_git(&sub, umask, &["branch", "-q", "main", "origin/main"]);
            sh_git(&sub, umask, &["remote", "set-head", "origin", "main"]);
            run_at = sub;
        }
        "worktree_002" => run_at = linked(&m, &p, if bad { "002" } else { "022" }),
        "source_file_666" | "source_file_foreign" | "layer_source_file_666" | "layer_source_file_foreign" => {
            spoil(&m.join("sub/mod.py"));
        }
        "inner_dir_777" | "inner_dir_foreign" | "layer_inner_dir_777" | "layer_inner_dir_foreign" => {
            spoil(&m.join("sub"));
        }
        other => panic!("unknown case {other}"),
    }

    Fixture { _dir: dir, run_at, home, tmp, state, foreign, shared }
}

fn run_cmd(fix: &Fixture, cmd: &str) -> (String, String) {
    let repo_arg = fix.run_at.to_str().unwrap();
    let args: Vec<&str> = match cmd {
        "attach" => vec!["attach", "--target", "main"],
        "check" => vec!["check", "--target", "main"],
        "ci" => vec!["check", "--ci", "--target", "main"],
        "doctor" => vec!["doctor"],
        "prepush" => vec!["hook", "pre-push", "--head"],
        "stop" => vec!["hook", "stop", "--host", "claude-code", "--repo", repo_arg],
        "pack" => vec!["review", "pack", "--target", "main", "--dry-run"],
        other => panic!("unknown cmd {other}"),
    };
    let mut child = Command::new(BIN)
        .args(&args)
        .current_dir(&fix.run_at)
        .env("HOME", &fix.home)
        .env("TMPDIR", &fix.tmp)
        .env("GOODFENCE_STATE_DIR", &fix.state)
        .env("LD_PRELOAD", shim())
        .env("GF_FOREIGN", &fix.foreign)
        .env("GF_SHARED", &fix.shared)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("CI")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = format!("{{\"cwd\":\"{repo_arg}\",\"session_id\":\"s1\"}}\n");
    let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
    let out = child.wait_with_output().unwrap();
    let combined = text(&out.stdout) + &text(&out.stderr);
    let code = out.status.code().unwrap();
    let token = if cmd != "stop" {
        code.to_string()
    } else if combined.contains("\"decision\":\"block\"") {
        "B".into()
    } else if combined.contains("\"continue\":false") {
        "O".into()
    } else {
        let lower = combined.to_ascii_lowercase();
        if ["not checked", "could not", "cannot", "refus", "untrusted"].iter().any(|w| lower.contains(w)) {
            "N".into()
        } else {
            "A".into()
        }
    };
    (token, combined)
}

#[test]
fn owner_and_rights_table() {
    let mut work: Vec<(&str, &str, &str, &str, Mark)> = Vec::new();
    let (mut decided, mut open_votes, mut step_backs) = (0usize, 0usize, 0usize);
    for &(case, cells) in TABLE {
        for (cmd, cell) in CMDS.iter().zip(cells) {
            if let Some((old, today, mark)) = parse_cell(cell) {
                match mark {
                    Mark::Decided => decided += 1,
                    Mark::OpenVote => open_votes += 1,
                    Mark::StepBack => step_backs += 1,
                }
                work.push((case, cmd, old, today, mark));
            }
        }
    }
    assert_eq!(work.len(), 322);
    assert_eq!(step_backs, EXPECTED_STEP_BACKS, "step-back count changed; update EXPECTED_STEP_BACKS when turning rows");
    assert!(decided > 0 && open_votes > 0);

    let seeds = seeds();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..WORKERS {
            s.spawn(|| {
                while let Some(&(case, cmd, old, today, mark)) = work.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    let good_fix = make_fixture(&seeds, case, false);
                    let bad_fix = make_fixture(&seeds, case, true);
                    let (g_tok, g_out) = run_cmd(&good_fix, cmd);
                    let (b_tok, b_out) = run_cmd(&bad_fix, cmd);
                    let got = format!("{g_tok}/{b_tok}");
                    if got != today {
                        failures.lock().unwrap().push(format!(
                            "{case} {cmd}: expected today={today} (0.18.0={old}, mark={mark:?}), got {got}\n  healthy: {g_out}\n  faulty:  {b_out}"
                        ));
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{} mismatched table rows:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn healthy_twins_stay_free() {
    let seeds = seeds();
    // Single user (umask 022) and private-group umask-002 clone pass every command, including review pack.
    for (label, case, bad) in [("single_user", "clone_002", false), ("private_group_clone_002", "clone_002", true)] {
        for cmd in ["attach", "check", "ci", "doctor", "prepush", "stop", "pack"] {
            let fix = make_fixture(&seeds, case, bad);
            assert_eq!(fix.run_at.metadata().unwrap().mode() & 0o022, if bad { 0o020 } else { 0 });
            let (tok, out) = run_cmd(&fix, cmd);
            let want = if cmd == "stop" { "A" } else { "0" };
            assert_eq!(tok, want, "{label} {cmd}: {out}");
        }
    }
    // Umask-002 linked worktree and submodule pass every command, including Stop and review pack.
    for case in ["worktree_002", "submodule_002"] {
        for cmd in ["attach", "check", "ci", "doctor", "prepush", "stop", "pack"] {
            let fix = make_fixture(&seeds, case, true);
            let (tok, out) = run_cmd(&fix, cmd);
            let want = if cmd == "stop" { "A" } else { "0" };
            assert_eq!(tok, want, "{case} {cmd}: {out}");
        }
    }
    // Container checkout belonging to another user, trusted via safe.directory: reading passes, deciding refuses.
    for cmd in ["ci", "doctor", "pack", "attach", "check", "prepush", "stop"] {
        let mut fix = make_fixture(&seeds, "clone_002", false);
        let top = fix.run_at.to_str().unwrap().to_owned();
        let parent = fix.run_at.parent().unwrap().to_path_buf();
        fix.foreign = format!("{}{}{}", id_word(&fix.run_at), id_word(&parent), id_word(&fix.run_at.join(".git")));
        fs::write(fix.home.join(".gitconfig"), format!("[safe]\n\tdirectory = {top}\n")).unwrap();
        let (tok, out) = run_cmd(&fix, cmd);
        let reading = matches!(cmd, "ci" | "doctor" | "pack");
        let want = if reading { "0" } else if cmd == "stop" { "O" } else { "2" };
        assert_eq!(tok, want, "container_safe_directory {cmd}: {out}");
    }
}

#[test]
fn shared_write_to_one_hook_input_is_enough() {
    let seeds = seeds();
    for place in ["parent", ".git directory", ".git file"] {
        for (cmd, expected) in CMDS.iter().zip(["2", "0", "0", "1", "0", "O"]) {
            let mut fix = make_fixture(&seeds, if place == ".git file" { "worktree_002" } else { "clone_002" }, false);
            let path = if place == "parent" {
                fix.run_at.parent().unwrap().to_owned()
            } else {
                fix.run_at.join(".git")
            };
            set_mode(&path, if path.is_dir() { 0o775 } else { 0o664 });
            fix.shared = id_word(&path);
            let (actual, message) = run_cmd(&fix, cmd);
            assert_eq!(actual, expected, "{place} {cmd}: {message}");
        }
    }
}

#[test]
fn foreign_settings_links_to_non_files_are_refused() {
    let seeds = seeds();
    for kind in ["devnull", "dir", "missing"] {
        for bad in [false, true] {
            let mut fix = make_fixture(&seeds, "clone_002", false);
            let cfg = fix.home.join(".gitconfig");
            fs::remove_file(&cfg).unwrap();
            let target = match kind {
                "devnull" => PathBuf::from("/dev/null"),
                "dir" => {
                    let dir = fix._dir.0.join("cfgdir");
                    fs::create_dir(&dir).unwrap();
                    dir
                }
                "missing" => fix._dir.0.join("missing-cfg"),
                _ => unreachable!(),
            };
            symlink(&target, &cfg).unwrap();
            if bad {
                fix.foreign = id_word(&cfg);
            }
            let expected = if bad { ["2", "2", "2", "1", "2", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
            for (cmd, want) in CMDS.iter().zip(expected) {
                let (got, out) = run_cmd(&fix, cmd);
                assert_eq!(got, want, "{kind} bad={bad} {cmd}: {out}");
            }
        }
    }
}

#[test]
fn sticky_dirs_on_settings_link_path_are_refused() {
    let seeds = seeds();
    for (label, spoil_home, spoil_dots, foreign) in [
        ("healthy", false, false, false),
        ("postlink_own1777", false, true, false),
        ("postlink_foreign1777", false, true, true),
        ("linkdir_own1777", true, false, false),
        ("linkdir_foreign1777", true, false, true),
    ] {
        let mut fix = make_fixture(&seeds, "clone_002", false);
        let dots = fix._dir.0.join("dots");
        fs::create_dir(&dots).unwrap();
        set_mode(&dots, 0o755);
        fs::rename(fix.home.join(".gitconfig"), dots.join("c")).unwrap();
        symlink("../dots/c", fix.home.join(".gitconfig")).unwrap();
        if spoil_home {
            set_mode(&fix.home, 0o1777);
            if foreign { fix.foreign.push_str(&id_word(&fix.home)); }
        }
        if spoil_dots {
            set_mode(&dots, 0o1777);
            if foreign { fix.foreign.push_str(&id_word(&dots)); }
        }
        let bad = spoil_home || spoil_dots;
        let expected = if bad { ["2", "2", "2", "1", "2", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
        for (cmd, want) in CMDS.iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "{label} {cmd}: {out}");
        }
    }
}

#[test]
fn sticky_foreign_git_policy_layer_and_written_way_are_refused() {
    let seeds = seeds();
    // Foreign 0o1777 .git with safe.directory = *: check/prepush/attach/stop refuse, doctor flags hooks, ci stays free.
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "clone_002", false);
        fs::write(fix.home.join(".gitconfig"), "[safe]\n\tdirectory = *\n").unwrap();
        if bad {
            set_mode(&fix.run_at.join(".git"), 0o1777);
            fix.foreign = id_word(&fix.run_at.join(".git"));
        }
        let expected = if bad { ["2", "2", "0", "1", "2", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
        for (cmd, want) in CMDS.iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "dotgit_f1777_safe bad={bad} {cmd}: {out}");
        }
    }
    // Foreign 0o1777 .goodfence: attach, check, and stop refuse.
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "clone_002", false);
        if bad {
            set_mode(&fix.run_at.join(".goodfence"), 0o1777);
            fix.foreign = id_word(&fix.run_at.join(".goodfence"));
        }
        let expected = if bad { ["2", "2", "0", "0", "0", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
        for (cmd, want) in CMDS.iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "goodfence_f1777 bad={bad} {cmd}: {out}");
        }
    }
    // Foreign 0o1777 layer-rule folder: check fails and stop blocks.
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "layer_inner_dir_foreign", false);
        if bad {
            set_mode(&fix.run_at.join("sub"), 0o1777);
            fix.foreign = id_word(&fix.run_at.join("sub"));
        }
        let expected = if bad { ["1", "B"] } else { ["0", "A"] };
        for (cmd, want) in ["check", "stop"].iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "layer_f1777 bad={bad} {cmd}: {out}");
        }
    }
    // Foreign 0o1777 dir on a written .git path: both attach and stop refuse.
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "gitfile_way_foreign", false);
        if bad {
            let way = fix.run_at.parent().unwrap().join("way");
            set_mode(&way, 0o1777);
            fix.foreign = id_word(&way);
        }
        let expected = if bad { ["2", "O"] } else { ["0", "A"] };
        for (cmd, want) in ["attach", "stop"].iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "gitfile_way_f1777 bad={bad} {cmd}: {out}");
        }
    }
}

#[test]
fn worktree_of_foreign_main_checkout_requires_trust() {
    let seeds = seeds();
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "worktree_002", false);
        let main = fix.run_at.parent().unwrap().join("main");
        if bad {
            fix.foreign = id_word(&main);
        }
        let expected = if bad { ["2", "2", "2", "1", "2", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
        for (cmd, want) in CMDS.iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "foreign_main bad={bad} {cmd}: {out}");
        }
    }
}

#[test]
fn shared_group_on_linked_git_and_sticky_dotgit_parent_are_refused() {
    let seeds = seeds();
    // Sticky .git must not hide a shared-group parent in doctor.
    for bad in [false, true] {
        let mut fix = make_fixture(&seeds, "clone_002", false);
        let parent = fix.run_at.parent().unwrap().to_path_buf();
        set_mode(&parent, 0o775);
        if bad {
            set_mode(&fix.run_at.join(".git"), 0o1777);
            fix.shared = id_word(&parent);
        }
        let expected = if bad { ["2", "0", "0", "1", "2", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
        for (cmd, want) in CMDS.iter().zip(expected) {
            let (got, out) = run_cmd(&fix, cmd);
            assert_eq!(got, want, "sticky_dotgit_parent bad={bad} {cmd}: {out}");
        }
    }
    // Linked worktree git dir and common dir with a shared group are refused by attach, doctor, and stop.
    for target in ["git", "common"] {
        for bad in [false, true] {
            let mut fix = make_fixture(&seeds, "worktree_002", false);
            let main_git = fix.run_at.parent().unwrap().join("main/.git");
            let dir = if target == "git" { main_git.join("worktrees/wt") } else { main_git };
            set_mode(&dir, 0o775);
            if bad {
                fix.shared = id_word(&dir);
            }
            let expected = if bad { ["2", "0", "0", "1", "0", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
            for (cmd, want) in CMDS.iter().zip(expected) {
                let (got, out) = run_cmd(&fix, cmd);
                assert_eq!(got, want, "linked_{target} bad={bad} {cmd}: {out}");
            }
        }
    }
}

#[test]
fn shared_group_on_linked_worktree_main_ancestors_is_refused() {
    let seeds = seeds();
    for target in ["worktrees", "main", "main_parent"] {
        for bad in [false, true] {
            let mut fix = make_fixture(&seeds, "clone_002", false);
            let main = fix.run_at.clone();
            let main_parent = main.parent().unwrap().to_path_buf();
            let wt_parent = fix._dir.0.join("wt_parent");
            fs::create_dir_all(&wt_parent).unwrap();
            set_mode(&wt_parent, 0o700);
            let wt = wt_parent.join("wt");
            sh_git(&main, "022", &["worktree", "add", "-q", "-b", "wtb", wt.to_str().unwrap(), "topic"]);
            fix.run_at = wt;
            let dir = match target {
                "worktrees" => main.join(".git/worktrees"),
                "main" => main.clone(),
                "main_parent" => main_parent.clone(),
                _ => unreachable!(),
            };
            set_mode(&dir, 0o775);
            if bad {
                fix.shared = id_word(&dir);
            }
            let expected = if bad { ["2", "0", "0", "1", "0", "O"] } else { ["0", "0", "0", "0", "0", "A"] };
            for (cmd, want) in CMDS.iter().zip(expected) {
                let (got, out) = run_cmd(&fix, cmd);
                assert_eq!(got, want, "linked_{target} bad={bad} {cmd}: {out}");
            }
        }
    }
}
