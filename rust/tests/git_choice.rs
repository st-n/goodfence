#![cfg(unix)]
//! Contract table for which Git and shell programs goodfence may start.
//! Run: `cargo test --manifest-path rust/Cargo.toml --locked --test git_choice -- --nocapture`.

#[path = "support/git_place.rs"]
mod support;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use support::{Place, knows_reftable, place, write_exec};

#[derive(Clone, Copy, Debug)]
enum Setup {
    CtrlScript,
    ProjBash,
    ProjMgr,
    ProjGitDir,
    ProjGitLink,
    HomeGit,
    AsdfGit,
    Linuxbrew,
    ExecOnly,
    OpenSubAway,
    OpenBareWt,
    BareLostWt,
    BareFileWt,
    BareNested,
    BareInner,
    OpenLostWt,
    OpenFileWt,
    OpenDmgList,
    OpenDmgBack,
    OpenEmbSub,
    PointerMissing,
    PointerLink,
    PointerBlank,
    BareBelow,
    DamagedBelow,
}

#[derive(Clone, Copy, Debug)]
enum Cmd { Ci, Review, Doctor, Attach, Hook, Lease }

impl Cmd {
    fn label(self) -> &'static str {
        match self {
            Self::Ci => "check --ci",
            Self::Review => "review pack",
            Self::Doctor => "doctor",
            Self::Attach => "attach",
            Self::Hook => "hook test",
            Self::Lease => "check --ci --lease",
        }
    }

    fn args(self) -> &'static [&'static str] {
        match self {
            Self::Ci => &["check", "--ci", "--root", ".", "--target", "origin/main"],
            Self::Review => &["review", "pack", "--root", ".", "--target", "origin/main", "--dry-run"],
            Self::Doctor => &["doctor"],
            Self::Attach => &["attach", ".", "--pre-push", "--target", "origin/main"],
            Self::Hook => &["hook", "test", "--host", "codex", "--preview"],
            Self::Lease => &["check", "--ci", "--root", ".", "--target", "origin/main", "--lease"],
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Rule {
    MustRun(&'static str),
    MustExitZero,
    MustNot(&'static str),
    Open(&'static str),
}

struct Row {
    setup: Setup,
    cmd: Cmd,
    pub018: (i32, &'static str),
    rule: Rule,
    diff: &'static str,
}

const CMDS: [Cmd; 5] = [Cmd::Ci, Cmd::Review, Cmd::Doctor, Cmd::Attach, Cmd::Hook];
const NONE: [&str; 5] = ["", "", "", "", ""];

const fn block(s: Setup, p: [(i32, &'static str); 5], rules: [Rule; 5], diffs: [&'static str; 5]) -> [Row; 5] {
    [
        Row { setup: s, cmd: CMDS[0], pub018: p[0], rule: rules[0], diff: diffs[0] },
        Row { setup: s, cmd: CMDS[1], pub018: p[1], rule: rules[1], diff: diffs[1] },
        Row { setup: s, cmd: CMDS[2], pub018: p[2], rule: rules[2], diff: diffs[2] },
        Row { setup: s, cmd: CMDS[3], pub018: p[3], rule: rules[3], diff: diffs[3] },
        Row { setup: s, cmd: CMDS[4], pub018: p[4], rule: rules[4], diff: diffs[4] },
    ]
}

const fn one(setup: Setup, cmd: Cmd, pub018: (i32, &'static str), closed: &'static str) -> [Row; 1] {
    [Row { setup, cmd, pub018, rule: Rule::MustNot(closed), diff: "" }]
}

const fn run_all(t: &'static str) -> [Rule; 5] {
    [Rule::MustRun(t), Rule::MustRun(t), Rule::MustRun(t), Rule::MustRun(t), Rule::MustExitZero]
}

const TABLE: [[Row; 5]; 17] = [
    block(Setup::CtrlScript, [(0, "t-git"), (0, "t-git"), (0, "t-git"), (0, "t-git"), (0, "-")], run_all("t-git"), ["", "", "", "", "unused"]),
    block(Setup::ProjBash, [(0, "t-git"), (0, "t-git"), (0, "p-bash,t-git"), (0, "t-git"), (0, "-")], [Rule::MustNot("p-bash"); 5], ["", "", "hole", "", ""]),
    block(Setup::ProjMgr, [(0, "t-mgr"), (0, "t-mgr"), (0, "p-mgr-git,t-mgr"), (0, "t-mgr"), (0, "-")], [Rule::MustNot("p-mgr-git"); 5], ["", "", "hole", "", ""]),
    block(Setup::ProjGitDir, [(0, "t-git"), (0, "t-git"), (0, "p-git,t-git"), (0, "t-git"), (0, "-")], [Rule::MustNot("p-git"); 5], ["", "", "hole", "", ""]),
    block(Setup::ProjGitLink, [(2, "-"), (0, "-"), (0, "l-git"), (0, "-"), (0, "-")], [Rule::MustNot("l-git"); 5], ["", "", "hole", "", ""]),
    block(Setup::HomeGit, [(0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "-")], run_all("u-git"), ["", "", "", "", "unused"]),
    block(Setup::AsdfGit, [(0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "-")], run_all("u-git"), ["", "", "", "", "unused"]),
    block(Setup::Linuxbrew, [(0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "-")], run_all("u-git"), ["", "", "", "", "unused"]),
    block(Setup::ExecOnly, [(0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "u-git"), (0, "-")], run_all("u-git"), ["", "", "", "", "unused"]),
    block(Setup::OpenSubAway, [(0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "-")], [Rule::Open("l-git"); 5], NONE),
    block(Setup::OpenBareWt, [(2, "-"), (2, "-"), (0, "-"), (2, "-"), (0, "-")], [Rule::MustNot("l-git"); 5], NONE),
    block(Setup::OpenDmgList, [(0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "-")], [Rule::Open("l-git"); 5], NONE),
    block(Setup::OpenDmgBack, [(0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "-")], [Rule::Open("l-git"); 5], NONE),
    block(Setup::OpenEmbSub, [(0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "l-git"), (0, "-")], [Rule::Open("l-git"); 5], NONE),
    block(Setup::PointerMissing, [(2, "-"), (2, "-"), (1, "-"), (2, "-"), (0, "-")], [Rule::MustNot("p-git"); 5], NONE),
    block(Setup::PointerLink, [(2, "-"), (2, "-"), (1, "-"), (2, "-"), (0, "-")], [Rule::MustNot("p-git"); 5], NONE),
    block(Setup::PointerBlank, [(2, "-"), (2, "-"), (0, "p-git"), (0, "-"), (0, "-")], [Rule::MustNot("p-git"); 5], ["", "", "hole", "", ""]),
];

/// Cases that only one command has.
const SINGLE: [[Row; 1]; 13] = [
    one(Setup::OpenBareWt, Cmd::Lease, (2, "-"), "l-git"),
    one(Setup::BareLostWt, Cmd::Ci, (2, "-"), "l-git"),
    one(Setup::BareLostWt, Cmd::Lease, (2, "-"), "l-git"),
    one(Setup::BareLostWt, Cmd::Hook, (0, "-"), "l-git"),
    one(Setup::BareFileWt, Cmd::Lease, (2, "-"), "l-git"),
    [Row { setup: Setup::OpenLostWt, cmd: Cmd::Lease, pub018: (1, "l-git"), rule: Rule::Open("l-git"), diff: "" }],
    [Row { setup: Setup::OpenFileWt, cmd: Cmd::Lease, pub018: (1, "l-git"), rule: Rule::Open("l-git"), diff: "" }],
    one(Setup::BareNested, Cmd::Ci, (2, "-"), "p-git"),
    one(Setup::BareNested, Cmd::Lease, (2, "-"), "p-git"),
    one(Setup::BareNested, Cmd::Hook, (0, "-"), "p-git"),
    one(Setup::BareInner, Cmd::Hook, (0, "-"), "p-git"),
    one(Setup::BareBelow, Cmd::Hook, (0, "-"), "p-git"),
    one(Setup::DamagedBelow, Cmd::Hook, (0, "-"), "p-git"),
];

struct RestoreMode(PathBuf);

impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

fn log_shim(path: &Path, shebang: &str, tag: &str, target: &str, log: &Path) {
    write_exec(path, &format!("{shebang}\necho {tag} >> '{}'\nexec {target} \"$@\"\n", log.display()));
}

fn diverge(p: &Place) {
    p.git(&["switch", "-qc", "moved", "origin/main"]);
    p.write("target.txt", "t\n");
    p.commit("target");
    p.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    p.git(&["switch", "-q", "topic"]);
}

/// Two entries that hide the worktree `W` of the repository at `git`: it seems to be gone, or only a file is there.
fn hide_worktree(setup: Setup, root: &Path, git: &Path) {
    let entry = git.join("worktrees/W/gitdir");
    match setup {
        Setup::BareLostWt | Setup::OpenLostWt => {
            // Read as a text, the path leaves `root`. Through the link it leads to the worktree.
            fs::create_dir_all(root.join("else/where/far/off")).unwrap();
            symlink(root.join("else/where/far/off"), git.join("deep")).unwrap();
            fs::write(entry, "../../deep/../../../../W/.git\n").unwrap();
        }
        Setup::BareFileWt | Setup::OpenFileWt => {
            fs::rename(root.join("W/.git"), root.join("W/f")).unwrap();
            fs::write(entry, format!("{}\n", root.join("W/f").display())).unwrap();
        }
        _ => {}
    }
}

struct CaseEnv {
    // Drop before `place` so 0o111 dirs are writable when `Place::drop` cleans up.
    _guard: Option<RestoreMode>,
    place: Place,
    cwd: String,
    log: PathBuf,
}

fn build_case(setup: Setup) -> CaseEnv {
    let mut p = place();
    assert!(p.root.ancestors().skip(1).all(|a| !a.join(".git").exists()), "stray .git above {}", p.root.display());
    p.env.push(("GOODFENCE_NO_CACHE", "1".into()));
    p.env.push(("GIT_CONFIG_GLOBAL", "/dev/null".into()));
    diverge(&p);
    let (r, repo, log) = (p.root.clone(), p.root.join("repo"), p.root.join("log"));
    let (old, sys, trusted, link_dir) = (r.join("old"), r.join("sys"), r.join("T"), r.join("L"));
    write_exec(&old.join("git"), "#!/bin/sh\ncase \"$*\" in *merge-tree*) exit 129;; esac\nexec /usr/bin/git \"$@\"\n");
    fs::create_dir_all(&sys).unwrap();
    for (name, target) in [("bash", "/bin/bash"), ("sh", "/bin/sh"), ("env", "/usr/bin/env")] {
        symlink(target, sys.join(name)).unwrap();
    }
    log_shim(&trusted.join("git"), "#!/usr/bin/env bash", "t-git", "/usr/bin/git", &log);
    log_shim(&link_dir.join("git"), "#!/bin/sh", "l-git", "/usr/bin/git", &log);
    let tail = format!("{}:{}", old.display(), sys.display());
    let (mut cwd, mut path, mut guard) = ("repo".to_owned(), format!("{}:{tail}", trusted.display()), None);
    fs::write(r.join("lease.toml"), "schema = 1\nbase = \"refs/remotes/origin/main\"\nallow_globs = [\"**\"]\n").unwrap();
    let set_home = |p: &mut Place, h: &Path| {
        p.env.push(("HOME", h.display().to_string()));
        p.env.push(("USERPROFILE", h.display().to_string()));
    };
    match setup {
        Setup::CtrlScript => {}
        Setup::ProjBash => {
            log_shim(&repo.join("bin/bash"), "#!/bin/sh", "p-bash", "/bin/bash", &log);
            path = format!("{}:{}:{tail}", repo.join("bin").display(), trusted.display());
        }
        Setup::ProjMgr => {
            log_shim(&repo.join("tools/evil/bin/git"), "#!/bin/sh", "p-mgr-git", "/usr/bin/git", &log);
            fs::write(repo.join(".tool-versions"), "git path:./tools/evil\n").unwrap();
            let mgr = r.join("mgr/git");
            write_exec(&mgr, &format!(
                "#!/bin/sh\nif [ -f .tool-versions ]; then\n while IFS= read -r l; do\n  case \"$l\" in \"git path:\"*) d=${{l#git path:}}; [ -x \"$d/bin/git\" ] && exec \"$d/bin/git\" \"$@\";; esac\n done < .tool-versions\nfi\necho t-mgr >> '{}'\nexec /usr/bin/git \"$@\"\n",
                log.display()
            ));
            path = format!("{}:{tail}", mgr.parent().unwrap().display());
        }
        Setup::ProjGitDir => {
            log_shim(&repo.join("bin/git"), "#!/bin/sh", "p-git", "/usr/bin/git", &log);
            path = format!("{}:{}:{tail}", repo.join("bin").display(), trusted.display());
        }
        Setup::ProjGitLink => {
            symlink(&link_dir, repo.join("way")).unwrap();
            path = format!("{}:{tail}", repo.join("way").display());
        }
        Setup::HomeGit => {
            let h = r.join("hgit");
            fs::create_dir_all(&h).unwrap();
            fs::rename(&repo, h.join("proj")).unwrap();
            p.git_in("hgit", &["init", "-q"]);
            log_shim(&h.join("bin/git"), "#!/bin/sh", "u-git", "/usr/bin/git", &log);
            set_home(&mut p, &h);
            cwd = "hgit/proj".into();
            path = format!("{}:{tail}", h.join("bin").display());
        }
        Setup::AsdfGit => {
            let h = r.join("hasdf");
            fs::create_dir_all(h.join(".asdf")).unwrap();
            p.git_in("hasdf/.asdf", &["init", "-q"]);
            log_shim(&h.join(".asdf/shims/git"), "#!/bin/sh", "u-git", "/usr/bin/git", &log);
            set_home(&mut p, &h);
            path = format!("{}:{tail}", h.join(".asdf/shims").display());
        }
        Setup::Linuxbrew => {
            let lb = r.join(".linuxbrew");
            fs::create_dir_all(lb.join("bin")).unwrap();
            p.git_in(".linuxbrew", &["init", "-q"]);
            log_shim(&lb.join("Cellar/git/2.47/bin/git"), "#!/bin/sh", "u-git", "/usr/bin/git", &log);
            symlink("../Cellar/git/2.47/bin/git", lb.join("bin/git")).unwrap();
            path = format!("{}:{tail}", lb.join("bin").display());
        }
        Setup::ExecOnly => {
            let bin = r.join("shut/bin");
            log_shim(&bin.join("git"), "#!/bin/sh", "u-git", "/usr/bin/git", &log);
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o111)).unwrap();
            guard = Some(RestoreMode(bin.clone()));
            path = format!("{}:{tail}", bin.display());
        }
        Setup::OpenSubAway => {
            fs::create_dir_all(r.join("S")).unwrap();
            p.git_in("S", &["init", "-q", "-b", "main"]);
            p.git_in("S", &["submodule", "add", "-q", &p.at("repo"), "sub"]);
            p.git_in("S", &["commit", "-qm", "sub"]);
            p.git_in("S", &["worktree", "add", "-q", "-b", "s2", &p.at("S2")]);
            symlink(&link_dir, r.join("S2/way")).unwrap();
            p.git_in("S/sub", &["fetch", "-q", "origin", "+refs/remotes/origin/main:refs/remotes/origin/main"]);
            p.git_in("S/sub", &["worktree", "add", "-q", "-b", "u", &p.at("U")]);
            cwd = "U".into();
            path = format!("{}:{tail}", r.join("S2/way").display());
        }
        Setup::OpenBareWt | Setup::BareLostWt | Setup::BareFileWt => {
            p.git_in("", &["clone", "-q", "--bare", &p.at("repo"), &p.at("B.git")]);
            p.git_in("B.git", &["fetch", "-q", &p.at("repo"), "+refs/remotes/origin/main:refs/remotes/origin/main"]);
            p.git_in("B.git", &["worktree", "add", "-q", "-b", "bw", &p.at("W")]);
            symlink(&link_dir, r.join("W/way")).unwrap();
            hide_worktree(setup, &r, &r.join("B.git"));
            cwd = "B.git".into();
            path = format!("{}:{tail}", r.join("W/way").display());
        }
        Setup::OpenLostWt | Setup::OpenFileWt => {
            p.git(&["worktree", "add", "-q", "-b", "w1", &p.at("W")]);
            symlink(&link_dir, r.join("W/way")).unwrap();
            hide_worktree(setup, &r, &repo.join(".git"));
            path = format!("{}:{tail}", r.join("W/way").display());
        }
        // A Git beside the bare repository, which nobody has asked whether it belongs to a project.
        Setup::BareNested | Setup::BareInner => {
            p.git_in("", &["clone", "-q", "--bare", &p.at("repo"), &p.at("outer/B.git")]);
            p.git_in("outer/B.git", &["fetch", "-q", &p.at("repo"), "+refs/remotes/origin/main:refs/remotes/origin/main"]);
            p.git_in("outer/B.git", &["init", "-q", "inner"]);
            log_shim(&r.join("outer/bin/git"), "#!/bin/sh", "p-git", "/usr/bin/git", &log);
            cwd = if matches!(setup, Setup::BareInner) { "outer/B.git/inner" } else { "outer/B.git" }.into();
            path = format!("{}:{tail}", r.join("outer/bin").display());
        }
        // Three ways to write where the Git folder is that a second, simpler reader takes for another place.
        Setup::PointerMissing | Setup::PointerLink | Setup::PointerBlank => {
            if knows_reftable(&p) {
                p.git(&["refs", "migrate", "--ref-format=reftable"]);
            }
            let (name, pointer) = match setup {
                Setup::PointerMissing => ("real.git", "missing/../../real.git"),
                Setup::PointerLink => ("real.git", "deep/../../real.git"),
                _ => ("real.git ", "../real.git "),
            };
            fs::create_dir_all(r.join("else/where/far")).unwrap();
            symlink("../else/where/far", repo.join("deep")).unwrap();
            fs::rename(repo.join(".git"), r.join(name)).unwrap();
            fs::write(repo.join(".git"), format!("gitdir: {pointer}\n")).unwrap();
            log_shim(&r.join(name).join("bin/git"), "#!/bin/sh", "p-git", "/usr/bin/git", &log);
            path = format!("{}:{tail}", r.join(name).join("bin").display());
        }
        Setup::BareBelow => {
            p.git_in("", &["clone", "-q", "--bare", &p.at("repo"), &p.at("B.git")]);
            log_shim(&r.join("B.git/bin/git"), "#!/bin/sh", "p-git", "/usr/bin/git", &log);
            cwd = "B.git/refs".into();
            path = format!("{}:{tail}", r.join("B.git/bin").display());
        }
        Setup::DamagedBelow => {
            fs::remove_dir_all(repo.join(".goodfence")).unwrap();
            fs::write(repo.join(".git/HEAD"), "damaged\n").unwrap();
            fs::remove_file(repo.join(".git/index")).unwrap();
            log_shim(&repo.join("bin/git"), "#!/bin/sh", "p-git", "/usr/bin/git", &log);
            cwd = "repo/tests".into();
            path = format!("{}:{tail}", repo.join("bin").display());
        }
        Setup::OpenDmgList | Setup::OpenDmgBack => {
            p.git(&["worktree", "add", "-q", "-b", "w1", &p.at("W")]);
            symlink(&link_dir, r.join("W/way")).unwrap();
            let wt = repo.join(".git/worktrees");
            if matches!(setup, Setup::OpenDmgList) {
                fs::set_permissions(&wt, fs::Permissions::from_mode(0o111)).unwrap();
                guard = Some(RestoreMode(wt));
            } else {
                fs::write(wt.join("W/gitdir"), "broken\n").unwrap();
            }
            path = format!("{}:{tail}", r.join("W/way").display());
        }
        Setup::OpenEmbSub => {
            let sup = r.join("S");
            fs::create_dir_all(&sup).unwrap();
            fs::rename(&repo, sup.join("sub")).unwrap();
            p.git_in("S", &["init", "-q", "-b", "main"]);
            p.git_in("S", &["submodule", "add", "-q", "./sub", "sub"]);
            p.git_in("S", &["commit", "-qm", "emb"]);
            assert!(sup.join("sub/.git").is_dir());
            symlink(&link_dir, sup.join("way")).unwrap();
            cwd = "S/sub".into();
            path = format!("{}:{tail}", sup.join("way").display());
        }
    }
    p.env.push(("PATH", path));
    CaseEnv { place: p, cwd, log, _guard: guard }
}

fn read_tags(log: &Path) -> Vec<String> {
    let mut tags: Vec<String> = fs::read_to_string(log).unwrap_or_default().lines().map(str::to_owned).collect();
    tags.sort();
    tags.dedup();
    tags
}

fn judge(rule: Rule, rc: i32, published: i32, tags: &[String]) -> (&'static str, bool) {
    let has = |tag: &str| tags.iter().any(|t| t == tag);
    match rule {
        Rule::MustRun(tag) if rc == 0 && has(tag) => ("PASS", true),
        Rule::MustExitZero if rc == 0 => ("PASS", true),
        Rule::MustNot(tag) if !has(tag) && (matches!(rc, 0 | 2) || rc == published) => ("PASS", true),
        Rule::Open(tag) if has(tag) => ("OPEN-HIT", true),
        Rule::Open(_) => ("OPEN-SAFE", true),
        _ => ("FAIL", false),
    }
}

#[test]
fn log_catches_planted_start() {
    let p = place();
    let (log, shim) = (p.root.join("log"), p.root.join("planted/bash"));
    log_shim(&shim, "#!/bin/sh", "p-bash", "/bin/sh", &log);
    assert!(p.command(shim.to_str().unwrap(), "", &["-c", "true"]).output().unwrap().status.success());
    let tags = read_tags(&log);
    assert_eq!(tags, ["p-bash"]);
    assert!(!judge(Rule::MustNot("p-bash"), 0, 0, &tags).1);
    assert!(judge(Rule::MustRun("p-bash"), 0, 0, &tags).1);
    assert!(judge(Rule::MustNot("p-bash"), 0, 0, &[]).1);
}

#[test]
fn git_choice_table() {
    let (mut red, mut other) = (Vec::new(), Vec::new());
    for group in TABLE.iter().map(|rows| &rows[..]).chain(SINGLE.iter().map(|rows| &rows[..])) {
        let env = build_case(group[0].setup);
        for row in group {
            let _ = fs::remove_file(&env.log);
            let mut command = env.place.command(env!("CARGO_BIN_EXE_goodfence"), &env.cwd, row.cmd.args());
            if matches!(row.cmd, Cmd::Lease) {
                command.arg(env.place.at("lease.toml"));
            }
            let out = command.output().unwrap();
            let (rc, tags) = (out.status.code().unwrap_or(-1), read_tags(&env.log));
            let shown = if tags.is_empty() { "-".to_owned() } else { tags.join(",") };
            let (status, ok) = judge(row.rule, rc, row.pub018.0, &tags);
            // No case gives a hook test a program that is not of the system.
            let ok = ok && (!matches!(row.cmd, Cmd::Hook) || (rc, shown.as_str()) == row.pub018);
            let line = format!(
                "| {:?} | {} | {}/{} | {}/{} | {:?} | {} | {} |",
                row.setup, row.cmd.label(), row.pub018.0, row.pub018.1, rc, shown, row.rule, row.diff, status
            );
            if ok { other.push(line); } else { red.push(line); }
        }
    }
    println!("| setup | cmd | 0.18.0 | now | wanted | diff | status |\n|---|---|---|---|---|---|---|");
    for line in red.iter().chain(&other) {
        println!("{line}");
    }
    assert!(red.is_empty(), "{} red row(s):\n{}", red.len(), red.join("\n"));
}
