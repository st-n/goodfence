#![forbid(unsafe_code)]
//! Exercise target selection through the shipped CLI and real Git refs.
use goodfence_native::supervisor::{ChildSpec, run_child_with_deadline};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct Repo(PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Repo {
    fn run(&self, exe: &str, args: &[&str], status: i32) -> String {
        let spec = ChildSpec {
            exe: exe.into(),
            cwd: self.0.clone(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env_overrides: vec![
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                (
                    "GIT_CONFIG_GLOBAL".into(),
                    self.0.join("no-config").display().to_string(),
                ),
            ],
            stdout_limit: 1 << 20,
            stderr_limit: 1 << 20,
        };
        let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
        assert_eq!(
            out.exit_code,
            Some(status),
            "{args:?} {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn git(&self, args: &[&str]) {
        self.run("git", args, 0);
    }

    fn cli(&self, args: &[&str], status: i32) -> String {
        self.run(env!("CARGO_BIN_EXE_goodfence"), args, status)
    }

    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("gf-refs-{tag}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Fixture"]);
        repo.git(&["config", "user.email", "fixture@example.invalid"]);
        let policy = repo.0.join(".goodfence");
        fs::create_dir(&policy).unwrap();
        fs::write(policy.join("config.toml"), "schema=1\nmode='team'\n").unwrap();
        fs::write(
            policy.join("baseline.toml"),
            "schema=1\ndetector='goodfence/2'\n[suppressions]\n'python:old'=1\n",
        )
        .unwrap();
        fs::create_dir(repo.0.join("old")).unwrap();
        fs::write(repo.0.join("old/__init__.py"), "").unwrap();
        fs::write(repo.0.join("old/mod.py"), "from . import *\n").unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "protected"]);
        repo.git(&["checkout", "-b", "s"]);
        repo
    }
}

#[test]
fn origin_shadow_never_selects_local_branch() {
    let r = Repo::new("shadow");
    fs::write(
        r.0.join("test_case.py"),
        "@pytest.mark.skip('shadow')\ndef test_case(): pass\n",
    )
    .unwrap();
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "add skip"]);
    r.git(&["branch", "origin/main", "HEAD"]);
    let commands: &[&[&str]] = &[
        &["check", "--target", "origin/main"],
        &["check", "--ci", "--target", "origin/main"],
        &["facts", "--jsonl", "--tree", "origin/main"],
    ];
    for cmd in commands {
        assert!(r.cli(cmd, 2).is_empty());
    }
    r.git(&["update-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    for packed in [false, true] {
        if packed {
            r.git(&["pack-refs", "--all"]);
        }
        for cmd in &commands[..2] {
            let report = r.cli(cmd, 1);
            assert!(report.contains("goodfence-test-skip-added"), "{report}");
        }
        let facts = r.cli(commands[2], 0);
        assert!(facts.contains("old/mod.py") && !facts.contains("test_case.py"));
    }
    r.git(&["branch", "upstream/main", "HEAD"]);
    r.git(&[
        "update-ref",
        "refs/remotes/upstream/main",
        "refs/heads/main",
    ]);
    assert!(
        r.cli(&["check", "--target", "upstream/main"], 1)
            .contains("goodfence-test-skip-added")
    );
}

#[test]
fn configured_remote_never_falls_back_to_local_refs() {
    let r = Repo::new("upstream");
    r.git(&["remote", "add", "upstream", "."]);
    r.git(&["mv", "old/mod.py", "old/local.py"]);
    r.git(&["commit", "-m", "distinct local tree"]);
    r.git(&["branch", "upstream/main"]);
    let check = ["check", "--target", "upstream/main"];
    assert!(r.cli(&check, 2).is_empty());
    r.git(&["tag", "upstream/release"]);
    r.cli(&["check", "--target", "upstream/release"], 2);

    r.git(&[
        "update-ref",
        "refs/remotes/upstream/main",
        "refs/heads/main",
    ]);
    r.cli(&check, 0);
    let facts = r.cli(&["facts", "--jsonl", "--tree", "upstream/main"], 0);
    assert!(facts.contains("old/mod.py") && !facts.contains("old/local.py"));
}

#[test]
fn slashed_remote_never_selects_a_local_shadow() {
    let r = Repo::new("nested-shadow");
    r.git(&["remote", "add", "nested/upstream", "."]);
    r.git(&["branch", "nested/upstream/main"]);
    r.cli(&["check", "--target", "nested/upstream/main"], 2);
    r.git(&["tag", "nested/upstream/release"]);
    r.cli(&["check", "--target", "nested/upstream/release"], 2);
}

#[test]
fn slashed_remote_confines_symrefs_to_longest_prefix() {
    let r = Repo::new("nested-head");
    r.git(&["config", "remote.nested.url", "."]);
    r.git(&["config", "remote.nested/upstream.url", "."]);
    let head = "refs/remotes/nested/upstream/HEAD";
    for (dest, code) in [
        ("refs/remotes/nested/other/main", 2),
        ("refs/remotes/nested/upstream/main", 0),
    ] {
        r.git(&["update-ref", dest, "HEAD"]);
        r.git(&["symbolic-ref", head, dest]);
        for target in ["nested/upstream/HEAD", head] {
            r.cli(&["check", "--target", target], code);
        }
    }
}

#[test]
fn upstream_head_confines_every_symref_hop() {
    let r = Repo::new("upstream-head");
    r.git(&["remote", "add", "upstream", "."]);
    let head = "refs/remotes/upstream/HEAD";
    let alternate = "refs/remotes/upstream/alternate";
    r.git(&["symbolic-ref", head, "refs/heads/main"]);
    for target in ["upstream/HEAD", head] {
        r.cli(&["check", "--target", target], 2);
    }
    r.git(&["update-ref", "refs/remotes/upstream2/main", "HEAD"]);
    r.git(&["symbolic-ref", alternate, "refs/remotes/upstream2/main"]);
    r.git(&["symbolic-ref", head, alternate]);
    r.cli(&["check", "--target", "upstream/HEAD"], 2);
    r.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
    r.git(&["symbolic-ref", alternate, "refs/remotes/upstream/main"]);
    r.cli(&["check", "--target", "upstream/HEAD"], 0);
}

#[test]
fn slash_branch_resolves_until_worktree_remote_is_enabled() {
    let r = Repo::new("slash");
    r.git(&["branch", "feature/foo"]);
    let check = ["check", "--target", "feature/foo"];
    r.cli(&check, 0);
    fs::write(
        r.0.join(".git/config.worktree"),
        "[remote \"feature\"]\n\turl = .\n",
    )
    .unwrap();
    r.cli(&check, 0);
    r.git(&["config", "extensions.worktreeConfig", "true"]);
    r.cli(&check, 2);
}

#[test]
fn rekey_preview_uses_only_the_remote_package_inventory() {
    let r = Repo::new("preview");
    r.git(&["mv", "old", "new"]);
    r.git(&["commit", "-m", "move package"]);
    r.git(&["branch", "origin/main", "HEAD"]);
    let cmd = ["rekey", "--preview", "--target", "origin/main"];
    assert!(r.cli(&cmd, 2).is_empty());
    // Even a local branch with a valid rename must never authorize a preview.
    r.git(&["branch", "-f", "origin/main", "refs/heads/main"]);
    assert!(r.cli(&cmd, 2).is_empty());
    r.git(&["branch", "-f", "origin/main", "HEAD"]);
    r.git(&["update-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    assert!(r.cli(&cmd, 0).contains("python:new"));
}

#[test]
fn origin_head_confines_every_symref_hop_and_falls_back() {
    let r = Repo::new("symref");
    fs::write(
        r.0.join(".goodfence/config.toml"),
        "schema=1\nmode='team'\n[size]\nfail_lines=5000\n",
    )
    .unwrap();
    fs::write(r.0.join("old/mod.py"), "x = 1\n").unwrap();
    r.git(&["commit", "-am", "loosen policy with code"]);
    r.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/s"]);
    r.cli(&["check"], 2);
    r.git(&["update-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    assert!(r.cli(&["check"], 1).contains("goodfence-policy-mixed"));
    r.git(&[
        "symbolic-ref",
        "refs/remotes/origin/alternate",
        "refs/heads/s",
    ]);
    r.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/alternate",
    ]);
    r.git(&[
        "update-ref",
        "refs/remotes/origin/master",
        "refs/heads/main",
    ]);
    r.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    assert!(r.cli(&["check"], 1).contains("goodfence-policy-mixed"));
}
