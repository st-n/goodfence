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
    fn output(&self, exe: &str, args: &[&str]) -> (Option<i32>, [String; 2]) {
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
        (out.exit_code, [out.stdout, out.stderr].map(|text| String::from_utf8(text).unwrap()))
    }

    fn run(&self, exe: &str, args: &[&str], status: i32) -> String {
        let (code, [out, err]) = self.output(exe, args);
        assert_eq!(code, Some(status), "{args:?} {out} {err}");
        out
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

#[test]
fn i3_c_cross_ns_symref_attrs_subdir_packed_bootstrap_and_merge() {
    // Carbon F1: nested -sub/.gitattributes overrides root .gitattributes
    let r = Repo::new("i3c-f1");
    r.git(&["update-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    fs::create_dir(r.0.join("-sub")).unwrap();
    fs::write(r.0.join("-sub/a.py"), "def f():\n    return 1\n").unwrap();
    fs::write(r.0.join(".gitattributes"), "*.py -filter\n").unwrap();
    fs::write(r.0.join("-sub/.gitattributes"), "*.py filter=evil\n").unwrap();
    r.git(&["add", "-A"]);
    r.git(&["commit", "-m", "attrs"]);
    r.cli(&["check", "--ci", "--target", "origin/main", "--no-cache"], 2);

    // Carbon F2: cross-namespace remote branch symref refuses with rc 2
    let r2 = Repo::new("i3c-f2");
    r2.git(&["symbolic-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    r2.cli(&["check", "--target", "origin/main"], 2);
    r2.cli(&["check", "--ci", "--target", "origin/main"], 2);

    // Carbon F8: subdir --head and packed-refs comment lines
    let r8 = Repo::new("i3c-f8");
    fs::write(
        r8.0.join(".goodfence/config.toml"),
        "schema=1\nmode='team'\ntarget='origin/main'\n",
    )
    .unwrap();
    r8.git(&["commit", "-am", "set target"]);
    r8.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let head_oid = r8.run("git", &["rev-parse", "HEAD"], 0).trim().to_owned();
    fs::write(
        r8.0.join(".git/packed-refs"),
        format!("# pack-refs with: peeled fully-peeled sorted \n# refs/heads/old\n{head_oid} refs/remotes/origin/main\n"),
    )
    .unwrap();
    let spec = ChildSpec {
        exe: env!("CARGO_BIN_EXE_goodfence").into(),
        cwd: r8.0.join("old"),
        args: ["hook", "pre-push", "--head"].map(String::from).to_vec(),
        env_overrides: vec![
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), r8.0.join("no-config").display().to_string()),
        ],
        stdout_limit: 1 << 20,
        stderr_limit: 1 << 20,
    };
    let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
    assert_eq!(out.exit_code, Some(0), "{}", String::from_utf8_lossy(&out.stderr));

    // Carbon F7b: bootstrap when target has NO .goodfence/; partial target stays rc 2
    let r7 = Repo::new("i3c-f7b");
    r7.git(&["rm", "-rq", ".goodfence"]);
    r7.git(&["commit", "-m", "no policy"]);
    r7.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    r7.git(&["checkout", "-b", "boot"]);
    fs::create_dir(r7.0.join(".goodfence")).unwrap();
    fs::write(
        r7.0.join(".goodfence/config.toml"),
        "schema=1\nmode='team'\ntarget='origin/main'\nlanguages=['python']\n",
    )
    .unwrap();
    // Inconsistent bootstrap baseline must fail with goodfence-bootstrap-inconsistent
    fs::write(
        r7.0.join(".goodfence/baseline.toml"),
        "schema=1\ndetector='goodfence/2'\n[limits]\nwarn_lines=1200\nhard_fail_lines=2500\n[suppressions]\n'python:old'=9\n",
    )
    .unwrap();
    r7.git(&["add", "-A"]);
    r7.git(&["commit", "-m", "bad bootstrap"]);
    let bad_boot = r7.cli(&["check", "--ci", "--target", "origin/main", "--no-cache"], 1);
    assert!(bad_boot.contains("goodfence-bootstrap-inconsistent"), "{bad_boot}");
    // Consistent bootstrap baseline matching fresh init passes with [BOOTSTRAP]
    fs::write(
        r7.0.join(".goodfence/baseline.toml"),
        "schema=1\ndetector='goodfence/2'\n[limits]\nwarn_lines=1200\nhard_fail_lines=2500\n[cycles.'python:old']\nmodules=2\nin_cycle=0\nacyclic=['old', 'old.mod']\n[suppressions]\n'python:old'=0\n",
    )
    .unwrap();
    r7.git(&["commit", "-am", "good bootstrap"]);
    let boot_out = r7.cli(&["check", "--ci", "--target", "origin/main", "--no-cache"], 0);
    assert!(boot_out.contains("[BOOTSTRAP]"), "{boot_out}");
    // Partial target .goodfence/config.toml without baseline MUST stay rc 2
    r7.git(&["checkout", "-b", "partial", "origin/main"]);
    fs::create_dir(r7.0.join(".goodfence")).unwrap();
    fs::write(r7.0.join(".goodfence/config.toml"), "schema=1\nmode='team'\n").unwrap();
    r7.git(&["add", "-A"]);
    r7.git(&["commit", "-m", "partial"]);
    r7.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    r7.git(&["checkout", "boot"]);
    r7.cli(&["check", "--ci", "--target", "origin/main", "--no-cache"], 2);
}

/// A change that names its own target could hide all that came before it. The clone and its remote know better.
#[test]
fn a_change_does_not_choose_what_it_is_compared_with() {
    let r = Repo::new("own-target");
    fs::write(r.0.join("test_case.py"), "@pytest.mark.skip('later')\ndef test_case(): pass\n").unwrap();
    r.git(&["add", "."]);
    r.git(&["commit", "-m", "add skip"]);
    r.git(&["branch", "decoy"]);
    fs::write(r.0.join(".goodfence/config.toml"), "schema=1\nmode='team'\ntarget='decoy'\n").unwrap();
    r.git(&["commit", "-am", "another target"]);
    // `main` names no target, so it stands for one itself, and the new one has the skip already.
    assert!(r.cli(&["check"], 1).contains("goodfence-policy-mixed"), "the target before the change");
    let note = r.0.join(".git/goodfence-attached.json");
    fs::write(&note, "{\"mode\":\"team\",\"schema\":1,\"target\":\"main\"}").unwrap();
    // The new target and the skip are one change again, and that is refused.
    assert!(r.cli(&["check"], 1).contains("goodfence-policy-mixed"), "the note of `attach`");
    fs::remove_file(&note).unwrap();
    r.git(&["update-ref", "refs/remotes/origin/main", "main"]);
    assert!(r.cli(&["check"], 1).contains("goodfence-policy-mixed"), "the policy of the remote");
    // A person who names one decides.
    r.cli(&["check", "--target", "decoy"], 0);
}

/// The merge can leave out what the branch still has, so the branch is read by itself as well.
#[test]
fn a_branch_behind_main_is_read_by_itself_too() {
    let good = "schema=1\nmode='team'\n";
    for (tag, file, text, rule) in [
        ("fork-newer", "config.toml", "schema=3\nrequires='9.9'\n", "goodfence-policy-newer"),
        ("fork-alias", "Variants.toml", "schema=1\n", "goodfence-policy-alias"),
    ] {
        let r = Repo::new(tag);
        let policy = r.0.join(".goodfence");
        r.git(&["checkout", "main"]);
        fs::write(policy.join(file), text).unwrap();
        r.git(&["add", "."]);
        r.git(&["commit", "-m", "a policy that cannot be used"]);
        r.git(&["checkout", "-B", "s"]);
        fs::write(r.0.join("new.py"), "x = 1\n").unwrap();
        r.git(&["add", "."]);
        r.git(&["commit", "-m", "work"]);
        r.git(&["checkout", "main"]);
        if file == "config.toml" { fs::write(policy.join(file), good).unwrap() } else { fs::remove_file(policy.join(file)).unwrap() }
        r.git(&["commit", "-am", "the policy is good again"]);
        r.git(&["checkout", "s"]);
        let (code, said) = r.output(env!("CARGO_BIN_EXE_goodfence"), &["check", "--ci", "--target", "main"]);
        assert!(code != Some(0) && said.concat().contains(rule), "{tag}: {code:?} {said:?}");
    }
}
