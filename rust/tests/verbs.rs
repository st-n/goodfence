#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `attach`, `detach`, `doctor` and the options of `facts` in real repositories.

#[path = "support/repo.rs"]
mod support;

use std::{collections::BTreeSet, fs, path::PathBuf, process::Output};
use support::{BASELINE, CONFIG, Repo, text};

const SOURCE: &str = "def f():\n    return 1\n";

fn code_and_text(out: &Output) -> (i32, String, String) {
    (out.status.code().unwrap(), text(&out.stdout), text(&out.stderr))
}

fn done(repo: &Repo, args: &[&str]) -> String {
    let (code, out, err) = code_and_text(&repo.goodfence(args));
    assert_eq!(code, 0, "{args:?}: {out}{err}");
    out
}

fn refused(repo: &Repo, args: &[&str]) -> String {
    let (code, out, err) = code_and_text(&repo.goodfence(args));
    assert_eq!((code, out.as_str()), (2, ""), "{args:?}: {err}");
    err
}

/// A repository with code and no policy.
fn plain() -> Repo {
    let repo = Repo::new();
    repo.write("pkg/a.py", SOURCE);
    repo.publish("code");
    repo
}

/// One that others have attached already.
fn team() -> Repo {
    let repo = Repo::new();
    repo.write("pkg/a.py", SOURCE);
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("code and a policy");
    repo
}

fn hook(repo: &Repo) -> PathBuf {
    repo.root.join(".git/hooks/pre-push")
}

fn note(repo: &Repo) -> PathBuf {
    repo.root.join(".git/goodfence-attached.json")
}

fn doctor(repo: &Repo, code: i32) -> String {
    let home = repo.root.parent().unwrap().join("home");
    fs::create_dir_all(&home).unwrap();
    let out = repo.goodfence_with(&["doctor"], if cfg!(windows) { "USERPROFILE" } else { "HOME" }, home.to_str().unwrap());
    let (found, out, err) = code_and_text(&out);
    assert_eq!(found, code, "{out}{err}");
    assert!(out.lines().count() <= 15, "{out}");
    out
}

#[test]
fn a_clone_joins_the_policy_of_its_repository() {
    let repo = team();
    let out = done(&repo, &["attach", "--pre-push"]);
    let first = format!("goodfence attach: joined existing tracked baseline at {} (mode=team, target=origin/main)", repo.root.display());
    assert_eq!(out.lines().next(), Some(first.as_str()));
    assert!(out.contains("\n  hook: installed pre-push hook at "), "{out}");
    let wanted = "{\n  \"mode\": \"team\",\n  \"schema\": 1,\n  \"target\": \"origin/main\"\n}\n";
    assert_eq!(fs::read_to_string(note(&repo)).unwrap(), wanted);
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    assert_eq!(fs::read_to_string(repo.root.join(".goodfence/baseline.toml")).unwrap(), BASELINE);
    done(&repo, &["attach"]);
    done(&repo, &["check"]);
}

#[test]
fn a_branch_from_before_the_policy_joins_it_as_it_is() {
    let repo = plain();
    repo.git(&["switch", "-q", "-c", "old"]);
    repo.git(&["switch", "-q", "main"]);
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("a policy");
    repo.git(&["switch", "-q", "old"]);
    assert!(done(&repo, &["attach"]).contains("(mode=team, target=refs/remotes/origin/main)"));
    assert!(!repo.root.join(".goodfence").exists());
}

#[test]
fn git_starts_the_installed_hook_and_it_stops_a_bad_push() {
    let repo = team();
    let server = repo.root.parent().unwrap().join("origin.git");
    repo.git(&["init", "-q", "--bare", server.to_str().unwrap()]);
    done(&repo, &["attach", "--pre-push"]);
    repo.git(&["push", "-q", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("pkg/b.py", "import os  # noqa\n");
    repo.commit("a muted warning");
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| repo.git(&["push", "-q", "origin", "work"])));
    let message = *refused.expect_err("the push must be refused").downcast::<String>().unwrap();
    assert!(message.contains("goodfence pre-push: rc=1"), "{message}");
}

/// In another folder of this repository.
#[cfg(unix)]
fn there(repo: &Repo, folder: &std::path::Path, args: &[&str]) -> (i32, String) {
    let home = repo.root.parent().unwrap().join("home");
    fs::create_dir_all(&home).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence")).args(args).current_dir(folder).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", &home).output().unwrap();
    let (code, out, _) = code_and_text(&out);
    (code, out)
}

#[test]
fn a_hook_of_the_owner_is_never_replaced() {
    let repo = team();
    let own = "#!/bin/sh\nexec pre-commit hook-impl\n";
    fs::create_dir_all(hook(&repo).parent().unwrap()).unwrap();
    fs::write(hook(&repo), own).unwrap();
    #[cfg(unix)]
    fs::set_permissions(hook(&repo), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let out = done(&repo, &["attach", "--pre-push"]);
    assert!(out.contains("skipped pre-push hook (already exists at ") && out.contains("; add `goodfence hook pre-push \"$@\"` to your own"), "{out}");
    assert_eq!(fs::read_to_string(hook(&repo)).unwrap(), own);
    assert!(doctor(&repo, 0).contains("WARN hooks: unrecognised pre-push hook"));

    // One of the first releases wrote this. With a line of the owner in it, it is theirs.
    let early = "#!/usr/bin/env bash\nset -euo pipefail\ngoodfence hook pre-push\n";
    fs::write(hook(&repo), format!("{early}echo mine\n")).unwrap();
    assert!(doctor(&repo, 0).contains("WARN hooks: unrecognised pre-push hook"));
    fs::write(hook(&repo), early).unwrap();
    assert!(doctor(&repo, 0).contains("WARN hooks: the pre-push hook is of an older version of goodfence; `goodfence attach --pre-push` in the main checkout renews it"));
    assert!(done(&repo, &["attach", "--pre-push"]).contains("upgraded pre-push hook"));
    assert!(doctor(&repo, 0).contains("OK   hooks: pre-push present"));

    fs::remove_file(hook(&repo)).unwrap();
    repo.git(&["config", "core.hooksPath", ".husky"]);
    let out = done(&repo, &["attach", "--pre-push"]);
    assert!(out.contains("skipped pre-push hook (custom core.hooksPath=.husky)"), "{out}");
    assert!(!hook(&repo).exists() && !repo.root.join(".husky").exists());
    assert!(doctor(&repo, 0).contains("WARN hooks: custom core.hooksPath=.husky overrides repository hooks"));
}

#[test]
fn a_hook_of_an_older_release_is_replaced() {
    let repo = team();
    fs::create_dir_all(hook(&repo).parent().unwrap()).unwrap();
    fs::write(hook(&repo), "#!/usr/bin/env bash\nset -euo pipefail\ngoodfence hook pre-push\n").unwrap();
    assert!(done(&repo, &["attach", "--pre-push"]).contains("hook: upgraded pre-push hook at "));
    let now = fs::read_to_string(hook(&repo)).unwrap();
    assert!(now.starts_with("#!/bin/sh\n# goodfence-managed-hook: native/v1\n# goodfence-binary-sha256: "), "{now}");
    assert!(done(&repo, &["attach", "--pre-push"]).contains("hook: pre-push hook unchanged at "));
    assert!(doctor(&repo, 0).contains("OK   hooks: pre-push present (pre-push)"));
}

/// What 0.12.0 and later wrote until the native program.
#[cfg(unix)]
fn hook_of_python(exe: &str) -> String {
    format!(
        "#!/bin/sh\n[ -x {exe} ] || {{ echo 'goodfence: Python interpreter missing; re-run goodfence attach' >&2; exit 2; }}\n\
         exec {exe} -E -P -m goodfence hook pre-push \"$@\"\n"
    )
}

/// The hook of today with another program. The first native release did not write the digest of the body.
#[cfg(unix)]
fn hook_of_native(now: &str, exe: &str, with_digest: bool) -> String {
    use sha2::{Digest, Sha256};
    let old = now.lines().last().unwrap().strip_prefix("exec ").unwrap().strip_suffix(" hook pre-push \"$@\"").unwrap();
    let lines: Vec<_> = now.split_inclusive('\n').collect();
    let body = lines[4..].concat().replace(old, exe);
    let digest: String = Sha256::digest(&body).iter().map(|byte| format!("{byte:02x}")).collect();
    lines[..3].concat() + &if with_digest { format!("# goodfence-hook-body-sha256: {digest}\n") } else { String::new() } + &body
}

/// A hook of ours is in order, dead or older. Nobody starts its program or guesses what a Python finds.
#[cfg(unix)]
#[test]
fn doctor_names_a_hook_that_is_dead_or_older_and_attach_renews_it() {
    const WAY: &str = "`goodfence attach --pre-push` in the main checkout renews it";
    let repo = team();
    done(&repo, &["attach", "--pre-push"]);
    let native = fs::read_to_string(hook(&repo)).unwrap();
    let (program, started) = (repo.root.join("venv/bin/python"), repo.root.join("../started"));
    repo.write("venv/bin/python", &format!("#!/bin/sh\n: > '{}'\n", started.display()));
    repo.write("venv/pyvenv.cfg", "include-system-site-packages = false\n");
    set_mode(&program, 0o755);
    let there = program.to_str().unwrap();
    let short = |exe: &str| hook_of_python(exe).replace(" \"$@\"", "");
    fs::write(hook(&repo), hook_of_native(&native, there, true)).unwrap();
    assert!(doctor(&repo, 0).contains("OK   hooks: pre-push present"));
    let older = [hook_of_python(there), short(there), hook_of_native(&native, there, false)].map(|old| (old, 0, "WARN hooks: the pre-push hook is of an older version of goodfence; "));
    let dead = [hook_of_python("/gone/python"), short("/gone/python"), hook_of_native(&native, "/gone/goodfence", false), hook_of_native(&native, "/gone/goodfence", true)]
        .map(|old| (old, 1, "FAIL hooks: the pre-push hook names a program that is gone or cannot be started; "));
    for (old, code, row) in older.into_iter().chain(dead) {
        fs::write(hook(&repo), &old).unwrap();
        let said = doctor(&repo, code);
        assert!(said.contains(&format!("{row}{WAY}")), "{old}{said}");
        done(&repo, &["attach", "--pre-push"]);
        assert_eq!(fs::read_to_string(hook(&repo)).unwrap(), native);
        assert!(doctor(&repo, 0).contains("OK   hooks: pre-push present"));
    }
    assert!(!started.exists());

    // Lines of the owner stay, and nobody guesses what they start. Whoever only looks for the words calls these dead.
    for own in ["exec /live/goodfence hook pre-push \"$@\" # -m goodfence\n", "python3 -m goodfence hook pre-push \"$@\"\necho mine\n", "/gone/goodfence hook pre-push\n"] {
        fs::write(hook(&repo), format!("#!/bin/sh\n{own}")).unwrap();
        assert!(doctor(&repo, 0).contains("WARN hooks: unrecognised pre-push hook. Goodfence did not check it; `git push --dry-run` starts it"));
    }
    repo.git(&["config", "core.hooksPath", ".githooks"]);
    repo.write("pre-push", &hook_of_python("/gone/python"));
    repo.write(".githooks/pre-push", &hook_of_python("/gone/python"));
    assert!(doctor(&repo, 0).contains("WARN hooks: custom core.hooksPath=.githooks overrides repository hooks. Goodfence did not check it; "));
}

/// `attach` writes through no link and into no linked worktree, so there the advice is another one.
#[cfg(unix)]
#[test]
fn the_advice_for_a_dead_hook_works_where_attach_would_leave_it() {
    let repo = team();
    let hooks = hook(&repo).parent().unwrap().to_owned();
    fs::create_dir_all(&hooks).unwrap();
    fs::write(hook(&repo), hook_of_python("/gone/python")).unwrap();
    set_mode(&hook(&repo), 0o755);
    repo.git(&["worktree", "add", "-q", "../linked", "-b", "linked"]);
    let beside = repo.root.parent().unwrap();
    let linked = beside.join("linked");
    let (code, said) = there(&repo, &linked, &["doctor"]);
    assert!(code == 1 && said.contains("cannot be started; `goodfence attach --pre-push` in the main checkout renews it"), "{said}");
    // `attach` itself names the step before it for an older policy of one clone.
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
    repo.write(".goodfence/config.toml", &config.replace("team", "local"));
    assert!(refused(&repo, &["attach", "--pre-push"]).contains("`goodfence migrate --write`"));
    repo.write(".goodfence/config.toml", &config);
    done(&repo, &["attach", "--pre-push"]);
    assert!(there(&repo, &linked, &["doctor"]).1.contains("OK   hooks: pre-push present"));

    fs::write(hook(&repo), hook_of_python("/gone/python")).unwrap();
    // The file or its folder is a link.
    for name in ["pre-push", ""] {
        let (from, behind) = (hooks.join(name), beside.join(format!("behind{name}")));
        fs::rename(&from, &behind).unwrap();
        std::os::unix::fs::symlink(&behind, hooks.join(name).components().as_path()).unwrap();
        let said = doctor(&repo, 1);
        let line = said.split("by hand, put `").nth(1).and_then(|rest| rest.split_once("` in place of the lines of "));
        let (command, file) = line.unwrap_or_else(|| panic!("{said}"));
        let file = file.lines().next().unwrap();
        assert!(!said.contains("attach --pre-push"), "{said}");
        assert_eq!(fs::canonicalize(file).unwrap(), fs::canonicalize(hook(&repo)).unwrap());
        fs::write(file, format!("{command}\n")).unwrap();
        assert!(doctor(&repo, 0).contains("WARN hooks: unrecognised pre-push hook. Goodfence did not check it"));
        fs::write(file, hook_of_python("/gone/python")).unwrap();
    }
}

/// Behind the link of somebody else there may be a file of any size.
#[cfg(unix)]
#[test]
fn doctor_reads_a_pre_push_hook_up_to_64_kib() {
    let repo = team();
    fs::create_dir_all(hook(&repo).parent().unwrap()).unwrap();
    let behind = repo.root.join("../behind");
    // The hook names its program twice. The first length shows that a smaller limit or no look behind a link is no answer.
    for (length, code, row) in [
        (32_000, 1, "FAIL hooks: the pre-push hook names a program that is gone or cannot be started"),
        (33_000, 0, "WARN hooks: unrecognised pre-push hook. Goodfence did not check it"),
    ] {
        let text = hook_of_python(&format!("/gone/{}", "a".repeat(length)));
        assert_eq!(text.len() > 64 << 10, code == 0);
        for is_link in [false, true] {
            let file = if is_link { &behind } else { &hook(&repo) };
            fs::write(file, &text).unwrap();
            set_mode(file, 0o755);
            if is_link {
                fs::remove_file(hook(&repo)).unwrap();
                std::os::unix::fs::symlink(file, hook(&repo)).unwrap();
            }
            let said = doctor(&repo, code);
            assert!(said.contains(row), "{length} {is_link}: {said}");
        }
        fs::remove_file(hook(&repo)).unwrap();
    }
}

/// A project brings entries for everybody. Nothing that they name is started.
#[cfg(unix)]
#[test]
fn doctor_reads_the_stop_hooks_of_a_project() {
    let repo = team();
    let entry = |program: &str| format!("{{\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"{program} hook stop --host claude-code\"}}]}}]}}}}");
    let started = repo.root.join("../started");
    repo.write("python", &format!("#!/bin/sh\n: > '{}'\n", started.display()));
    set_mode(&repo.root.join("python"), 0o755);
    for path in [".claude/settings.json", ".claude/settings.local.json"] {
        for (program, code, row) in [
            ("/gone/python -I -m goodfence".to_owned(), 1, format!("FAIL stop-hooks: the entry in {path} of this project names a program that is gone or cannot be started, so")),
            (format!("{}/python -I -m goodfence", repo.root.display()), 0, format!("WARN stop-hooks: the entry in {path} of this project is of an older version of goodfence, so")),
        ] {
            repo.write(path, &entry(&program));
            let said = doctor(&repo, code);
            assert!(said.contains(&row), "{program}: {said}");
        }
        for other in ["uvx goodfence", "python3 -m goodfence", "/gone/not-goodfence"] {
            repo.write(path, &entry(other));
            assert!(!doctor(&repo, 0).contains("of this project"), "{other}");
        }
        fs::remove_file(repo.root.join(path)).unwrap();
        assert!(!doctor(&repo, 0).contains("of this project"));
    }
    assert!(!started.exists());
    // The second command is for Windows.
    let call = "goodfence hook stop --host codex";
    repo.write(".codex/hooks.json", &format!("{{\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"command\":\"{call}\",\"commandWindows\":\"/gone/{call}\"}}]}}]}}}}"));
    assert!(!doctor(&repo, 0).contains("of this project"));
    std::os::unix::fs::symlink("nowhere", repo.root.join(".claude/settings.json")).unwrap();
    assert!(doctor(&repo, 0).contains("WARN stop-hooks: .claude/settings.json of this project is a link or cannot be read"));
}

/// The owner reads once that settings of version 1 can be moved. No answer changes, and an agent hears nothing.
#[test]
fn settings_of_version_1_are_judged_as_before_with_one_hint() {
    const HINT: &str = "The settings in .goodfence/ are of version 1 and count as before. For its owner: `goodfence migrate --write`";
    let repo = team();
    repo.git(&["switch", "-q", "-c", "work"]);
    assert!(doctor(&repo, 0).contains(&format!("WARN goodfence: {HINT}")));
    assert_eq!(repo.check(0).matches(HINT).count(), 1);
    // A report for other tools stays as it was.
    for form in ["json", "sarif"] {
        assert!(!done(&repo, &["check", "--format", form]).contains("migrate"));
    }
    repo.write("pkg/b.py", "import os  # noqa\n");
    let said = repo.check(1);
    assert!(said.matches(HINT).count() == 1 && said.contains("(1 blocking, 0 warnings, 0 waived)"), "{said}");
    repo.write("pkg/b.py", "import os  # noqa\n");
    let hook = repo.stop();
    assert!(text(&hook.stdout).contains("\"decision\":\"block\""), "{}", text(&hook.stderr));
    assert!(!(text(&hook.stdout) + &text(&hook.stderr)).contains("migrate"));

    // On the way and after it there is nothing left to say.
    fs::remove_file(repo.root.join("pkg/b.py")).unwrap();
    done(&repo, &["migrate", "--write"]);
    assert!(!repo.check(0).contains(HINT));
    repo.git(&["switch", "-q", "main"]);
    done(&repo, &["migrate", "--write"]);
    repo.publish("version 2");
    assert!(!repo.check(0).contains(HINT) && !doctor(&repo, 0).contains(HINT));
}

#[cfg(unix)]
fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
}

#[cfg(unix)]
#[test]
fn a_hook_that_git_would_skip_is_repaired() {
    let repo = team();
    done(&repo, &["attach", "--pre-push"]);
    assert_eq!(mode(&hook(&repo)), 0o755);
    for (off, on) in [(0o644, 0o755), (0o600, 0o700), (0o444, 0o555)] {
        set_mode(&hook(&repo), off);
        assert!(doctor(&repo, 0).contains("WARN hooks: pre-push present but disabled"));
        let out = done(&repo, &["attach", "--pre-push"]);
        assert!(out.contains("hook: repaired pre-push hook, which could not run, at "), "{out}");
        assert_eq!(mode(&hook(&repo)), on);
    }
    set_mode(&hook(&repo), 0o711);
    assert!(done(&repo, &["attach", "--pre-push"]).contains("hook: pre-push hook unchanged at "));
    assert_eq!(mode(&hook(&repo)), 0o711);
}

/// A process that dies at a step leaves what it had written until then.
#[cfg(all(unix, feature = "failpoints"))]
#[test]
fn a_setup_that_was_cut_off_at_any_step_is_completed_by_the_next_one() {
    let team_steps = ["pre-push", "goodfence-attached.json"];
    let local_steps = [
        "goodfence-attach-made.json", "exclude", "config.toml", "goodfence-attached.json",
    ];
    let cases = [(team as fn() -> Repo, &team_steps[..], &["attach", "--pre-push"][..]), (plain, &local_steps[..], &["attach", "--target", "main"][..])];
    for (start, steps, args) in cases {
        for (at, step) in steps.iter().flat_map(|step| [("ready", step), ("done", step)]) {
            let repo = start();
            let cut = repo.goodfence_with(args, "GOODFENCE_FAILPOINT_SPEC", &format!("attach_{at}:{step}=abort"));
            assert_eq!(cut.status.code(), None, "{at} {step}: {}", text(&cut.stderr));
            if hook(&repo).exists() {
                assert_eq!(mode(&hook(&repo)), 0o755, "{at} {step}");
            }
            done(&repo, args);
            if args.len() == 3 {
                waits(&repo, &repo.root);
            } else {
                let out = doctor(&repo, 0);
                assert!(out.contains("OK   goodfence: attached") && out.contains("OK   hooks: pre-push present"), "{at} {step}: {out}");
                done(&repo, &["check"]);
            }
            assert_eq!(repo.git(&["status", "--porcelain"]), "", "{at} {step}");
        }
    }
}

#[test]
fn a_policy_for_this_clone_alone_stays_out_of_git() {
    let repo = plain();
    let out = done(&repo, &["attach", "--target", "main", "--pre-push"]);
    assert!(out.contains("(mode=local, target=main) (excluded /.goodfence/ in ") && out.contains("hook: installed pre-push hook at "), "{out}");
    assert!(out.contains("until then every check is red. At a terminal: goodfence accept"), "{out}");
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    let config = || fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
    let first = config();
    assert!(first.contains("schema = 2") && first.contains("mode = \"local\"") && !repo.root.join(".goodfence/baseline.toml").exists(), "{first}");
    waits(&repo, &repo.root);
    // Once more changes nothing.
    assert!(done(&repo, &["attach", "--target", "main"]).contains("with the policy that is there (mode=local, target=main)"));
    assert_eq!(config(), first);
}

/// Nobody accepted the policy yet, and the check says so.
fn waits(repo: &Repo, folder: &std::path::Path) {
    let (code, out, err) = code_and_text(&repo.goodfence(&["check", "--root", folder.to_str().unwrap()]));
    assert!(code == 1 && out.contains("no person has accepted this policy"), "{out}{err}");
}

#[test]
fn settings_of_version_1_that_the_owner_accepted_go_on_judging() {
    let repo = plain();
    repo.older();
    assert!(done(&repo, &["attach", "--pre-push"]).contains("hook: skipped pre-push hook") && !hook(&repo).exists());
    done(&repo, &["check"]);
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}[suppressions]\npkg=9\n"));
    assert!(refused(&repo, &["attach"]).contains("local policy pin has drifted"));
    fs::remove_file(repo.root.join(".goodfence/baseline.toml")).unwrap();
    assert!(refused(&repo, &["attach"]).contains("local policy pin has drifted"));
}

#[test]
fn settings_of_version_1_that_nobody_accepted_are_sent_to_migrate() {
    let repo = plain();
    let own = "schema = 1\nmode = \"local\"\ntarget = \"main\"\n[size]\nfail_lines = 3000\n";
    repo.write(".goodfence/config.toml", own);
    for baseline in [false, true] {
        if baseline {
            repo.write(".goodfence/baseline.toml", BASELINE);
        }
        assert!(refused(&repo, &["attach"]).contains("nobody accepted them. `goodfence migrate --write`"));
        assert!(!note(&repo).exists() && !repo.root.join(".git/goodfence-policy-pin.json").exists());
        assert_eq!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap(), own);
    }
}

#[test]
fn a_linked_worktree_leaves_the_main_checkout_alone() {
    let repo = plain();
    let main = fs::read(repo.root.join(".git/info/exclude")).unwrap_or_default();
    let linked = repo.root.parent().unwrap().join("linked");
    repo.git(&["worktree", "add", "-q", "-b", "side", linked.to_str().unwrap()]);
    let out = done(&repo, &["attach", linked.to_str().unwrap(), "--target", "main"]);
    assert!(out.contains("(linked worktree: skipped info/exclude; updated "), "{out}");
    assert_eq!(fs::read(repo.root.join(".git/info/exclude")).unwrap_or_default(), main);
    assert_eq!(repo.git(&["-C", linked.to_str().unwrap(), "status", "--porcelain"]), "");
    assert!(repo.root.join(".git/worktrees/linked/goodfence-attached.json").is_file() && !note(&repo).exists());
    waits(&repo, &linked);
}

#[test]
fn a_submodule_or_separate_git_folder_is_attached_too() {
    let repo = plain();
    let folder = repo.root.parent().unwrap().join("elsewhere.git");
    repo.git(&["init", "-q", &format!("--separate-git-dir={}", folder.display())]);
    let out = done(&repo, &["attach", "--target", "main"]);
    assert!(out.contains("(submodule/separate-git-dir: skipped info/exclude; updated "), "{out}");
    assert!(folder.join("goodfence-attached.json").is_file());
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    waits(&repo, &repo.root);
}

#[test]
fn a_policy_for_everybody_is_the_one_that_init_makes() {
    let repo = plain();
    let out = done(&repo, &["attach", "--mode", "team", "--pre-push"]);
    assert!(out.contains("goodfence attach: attached ") && out.contains("(mode=team, target=refs/remotes/origin/main)"), "{out}");
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
    assert!(config.contains("schema = 2") && !config.contains("mode") && hook(&repo).is_file(), "{config}");
    // Once more, as after a run that was cut off behind `init`.
    fs::remove_file(note(&repo)).unwrap();
    done(&repo, &["attach", "--mode", "team", "--pre-push"]);
    assert!(note(&repo).is_file());
}

#[test]
fn nothing_is_written_when_attach_refuses() {
    let repo = plain();
    let state = || (repo.git(&["status", "--porcelain", "--ignored"]), note(&repo).exists(), fs::read(repo.root.join(".git/info/exclude")).ok());
    let before = state();
    for (args, part) in [
        (&["attach", "--target", "nowhere"][..], "target `nowhere` does not exist here"),
        (&["attach", "--mode", "both"], "invalid mode `both`"),
        (&["attach", "--force"], "unknown option --force"),
        (&["attach", "a", "b"], "unknown option b"),
        (&["attach", "--target"], "missing value for --target"),
    ] {
        let err = refused(&repo, args);
        assert!(err.starts_with("ERROR: ") && err.contains(part), "{args:?}: {err}");
        assert_eq!(state(), before, "{args:?}");
    }
    let outside = repo.root.parent().unwrap().join("outside");
    fs::create_dir_all(&outside).unwrap();
    assert!(refused(&repo, &["attach", outside.to_str().unwrap()]).contains("not a git repository"));
    repo.git(&["commit", "-q", "--allow-empty", "-m", "second"]);
    let shallow = repo.root.parent().unwrap().join("shallow");
    repo.git(&["clone", "-q", "--depth=1", &format!("file://{}", repo.root.display()), shallow.to_str().unwrap()]);
    assert!(refused(&repo, &["attach", shallow.to_str().unwrap()]).contains("shallow clone detected"));
}

#[cfg(unix)]
#[test]
fn attach_follows_no_link_out_of_the_repository() {
    let repo = plain();
    let outside = repo.root.parent().unwrap().join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, repo.root.join(".goodfence")).unwrap();
    refused(&repo, &["attach", "--target", "main"]);
    fs::remove_file(repo.root.join(".goodfence")).unwrap();
    std::os::unix::fs::symlink(outside.join("note"), note(&repo)).unwrap();
    refused(&repo, &["attach", "--target", "main"]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn doctor_reads_the_policy_the_target_and_the_hook() {
    let repo = plain();
    let out = doctor(&repo, 0);
    assert!(out.contains("WARN goodfence: unattached (.goodfence/config.toml absent; run `goodfence attach`)"), "{out}");
    assert!(out.contains("WARN hooks: no pre-push hook (opt-in via `goodfence attach --pre-push`)"), "{out}");
    // A version-1 config without its baseline names the missing baseline, not config.toml.
    repo.write(".goodfence/config.toml", CONFIG);
    let out = doctor(&repo, 0);
    assert!(out.contains("WARN goodfence: unattached (.goodfence/baseline.toml absent; run `goodfence attach`)"), "{out}");

    let repo = team();
    done(&repo, &["attach", "--pre-push"]);
    let out = doctor(&repo, 0);
    let base = &repo.head()[..12];
    for row in ["OK   goodfence: attached (mode=team, target=origin/main)", &format!("OK   git merge-base: {base}"), "OK   hooks: pre-push present (pre-push)"] {
        assert!(out.contains(row), "{row}: {out}");
    }
    repo.write(".goodfence/waivers.toml", "schema=1\n[[waiver]]\nid='W-1'\nrule='goodfence-suppression-grown'\nsymbol='*'\nreason='r'\nexpires='2020-01-01'\n");
    assert!(doctor(&repo, 1).contains("FAIL waivers: 1 expired waiver(s) in .goodfence/waivers.toml"));
    repo.write(".goodfence/waivers.toml", "schema=1\n[[waiver]]\nid='W-1'\nrule='goodfence-suppression-grown'\nsymbol='*'\nreason='r'\nexpires='9998-01-01'\n");
    assert!(doctor(&repo, 0).contains("OK   waivers: 1 active, 0 expired"));
    repo.write(".goodfence/config.toml", "schema=1\nmode='both'\n");
    assert!(doctor(&repo, 1).contains("FAIL goodfence config: "));
}

/// A branch beside `main`, which has a policy that stores no numbers. No server is needed.
fn work_beside_main() -> Repo {
    let repo = Repo::new();
    repo.write("pkg/a.py", SOURCE);
    repo.write(".goodfence/config.toml", "schema = 2\nmode = \"team\"\ntarget = \"main\"\n");
    repo.commit("code and a policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo
}

#[test]
fn doctor_says_nothing_about_a_file_that_the_check_does_not_read() {
    let repo = work_beside_main();
    let expired = "schema=1\n[[waiver]]\nid='W-1'\nrule='goodfence-suppression-grown'\nsymbol='*'\nreason='r'\nexpires='2020-01-01'\n";
    for content in [expired, "broken ["] {
        repo.write(".goodfence/waivers.toml", content);
        assert!(done(&repo, &["check"]).contains("nothing reads these files: .goodfence/waivers.toml"));
        assert!(!doctor(&repo, 0).contains("waivers:"));
    }
    // It frees nothing either.
    repo.write("pkg/a.py", "import os  # noqa\n");
    assert_eq!(code_and_text(&repo.goodfence(&["check"])).0, 1);
}

#[test]
fn a_deleted_policy_is_named_until_it_is_back() {
    let repo = work_beside_main();
    let back = format!("git checkout {} -- .goodfence", &repo.head()[..12]);
    let told = |attached: bool| {
        let out = doctor(&repo, 1);
        assert!(out.contains("FAIL goodfence: ") && out.contains(&back) && !out.contains("attached"), "{attached}: {out}");
    };
    fs::remove_file(repo.root.join(".goodfence/config.toml")).unwrap();
    told(false);
    assert!(done(&repo, &["attach", "--target", "main"]).contains(&back));
    told(true);
    // A commit does not hide it.
    repo.commit("no policy");
    told(true);
    assert!(done(&repo, &["attach", "--target", "main"]).contains(&back));
    repo.git(&back.split(' ').skip(1).collect::<Vec<_>>());
    assert!(doctor(&repo, 1).contains("the policy is in no commit yet"));
    repo.commit("the policy again");
    assert!(doctor(&repo, 0).contains("OK   goodfence: attached (mode=team, target=main)"));
    assert!(!done(&repo, &["attach"]).contains("git checkout"));

    // Where the target has none any more, its owner ended it.
    repo.git(&["rm", "-q", "-r", "-f", ".goodfence"]);
    repo.commit("no policy here");
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["rm", "-q", "-r", ".goodfence"]);
    repo.commit("no policy for anybody");
    repo.git(&["switch", "-q", "work"]);
    assert!(doctor(&repo, 0).contains("WARN goodfence: unattached"));
}

#[test]
fn nobody_is_told_to_bring_back_a_policy_that_the_target_ended() {
    let repo = work_beside_main();
    done(&repo, &["attach", "--target", "main"]);
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["rm", "-q", "-r", ".goodfence"]);
    repo.commit("no policy for anybody");
    repo.git(&["switch", "-q", "work"]);
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    assert!(!doctor(&repo, 0).contains("git checkout"));
    assert!(!done(&repo, &["attach", "--target", "main"]).contains("git checkout"));

    // A target that never had one ended nothing: this branch brings the first.
    let repo = Repo::new();
    repo.write("pkg/a.py", SOURCE);
    repo.commit("code");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write(".goodfence/config.toml", "schema = 2\nmode = \"team\"\ntarget = \"main\"\n");
    repo.commit("the first policy");
    done(&repo, &["attach", "--target", "main"]);
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    let back = format!("git checkout {} -- .goodfence", &repo.head()[..12]);
    assert!(doctor(&repo, 1).contains(&back));
    assert!(done(&repo, &["attach", "--target", "main"]).contains(&back));

    // A branch from before the policy deleted nothing, also if it has the files of the target already.
    let repo = Repo::new();
    repo.write("pkg/a.py", SOURCE);
    repo.commit("code");
    repo.git(&["branch", "-q", "work"]);
    repo.write(".goodfence/config.toml", "schema = 2\nmode = \"team\"\ntarget = \"main\"\n");
    repo.commit("the first policy");
    repo.git(&["switch", "-q", "work"]);
    repo.git(&["checkout", "-q", "main", "--", ".goodfence"]);
    assert!(done(&repo, &["check", "--target", "main"]).contains("OK"));
    assert!(!done(&repo, &["attach", "--target", "main"]).contains("in no commit yet"));
    assert!(doctor(&repo, 0).contains("OK   goodfence: attached (mode=team, target=main)"));
}

#[test]
fn doctor_reports_every_fault_before_pending_releases() {
    let seed_releases = |repo: &Repo| {
        let state = repo.root.parent().unwrap().join("state");
        let dir = state.join("hook-releases");
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for i in 0..10 {
            let file = dir.join(format!("r{i:02}.json"));
            fs::write(&file, format!("{{\"schema\":1,\"repo\":\"/proj/r{i}\",\"rules\":[\"goodfence-test-skip-added\"]}}\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    };
    let assert_fault_before_release = |out: &str, fault: &str| {
        let lines: Vec<&str> = out.lines().collect();
        let fault_idx = lines.iter().position(|line| line.contains(fault)).unwrap_or_else(|| panic!("missing {fault:?}: {out}"));
        if let Some(rel_idx) = lines.iter().position(|line| line.contains("released:")) {
            assert!(fault_idx < rel_idx, "fault row {fault_idx} after release row {rel_idx}: {out}");
        }
    };

    let repo = team();
    seed_releases(&repo);
    let clean = doctor(&repo, 0);
    assert!(clean.contains("OK   goodfence: attached") && clean.contains("released:"), "{clean}");

    // Shallow clone fault is never hidden behind 10 pending releases.
    repo.write(".git/shallow", &format!("{}\n", repo.head()));
    let shallow = doctor(&repo, 1);
    assert_fault_before_release(&shallow, "FAIL git: shallow clone detected");

    // A late repo row (expired waiver) plus origin/HEAD warning still prints before releases and exits 1.
    let repo = team();
    seed_releases(&repo);
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone"]);
    repo.write(".goodfence/waivers.toml", "schema=1\n[[waiver]]\nid='W-1'\nrule='goodfence-suppression-grown'\nsymbol='*'\nreason='r'\nexpires='2020-01-01'\n");
    let expired = doctor(&repo, 1);
    assert_fault_before_release(&expired, "FAIL waivers: 1 expired waiver(s)");
}

#[test]
fn doctor_says_what_the_check_refuses() {
    let numbers = ".goodfence/baseline.toml";
    let cases = [
        ("numbers that nobody can read", numbers, "schema = 1\nbroken"),
        ("numbers of another kind", numbers, "schema = 7\ndetector = \"goodfence/2\"\n"),
        ("variants that nobody can read", ".goodfence/variants.toml", "[[variant]]\nid = 3\n"),
        ("waivers of the wrong kind", ".goodfence/waivers.toml", "schema = 1\nwaiver = 3\n"),
    ];
    for (what, path, content) in cases {
        let repo = team();
        repo.write(path, content);
        let (code, _, _) = code_and_text(&repo.goodfence(&["check"]));
        assert_ne!(code, 0, "{what}");
        let out = doctor(&repo, 1);
        assert!(out.contains("FAIL goodfence: `goodfence check` refuses here: ") && !out.contains("goodfence: attached") && !out.contains("OK   waivers"), "{what}: {out}");
    }
    let repo = plain();
    done(&repo, &["attach", "--target", "main"]);
    assert!(doctor(&repo, 1).contains("FAIL no person has accepted this policy"));
    let repo = plain();
    repo.older();
    assert!(doctor(&repo, 0).contains("OK   goodfence: attached (mode=local, target=main)"));
    fs::remove_file(repo.root.join(".git/goodfence-policy-pin.json")).unwrap();
    assert!(doctor(&repo, 1).contains("refuses here: no record that the owner accepted this policy"));
    // A finding is no refusal.
    let repo = team();
    repo.write("pkg/b.py", "import os  # noqa\n");
    assert_eq!(code_and_text(&repo.goodfence(&["check"])).0, 1);
    assert!(doctor(&repo, 0).contains("OK   goodfence: attached (mode=team"));
}

#[test]
fn doctor_sees_that_the_default_branch_moved() {
    let repo = team();
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    assert!(!doctor(&repo, 0).contains("origin/HEAD"));
    repo.git(&["update-ref", "refs/remotes/origin/next", "HEAD"]);
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/next"]);
    let out = doctor(&repo, 0);
    assert!(out.contains("WARN git: origin/HEAD (origin/next ") && out.contains(" differs from configured target (origin/main "), "{out}");
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone"]);
    assert!(doctor(&repo, 0).contains("WARN git: origin/HEAD is dangling (origin/gone is missing). Run `git remote set-head origin -a`."));
}

/// A clone with a policy for everybody that names the server as `target` does. Its `origin` has the policy too.
fn named_by(target: &str) -> Repo {
    let repo = plain();
    repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{target}\"\n"));
    repo.publish("a policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo
}

#[test]
fn doctor_looks_at_the_branch_that_check_compares_with() {
    // Whoever wrote the policy calls the server something else. A branch of this clone with that name counts for nothing.
    let repo = named_by("upstream/main");
    let base = repo.head();
    repo.write("b.py", "y = 1\n");
    repo.commit("work");
    repo.git(&["branch", "upstream/main"]);
    let out = doctor(&repo, 0);
    assert!(out.contains("(mode=team, target=origin/main)") && out.contains(&format!("OK   git merge-base: {}", &base[..12])), "{out}");

    // In a fork `origin` is an old copy.
    let repo = named_by("origin/main");
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    repo.write("b.py", "y = 1\n");
    repo.commit("the project went on");
    repo.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
    let out = doctor(&repo, 0);
    assert!(out.contains("(mode=team, target=upstream/main)") && out.contains(&format!("OK   git merge-base: {}", &repo.head()[..12])), "{out}");
    assert!(out.contains("WARN git target: Compared with `upstream/main`, not `origin/main`") && !out.contains("set-head"), "{out}");
}

/// Only this clone has such a policy, so its name for the branch is the right one.
#[test]
fn a_policy_for_this_clone_alone_keeps_the_branch_that_it_names() {
    let repo = plain();
    done(&repo, &["attach", "--target", "main"]);
    assert!(done(&repo, &["attach"]).contains("(mode=local, target=main)"));
    assert!(fs::read_to_string(note(&repo)).unwrap().contains("\"target\": \"main\""));
}

#[test]
fn only_doctor_says_that_origin_has_another_name_elsewhere() {
    let line = "Compared with `origin/main`, not `upstream/main` as the policy says.";
    let repo = named_by("upstream/main");
    let check = |repo: &Repo| code_and_text(&repo.goodfence(&["check"]));
    let (code, out, err) = check(&repo);
    assert!(code == 0 && !out.contains("ompared with") && !err.contains("ompared with"), "{out}{err}");
    assert!(doctor(&repo, 0).contains(&format!("OK   git target: {line}")));
    // Another branch is no other name, and a remote that somebody added or renamed here is not where the clone came from.
    for (target, remote, line) in [
        ("upstream/next", "origin", "Compared with `origin/main`, not `upstream/next` as the policy says."),
        ("origin/main", "mine", "Compared with `mine/main`, not `origin/main` as the policy says."),
    ] {
        let repo = named_by(target);
        if remote != "origin" {
            repo.git(&["remote", "rename", "origin", remote]);
        }
        let (code, out, err) = check(&repo);
        assert!(code == 0 && (out.clone() + &err).contains(line), "{target}: {out}{err}");
        assert!(doctor(&repo, 0).contains(&format!("WARN git target: {line}")), "{target}");
    }
}

#[test]
fn detach_needs_a_terminal() {
    let repo = team();
    done(&repo, &["attach"]);
    assert_eq!(refused(&repo, &["detach"]), "ERROR: `goodfence detach` requires an interactive TTY (refusing non-TTY self-approval).\n");
    assert!(note(&repo).is_file());
}

/// The command with a terminal as its input, in which somebody types `answer`.
#[cfg(unix)]
fn at_a_terminal(repo: &Repo, args: &[&str], answer: &str) -> (i32, String, String) {
    use std::{io::Write, os::fd::FromRawFd, process::Command};
    let (mut ours, mut theirs) = (0, 0);
    let null = std::ptr::null_mut();
    assert_eq!(unsafe { libc::openpty(&mut ours, &mut theirs, null, null.cast(), null.cast()) }, 0);
    let (mut ours, theirs) = unsafe { (fs::File::from_raw_fd(ours), fs::File::from_raw_fd(theirs)) };
    ours.write_all(answer.as_bytes()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_goodfence")).args(args).current_dir(&repo.root).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null").stdin(theirs).output().unwrap();
    code_and_text(&out)
}

#[cfg(unix)]
#[test]
fn attach_and_detach_wait_while_another_one_works() {
    use std::{os::fd::AsRawFd, thread, time::Duration};
    let repo = team();
    let folder = fs::File::open(repo.root.join(".git")).unwrap();
    let lock = |how| assert_eq!(unsafe { libc::flock(folder.as_raw_fd(), how) }, 0);
    for is_attached in [false, true] {
        lock(libc::LOCK_EX);
        thread::scope(|scope| {
            let work = scope.spawn(|| if is_attached { at_a_terminal(&repo, &["detach"], "y\n") } else { code_and_text(&repo.goodfence(&["attach", "--pre-push"])) });
            thread::sleep(Duration::from_millis(1500));
            assert_eq!((hook(&repo).exists(), note(&repo).exists()), (is_attached, is_attached), "it did not wait");
            lock(libc::LOCK_UN);
            let (code, out, err) = work.join().unwrap();
            assert_eq!(code, 0, "{out}{err}");
        });
        assert_eq!((hook(&repo).exists(), note(&repo).exists()), (!is_attached, !is_attached));
    }
}

/// Runs `args`, which rest at `step`, and does `meanwhile` as soon as `file` is there.
#[cfg(all(unix, feature = "failpoints"))]
fn at_the_step(repo: &Repo, args: &[&str], step: &str, file: PathBuf, meanwhile: impl FnOnce()) -> (i32, String, String) {
    use std::{thread, time::{Duration, Instant}};
    let since = Instant::now();
    thread::scope(|scope| {
        let work = scope.spawn(|| code_and_text(&repo.goodfence_with(args, "GOODFENCE_FAILPOINT_SPEC", &format!("{step}=sleep:3000"))));
        while !file.exists() && since.elapsed() < Duration::from_secs(20) {
            thread::sleep(Duration::from_millis(5));
        }
        meanwhile();
        work.join().unwrap()
    })
}

#[cfg(all(unix, feature = "failpoints"))]
#[test]
fn a_detach_in_the_middle_of_an_attach_comes_after_it() {
    let repo = team();
    let mut second = None;
    let (code, out, err) = at_the_step(&repo, &["attach", "--pre-push"], "attach_done:pre-push", hook(&repo), || {
        second = Some(at_a_terminal(&repo, &["detach"], "y\n"));
    });
    assert!(code == 0 && out.contains("hook: installed pre-push hook at "), "{out}{err}");
    let (code, out, err) = second.unwrap();
    assert!(code == 0 && out.contains("goodfence-attached.json\n"), "{out}{err}");
    assert!(!hook(&repo).exists() && !note(&repo).exists(), "one took away what the other had promised");
}

#[cfg(all(unix, feature = "failpoints"))]
#[test]
fn attach_promises_no_hook_that_somebody_took_away() {
    let repo = team();
    let (code, out, err) = at_the_step(&repo, &["attach", "--pre-push"], "attach_done:pre-push", hook(&repo), || fs::remove_file(hook(&repo)).unwrap());
    assert!(code == 2 && out.is_empty() && err.contains("somebody took away in this moment what attach had written"), "{out}{err}");
    done(&repo, &["attach", "--pre-push"]);
    assert!(hook(&repo).exists());
}

#[cfg(unix)]
#[test]
fn detach_takes_out_what_attach_put_in_after_a_yes() {
    let repo = plain();
    let exclude = repo.root.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    fs::write(&exclude, "mine\n").unwrap();
    done(&repo, &["attach", "--target", "main"]);
    let config = repo.root.join(".goodfence/config.toml");
    assert!(config.is_file() && fs::read_to_string(&exclude).unwrap() == "mine\n/.goodfence/\n");

    let (code, out, err) = at_a_terminal(&repo, &["detach"], "\n");
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("remove ") && err.contains("Remove these files? [y/N] ERROR: detach cancelled"), "{out}{err}");
    assert!(config.is_file() && note(&repo).is_file());

    let (code, out, err) = at_a_terminal(&repo, &["detach"], "y\n");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.ends_with("goodfence detach: this clone is no longer attached\n"), "{out}");
    assert!(!note(&repo).exists() && !repo.root.join(".goodfence").exists());
    assert_eq!(fs::read_to_string(&exclude).unwrap(), "mine\n");
}

#[cfg(unix)]
#[test]
fn what_is_older_than_the_setup_stays() {
    let repo = plain();
    let exclude = repo.root.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    fs::write(&exclude, "mine\n/.goodfence/\n").unwrap();
    set_mode(&exclude, 0o600);
    // Never attached, so the line is of the owner.
    let (code, out, err) = at_a_terminal(&repo, &["detach"], "y\n");
    assert!(code == 0 && out.contains("; the line /.goodfence/ in info/exclude stays, because "), "{out}{err}");
    assert_eq!(fs::read_to_string(&exclude).unwrap(), "mine\n/.goodfence/\n");

    repo.older();
    done(&repo, &["attach"]);
    let (code, out, err) = at_a_terminal(&repo, &["detach"], "n\n");
    assert!(code == 2 && out.contains(".goodfence/config.toml (goodfence does not know who made it)\n"), "{out}{err}");
    for name in ["config.toml", "baseline.toml"] {
        fs::remove_file(repo.root.join(".goodfence").join(name)).unwrap();
    }
    fs::remove_file(repo.root.join(".git/goodfence-policy-pin.json")).unwrap();
    fs::remove_file(note(&repo)).unwrap();

    done(&repo, &["attach", "--target", "main"]);
    repo.write(".goodfence/config.toml", "schema = 2\nmode = \"local\"\ntarget = \"main\"\n");
    repo.write(".goodfence/waivers.toml", "schema = 1\n# mine\n");
    let (code, out, err) = at_a_terminal(&repo, &["detach"], "y\n");
    assert!(code == 0 && out.contains(".goodfence/config.toml (changed since the setup)\n"), "{out}{err}");
    assert!(out.contains(".goodfence/waivers.toml (not made by the setup)\n"), "{out}");
    let left: Vec<_> = fs::read_dir(repo.root.join(".goodfence")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(left, ["waivers.toml"]);
    assert_eq!(fs::read_to_string(&exclude).unwrap(), "mine\n/.goodfence/\n");
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();

    // Our line goes, and the file keeps its rights both times.
    fs::write(&exclude, "mine\n").unwrap();
    done(&repo, &["attach", "--target", "main"]);
    assert_eq!((fs::read_to_string(&exclude).unwrap().as_str(), mode(&exclude)), ("mine\n/.goodfence/\n", 0o600));
    at_a_terminal(&repo, &["detach"], "y\n");
    assert_eq!((fs::read_to_string(&exclude).unwrap().as_str(), mode(&exclude)), ("mine\n", 0o600));
    assert!(!repo.root.join(".git/goodfence-attach-made.json").exists());

    // Version 0.18.0 did not write down what it made.
    done(&repo, &["attach", "--target", "main"]);
    fs::remove_file(repo.root.join(".git/goodfence-attach-made.json")).unwrap();
    let (_, out, _) = at_a_terminal(&repo, &["detach"], "n\n");
    assert!(out.contains(".goodfence/config.toml (goodfence does not know who made it)\n"), "{out}");
}

#[cfg(unix)]
#[test]
fn detach_leaves_a_shared_policy_and_a_hook_of_the_owner() {
    let repo = team();
    done(&repo, &["attach", "--pre-push"]);
    let (code, out, _) = at_a_terminal(&repo, &["detach"], "yes\n");
    assert!(code == 0 && out.contains("goodfence detach: still attached, because this repository or its target branch tracks a goodfence policy."), "{out}");
    assert!(!hook(&repo).exists() && !note(&repo).exists() && repo.root.join(".goodfence/baseline.toml").is_file());

    fs::write(hook(&repo), "#!/bin/sh\necho mine\n").unwrap();
    at_a_terminal(&repo, &["detach"], "yes\n");
    assert!(hook(&repo).is_file());
    // A policy file of its own beside ours keeps the folder.
    let repo = plain();
    done(&repo, &["attach", "--target", "main"]);
    repo.write(".goodfence/notes.txt", "mine\n");
    at_a_terminal(&repo, &["detach"], "yes\n");
    assert!(repo.root.join(".goodfence/notes.txt").is_file() && !repo.root.join(".goodfence/config.toml").exists());
}

#[test]
fn facts_are_written_and_compared() {
    let repo = team();
    let lines = done(&repo, &["facts", "--jsonl"]);
    assert_eq!(done(&repo, &["facts", "--jsonl", "--output", "old.jsonl"]), "");
    assert_eq!(fs::read_to_string(repo.root.join("old.jsonl")).unwrap(), lines);
    assert_eq!(done(&repo, &["facts", "--jsonl", "--compare", "old.jsonl"]), "");

    let compare = |options: &[&str]| code_and_text(&repo.goodfence(&[&["facts", "--jsonl", "--compare", "old.jsonl"], options].concat()));
    fs::write(repo.root.join("old.jsonl"), lines.replace("3.14.4", "3.11.0")).unwrap();
    assert_eq!(compare(&[]), (1, String::new(), "facts/1 MISMATCH (1 diffs; lhs=1, rhs=1; first=header:python_version)\n".into()));
    assert_eq!(compare(&["--ignore-python-version"]).0, 0);
    fs::write(repo.root.join("old.jsonl"), lines.replace("facts/1", "facts/2")).unwrap();
    assert_eq!(compare(&[]).0, 2);
    repo.write("pkg/a.py", "def g():\n    return 2\n");
    fs::write(repo.root.join("old.jsonl"), &lines).unwrap();
    let (code, _, err) = compare(&[]);
    assert!(code == 1 && err.contains("first=file:pkg/a.py:content_sha256"), "{err}");
    assert_eq!(compare(&["--output", "missing/new.jsonl"]).0, 2);
}

#[cfg(unix)]
#[test]
fn skills_are_linked_and_doctor_sees_it() {
    let repo = team();
    let home = repo.root.parent().unwrap().join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();
    let run = |args: &[&str]| code_and_text(&repo.goodfence_with(args, "HOME", home.to_str().unwrap()));
    let (code, out, err) = run(&["skills", "install", "--dry-run"]);
    assert!(code == 0 && out.starts_with("[dry-run] claude: linked ") && err.is_empty() && !home.join(".config").exists(), "{out}{err}");
    let (code, out, err) = run(&["skills", "install"]);
    assert!(code == 0 && out.starts_with("claude: linked ") && err.starts_with("goodfence next steps\n"), "{out}{err}");
    assert!(home.join(".claude/skills/goodfence/SKILL.md").is_file());
    assert!(run(&["doctor", "--install"]).1.contains("OK   skills: installed for claude"));
}

#[test]
fn every_command_explains_itself() {
    let repo = plain();
    for command in ["attach", "detach", "doctor", "skills", "facts"] {
        let out = done(&repo, &[command, "--help"]);
        assert!(out.contains(&format!("goodfence {command}")), "{out}");
    }
}

/// A wrong option at the end shows that the program took the one in front of it, and nothing runs.
#[test]
fn the_help_names_the_options_that_the_program_takes() {
    let repo = plain();
    let sum = "a".repeat(64);
    let stop: &[&[&str]] = &[&["--host", "codex"], &["--repo", "."], &["--root", "."], &["--timeout", "5"], &["--deadline-ms", "5"], &["--no-cache"]];
    let setup: &[&[&str]] = &[
        &["--host", "codex"], &["--scope", "user"], &["--shell", "cmd"], &["--root", "."], &["--apply"], &["--remove"],
        &["--rollback"], &["--plan"], &["--accept-plan", &sum], &["--json"],
    ];
    for (command, options) in [
        (&["setup"][..], setup),
        (&["hook", "stop"], stop),
        (&["hook", "test"], &[&["--host", "codex"], &["--preview"], &["--shell", "cmd"]]),
        (&["hook", "stop-config"], &[&["--host", "codex"], &["--shell", "cmd"]]),
    ] {
        let help = done(&repo, &[command[0], "--help"]);
        let usage = help.split("\ngoodfence ").find(|part| part.split([' ', '\n']).take(command.len()).eq(command.iter().copied())).unwrap();
        let named: BTreeSet<&str> = usage.split(|c: char| c != '-' && !c.is_ascii_lowercase()).filter(|word| word.starts_with("--")).collect();
        assert_eq!(named, options.iter().map(|option| option[0]).collect(), "{command:?}: {usage}");
        for option in options {
            let out = repo.goodfence(&[command, option, &["--wrong", "x"]].concat());
            let said = text(&out.stderr);
            assert!(out.status.code() == Some(2) && said.contains("unsupported") && said.contains("--wrong"), "{command:?} {option:?}: {said}");
        }
    }
}

#[cfg(unix)]
#[test]
fn attach_ignores_outer_git_dir_while_keeping_user_hooks_path() {
    let other = team();
    other.git(&["config", "core.hooksPath", "other_hooks"]);
    let repo = team();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence"));
    cmd.args(["attach", ".", "--target", "main", "--pre-push"]).current_dir(&repo.root)
        .env("GIT_DIR", other.root.join(".git"))
        .env("GIT_WORK_TREE", &other.root)
        .env("GIT_COMMON_DIR", other.root.join(".git"))
        .env("HOME", repo.root.parent().unwrap());
    let out = cmd.output().unwrap();
    assert!(out.status.success() && hook(&repo).is_file(), "{}{}", text(&out.stdout), text(&out.stderr));

    // User's own global core.hooksPath still counts even when outer GIT_DIR points elsewhere.
    let repo2 = team();
    let home = repo2.root.parent().unwrap().join("user_home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(".gitconfig"), "[core]\n\thooksPath = ~/my_hooks\n").unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence"));
    cmd.args(["attach", ".", "--target", "main", "--pre-push"]).current_dir(&repo2.root)
        .env("GIT_DIR", other.root.join(".git"))
        .env("GIT_WORK_TREE", &other.root)
        .env("GIT_COMMON_DIR", other.root.join(".git"))
        .env("HOME", &home);
    let out = cmd.output().unwrap();
    let said = text(&out.stdout);
    assert!(out.status.success() && !hook(&repo2).exists() && said.contains("my_hooks"), "{said}{}", text(&out.stderr));
}
