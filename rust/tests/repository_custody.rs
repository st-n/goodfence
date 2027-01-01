#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary.
//! Which repository a folder belongs to, what may start a program, and where a write may go.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);
const SKIP: &str = "import pytest\n@pytest.mark.skip\ndef test_z():\n    assert len('z') == 1\n";

/// `HEAD` is the protected commit in most of these places. The log says that, and it is no finding.
fn without_notice(text: &str) -> String {
    text.split_inclusive('\n').filter(|line| !line.starts_with("goodfence stop hook: [NOT COMPARED] ")).collect()
}

/// A private folder with a repository `r`, whose remote-tracking branch `origin/main` holds no policy.
struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Place {
    fn new() -> Self {
        let name = format!("gf-custody-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().canonicalize().unwrap().join(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let place = Self(path);
        place.git(".", &["init", "-q", "-b", "main", "r"]);
        place.write("r/a.py", "x = 1\n");
        place.commit("r", "start");
        place.git("r", &["remote", "add", "origin", "../o"]);
        place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place
    }

    /// The team policy protects the branch `target` and is on it.
    fn with_team(target: &str) -> Self {
        let place = Self::new();
        place.policy("r", target);
        place.commit("r", "policy");
        place.git("r", &["update-ref", &format!("refs/remotes/{target}"), "HEAD"]);
        place
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
    }

    fn policy(&self, repo: &str, target: &str) {
        self.write(&format!("{repo}/.goodfence/config.toml"), &format!("schema = 1\nmode = \"team\"\ntarget = \"{target}\"\n"));
        self.write(&format!("{repo}/.goodfence/baseline.toml"), "schema = 1\ndetector = \"goodfence/2\"\n");
    }

    fn git(&self, at: &str, args: &[&str]) {
        let done = Command::new("git").current_dir(self.path(at))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "protocol.file.allow=always"])
            .args(args).env("HOME", self.path("home")).env_remove("XDG_CONFIG_HOME")
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
        assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
    }

    fn commit(&self, at: &str, message: &str) {
        self.git(at, &["add", "-A"]);
        self.git(at, &["commit", "-q", "-m", message]);
    }

    fn run(&self, at: &str, args: &[&str], env: &BTreeMap<&str, String>) -> Output {
        Command::new(env!("CARGO_BIN_EXE_goodfence")).args(args).current_dir(self.path(at))
            .env("HOME", self.path("home")).env_remove("XDG_CONFIG_HOME").env("GOODFENCE_STATE_DIR", self.path("state"))
            .env("GOODFENCE_NO_LOCAL_METRICS", "1").envs(env).stdin(Stdio::null()).output().unwrap()
    }

    fn code(&self, at: &str, args: &[&str]) -> (i32, String) {
        let done = self.run(at, args, &BTreeMap::new());
        let text = [done.stdout, done.stderr].map(|b| String::from_utf8_lossy(&b).into_owned()).concat();
        (done.status.code().unwrap(), text)
    }

    #[track_caller]
    fn stop(&self, at: &str, held_by: Option<&str>) {
        let (code, text) = self.code(at, &["hook", "stop"]);
        match held_by {
            None => assert_eq!((code, without_notice(&text).as_str()), (0, ""), "{at}"),
            Some(why) => assert!(code == 2 && text.contains(why), "{at}: {code} {text}"),
        }
    }

    /// A Stop as an agent app runs it: from the folder `at`, with a message on stdin. The answer and the diagnostics.
    fn hook(&self, host: &str, at: &str, message: &str) -> (String, String) {
        self.hook_with(host, at, message, &[])
    }

    fn hook_with(&self, host: &str, at: &str, message: &str, args: &[&str]) -> (String, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_goodfence")).args(["hook", "stop", "--host", host]).args(args)
            .current_dir(self.path(at)).env("HOME", self.path("home")).env_remove("XDG_CONFIG_HOME").env("GOODFENCE_STATE_DIR", self.path("state"))
            .env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(message.replace("@", self.0.to_str().unwrap()).as_bytes()).unwrap();
        let done = child.wait_with_output().unwrap();
        assert_eq!(done.status.code(), Some(0), "{done:?}");
        [done.stdout, done.stderr].map(|b| without_notice(&String::from_utf8(b).unwrap())).into()
    }

    /// What `attach` leaves in a clone: a policy that Git does not see, and the record that the owner accepted it.
    fn accept_local(&self, repo: &str) {
        self.write(&format!("{repo}/.goodfence/config.toml"), "schema = 1\nmode = \"local\"\ntarget = \"refs/remotes/origin/main\"\n");
        self.write(&format!("{repo}/.goodfence/baseline.toml"), "schema = 1\ndetector = \"goodfence/2\"\n");
        self.write(&format!("{repo}/.git/info/exclude"), "/.goodfence/\n");
        let entry = |name: &str| match fs::read(self.path(&format!("{repo}/.goodfence/{name}"))) {
            Ok(bytes) => {
                let digest: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
                serde_json::json!({"mode": "100644", "present": true, "sha256": digest})
            }
            Err(_) => serde_json::json!({"mode": null, "present": false, "sha256": null}),
        };
        let names = ["baseline.toml", "config.toml", "variants.toml", "waivers.toml"];
        let files: BTreeMap<_, _> = names.iter().map(|name| (format!(".goodfence/{name}"), entry(name))).collect();
        let pin = serde_json::json!({"files": files, "schema": 1});
        self.write(&format!("{repo}/.git/goodfence-policy-pin.json"), &pin.to_string());
        self.write(&format!("{repo}/.git/goodfence-attached.json"), "{\"mode\":\"local\",\"schema\":1,\"target\":\"refs/remotes/origin/main\"}");
    }

    /// Another repository with the team policy, beside `r`.
    fn another(&self, repo: &str) {
        self.git(".", &["init", "-q", "-b", "main", repo]);
        self.write(&format!("{repo}/a.py"), "x = 1\n");
        self.git(repo, &["remote", "add", "origin", "../o"]);
        self.policy(repo, "origin/main");
        self.commit(repo, "policy");
        self.git(repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    }
}

const RULE: &str = "goodfence-test-skip-added";

#[test]
fn a_linked_worktree_belongs_to_the_attachment_of_its_repository() {
    let place = Place::new();
    place.git("r", &["worktree", "add", "-q", "../wt", "-b", "topic"]);
    place.stop("wt", None);
    place.write("r/.git/goodfence-attached.json", "{\"mode\":\"local\",\"schema\":1,\"target\":\"origin/main\"}\n");
    place.stop("wt", Some("missing baseline"));
}

#[test]
fn a_repository_inside_does_not_hide_the_attached_one_around_it() {
    let place = Place::with_team("origin/main");
    for inner in ["r/sub", "r/sub/deep/er", "r/module"] {
        if inner == "r/module" {
            place.git(".", &["init", "-q", "m"]);
            place.git("m", &["commit", "-q", "--allow-empty", "-m", "m"]);
            place.git("r", &["submodule", "add", "-q", "../m", "module"]);
            place.git("r", &["commit", "-q", "-m", "module"]);
        } else {
            fs::create_dir_all(place.path(inner)).unwrap();
            place.git(inner, &["init", "-q"]);
        }
        place.stop(inner, None);
        place.write("r/test_z.py", SKIP);
        place.stop(inner, Some("goodfence-test-skip-added"));
        fs::remove_file(place.path("r/test_z.py")).unwrap();
    }
}

#[test]
fn a_repository_inside_that_hides_files_is_a_finding() {
    let place = Place::with_team("origin/main");
    // Nothing to hide, or judged elsewhere: an empty one, a declared submodule, a worktree, an ignored folder.
    place.git(".", &["init", "-q", "m"]);
    place.write("m/b.py", "y = 1\n");
    place.commit("m", "m");
    place.git(".", &["init", "-q", "r/empty"]);
    place.git("r", &["submodule", "add", "-q", "../m", "module"]);
    place.git("r", &["worktree", "add", "-q", ".worktrees/topic", "-b", "topic"]);
    place.write("r/.gitignore", "vendor/\n");
    place.git(".", &["clone", "-q", "m", "r/vendor/m"]);
    place.stop("r", None);

    // Folders that nobody can look into, or whose name says nothing, may hold files.
    place.git(".", &["clone", "-q", "m", "r/odd"]);
    // macOS stores no name that is not UTF-8. The closed folder is enough for the finding.
    let odd = fs::create_dir(place.path("r/odd").join(OsStr::from_bytes(b"\xff")));
    assert_eq!(odd.is_ok(), cfg!(not(target_os = "macos")), "{odd:?}");
    fs::create_dir(place.path("r/odd/closed")).unwrap();
    fs::set_permissions(place.path("r/odd/closed"), fs::Permissions::from_mode(0o000)).unwrap();
    fs::remove_file(place.path("r/odd/b.py")).unwrap();
    let named = |folder: &str| {
        let (code, text) = place.code("r", &["check"]);
        assert!(code == 1 && text.contains(&format!("goodfence-entry-unreadable {folder}:1 ")), "{code} {text}");
    };
    named("odd");
    fs::set_permissions(place.path("r/odd/closed"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(place.path("r/odd")).unwrap();

    place.write("r/tests/n/test_n.py", SKIP);
    place.stop("r", Some("goodfence-test-skip-added"));
    place.git("r/tests/n", &["init", "-q"]);
    let held = |state: &str| {
        let (answer, _) = place.hook("claude-code", "r", &format!("{{\"session_id\":\"{state}\"}}"));
        assert!(answer.contains("[goodfence-entry-unreadable] tests/n:1 ") && answer.contains("\"block\""), "{state}: {answer}");
    };
    held("untracked");
    place.commit("r/tests/n", "n");
    held("committed inside");
    place.git("r", &["add", "tests/n"]);
    held("added");
    place.git("r", &["commit", "-q", "-m", "n"]);
    held("committed");
    // Git itself leaves the folder out, so a plain check says it too.
    named("tests/n");

    fs::remove_dir_all(place.path("r/tests/n/.git")).unwrap();
    place.git("r", &["rm", "-q", "--cached", "tests/n"]);
    place.stop("r", Some("goodfence-test-skip-added"));
    fs::remove_dir_all(place.path("r/tests")).unwrap();
    place.stop("r", None);
}

#[test]
fn a_dropped_policy_is_found_on_the_branch_that_protects_itself() {
    for (target, name) in [("origin/develop", "refs/remotes/origin/develop"), ("develop", "refs/heads/develop")] {
        for packed in [false, true] {
            let place = Place::new();
            place.policy("r", target);
            place.commit("r", "policy");
            // Another branch at the same commit must not get in the way.
            for branch in ["refs/remotes/origin/another", name] {
                place.git("r", &["update-ref", branch, "HEAD"]);
            }
            place.git("r", &["mv", ".goodfence", ".gf"]);
            place.commit("r", "move");
            if packed {
                place.git("r", &["pack-refs", "--all"]);
            }
            place.stop("r", Some("[goodfence-policy-drift] .goodfence/config.toml"));
            place.write("r/.goodfence/config.toml", "schema = 1\nmode = \"local\"\ntarget = \"HEAD\"\n");
            place.stop("r", Some("[goodfence-policy-drift] .goodfence/config.toml"));
            place.write("r/.goodfence/config.toml", "schema = 1\nmode = \"local\"\ntarget = \"no-such-branch\"\n");
            place.stop("r", Some("cannot resolve authority target `no-such-branch`"));
        }
    }
}

#[test]
fn a_team_config_in_the_last_commit_is_enough_to_be_attached() {
    let place = Place::new();
    place.policy("r", "origin/develop");
    fs::remove_file(place.path("r/.goodfence/baseline.toml")).unwrap();
    place.commit("r", "config only");
    place.git("r", &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    fs::remove_dir_all(place.path("r/.goodfence")).unwrap();
    place.stop("r", Some("[goodfence-policy-drift] .goodfence/config.toml"));
}

#[test]
fn stop_is_silent_where_goodfence_was_never_used() {
    let place = Place::new();
    // A proposal for another branch, also as the base of this one.
    place.git("r", &["switch", "-qc", "proposal"]);
    place.policy("r", "origin/main");
    place.commit("r", "policy");
    place.git("r", &["update-ref", "refs/remotes/origin/proposal", "HEAD"]);
    place.git("r", &["rm", "-rq", ".goodfence"]);
    place.commit("r", "without");
    place.stop("r", None);
    // A branch that got its policy after this one began.
    place.git("r", &["switch", "-qc", "develop", "main"]);
    place.policy("r", "origin/develop");
    place.commit("r", "policy");
    place.git("r", &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    place.git("r", &["switch", "-q", "main"]);
    place.stop("r", None);
    // Leftovers that Git ignores or only warns about.
    place.write("r/.git/refs/heads/broken", "junk\n");
    place.write("r/.git/refs/heads/x.lock", "");
    place.write("r/.git/refs/remotes/up/HEAD", "ref: refs/remotes/other/x\n");
    place.stop("r", None);
    // Git does not take `core.worktree` from an included file, so this policy belongs to no repository.
    place.policy("elsewhere", "origin/main");
    place.write("r/.git/more", &format!("[core]\n\tworktree = {}\n", place.path("elsewhere").display()));
    place.git("r", &["config", "include.path", "more"]);
    place.stop("r", None);
}

#[test]
fn a_checkout_with_its_git_folder_elsewhere_is_silent_without_a_policy() {
    let place = Place::new();
    // The folder above only looks like a repository.
    fs::create_dir(place.path(".git")).unwrap();
    place.git(".", &["init", "-q", "--separate-git-dir", "g", "s"]);
    place.git("s", &["commit", "-q", "--allow-empty", "-m", "s"]);
    place.stop("s", None);
    place.git("s", &["submodule", "add", "-q", "../s", "module"]);
    place.stop("s/module", None);
    // The same checkout with a policy is judged like any other.
    fs::remove_dir(place.path(".git")).unwrap();
    place.policy("s", "origin/main");
    place.stop("s", Some("uncommitted team policy"));
    place.commit("s", "policy");
    place.git("s", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.stop("s", None);
    place.write("s/test_z.py", SKIP);
    place.stop("s", Some(RULE));
}

#[test]
fn only_regular_files_belong_in_the_policy_folder() {
    let all: [&[&str]; 4] =
        [&["check"], &["hook", "stop"], &["check", "--ci", "--target", "origin/main"], &["hook", "pre-push", "--head"]];
    let judge = |place: &Place, commands: &[&[&str]], entry: &str| {
        for args in commands {
            let (code, text) = place.code("r", args);
            assert_eq!(code, if args[1..] == ["stop"] { 2 } else { 1 }, "{entry} {args:?}: {text}");
            assert!(text.contains("goodfence-policy-alias"), "{entry} {args:?}: {text}");
        }
    };
    for entry in ["link", "module"] {
        let place = Place::with_team("origin/main");
        place.git("r", &["switch", "-qc", "topic"]);
        if entry == "link" {
            symlink("../a.py", place.path("r/.goodfence/link")).unwrap();
        } else {
            place.git("r", &["init", "-q", ".goodfence/module"]);
            place.git("r/.goodfence/module", &["commit", "-q", "--allow-empty", "-m", "m"]);
        }
        place.commit("r", "entry");
        judge(&place, &all, entry);
        // A pull request that takes the merged entry out again must pass.
        place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place.git("r", &["rm", "-q", "--cached", &format!(".goodfence/{entry}")]);
        let path = place.path(&format!("r/.goodfence/{entry}"));
        if entry == "link" { fs::remove_file(path).unwrap() } else { fs::remove_dir_all(path).unwrap() }
        place.write("r/.goodfence/notes.md", "A file is no problem.\n");
        place.commit("r", "take it out");
        for args in all {
            assert_eq!(place.code("r", args).0, 0, "removing {entry} {args:?}");
        }
    }
    // Without its policy nothing can be judged, so a link in place of a policy file is an error and no finding.
    let place = Place::with_team("origin/main");
    symlink("../a.py", place.path("r/.goodfence/waivers.toml")).unwrap();
    for args in &all[..2] {
        assert_eq!(place.code("r", args).0, 2, "{args:?}");
    }
    place.commit("r", "link");
    for args in all {
        assert_eq!(place.code("r", args).0, 2, "{args:?}");
    }
    // What Git does not list is only visible on disk.
    let place = Place::with_team("origin/main");
    for entry in ["empty", "ignored", "nested"] {
        let path = place.path("r/.goodfence").join(entry);
        fs::create_dir(&path).unwrap();
        match entry {
            "ignored" => {
                place.write("r/.goodfence/ignored/x", "x\n");
                place.write("r/.git/info/exclude", ".goodfence/ignored/\n");
            }
            "nested" => place.git("r/.goodfence/nested", &["init", "-q"]),
            _ => {}
        }
        judge(&place, &all[..2], entry);
        fs::remove_dir_all(path).unwrap();
        place.stop("r", None);
    }
}

#[test]
fn hook_test_starts_nothing_that_the_environment_or_the_repository_chose() {
    let place = Place::new();
    let ran = place.path("ran");
    let trap = |rel: &str, then: &str| {
        place.write(rel, &format!("#!/bin/sh\necho ran >> {}\n{then}\n", ran.display()));
        fs::set_permissions(place.path(rel), fs::Permissions::from_mode(0o755)).unwrap();
    };
    for hook in ["pre-commit", "post-commit", "reference-transaction"] {
        trap(&format!("template/hooks/{hook}"), "");
    }
    let hooks = place.path("template/hooks").display().to_string();
    // Among the files of the repository, in its Git folder, and behind a link.
    for folder in ["r/bin", "r/.git/bin"] {
        trap(&format!("{folder}/git"), "exec /usr/bin/git \"$@\"");
    }
    fs::create_dir(place.path("links")).unwrap();
    symlink(place.path("r/bin/git"), place.path("links/git")).unwrap();
    symlink(place.path("r/bin"), place.path("link")).unwrap();
    let path = ["r/bin", "r/.git/bin", "links", "link"]
        .map(|folder| format!("{}:", place.path(folder).display())).concat() + &std::env::var("PATH").unwrap();
    let cases: [&[(&str, String)]; 4] = [
        &[("GIT_CONFIG_COUNT", "1".into()), ("GIT_CONFIG_KEY_0", "core.hooksPath".into()), ("GIT_CONFIG_VALUE_0", hooks)],
        &[("GIT_TEMPLATE_DIR", place.path("template").display().to_string())],
        &[("GIT_DIR", place.path("r/.git").display().to_string())],
        &[("PATH", path)],
    ];
    for env in cases {
        // Outside every repository there is none that must not choose.
        let places: &[&str] = if env[0].0 == "PATH" { &["r", "r/bin"] } else { &["r", "."] };
        for at in places {
            let done = place.run(at, &["hook", "test", "--host", "claude-code", "--preview"], &env.iter().cloned().collect());
            assert!(done.status.success(), "{env:?}: {}", String::from_utf8_lossy(&done.stderr));
            assert!(!ran.exists(), "{env:?} started a program");
        }
    }
}

#[test]
fn project_rules_are_never_written_through_a_link() {
    let place = Place::new();
    fs::create_dir_all(place.path("outside/s")).unwrap();
    symlink("../outside", place.path("r/l")).unwrap();
    let setup = |root: &str, more: &[&str]| {
        let root = place.path(root).display().to_string();
        let args = ["setup", "--scope", "project", "--host", "cursor", "--json", "--root", &root];
        place.code("r", &[&args, more].concat())
    };
    for root in ["r/l", "r/l/s"] {
        let (code, text) = setup(root, &["--plan"]);
        assert!(code == 2 && text.contains("symlink"), "{root}: {code} {text}");
    }
    fs::create_dir(place.path("r/plain")).unwrap();
    for root in ["r/plain", "r/plain/../plain"] {
        let (code, text) = setup(root, &["--plan"]);
        assert_eq!(code, 0, "{text}");
        let plan: serde_json::Value = serde_json::from_str(&text).unwrap();
        let (code, text) = setup(root, &["--apply", "--accept-plan", plan["plan_sha256"].as_str().unwrap()]);
        assert_eq!(code, 0, "{text}");
    }
    assert!(place.path("r/plain/.cursor/rules/goodfence.mdc").is_file());
    assert_eq!(fs::read_dir(place.path("outside/s")).unwrap().count(), 0);
}

#[test]
fn every_folder_that_the_agent_app_names_is_judged() {
    let place = Place::with_team("origin/main");
    place.another("clean");
    fs::create_dir(place.path("plain")).unwrap();
    let roots = |field: &str, names: &str| {
        let list: Vec<_> = names.split(' ').map(|name| format!("\"@/{name}\"")).collect();
        format!("{{\"conversationId\":\"s\",\"conversation_id\":\"s\",\"status\":\"completed\",\"{field}\":[{}]}}", list.join(","))
    };
    let both = ["clean r", "r clean", "plain r", "gone clean r", "clean clean/. r"];
    let clean = |host, field| for names in both.iter().skip(1) {
        if names.starts_with("gone") { continue; }
        assert_eq!(place.hook(host, "plain", &roots(field, names)), ("{}\n".into(), String::new()), "{host} {names}");
    };
    clean("antigravity", "workspacePaths");
    clean("cursor", "workspace_roots");
    for (i, names) in both.iter().enumerate() {
        place.write("r/test_z.py", &format!("{SKIP}# {i}\n"));
        for (host, field) in [("antigravity", "workspacePaths"), ("cursor", "workspace_roots")] {
            if names.starts_with("gone") { continue; } // The first folder is judged as it was before.
            let message = roots(field, names).replace("\"s\"", &format!("\"{host}{i}\""));
            let (answer, log) = place.hook(host, "plain", &message);
            assert!(answer.contains(RULE) && log.contains(RULE), "{host} {names}: {answer} {log}");
            // The paths are relative to a repository that the agent has to know.
            assert!(answer.contains(&format!("in the repository {}", place.path("r").display())), "{answer}");
        }
    }
}

#[test]
fn the_folder_in_the_message_counts_beside_the_one_of_the_process() {
    let place = Place::with_team("origin/main");
    fs::create_dir(place.path("plain")).unwrap();
    symlink(place.path("."), place.path("way")).unwrap();
    for host in ["claude-code", "codex"] {
        let say = |cwd: &str, turn: u32| format!("{{\"session_id\":\"{host}{turn}\",\"cwd\":\"{cwd}\"}}");
        for (at, cwd) in [("plain", "@/r"), ("r", "@/plain"), ("r", "@/gone"), ("r", "relative"), ("plain", "@/gone")] {
            assert_eq!(place.hook(host, at, &say(cwd, 0)), (String::new(), String::new()), "{host} {at} {cwd}");
        }
        place.write("r/test_z.py", SKIP);
        for (turn, (at, cwd)) in [("plain", "@/r"), ("r", "@/plain"), ("r", "@/gone"), ("r", "@/r")].into_iter().enumerate() {
            let (answer, _) = place.hook(host, at, &say(cwd, 1 + turn as u32));
            // Named twice, judged and counted once.
            assert!(answer.contains(RULE) && answer.contains("block 1/3"), "{host} {at} {cwd}: {answer}");
        }
        assert_eq!(place.hook(host, "plain", &say("@/plain/..//plain", 9)).0, "", "a repository beside it");
        assert!(place.hook(host, "plain", &say("@/way/r", 10)).0.contains(RULE), "through a link");
        fs::remove_file(place.path("r/test_z.py")).unwrap();
    }
}

#[test]
fn from_a_folder_above_the_repositories_that_the_conversation_changed_are_judged() {
    let place = Place::with_team("origin/main");
    place.another("group/inner/b");
    place.write("r/lib/old.py", "x = 1\n");
    place.commit("r", "lib");
    // Open findings and a damaged policy from before the conversation belong to somebody else.
    place.another("before");
    place.write("before/test_z.py", SKIP);
    place.another("damaged");
    place.write("damaged/.goodfence/config.toml", "?");
    place.git(".", &["init", "-q", "never"]);
    place.write("never/test_z.py", SKIP);
    std::thread::sleep(std::time::Duration::from_millis(30));
    place.write("talk/log.jsonl", "{}\n");
    std::thread::sleep(std::time::Duration::from_millis(30));

    let say = |id: &str| format!("{{\"session_id\":\"{id}\",\"cwd\":\"@\",\"transcript_path\":\"@/talk/log.jsonl\"}}");
    let clean = (String::new(), String::new());
    assert_eq!(place.hook("claude-code", ".", &say("a")), clean);
    place.write("r/fine.py", "y = 1\n");
    assert_eq!(place.hook("claude-code", ".", &say("a")), clean);

    // A new file, a commit, and one three folders down.
    place.write("r/test_z.py", SKIP);
    let held = |id: &str, repo: &str| {
        let (answer, _) = place.hook("claude-code", ".", &say(id));
        assert!(answer.contains(RULE) && answer.contains(&format!("in the repository {}", place.path(repo).display())), "{repo}: {answer}");
    };
    held("b", "r");
    place.commit("r", "skip");
    held("c", "r");
    place.git("r", &["reset", "-q", "--hard", "HEAD~1"]);
    assert_eq!(place.hook("claude-code", ".", &say("d")), clean);
    place.write("group/inner/b/test_z.py", SKIP);
    held("e", "group/inner/b");
    fs::remove_file(place.path("group/inner/b/test_z.py")).unwrap();

    // An app that names no conversation file: all open work counts, staged, committed or not, and nothing else.
    let (answer, _) = place.hook("claude-code", ".", "{\"session_id\":\"f\"}");
    assert!(answer.contains(RULE) && answer.contains("/before"), "{answer}");
    fs::remove_file(place.path("before/test_z.py")).unwrap();
    fs::remove_dir_all(place.path("damaged")).unwrap();
    let nameless = |id: &str| place.hook("claude-code", ".", &format!("{{\"session_id\":\"{id}\"}}")).0;
    assert_eq!(nameless("g"), "");
    place.write("before/test_z.py", SKIP);
    place.git("before", &["add", "-A"]);
    assert!(nameless("h").contains("/before"));
    place.git("before", &["commit", "-q", "-m", "skip"]);
    assert!(nameless("i").contains("/before"));
    // A folder given by hand means that folder alone.
    let given = place.run(".", &["hook", "stop", "--host", "claude-code", "--root", "talk"], &BTreeMap::new());
    assert!(given.status.success() && given.stdout.is_empty(), "{given:?}");
}

#[test]
fn what_the_search_did_not_see_is_an_answer() {
    let place = Place::with_team("origin/main");
    let say = |id: &str, more: &str| format!("{{\"session_id\":\"{id}\",\"cwd\":\"@\"{more}}}");
    let halted = |id: &str, args: &[&str], why: &str| {
        let (answer, _) = place.hook_with("claude-code", ".", &say(id, ""), args);
        assert!(answer.contains("\"continue\":false") && answer.contains(why) && answer.contains("start the agent in the repository"), "{answer}");
    };
    // However deep it is, a repository is found.
    place.another("a/b/c/d/e/deep");
    place.write("a/b/c/d/e/deep/test_z.py", SKIP);
    assert!(place.hook("claude-code", ".", &say("a", "")).0.contains("/a/b/c/d/e/deep"));
    fs::remove_dir_all(place.path("a")).unwrap();

    let closed = |mode| fs::set_permissions(place.path("closed"), fs::Permissions::from_mode(mode)).unwrap();
    fs::create_dir_all(place.path("closed/x")).unwrap();
    closed(0);
    halted("b", &[], &format!("{} cannot be opened", place.path("closed").display()));
    // A conversation cannot have worked in what was closed before it began.
    std::thread::sleep(std::time::Duration::from_millis(30));
    place.write("talk/log.jsonl", "{}\n");
    let later = |id: &str| place.hook("claude-code", ".", &say(id, ",\"transcript_path\":\"@/talk/log.jsonl\"")).0;
    assert_eq!(later("c"), "");
    closed(0o700);
    // Whoever may pass through a folder can work below it, and that does not change the folder.
    place.another("closed/x/inner");
    for (mode, id, is_told) in [(0o311, "pass", true), (0o600, "list", false), (0o700, "open", false)] {
        closed(mode);
        std::thread::sleep(std::time::Duration::from_millis(30));
        fs::remove_file(place.path("talk/log.jsonl")).unwrap();
        place.write("talk/log.jsonl", "{}\n");
        let answer = later(id);
        assert_eq!(answer.contains(&format!("{} cannot be opened", place.path("closed").display())), is_told, "{mode:o}: {answer}");
        assert!(is_told || answer.is_empty(), "{mode:o}: {answer}");
    }
    closed(0o600);
    halted("new", &[], "/closed cannot be opened");
    closed(0o700);
    fs::remove_dir_all(place.path("closed/x/inner")).unwrap();

    // The time can end in the first check already, or later in the search. Both say that nothing was checked.
    let (answer, _) = place.hook_with("claude-code", ".", &say("d", ""), &["--deadline-ms", "1"]);
    assert!(answer.contains("\"continue\":false") && answer.contains("this work was NOT checked"), "{answer}");
    place.write("r/open.py", "y = 1\n");
    // The app keeps its message back. Nobody knows what it names, so what is below counts.
    let mut waits = Command::new(env!("CARGO_BIN_EXE_goodfence")).args(["hook", "stop", "--host", "claude-code"])
        .current_dir(place.path(".")).env("HOME", place.path("home")).env_remove("XDG_CONFIG_HOME").env("GOODFENCE_STATE_DIR", place.path("state"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let message = waits.stdin.take();
    let answer = String::from_utf8(waits.wait_with_output().unwrap().stdout).unwrap();
    drop(message);
    assert!(answer.contains("\"continue\":false") && answer.contains(place.path("r").to_str().unwrap()), "{answer}");
    for i in 0..20_050 {
        fs::create_dir_all(place.path(&format!("data/{i}"))).unwrap();
    }
    // So many folders are an ordinary folder of projects. 0.19.2 gave up there.
    assert_eq!(place.hook("claude-code", ".", &say("e", "")).0, "");
    place.another("data/20049/last");
    place.write("data/20049/last/test_z.py", SKIP);
    let (answer, _) = place.hook("claude-code", ".", &say("f", ""));
    assert!(answer.contains(RULE) && answer.contains("/data/20049/last") && !answer.contains("was looked at"), "{answer}");
    // What is open is found all the same, and the answer names both.
    closed(0);
    let (answer, _) = place.hook("claude-code", ".", &say("g", ""));
    assert!(answer.contains(RULE) && answer.contains("cannot be opened"), "{answer}");
    closed(0o700);
}

/// Nobody can tell there whether goodfence is in use. What is open and shows no trace of it stays quiet.
#[test]
fn a_denied_way_to_the_repository_is_told() {
    let place = Place::with_team("origin/main");
    place.write("group/plain/notes.md", "x\n");
    place.git(".", &["init", "-q", "group/strange"]);
    for (closed, at, mode, is_told) in [
        ("r", "r", 0o600, true), ("r", "r", 0, true), ("group", "group/plain", 0o600, true), ("group/plain", "group/plain", 0, true),
        ("group/plain", "group/plain", 0o300, false), ("group/strange", "group/strange", 0o300, false),
        ("group/strange/.git", "group/strange", 0o600, false), ("group/strange/.git", "group/strange", 0, false),
    ] {
        fs::set_permissions(place.path(closed), fs::Permissions::from_mode(mode)).unwrap();
        let (answer, log) = place.hook_with("claude-code", ".", "{\"session_id\":\"s\"}", &["--root", at]);
        fs::set_permissions(place.path(closed), fs::Permissions::from_mode(0o700)).unwrap();
        let named = format!("goodfence may not open `{}", place.path(closed).display());
        assert_eq!(answer.contains("goodfence has no right to open") && answer.contains(&named), is_told, "{closed} {mode:o}: {answer}{log}");
        assert!(is_told || answer.is_empty() && log.is_empty(), "{closed} {mode:o}: {answer}{log}");
    }
}

/// An app may name folders that are gone, and nobody can work there. A closed one is there.
#[test]
fn a_closed_folder_that_the_message_names_is_told() {
    let place = Place::with_team("origin/main");
    // The conversation is older than the work.
    place.write("talk/log.jsonl", "{}\n");
    place.another("group/r");
    place.write("group/r/test_z.py", SKIP);
    place.write("plain/notes.md", "x\n");
    let closed = |mode| fs::set_permissions(place.path("group"), fs::Permissions::from_mode(mode)).unwrap();
    for (host, folders) in [
        ("claude-code", "\"session_id\":\"ID\",\"cwd\":\"SECOND\""), ("codex", "\"session_id\":\"ID\",\"cwd\":\"SECOND\""),
        ("antigravity", "\"conversationId\":\"ID\",\"cwd\":\"@/plain\",\"workspacePaths\":[\"SECOND\"]"),
        ("cursor", "\"conversation_id\":\"ID\",\"loop_count\":0,\"workspace_roots\":[\"@/plain\",\"SECOND\"]"),
    ] {
        let hook = |id: &str, second: &str, more: &str| {
            let (answer, log) = place.hook(host, "plain", &format!("{{{}{more}}}", folders.replace("ID", id).replace("SECOND", second)));
            answer + &log
        };
        for (id, more) in [("a", ""), ("b", ",\"transcript_path\":\"@/talk/log.jsonl\"")] {
            for mode in [0o600, 0] {
                closed(mode);
                let told = hook(&format!("{id}{mode}"), "@/group/r", more);
                closed(0o700);
                let named = format!("goodfence may not open `{}`", place.path("group").display());
                assert!(told.contains("NOT checked") && told.contains(&named), "{host} {mode:o}: {told}");
            }
            assert!(hook(&format!("{id}-open"), "@/group/r", more).contains(RULE), "{host}");
            for gone in ["@/gone/r", "@/talk/log.jsonl", "@/talk/log.jsonl/r"] {
                assert!(!hook(&format!("{id}-gone"), gone, more).contains("NOT checked"), "{host} {gone}");
            }
        }
    }
}

/// Two repositories with a finding each, and the agent above them in a conversation that changed nothing. Its log begins
/// with `later`, so the finding comes up only if the hook does not take the repository for unchanged.
fn old_work_below() -> (Place, impl Fn(&Place, &str) -> String) {
    let place = Place::with_team("origin/main");
    place.another("lib");
    place.git("r", &["submodule", "--quiet", "add", "../lib", "sub"]);
    place.write("r/x/deep/b.py", "x = 1\n");
    place.write("r/x/.gitignore", "!kept.log\n");
    place.write("r/.gitignore", "*.log\n");
    place.commit("r", "more");
    place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git("r", &["worktree", "add", "-q", "-b", "topic", "../wt"]);
    place.write("r/test_z.py", SKIP);
    place.write("wt/test_z.py", SKIP);
    place.git("wt", &["add", "-A"]);
    let later = |place: &Place, id: &str| {
        std::thread::sleep(std::time::Duration::from_millis(30));
        place.write(&format!("talk/{id}.jsonl"), "{}\n");
        std::thread::sleep(std::time::Duration::from_millis(30));
        let message = format!("{{\"session_id\":\"{id}\",\"cwd\":\"@\",\"transcript_path\":\"@/talk/{id}.jsonl\"}}");
        let (answer, log) = place.hook("claude-code", ".", &message);
        answer + &log
    };
    (place, later)
}

#[test]
fn what_cannot_be_read_in_a_repository_below_counts_as_changed() {
    let (place, later) = old_work_below();
    let mode = |at: &str, bits| fs::set_permissions(place.path(at), fs::Permissions::from_mode(bits)).unwrap();
    let mut silent = Vec::new();
    for (i, (at, bits)) in [
        ("wt/.git", 0), ("r/.git/worktrees/wt/commondir", 0), ("r/.git/worktrees/wt/logs", 0), ("r/.git/worktrees/wt/index", 0),
        ("r/.git/worktrees/wt", 0o600), ("r/.git/worktrees", 0), ("r/.git", 0), ("r/.git", 0o600), ("r/.git/logs", 0o600), ("r/.git/index", 0),
        ("r/.git/config", 0), ("r/.git/info", 0), ("r/.gitignore", 0), ("r/x/.gitignore", 0), ("r/x", 0o311), ("r/x/deep", 0o311),
        ("r/sub", 0o311), ("r/sub/.git", 0), ("r/.git/modules/sub", 0), ("r/.git/modules/sub/logs", 0),
    ].into_iter().enumerate() {
        let was = place.path(at).metadata().unwrap().permissions();
        mode(at, bits);
        if later(&place, &format!("closed{i}")).is_empty() { silent.push(format!("{at} {bits:o}")); }
        fs::set_permissions(place.path(at), was).unwrap();
        assert_eq!(later(&place, &format!("open{i}")), "", "{at}");
    }
    assert!(silent.is_empty(), "{silent:?}");
}

#[test]
fn what_is_gone_or_was_closed_before_is_unchanged() {
    let (place, later) = old_work_below();
    let quiet = |id: &str| assert_eq!(later(&place, id), "", "{id}");
    for bits in [0, 0o600] {
        fs::set_permissions(place.path("r/x"), fs::Permissions::from_mode(bits)).unwrap();
        quiet(&format!("x{bits}"));
    }
    fs::set_permissions(place.path("r/x"), fs::Permissions::from_mode(0o700)).unwrap();
    place.git("r", &["submodule", "--quiet", "deinit", "-f", "sub"]);
    quiet("deinit");
    fs::rename(place.path("wt"), place.path(".away")).unwrap();
    quiet("removed");
    // Without a commit there is no index either, and no file has a line in the log.
    place.git(".", &["init", "-q", "-b", "main", "fresh"]);
    place.policy("fresh", "origin/main");
    place.write("fresh/test_z.py", SKIP);
    quiet("fresh");
    // Broken Git data is as old as the rest.
    for (file, text) in [("index", "?"), ("config", "?"), ("HEAD", "?"), ("logs/HEAD", "")] {
        place.write(&format!("r/.git/{file}"), text);
        quiet(&format!("broken-{}", file.replace('/', "-")));
    }
    for gone in ["index", "logs", "config", "HEAD", "refs", "objects"] {
        let path = place.path("r/.git").join(gone);
        if path.is_dir() { fs::remove_dir_all(path).unwrap() } else { fs::remove_file(path).unwrap() }
        quiet(&format!("gone-{gone}"));
    }
    place.write("r/new.py", "x = 1\n");
    place.write("talk/old.jsonl", "{}\n");
    fs::write(place.path("r/new.py"), "x = 2\n").unwrap();
    let (answer, _) = place.hook("claude-code", ".", "{\"session_id\":\"old\",\"cwd\":\"@\",\"transcript_path\":\"@/talk/old.jsonl\"}");
    assert!(answer.contains("NOT checked"), "{answer}");
}

/// What is committed then is older than the conversation, and only Git's own folder tells of the commit.
#[test]
fn a_commit_is_not_hidden_by_what_is_closed_after_it() {
    for (repo, closed) in [("wt", "wt/.git"), ("r", "r/.git"), ("r/sub", "r/sub/.git")] {
        let (place, _) = old_work_below();
        place.git("r", &["checkout", "-q", "-b", "work"]);
        place.write("r/sub/test_z.py", SKIP);
        place.git(repo, &["add", "-A"]);
        std::thread::sleep(std::time::Duration::from_millis(30));
        place.write("talk/log.jsonl", "{}\n");
        std::thread::sleep(std::time::Duration::from_millis(30));
        place.git(repo, &["commit", "-q", "-m", "work"]);
        for (host, key) in [("claude-code", "session_id"), ("codex", "session_id"), ("antigravity", "conversationId"), ("cursor", "conversation_id")] {
            let folder = if host == "cursor" { "\"loop_count\":0,\"workspace_roots\":[\"@\"]" } else { "\"cwd\":\"@\"" };
            let said = |id: &str, bits| {
                fs::set_permissions(place.path(closed), fs::Permissions::from_mode(bits)).unwrap();
                let (answer, log) = place.hook(host, ".", &format!("{{\"{key}\":\"{id}\",{folder},\"transcript_path\":\"@/talk/log.jsonl\"}}"));
                answer + &log
            };
            let (told, open) = (said("closed", 0), said("open", 0o700));
            let named = format!("goodfence may not open `{}", place.path(closed).display());
            assert!(told.contains("NOT checked") && told.contains(&named), "{host} {closed}: {told}");
            assert!(open.contains(RULE), "{host} {closed}: {open}");
        }
    }
}

#[test]
fn a_linked_worktree_names_the_closed_folder_of_its_repository() {
    let place = Place::with_team("origin/main");
    place.git("r", &["worktree", "add", "-q", "-b", "topic", "../wt"]);
    for (closed, bits) in [("r", 0o600), ("r", 0), ("r/.git", 0o600), ("r/.git", 0), ("r/.git/worktrees", 0)] {
        fs::set_permissions(place.path(closed), fs::Permissions::from_mode(bits)).unwrap();
        let (code, check) = place.code("wt", &["check"]);
        let (answer, _) = place.hook("claude-code", "wt", "{\"session_id\":\"s\",\"cwd\":\"@/wt\"}");
        fs::set_permissions(place.path(closed), fs::Permissions::from_mode(0o700)).unwrap();
        let named = format!("goodfence may not open `{}`: Permission denied", place.path(closed).display());
        assert!(code == 2 && check.contains("goodfence-io-access") && check.contains(&named), "{closed} {bits:o}: {check}");
        assert!(answer.contains("goodfence has no right to open") && answer.contains(&named), "{closed} {bits:o}: {answer}");
    }
}

#[test]
fn a_deleted_repository_hides_nothing_wherever_the_agent_is() {
    let place = Place::with_team("origin/main");
    place.write("r/test_z.py", SKIP);
    place.write("talk/log.jsonl", "{}\n");
    let say = |id: &str, cwd: &str| format!("{{\"session_id\":\"{id}\",\"cwd\":\"@{cwd}\"}}");
    assert!(place.hook("claude-code", ".", &say("a", "")).0.contains(RULE));
    fs::remove_dir_all(place.path("r/.git")).unwrap();
    // The same conversation and a new one, from above, and with the folder only named in the message.
    for (id, cwd) in [("a", ""), ("b", ""), ("c", "/r"), ("d", "/talk/../r")] {
        let (answer, _) = place.hook("claude-code", ".", &say(id, cwd));
        assert!(answer.contains("\"continue\":false") && answer.contains("its Git repository is gone"), "{id}: {answer}");
    }
    // Nobody uses goodfence in what is left without the policy.
    fs::remove_dir_all(place.path("r/.goodfence")).unwrap();
    assert_eq!(place.hook("claude-code", ".", &say("e", "")).0, "");
}

#[test]
fn a_folder_is_the_same_under_every_name() {
    let place = Place::with_team("origin/main");
    fs::create_dir(place.path("plain")).unwrap();
    symlink(place.path("."), place.path("way")).unwrap();
    let message = |id: &str, folder: &str| format!(
        "{{\"session_id\":\"{id}\",\"sessionId\":\"{id}\",\"conversationId\":\"{id}\",\"conversation_id\":\"{id}\",\"status\":\"completed\",\
         \"cwd\":\"{folder}\",\"workspacePaths\":[\"{folder}\"],\"workspace_roots\":[\"{folder}\"]}}"
    );
    let hosts = ["claude-code", "codex", "antigravity", "cursor", "vscode-copilot", "gemini-cli"];
    let judge = |state: &str| hosts.map(|host| ["@/way/r", "@/r", "@/way"].map(|folder| {
        place.hook(host, "plain", &message(&format!("{state}{host}{folder}"), folder)).0
    }));
    for answers in judge("clean") {
        assert!(answers.iter().all(|a| a.trim().is_empty() || a == "{}\n"), "{answers:?}");
    }
    place.write("r/test_z.py", SKIP);
    for answers in judge("open") {
        assert!(answers.iter().all(|a| a.contains(RULE)), "{answers:?}");
    }
}

#[test]
fn only_a_repository_with_goodfence_stops_anyone() {
    let damage = |place: &Place, repo: &str, how: &str| match how {
        "config" => place.write(&format!("{repo}/.git/config"), "[\n"),
        "head" => place.write(&format!("{repo}/.git/refs/heads/main"), &format!("{}\n", "a".repeat(40))),
        "alternates" => place.write(&format!("{repo}/.git/objects/info/alternates"), "/nowhere\n"),
        "extension" => place.git(repo, &["config", "extensions.unheardOf", "1"]),
        "no repository" => fs::remove_file(place.path(&format!("{repo}/.git/HEAD"))).unwrap(),
        _ => {}
    };
    let clean = (String::new(), String::new());
    for (i, how) in ["config", "head", "alternates", "extension", "no repository", "nothing"].into_iter().enumerate() {
        // Around it, itself and below: a strange repository says nothing, and it hides no other one.
        let place = Place::new();
        place.write("r/examples/.goodfence/config.toml", "schema = 1\n"); // No policy of this repository.
        place.git("r", &["add", "-A"]);
        damage(&place, "r", how);
        place.git(".", &["init", "-q", "r/own"]);
        for at in ["r/own", "r", "."] {
            assert_eq!(place.hook("claude-code", at, "{}"), clean, "{how} {at}");
        }
        place.another("r/own/attached");
        assert_eq!(place.hook("claude-code", "r", "{}"), clean, "{how}");
        place.write("r/own/attached/test_z.py", SKIP);
        for at in ["r/own/attached", "r/own", "r", "."] {
            let (answer, _) = place.hook("claude-code", at, &format!("{{\"session_id\":\"{i}{at}\"}}"));
            assert!(answer.contains(RULE) && answer.contains("/r/own/attached"), "{how} {at}: {answer}");
        }
        // Where goodfence was in use, the damage is an answer that names the repository.
        let place = Place::with_team("origin/main");
        damage(&place, "r", how);
        for at in ["r", "."] {
            let (answer, _) = place.hook("claude-code", at, "{}");
            let named = answer.contains("\"continue\":false") && answer.contains(&format!("(in {}", place.path("r").display()));
            assert_eq!(named, how != "nothing", "{how} {at}: {answer}");
        }
    }
}

#[test]
fn a_sibling_that_the_conversation_changed_is_judged_whatever_the_change() {
    let policy_gone = |p: &Place| fs::remove_dir_all(p.path("r/.goodfence")).unwrap();
    type Change<'a> = &'a dyn Fn(&Place);
    let changes: [(&str, Change); 8] = [
        ("policy deleted", &policy_gone),
        ("policy moved in a commit", &|p| {
            p.git("r", &["mv", ".goodfence", ".gf"]);
            p.git("r", &["commit", "-q", "-m", "move"]);
        }),
        ("closed file", &|p| {
            p.write("r/x.py", "x = 1\n");
            fs::set_permissions(p.path("r/x.py"), fs::Permissions::from_mode(0o000)).unwrap();
        }),
        ("setting", &|p| p.git("r", &["config", "diff.external", "/bin/true"])),
        ("file in a repository inside", &|p| p.write("r/inner/deep/b.py", "y = 1\n")),
        ("open finding", &|p| p.write("r/lib/test_z.py", SKIP)),
        ("moved file", &|p| fs::rename(p.path("old_test_z.py"), p.path("r/lib/test_z.py")).unwrap()),
        ("tracked file in an ignored folder", &|p| p.write("r/kept/a.py", "# noqa\nimport os  # noqa\n")),
    ];
    for (what, change) in changes {
        for known_start in [true, false] {
            let place = Place::new();
            place.write("r/lib/a.py", "z = 1\n");
            place.write("r/kept/a.py", "z = 2\n");
            place.policy("r", "origin/main");
            place.commit("r", "policy");
            place.write("r/.gitignore", "kept/\nlogs/\n");
            place.commit("r", "ignore");
            place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
            place.git(".", &["init", "-q", "r/inner/deep"]);
            place.write("old_test_z.py", SKIP);
            std::thread::sleep(std::time::Duration::from_millis(20));
            place.write("talk", "{}\n");
            std::thread::sleep(std::time::Duration::from_millis(20));
            let start = if known_start { ",\"transcript_path\":\"@/talk\"" } else { "" };
            let stop = |id: &str| place.hook("claude-code", ".", &format!("{{\"session_id\":\"{id}\"{start}}}")).0;
            assert_eq!(stop("a"), "", "{what}");
            change(&place);
            let answer = stop("b");
            assert!(!answer.is_empty() && answer.contains(place.path("r").to_str().unwrap()), "{what} {known_start}: {answer:?}");
        }
    }
}

/// Git goes on with a tracked file whatever a rule says, also below a folder whose name appears escaped in an answer.
#[test]
fn work_in_an_ignored_folder_with_an_odd_name_is_seen() {
    let place = Place::new();
    place.write(r"r/kept\too/a.py", "z = 2\n");
    place.policy("r", "origin/main");
    place.commit("r", "policy");
    place.write("r/.gitignore", "kept\\\\too/\n");
    place.commit("r", "ignore");
    place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    place.write("talk", "{}\n");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let stop = || place.hook("claude-code", ".", "{\"session_id\":\"a\",\"transcript_path\":\"@/talk\"}").0;
    assert_eq!(stop(), "");
    place.write(r"r/kept\too/a.py", "z = 3\n");
    let answer = stop();
    assert!(answer.contains("\"block\"") && answer.contains("too/a.py:1"), "{answer:?}");
}

#[test]
fn a_sibling_without_a_change_does_not_stop_the_conversation() {
    let place = Place::with_team("origin/main");
    let started = ",\"transcript_path\":\"@/talk\"";
    // Behind its target, with a policy that changed there, and a clone with a policy of its own.
    for (repo, file, text) in [("behind", "b.py", "y = 1\n"), ("policy", ".goodfence/waivers.toml", "schema = 1\n")] {
        place.another(repo);
        place.write(&format!("{repo}/{file}"), text);
        place.commit(repo, "next");
        place.git(repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place.git(repo, &["reset", "-q", "--hard", "HEAD~1"]);
    }
    place.git(".", &["clone", "-q", "r", "own"]);
    place.git("own", &["rm", "-qr", ".goodfence"]);
    place.git("own", &["commit", "-q", "-m", "no policy"]);
    place.git("own", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.accept_local("own");
    for more in ["", started] {
        place.write("talk", "{}\n");
        assert_eq!(place.hook("claude-code", ".", &format!("{{\"session_id\":\"a\"{more}}}")), (String::new(), String::new()), "{more}");
    }
    // Work in one worktree is none in the others.
    place.git("r", &["worktree", "add", "-q", "../beside", "-b", "beside"]);
    place.write("beside/test_z.py", SKIP);
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::remove_file(place.path("talk")).unwrap();
    place.write("talk", "{}\n");
    std::thread::sleep(std::time::Duration::from_millis(20));
    place.git("r", &["branch", "-q", "--track", "more", "origin/main"]);
    place.git("r", &["commit", "-q", "--allow-empty", "-m", "more"]);
    assert_eq!(place.hook("claude-code", ".", &format!("{{\"session_id\":\"w\"{started}}}")).0, "");
    // Open findings from before, in a sibling that the app names too.
    place.write("behind/test_z.py", SKIP);
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::remove_file(place.path("talk")).unwrap();
    place.write("talk", "{}\n");
    let message = format!("{{\"conversationId\":\"b\",\"workspacePaths\":[\"@/r\",\"@/behind\"]{started}}}").replace("transcript_path", "transcriptPath");
    assert_eq!(place.hook("antigravity", ".", &message).0, "{}\n");
    // Where the agent is, they count.
    assert!(place.hook("claude-code", "behind", &format!("{{\"session_id\":\"c\"{started}}}")).0.len() > 2);
}

#[test]
fn what_the_policy_or_the_user_leaves_out_is_no_finding() {
    let place = Place::with_team("origin/main");
    let inner = |folder: &str| {
        place.git(".", &["init", "-q", &format!("r/{folder}")]);
        place.write(&format!("r/{folder}/x.py"), "x = 1\n");
    };
    inner("vendor/lib");
    inner("third_party/deep/lib");
    place.stop("r", None);
    inner("scratch");
    let (_, text) = place.code("r", &["hook", "stop"]);
    assert!(text.contains("] scratch:1 ") && text.contains("ask the owner") && !text.contains("remove its"), "{text}");
    // The user's own rules, in both places that Git reads. The first one lies in the folder for settings, and Git says which.
    for (file, folder, ignored) in [("home/.config", None, true), ("home/.config", Some("set"), false), ("set", Some("set"), true)] {
        place.write(&format!("{file}/git/ignore"), "scratch/\n");
        let settings: BTreeMap<_, _> = folder.map(|name| ("XDG_CONFIG_HOME", place.path(name).to_str().unwrap().to_owned())).into_iter().collect();
        let git = Command::new("git").args(["check-ignore", "-q", "scratch"]).current_dir(place.path("r")).env("HOME", place.path("home"))
            .env("GIT_CONFIG_NOSYSTEM", "1").env_remove("GIT_CONFIG_GLOBAL").env_remove("XDG_CONFIG_HOME").envs(&settings).status().unwrap();
        let stop = place.run("r", &["hook", "stop"], &settings);
        assert_eq!((git.success(), stop.status.success()), (ignored, ignored), "{file} {folder:?} {stop:?}");
        fs::remove_file(place.path(&format!("{file}/git/ignore"))).unwrap();
    }
    place.write("home/.gitconfig", "[core]\n\texcludesFile = ~/mine\n");
    place.stop("r", Some("scratch"));
    place.write("home/mine", "scratch/\n");
    place.stop("r", None);
    // A repository cannot name such a file, nor hold it.
    place.write("r/rules", "scratch/\nrules\n");
    place.write("home/.gitconfig", &format!("[core]\n\texcludesFile = {}\n", place.path("r/rules").display()));
    place.stop("r", Some("scratch"));
}

#[test]
fn the_first_day_ends_in_a_clean_stop() {
    // `init` and a commit, before and after the merge.
    let place = Place::new();
    place.write("r/.goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n\
        [cycles.\"python:root\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"a\"]\n\n[suppressions]\n\"python:root\" = 0\n");
    place.stop("r", Some("uncommitted team policy"));
    place.commit("r", "init");
    place.stop("r", None);
    place.write("r/test_z.py", SKIP);
    place.stop("r", Some(RULE));
    fs::remove_file(place.path("r/test_z.py")).unwrap();
    place.git("r", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.stop("r", None);
    place.write("r/test_z.py", SKIP);
    place.stop("r", Some(RULE));

    // `attach`: a policy that only this clone has.
    let place = Place::new();
    place.accept_local("r");
    place.stop("r", None);
    assert_eq!(place.code("r", &["check"]).0, 0);
    place.write("r/test_z.py", SKIP);
    place.stop("r", Some(RULE));
    assert_eq!(place.code("r", &["check"]).0, 1);
    fs::remove_file(place.path("r/test_z.py")).unwrap();
    // Nobody but the owner loosens it.
    let config = fs::read_to_string(place.path("r/.goodfence/config.toml")).unwrap();
    place.write("r/.goodfence/config.toml", &format!("{config}exclude_dirs = [\"lib\"]\n"));
    place.stop("r", Some("goodfence-policy-drift"));
    place.write("r/.goodfence/config.toml", &config);
    place.stop("r", None);
    fs::remove_file(place.path("r/.git/goodfence-policy-pin.json")).unwrap();
    place.stop("r", Some("goodfence-policy-drift"));
}

/// A report says which tests ran in one project, and a link that is turned later would hand it to another one.
#[test]
fn a_test_report_needs_a_root_without_links() {
    let place = Place::with_team("main");
    place.write("r/report.xml", "<testsuite><testcase name=\"t\"/></testsuite>");
    fs::create_dir_all(place.path("r/sub")).unwrap();
    symlink(place.path("r"), place.path("proj_link")).unwrap();
    symlink(place.path("."), place.path("parent_link")).unwrap();
    let report = place.path("r/report.xml").display().to_string();
    let check = |root: &str, more: &[&str]| place.code(".", &[&["check", "--target", "main", "--root", root], more].concat());
    for root in ["proj_link", "proj_link/", "proj_link/.", "proj_link/sub", "parent_link/r", "r/../proj_link"] {
        for more in [&["--junit", "report.xml"][..], &["--junit", &report], &["--ci", "--junit", &report]] {
            let (code, text) = check(root, more);
            assert!(code == 2 && text.contains("`--junit`: `--root` leads through a link; name the folder itself: "), "{root} {more:?}: {code} {text}");
        }
        assert_eq!(check(root, &[]).0, 0, "{root}");
    }
    for root in ["r", "r/", "./r", "r/sub", "r/../r"] {
        for report in ["report.xml", &report] {
            let (code, text) = check(root, &["--junit", report]);
            assert_eq!(code, 0, "{root} {report}: {text}");
        }
    }
}

#[test]
fn linked_home_and_root_work_while_writable_ways_stay_refused() {
    let place = Place::with_team("origin/main");
    let real_home = place.path("data/alice");
    fs::create_dir_all(real_home.join(".codex")).unwrap();
    fs::create_dir_all(real_home.join(".config/goodfence")).unwrap();
    fs::set_permissions(&real_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(real_home.join(".config"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(real_home.join(".config/goodfence"), fs::Permissions::from_mode(0o700)).unwrap();

    // Direct link to home and parent link (/home -> /var/home).
    fs::create_dir_all(place.path("users")).unwrap();
    symlink(&real_home, place.path("users/alice")).unwrap();
    symlink(place.path("data"), place.path("sym_home")).unwrap();
    for home in [place.path("users/alice"), place.path("sym_home/alice")] {
        let env: BTreeMap<_, _> = [("HOME", home.display().to_string())].into();
        for args in [&["doctor", "--install"][..], &["setup"][..]] {
            let out = place.run(".", args, &env);
            assert!(out.status.success(), "{home:?} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    // Linked --root (both parent link and direct project link).
    let ok_env: BTreeMap<_, _> = [("HOME", place.path("users/alice").display().to_string())].into();
    symlink(place.path("."), place.path("parent_link")).unwrap();
    symlink(place.path("r"), place.path("proj_link")).unwrap();
    for root in [place.path("parent_link/r"), place.path("proj_link")] {
        let r = root.display().to_string();
        for args in [&["check", "--root", &r, "--target", "main"][..], &["report", "--root", &r][..], &["review", "pack", "--root", &r, "--target", "main", "--dry-run"][..]] {
            let out = place.run(".", args, &ok_env);
            assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
        let out = place.run(".", &["doctor", "--repo", &r], &ok_env);
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && !text.contains("symlink"), "{r}: {:?} {text}", out.status.code());
    }

    // World-writable ancestor on HOME is refused by review pack, naming the folder and remedy.
    let secret = ["ghp_", "q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQr"].concat();
    place.git("r", &["checkout", "-q", "-b", "feat"]);
    place.write("r/s.txt", &format!("k={secret}\n"));
    place.commit("r", "secret");
    let mut hash_out = Command::new(env!("CARGO_BIN_EXE_goodfence")).arg("allowlist-hash").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    hash_out.stdin.take().unwrap().write_all(secret.as_bytes()).unwrap();
    let hash = String::from_utf8(hash_out.wait_with_output().unwrap().stdout).unwrap();
    let allow = real_home.join(".config/goodfence/review-allowlist.txt");
    fs::write(&allow, hash.lines().next().unwrap().to_owned() + "\n").unwrap();
    fs::set_permissions(&allow, fs::Permissions::from_mode(0o600)).unwrap();

    let open = place.path("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&real_home, open.join("alice")).unwrap();
    let bob = open.join("bob");
    fs::create_dir_all(bob.join(".codex")).unwrap();
    fs::set_permissions(&bob, fs::Permissions::from_mode(0o700)).unwrap();

    // Control: clean link uses allowlist; world-writable HOME link is refused by review pack (exit 2).
    let ok = place.run("r", &["review", "pack", "--target", "main", "--dry-run"], &ok_env);
    assert_eq!(ok.status.code(), Some(0), "{}", String::from_utf8_lossy(&ok.stderr));

    let bad_env: BTreeMap<_, _> = [("HOME", open.join("alice").display().to_string())].into();
    let bob_env: BTreeMap<_, _> = [("HOME", bob.display().to_string())].into();
    let out = place.run("r", &["review", "pack", "--target", "main", "--dry-run"], &bad_env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(2) && err.contains(&open.display().to_string()) && err.contains("chmod o-w"), "{:?} {err}", out.status.code());

    // Writes below HOME (setup, skills install, state) refuse links and folders under 0777, while safe links pass and read-only doctor stays allowed.
    for env in [&bad_env, &bob_env] {
        for args in [&["setup", "--host", "codex"][..], &["skills", "install"][..]] {
            let out = place.run(".", args, env);
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.code() == Some(2) && err.contains(&open.display().to_string()), "{args:?} {env:?}: {:?} {err}", out.status.code());
        }
    }
    assert!(place.run(".", &["skills", "install", "--dry-run"], &ok_env).status.success());
    assert!(place.run(".", &["doctor", "--install"], &bad_env).status.success());
    // Stop hook refuses to create state through 0777 HOME link.
    let mut stop_cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
    stop_cmd.args(["hook", "stop", "--host", "claude-code"]).current_dir(place.path("r"))
        .env("HOME", open.join("alice")).env_remove("GOODFENCE_STATE_DIR").env_remove("XDG_STATE_HOME")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = stop_cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(br#"{"session_id":"s1","stop_hook_active":false}"#).unwrap();
    let _ = child.wait_with_output().unwrap();
    assert!(!real_home.join(".local/state/goodfence").exists(), "state must not be created through 0777 HOME link");

    // Projects in shared team folders (0777 parent, 0777 project, 2775 parent) stay accepted with and without links. Only
    // `check` without `--ci` judges the files themselves, so it stops where everybody can change them.
    for (dir, mode, on_self) in [("shared_open/p", 0o777, false), ("shared_self/p", 0o777, true), ("shared_grp/p", 0o2775, false)] {
        place.another(dir);
        let proj = place.path(dir);
        let parent = proj.parent().unwrap();
        fs::set_permissions(if on_self { &proj } else { parent }, fs::Permissions::from_mode(mode)).unwrap();
        let link = place.path(&format!("link_{}", dir.split('/').next().unwrap()));
        symlink(parent, &link).unwrap();
        for root in [proj, link.join("p")] {
            let r = root.display().to_string();
            for args in [&["check", "--ci", "--root", &r, "--target", "origin/main"][..], &["check", "--root", &r, "--target", "origin/main"][..], &["report", "--root", &r][..]] {
                let out = place.run(".", args, &ok_env);
                let expected = if mode == 0o777 && args[..2] == ["check", "--root"] { 2 } else { 0 };
                assert_eq!(out.status.code(), Some(expected), "{dir} {args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            }
            if !on_self {
                let out = place.run(".", &["review", "pack", "--root", &r, "--target", "origin/main", "--dry-run"], &ok_env);
                assert!(out.status.success(), "{dir} review: {}", String::from_utf8_lossy(&out.stderr));
            }
        }
    }

    // Symlink inside settings stays refused even when HOME itself is a safe link.
    let outside = place.path("outside.json");
    fs::write(&outside, "{}\n").unwrap();
    symlink(&outside, real_home.join(".codex/hooks.json")).unwrap();
    let out = place.run(".", &["setup", "--host", "codex"], &ok_env);
    assert_eq!(out.status.code(), Some(2), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

/// Whoever can write where Git keeps the project chooses its target and its hook. The answers are those of 0.18.0.
#[test]
fn attach_refuses_a_git_folder_that_everybody_can_change() {
    let place = Place::new();
    for repo in ["plain", "shared", "own"] {
        place.another(repo);
    }
    place.git("shared", &["worktree", "add", "-q", "-b", "w", "../shared_tree"]);
    place.git("own", &["worktree", "add", "-q", "-b", "w", "../own_tree"]);
    place.git(".", &["clone", "-q", "--separate-git-dir", "apart.git", "plain", "apart"]);
    // Git takes the blank at the end of a line as a part of the name.
    place.git(".", &["clone", "-q", "--separate-git-dir", "blank.git ", "plain", "blank"]);
    let cases = [
        ("plain", "plain/.git"), ("shared_tree", "shared/.git"), ("own_tree", "own/.git/worktrees/own_tree"), ("apart", "apart.git"),
        ("blank", "blank.git "),
    ];
    for (repo, folder) in cases {
        let codes = [0o755, 0o775, 0o777].map(|mode| {
            fs::set_permissions(place.path(folder), fs::Permissions::from_mode(mode)).unwrap();
            let (code, text) = place.code(repo, &["attach", ".", "--target", "origin/main"]);
            let named = text.contains(&format!("everybody can change `{0}`: run `chmod o-w {0}`", place.path(folder).display()));
            assert_eq!(code == 2, named, "{folder} {mode:o}: {text}");
            assert!(!text.contains("owned by you"), "the folder belongs to this user already: {text}");
            code
        });
        assert_eq!(codes, [0, 0, 2], "{folder}");
    }
}

/// What everybody can change says nothing for the owner, and what stands beside it could be replaced. The answers are those
/// of 0.18.0: it judged only what it used, so an open `info` counts only where the policy has to stay out of Git.
#[test]
fn attach_uses_nothing_that_everybody_can_change() {
    let hook = "skipped pre-push hook (untrusted or world-writable folder `";
    // Whether the repository has a policy, what is open, and the answer: refused, or a text that is said.
    let cases = [
        (true, ".goodfence", 0o777, None), (true, ".goodfence/config.toml", 0o666, None), (true, ".git/config", 0o666, None),
        (true, ".git/info", 0o777, Some("joined existing")), (true, ".git/hooks", 0o777, Some(hook)),
        (false, ".goodfence", 0o777, None), (false, ".git/config", 0o666, None), (false, ".git/info", 0o777, None),
        (false, ".git/info/exclude", 0o666, None), (false, ".git/hooks", 0o777, Some(hook)),
    ];
    let judge = |(has_policy, open, wanted): (bool, &str, Option<&str>), mode: u32| {
        let place = Place::new();
        place.another("p");
        if !has_policy {
            place.git("p", &["rm", "-rq", ".goodfence"]);
            place.commit("p", "none");
            place.git("p", &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        }
        for folder in ["p/.goodfence", "p/.git/info", "p/.git/hooks"] {
            fs::create_dir_all(place.path(folder)).unwrap();
        }
        place.write("p/.git/info/exclude", "# none\n");
        fs::set_permissions(place.path("p").join(open), fs::Permissions::from_mode(mode)).unwrap();
        let is_hook = open == ".git/hooks";
        let (code, text) = place.code("p", &[&["attach", ".", "--target", "origin/main"][..], if is_hook { &["--pre-push"] } else { &[] }].concat());
        let wanted = if mode & 0o002 == 0 { Some(if is_hook { "installed pre-push hook at " } else { "goodfence attach: " }) } else { wanted };
        let is_left = |path: &str| !place.path("p").join(path).exists();
        let is_right = match wanted {
            Some(said) => code == 0 && text.contains(said) && is_left(".git/hooks/pre-push") == (!is_hook || said == hook),
            None => code == 2 && text.contains(open) && text.contains("chmod o-w") && is_left(".git/goodfence-attach-made.json")
                && is_left(".git/goodfence-attached.json") && (has_policy || is_left(".goodfence/config.toml")),
        };
        (!is_right).then(|| format!("policy {has_policy}, {open} {mode:o}: {code} {text}"))
    };
    // Each case has a repository of its own, and a debug program takes seconds to read itself for a hook.
    let wrong: Vec<_> = std::thread::scope(|scope| {
        let runs = cases.map(|(has_policy, open, mode, wanted)| [mode, mode & !0o002].map(|mode| scope.spawn(move || judge((has_policy, open, wanted), mode))));
        runs.into_iter().flatten().filter_map(|run| run.join().unwrap()).collect()
    });
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// As in 0.18.0. A folder that is open to a group alone is the healthy twin.
#[test]
fn init_puts_no_policy_into_a_folder_that_everybody_can_change() {
    for (mode, wanted) in [(0o775, 0), (0o777, 2)] {
        let place = Place::new();
        place.git(".", &["init", "-q", "-b", "main", "p"]);
        place.write("p/a.py", "x = 1\n");
        place.commit("p", "one");
        fs::create_dir(place.path("p/.goodfence")).unwrap();
        fs::set_permissions(place.path("p/.goodfence"), fs::Permissions::from_mode(mode)).unwrap();
        let (code, text) = place.code("p", &["init", "--target", "main", "--apply"]);
        assert_eq!((code, place.path("p/.goodfence/config.toml").exists()), (wanted, wanted == 0), "{mode:o}: {text}");
        assert_eq!(text.contains("chmod o-w"), wanted == 2, "{mode:o}: {text}");
    }
}

/// As in 0.18.0, the umask cannot open to others what `attach` makes.
#[test]
fn attach_makes_nothing_that_others_can_change() {
    let place = Place::new();
    place.git(".", &["init", "-q", "-b", "main", "p"]);
    place.write("p/a.py", "x = 1\n");
    place.commit("p", "one");
    for folder in ["info", "hooks"] {
        fs::remove_dir_all(place.path("p/.git").join(folder)).unwrap();
    }
    let ran = Command::new("/bin/sh").args(["-c", "umask 0; exec \"$@\"", "sh", env!("CARGO_BIN_EXE_goodfence"), "attach", ".", "--target", "main", "--pre-push"])
        .current_dir(place.path("p")).env("HOME", place.path("home")).env("GOODFENCE_NO_LOCAL_METRICS", "1").output().unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let made = [
        (".goodfence", 0o755), (".goodfence/config.toml", 0o644), (".git/info", 0o755), (".git/info/exclude", 0o644), (".git/hooks", 0o755),
        (".git/hooks/pre-push", 0o755), (".git/goodfence-attached.json", 0o644), (".git/goodfence-attach-made.json", 0o644),
    ];
    let modes = made.map(|(path, _)| (path, fs::metadata(place.path("p").join(path)).unwrap().permissions().mode() & 0o777));
    assert_eq!(modes, made);
}

#[test]
fn missing_home_and_temp_dir_match_published_behavior() {
    let place = Place::with_team("main");
    // Create diverged history so `check --ci` exercises Git merge scratch directory creation.
    place.git("r", &["checkout", "-q", "-b", "feat"]);
    place.write("r/b.py", "y = 2\n");
    place.commit("r", "feat");
    place.git("r", &["checkout", "-q", "main"]);
    place.write("r/c.py", "z = 3\n");
    place.commit("r", "main-diverge");
    place.git("r", &["checkout", "-q", "feat"]);

    let run_env = |cwd: &str, args: &[&str], home: Option<&str>, tmpdir: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
        cmd.args(args).current_dir(place.path(cwd)).env("GOODFENCE_NO_LOCAL_METRICS", "1");
        for k in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "GOODFENCE_STATE_DIR"] {
            cmd.env_remove(k);
        }
        match home { Some(h) => cmd.env("HOME", h), None => cmd.env_remove("HOME") };
        if let Some(t) = tmpdir { cmd.env("TMPDIR", t); }
        cmd.output().unwrap()
    };

    // Empty and non-existent HOME: read-only commands succeed; doctor reports in one line; writes fail. Without the
    // variable the account counts, and `home_folder.rs` tests that, because it needs a stand-in for the real one.
    let missing_home = place.path("no_such_home").display().to_string();
    for home in [Some(""), Some(missing_home.as_str())] {
        let out = run_env("r", &["review", "pack", "--target", "main", "--dry-run"], home, None);
        assert!(out.status.success(), "review pack {home:?}: {}", String::from_utf8_lossy(&out.stderr));
        for args in [&["doctor", "--install"][..], &["doctor", "--repo", "."][..]] {
            let out = run_env("r", args, home, None);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && stdout.contains("WARN home:"), "{args:?} {home:?}: {stdout}{}", String::from_utf8_lossy(&out.stderr));
        }
        let out = run_env("r", &["doctor", "--install", "--json"], home, None);
        assert!(out.status.success(), "doctor --json {home:?}: {}", String::from_utf8_lossy(&out.stderr));
        let out = run_env("r", &["hook", "test", "--host", "codex", "--preview"], home, None);
        assert!(out.status.success(), "hook test {home:?}: {}", String::from_utf8_lossy(&out.stderr));
        for args in [&["setup", "--host", "codex", "--apply"][..], &["skills", "install"][..]] {
            let out = run_env("r", args, home, None);
            assert_eq!(out.status.code(), Some(2), "{args:?} {home:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    // Existing unsafe HOME stays refused (missing is never a bypass).
    let unsafe_home = place.path("unsafe_home");
    fs::create_dir(&unsafe_home).unwrap();
    fs::set_permissions(&unsafe_home, fs::Permissions::from_mode(0o777)).unwrap();
    let uh = unsafe_home.display().to_string();
    let out = run_env("r", &["review", "pack", "--target", "main", "--dry-run"], Some(&uh), None);
    assert_eq!(out.status.code(), Some(2), "unsafe review pack: {}", String::from_utf8_lossy(&out.stderr));
    let out = run_env("r", &["doctor", "--install"], Some(&uh), None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && stdout.contains("WARN stop-hooks:") && stdout.contains(&uh), "unsafe doctor: {stdout}");

    // Empty, non-existent and non-writable TMPDIR fall back to the folder of the system.
    let clean_home = place.path("clean_home");
    fs::create_dir(&clean_home).unwrap();
    fs::set_permissions(&clean_home, fs::Permissions::from_mode(0o700)).unwrap();
    let ch = clean_home.display().to_string();
    let missing_tmp = place.path("no_such_tmp").display().to_string();
    let ro_tmp = place.path("ro_tmp");
    fs::create_dir(&ro_tmp).unwrap();
    fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o555)).unwrap();
    let rt = ro_tmp.display().to_string();
    for tmp in ["", missing_tmp.as_str(), rt.as_str()] {
        for args in [&["check", "--ci", "--target", "main"][..], &["hook", "test", "--host", "codex", "--preview"][..]] {
            let out = run_env("r", args, Some(&ch), Some(tmp));
            assert!(out.status.success(), "tmp={tmp:?} {args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
    }
    fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn stop_remembers_earlier_stops_without_home_folder() {
    let run_stop = |place: &Place, host: &str, home: &std::path::Path, attempt: usize| {
        place.write("r/note.txt", &format!("v{attempt}\n"));
        let r = place.path("r").display().to_string();
        let payload = match host {
            "cursor" => format!(r#"{{"conversation_id":"c1","workspace_roots":["{r}"],"status":"completed","loop_count":{attempt}}}"#),
            "antigravity" => format!(r#"{{"conversationId":"c1","cwd":"{r}","terminationReason":"NO_TOOL_CALL","continuationActive":{}}}"#, attempt > 0),
            _ => format!(r#"{{"session_id":"c1","cwd":"{r}","stop_hook_active":{}}}"#, attempt > 0),
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
        cmd.args(["hook", "stop", "--host", host]).current_dir(place.path("r"))
            .env("HOME", home).env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for k in ["XDG_STATE_HOME", "XDG_CACHE_HOME", "GOODFENCE_STATE_DIR"] { cmd.env_remove(k); }
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let (so, se) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
        let stopped = match host {
            "cursor" => so.contains("\"followup_message\""),
            "antigravity" => so.contains("\"decision\":\"continue\""),
            _ => so.contains("\"decision\":\"block\""),
        };
        (stopped, so, se)
    };

    // Missing HOME below a safe parent is created privately and remembers all 3 stops across cursor, antigravity, and codex.
    for host in ["cursor", "antigravity", "codex"] {
        let place = Place::with_team("origin/main");
        place.write("r/tests/test_skip.py", "import pytest\ndef test_a():\n    pytest.skip('x')\n");
        let missing = place.path(&format!("missing_{host}"));
        let seq: Vec<bool> = (0..5).map(|i| run_stop(&place, host, &missing, i).0).collect();
        assert_eq!(seq, [true, true, true, false, false], "{host}: {seq:?}");
        assert_eq!(fs::metadata(&missing).unwrap().permissions().mode() & 0o777, 0o700, "{host}: private home dir");
    }

    // Earlier stop is remembered (release::pending and was_attached) with a missing HOME folder.
    let place = Place::with_team("origin/main");
    place.write("r/tests/test_skip.py", "import pytest\ndef test_a():\n    pytest.skip('x')\n");
    let missing = place.path("missing_remember");
    for i in 0..4 { let _ = run_stop(&place, "cursor", &missing, i); }
    fs::remove_file(place.path("r/tests/test_skip.py")).unwrap();
    let (_, _, se) = run_stop(&place, "cursor", &missing, 0);
    assert!(se.contains("an earlier stop ended unfixed"), "release::pending: {se}");
    fs::remove_dir_all(place.path("r/.goodfence")).unwrap();
    fs::remove_dir_all(place.path("r/.git")).unwrap();
    let (stopped, so, se) = run_stop(&place, "cursor", &missing, 0);
    assert!(stopped && format!("{so}{se}").contains("started with a goodfence policy"), "was_attached: {so}{se}");

    // Missing HOME below an unsafe 0777 parent is refused (never creates state there).
    let open = place.path("open_parent");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let place2 = Place::with_team("origin/main");
    place2.write("r/tests/test_skip.py", "import pytest\ndef test_a():\n    pytest.skip('x')\n");
    let bad = open.join("missing");
    let (stopped, _, se) = run_stop(&place2, "cursor", &bad, 0);
    assert!(stopped && se.contains("cannot use its private state folder") && !bad.exists(), "{se}");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
}
