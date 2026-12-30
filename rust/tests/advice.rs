#![cfg(target_os = "linux")]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Whoever does word for word what goodfence prints gets on. The commands are taken from the text, not written here.

#[path = "support/repo.rs"]
mod support;

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use support::{Repo, text};

const POLICY: &str = "schema = 2\ntarget = \"origin/main\"\n";
const OLDER: &str = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n";
/// As `goodfence init` of 0.17.0 and 0.18.0 wrote it for this project, and it wrote no config.toml.
const NUMBERS: &str = "schema = 1\ndetector = \"goodfence/2\"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n\
    [cycles.\"python:root\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"a\"]\n\n[suppressions]\n\"python:root\" = 0\n";

/// The commands of a text: a line of its own, also a numbered one, a part in backticks, or the end of a sentence.
fn commands(said: &str) -> Vec<String> {
    let is_command = |text: &str| text.starts_with("git ") || text.starts_with("goodfence ");
    let mut found = Vec::new();
    for line in said.lines() {
        let plain = line.trim_start().trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches(". ");
        let quoted: Vec<_> = line.split('`').skip(1).step_by(2).filter(|part| is_command(part)).collect();
        if line.starts_with(' ') && is_command(plain) {
            found.push(plain.to_owned());
        } else if let Some((_, end)) = line.rsplit_once(": ").filter(|(_, end)| is_command(end)) {
            found.push(end.split(", commit it").next().unwrap().trim_end_matches('.').to_owned());
        } else {
            found.extend(quoted.into_iter().map(str::to_owned));
        }
        if line.ends_with("remove it")
            && let Some((_, setting)) = line.split_once("unsupported setting `")
        {
            found.push(format!("git config --unset {}", setting.split('`').next().unwrap()));
        }
    }
    found
}

struct Place {
    repo: Repo,
    beside: PathBuf,
}

impl Place {
    fn new() -> Self {
        let repo = Repo::new();
        repo.write("a.py", "import os\n");
        let beside = repo.root.parent().unwrap().to_owned();
        for folder in ["bin", "home/.claude", "home/.codex"] {
            fs::create_dir_all(beside.join(folder)).unwrap();
        }
        // Another program shows that a test fails without its change.
        let program = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
        symlink(program, beside.join("bin/goodfence")).unwrap();
        Self { repo, beside }
    }

    fn with(files: &[(&str, &str)]) -> Self {
        let place = Self::new();
        files.iter().for_each(|(path, body)| place.repo.write(path, body));
        place.repo.publish("code");
        place
    }

    /// A server with everything that is here. It is made as a copy, so nothing is pushed.
    fn serve(&self) {
        self.repo.git(&["clone", "-q", "--bare", ".", "../origin.git"]);
        self.repo.git(&["fetch", "-q", "origin"]);
    }

    /// One line in a shell. Where goodfence asks a person, it runs at a terminal, and the person says yes.
    fn shell(&self, line: &str) -> (i32, String) {
        let at = |name: &str| self.beside.join(name);
        let path = format!("{}:{}", at("bin").display(), std::env::var("PATH").unwrap());
        let asks = ["accept", "migrate", "setup"].iter().any(|command| line.starts_with(&format!("goodfence {command}")));
        let line = if asks { line.to_owned() } else { format!("{{ {line}; }} 2>&1") };
        let mut child = Command::new(if asks { "script" } else { "sh" })
            .args(if asks { vec!["-qec", &line, "/dev/null"] } else { vec!["-c", &line] })
            .current_dir(&self.repo.root)
            .env("PATH", path)
            .env("SHELL", "/bin/sh")
            .env("HOME", at("home"))
            .env("XDG_CONFIG_HOME", at("home/.config"))
            .env("XDG_STATE_HOME", at("home/state"))
            .env("XDG_DATA_HOME", at("home/data"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", at("none"))
            .env("GOODFENCE_STATE_DIR", at("state"))
            .env_remove("CODEX_HOME")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CI")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that asks nothing may have ended by now.
        let _ = child.stdin.take().unwrap().write_all(b"y\ny\n");
        let out = child.wait_with_output().unwrap();
        (out.status.code().unwrap(), text(&out.stdout).replace('\r', ""))
    }

    fn says(&self, line: &str, code: i32) -> String {
        let (ended, said) = self.shell(line);
        assert_eq!(ended, code, "{line}: {said}");
        said
    }

    /// Without a terminal: the plan is shown, and then accepted by its digest.
    fn setup(&self, how: &str, code: i32) -> String {
        self.says(&format!("plan=$(goodfence setup {how} --plan) && goodfence setup {how} --accept-plan \"${{plan##*plan-sha256: }}\""), code)
    }

    /// Runs every command of `said` in its order, and returns what they said.
    fn follow(&self, said: &str) -> String {
        let commands = commands(said);
        assert!(!commands.is_empty(), "no command: {said}");
        let mut answers = String::new();
        for command in &commands {
            // No server is here. This is what a push and the merge of its pull request leave behind.
            if command.starts_with("git push ") {
                self.repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
                self.repo.git(&["branch", "-f", "main-merged", "HEAD"]);
            } else if command == "git pull" {
                self.repo.git(&["merge", "-q", "--ff-only", "origin/main"]);
            } else {
                answers += &self.says(command, 0);
            }
        }
        answers
    }
}

#[test]
fn the_first_day_goes_from_line_to_line() {
    for (server, branch) in [(true, "main"), (true, "work"), (false, "main")] {
        let place = Place::with(&[]);
        if !server {
            place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        }
        place.repo.git(&["switch", "-q", "-C", branch]);
        let (code, first) = place.shell("goodfence check");
        assert_ne!(code, 0, "{first}");
        assert_eq!(commands(&first)[0], "goodfence init", "{first}");
        let preview = place.says("goodfence init", 0);
        assert_eq!(commands(&preview)[0], "goodfence init --apply", "{preview}");
        let applied = place.follow(&preview.split_once("Next, if").unwrap().1.lines().take(2).collect::<Vec<_>>().join("\n"));
        place.follow(applied.split_once("Next, one line").unwrap().1);
        place.says("goodfence check", 0);
        assert!(place.says("goodfence doctor --install", 0).contains("claude-code"));
    }
}

#[test]
fn owners_stand_where_the_line_says() {
    let place = Place::with(&[(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n\n[size]\nfail_lines = 2000\n\n[tests]\nremoved = \"notice\"\n")]);
    let preview = place.says("goodfence init --workflow", 0);
    let said = place.follow(preview.split_once("Next, if").unwrap().1);
    let line = said.lines().map(str::trim).find(|line| line.starts_with("owners = [")).unwrap();
    assert!(said.contains("above the first line that begins with ["), "{said}");
    let path = place.repo.root.join(".goodfence/config.toml");
    let policy = fs::read_to_string(&path).unwrap();
    fs::write(&path, policy.replacen("\n[", &format!("\n{line}\n["), 1)).unwrap();
    place.repo.publish("owners");
    place.says("goodfence check", 0);
}

/// Version 1 knows no owners, so a policy of it goes to version 2 first.
#[test]
fn owners_come_after_the_move_to_version_2() {
    let old = [(".goodfence/config.toml", OLDER), (".goodfence/baseline.toml", NUMBERS)];
    for files in [&old[..], &old[1..]] {
        let place = Place::with(files);
        let said = place.says("goodfence init --workflow --apply", 0);
        assert_eq!(commands(&said), ["goodfence migrate --write"], "{said}");
        place.follow(&said);
        let path = place.repo.root.join(".goodfence/config.toml");
        let line = said.lines().map(str::trim).find(|line| line.starts_with("owners = [")).unwrap();
        fs::write(&path, format!("{line}\n{}", fs::read_to_string(&path).unwrap())).unwrap();
        place.repo.publish("owners");
        place.says("goodfence check", 0);
    }
    let place = Place::with(&[(".goodfence/config.toml", POLICY)]);
    let said = place.says("goodfence init --workflow --apply", 0);
    assert!(!said.contains("migrate"), "{said}");
}

/// A policy that only one clone has is never told to go into a commit.
#[test]
fn a_mistake_in_a_policy_of_one_clone_is_named() {
    let local = OLDER.replace("team", "local");
    for (policy, says) in [
        (format!("{local}exclude_dirs = [\".\"]\n"), "exclude_dirs"),
        (format!("{local}[["), "line 4"),
        ("schema = 1\nmode = \"local\"\n".into(), "no record that the owner accepted"),
        (local.clone(), "missing baseline; a person runs `goodfence migrate --write` at a terminal"),
    ] {
        let place = Place::with(&[]);
        place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        place.repo.write(".git/info/exclude", ".goodfence/\n");
        place.repo.write(".goodfence/config.toml", &policy);
        if !says.contains("missing baseline") {
            place.repo.write(".goodfence/baseline.toml", NUMBERS);
        }
        place.repo.write(".git/goodfence-attached.json", r#"{"mode": "local", "schema": 1, "target": "main"}"#);
        let (code, said) = place.shell("goodfence check");
        assert!(code != 0 && said.contains(says) && !said.contains("commit it"), "{code}: {said}");
        let (code, said) = place.shell("goodfence hook stop < /dev/null");
        assert!(code != 0 && !said.contains("commit it"), "{code}: {said}");
    }
}

#[test]
fn a_refusal_of_init_names_the_way() {
    // The policy is on the server, and this branch has lost it or never had it.
    let place = Place::with(&[(".goodfence/config.toml", POLICY)]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.follow(&place.says("goodfence init", 2));
    place.repo.git(&["rm", "-rq", ".goodfence"]);
    place.repo.commit("lost");
    place.follow(&place.says("goodfence init", 2));
    place.says("goodfence check", 0);

    let place = Place::with(&[]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.repo.git(&["switch", "-q", "main"]);
    place.repo.write(".goodfence/config.toml", POLICY);
    place.repo.publish("a policy");
    place.repo.git(&["switch", "-q", "work"]);
    place.follow(&place.says("goodfence init", 2));
    place.says("goodfence check", 0);

    // Settings of version 1 that no commit has.
    let place = Place::with(&[]);
    place.repo.write(".goodfence/config.toml", OLDER);
    let done = place.follow(&place.says("goodfence init", 2));
    place.follow(&done);
    place.says("goodfence check", 0);
}

#[test]
fn a_plain_project_of_an_older_version_is_updated() {
    let old = [(".goodfence/baseline.toml", NUMBERS), (".goodfence/variants.toml", "schema = 1\n"), (".goodfence/waivers.toml", "schema = 1\n")];
    for (server, branch) in [(true, "main"), (false, "main"), (true, "trunk"), (false, "trunk")] {
        let place = Place::with(&old);
        place.repo.git(&["branch", "-q", "-m", branch]);
        place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        if server {
            place.serve();
            // Git before 2.48 does not note the default branch with a plain fetch.
            place.repo.git(&["remote", "set-head", "origin", "--delete"]);
        }
        let shown = place.says("goodfence migrate", 0);
        let config = place.repo.root.join(".goodfence/config.toml");
        assert!(!config.exists() && shown.contains("+ exclude_dirs = [\".git\", \"target\""), "{shown}");
        let done = place.follow(shown.split_once("Nothing is written yet").unwrap().1);
        assert!(!fs::read_to_string(&config).unwrap().contains("target ="), "{done}");
        place.follow(done.split_once("Done. Now").unwrap().1);
        place.repo.git(&["diff", "--exit-code", "HEAD"]);
        assert!(!place.repo.root.join(old[0].0).exists());
        // A check asks for the branch where Git does not say it, as before the move.
        match (server, branch) {
            (true, "main") => _ = place.says("goodfence check", 0),
            (true, _) => {
                let said = place.says("goodfence check", 2);
                // A checkout in CI often has no way to the server.
                place.repo.git(&["config", "remote.origin.url", "../gone.git"]);
                place.says("git remote set-head origin --auto", 128);
                let offline = said.split('`').find(|part| part.ends_with("BRANCH")).unwrap().replace("BRANCH", branch);
                place.says(&offline, 0);
                place.says("goodfence check", 0);
                place.repo.git(&["config", "remote.origin.url", "../origin.git"]);
                place.repo.git(&["remote", "set-head", "origin", "--delete"]);
                place.follow(&said);
                place.says("goodfence check", 0);
            }
            (false, _) => {
                assert!(place.says("goodfence check", 2).contains("pass `--target <ref>`"));
                place.says(&format!("goodfence check --target {branch}"), 0);
            }
        }
    }
}

#[test]
fn a_plain_check_of_a_plain_older_project_names_the_way() {
    let old = [(".goodfence/baseline.toml", NUMBERS), (".goodfence/variants.toml", "schema = 1\n"), (".goodfence/waivers.toml", "schema = 1\n")];
    let place = Place::with(&old);
    place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let said = place.says("goodfence check", 2);
    assert!(said.contains("pass `--target <ref>`") && !said.contains("migrate"), "{said}");
    place.says("goodfence check --target main", 0);
    place.follow("  goodfence migrate --write");
    // It names no branch yet, so in a commit it would only be refused again.
    let config = place.repo.root.join(".goodfence/config.toml");
    let policy = fs::read_to_string(&config).unwrap();
    for (more, says, commit) in [("", "pass `--target <ref>`", false), ("target = \"main\"\n", "in no commit yet: git add .goodfence, commit it", true), ("[[", "config.toml", false)] {
        fs::write(&config, format!("{policy}{more}")).unwrap();
        for (command, code) in [("goodfence check", 2), ("goodfence doctor", 1)] {
            let said = place.says(command, code);
            assert!(said.contains(says) && said.contains("commit it") == commit && !said.contains("migrate"), "{command}: {said}");
        }
    }
    fs::write(&config, format!("{policy}target = \"main\"\n")).unwrap();
    place.says("git add -A .goodfence && git commit -qm policy && goodfence check", 0);
}

#[test]
fn migrate_brings_back_only_what_a_commit_has() {
    let place = Place::with(&[(".goodfence/config.toml", OLDER), (".goodfence/baseline.toml", NUMBERS)]);
    for path in [".goodfence/config.toml", ".goodfence/baseline.toml"] {
        fs::remove_file(place.repo.root.join(path)).unwrap();
        place.follow(&place.says("goodfence migrate --write", 2));
        assert!(place.repo.root.join(path).exists());
    }
    place.says("goodfence migrate --write", 0);
}

#[test]
fn a_removed_test_goes_on_blocking_whenever_that_was_written() {
    for before in [true, false] {
        let counted = format!("{NUMBERS}[tests.\"python:tests\"]\nactive_tests = 1\nassert_calls = 1\n");
        let place = Place::with(&[(".goodfence/config.toml", OLDER), (".goodfence/baseline.toml", &counted)]);
        let path = place.repo.root.join(".goodfence/config.toml");
        let told = place.says("goodfence migrate", 0);
        assert!(told.contains("removed = \"block\" under [tests]"), "{told}");
        let add = || fs::write(&path, fs::read_to_string(&path).unwrap() + "\n[tests]\nremoved = \"block\"\n").unwrap();
        if before {
            add();
            let told = place.says("goodfence migrate", 0);
            assert!(!told.contains("does not block"), "{told}");
        }
        place.says("goodfence migrate --write", 0);
        if !before {
            add();
        }
        let policy = fs::read_to_string(&path).unwrap();
        assert!(policy.contains("schema = 2") && policy.matches("removed = \"block\"").count() == 1, "{policy}");
        place.repo.publish("version 2");
        place.says("goodfence check", 0);
    }
}

#[test]
fn check_names_the_way_to_a_policy_that_is_in_no_commit_or_gone() {
    let place = Place::with(&[]);
    place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    place.repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"main\"\n");
    let said = place.says("goodfence check", 2);
    assert!(said.contains("git add .goodfence, commit it, then run `goodfence check` again"), "{said}");
    place.says("git add .goodfence && git commit -qm policy && goodfence check", 0);
    fs::remove_file(place.repo.root.join(".goodfence/config.toml")).unwrap();
    place.follow(place.says("goodfence check", 0).lines().find(|line| line.contains("removes the policy")).unwrap());
    assert!(!place.says("goodfence check", 0).contains("removes the policy"));
}

#[test]
fn attach_and_detach_name_the_way() {
    let place = Place::with(&[]);
    place.repo.write(".git/info/exclude", ".goodfence/\n");
    place.repo.write(".goodfence/config.toml", &OLDER.replace("team", "local"));
    let said = place.says("goodfence attach", 2);
    place.follow(&said);
    place.says("goodfence check", 0);

    let place = Place::with(&[]);
    let said = place.says("goodfence attach", 0);
    assert_eq!(commands(&said)[0], "goodfence accept", "{said}");
    place.follow(&said);
    place.says("goodfence check", 0);
}

/// What a person wrote before, beside and after the text of goodfence.
#[test]
fn remove_takes_away_all_of_goodfence_and_nothing_else() {
    let place = Place::with(&[]);
    let home = place.beside.join("home");
    for (path, body) in [(".claude/CLAUDE.md", "# mine\n\ntext\n"), (".codex/AGENTS.md", "A\r\nB\r\n")] {
        fs::write(home.join(path), body).unwrap();
    }
    fs::create_dir_all(home.join(".gemini")).unwrap();
    fs::create_dir_all(home.join("other")).unwrap();
    let links = [".claude/skills/goodfence", ".agents/skills/goodfence", ".codex/skills/goodfence", ".gemini/skills/goodfence"];
    let read = |path: &str| fs::read_to_string(home.join(path)).ok();
    let texts = || [".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"].map(read);
    let before = texts();
    place.says("goodfence skills install", 0);
    place.says("goodfence setup --apply", 0);
    assert!(texts().iter().flatten().all(|text| text.contains("goodfence:begin")) && read(".claude/settings.json").unwrap().contains("hook stop"));
    assert!(links.iter().all(|link| home.join(link).is_symlink()));

    let shown = place.says("goodfence setup --remove --plan", 0);
    assert!(links.iter().all(|link| shown.contains(link)) && home.join(links[0]).is_symlink(), "{shown}");
    place.says("goodfence setup --remove", 0);
    assert_eq!(texts(), before);
    assert!(!links.iter().any(|link| home.join(link).is_symlink()) && read(".claude/settings.json").is_none());

    // A person's own link, words behind the text, and a text that somebody edited.
    place.follow(shown.lines().find(|line| line.contains("brings it back")).unwrap());
    fs::remove_file(home.join(links[0])).unwrap();
    symlink(home.join("other"), home.join(links[0])).unwrap();
    fs::write(home.join(".claude/CLAUDE.md"), read(".claude/CLAUDE.md").unwrap() + "mine too\n").unwrap();
    let edited = read(".codex/AGENTS.md").unwrap().replace("ask the owner", "ask me");
    fs::write(home.join(".codex/AGENTS.md"), &edited).unwrap();
    let said = place.setup("--remove", 1);
    assert!(said.lines().last().unwrap().contains(".codex/AGENTS.md (somebody edited the text of goodfence in it, so it stays"), "{said}");
    assert!(home.join(links[0]).is_symlink() && !home.join(links[1]).is_symlink());
    assert_eq!(texts(), [Some("# mine\n\ntext\n\nmine too\n".into()), Some(edited), None]);
}

/// The text of goodfence in a file with other line ends, and what only looks like the line end that came with it.
#[test]
fn remove_knows_its_text_by_its_bytes_and_not_by_the_file_around_it() {
    let place = Place::with(&[]);
    let file = place.beside.join("home/.claude/CLAUDE.md");
    let installed = |before: &str| {
        fs::write(&file, before).unwrap();
        place.says("goodfence skills install", 0);
        fs::read_to_string(&file).unwrap()
    };
    let text = installed("# M\n");
    for (now, code, rest) in [
        (format!("{text}# w\r\n"), 0, "# M\n\n# w\r\n".to_owned()),
        (text.replacen("# M\n\n", "# M\r\n\r\n", 1), 0, "# M\r\n\r\n".into()),
        (installed("# M\r\n") + "# w\n", 0, "# M\r\n\r\n# w\n".into()),
        // One line end inside the text is an edit, and so is a second copy.
        (text.replacen("begin -->\n", "begin -->\r\n", 1), 1, text.replacen("begin -->\n", "begin -->\r\n", 1)),
        (text.repeat(2), 1, text.repeat(2)),
    ] {
        fs::write(&file, &now).unwrap();
        assert!(place.says("goodfence skills install", 0).contains(if code == 0 { "snippet unchanged" } else { "edited snippet preserved" }), "{now:?}");
        let said = place.setup("--remove", code);
        assert_eq!(fs::read_to_string(&file).unwrap(), rest, "{said}");
        assert!(code == 0 || said.lines().last().unwrap().contains(".claude/CLAUDE.md (somebody edited"), "{said}");
    }
}

/// The rules of a project come back as they were, with the backup or without it.
#[test]
fn removing_the_rules_of_a_project_leaves_the_file_as_it_was() {
    use std::os::unix::fs::PermissionsExt;
    let of = |place: &Place, how: &str, code| place.setup(&format!("--scope project --host aider --root . {how}"), code);
    for body in [None, Some(""), Some("\n"), Some("# P"), Some("# P\n"), Some("# P\r\n"), Some("# P\n\n")] {
        let place = Place::with(&[]);
        let file = place.repo.root.join("CONVENTIONS.md");
        if let Some(body) = body {
            fs::write(&file, body).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        }
        of(&place, "--apply", 0);
        assert!(fs::read_to_string(&file).unwrap().contains("goodfence:begin"));
        // A second removal has nothing to give back.
        for _ in 0..2 {
            of(&place, "--remove", 0);
            assert_eq!(fs::read_to_string(&file).ok().as_deref(), body);
        }
        assert!(body.is_none() || file.metadata().unwrap().permissions().mode() & 0o777 == 0o640);
    }
    // Without the backup of this file only our own bytes go.
    let place = Place::with(&[]);
    let file = place.repo.root.join("CONVENTIONS.md");
    of(&place, "--apply", 0);
    let ours = fs::read_to_string(&file).unwrap();
    let edited = ours.replace("ask the owner", "ask me");
    for (now, code, rest) in [(format!("\n{ours}"), 0, "\n"), (format!("{ours}mine\n"), 0, "mine\n"), (edited.clone(), 1, edited.as_str())] {
        fs::write(&file, &now).unwrap();
        let said = of(&place, "--remove", code);
        assert_eq!(fs::read_to_string(&file).unwrap(), rest, "{said}");
        assert!(code == 0 || said.lines().last().unwrap().contains("CONVENTIONS.md (somebody edited the text of goodfence"), "{said}");
    }
    // With one of the two marks gone, nobody can tell where ours begins.
    let cut = edited.replace("<!-- goodfence:begin -->", "mine");
    fs::write(&file, &cut).unwrap();
    assert!(of(&place, "--apply", 0).contains("somebody edited the text of goodfence"));
    of(&place, "--remove", 1);
    assert_eq!(fs::read_to_string(&file).unwrap(), cut);
    // Whatever stands at our marks and is not our text is somebody's.
    let begin = "<!-- goodfence:begin -->\n";
    for mine in [format!("{begin}KEEP\n{begin}OLD\n<!-- goodfence:end -->\n"), format!("```\n{begin}an example\n<!-- goodfence:end -->\n```\n{ours}"), edited] {
        fs::write(&file, &mine).unwrap();
        assert!(of(&place, "--apply", 0).contains("somebody edited the text of goodfence"), "{mine}");
        assert_eq!(fs::read_to_string(&file).unwrap(), mine);
    }
}

/// A removal that fails, and backups that cannot be written: the next removal still gives the settings back.
#[test]
fn a_removal_that_fails_loses_no_backup_and_a_broken_backup_keeps_no_hook() {
    let mine = "{\"a\":1}\n";
    let settings = |place: &Place| place.beside.join("home/.claude/settings.json");
    let place = Place::with(&[]);
    fs::write(settings(&place), mine).unwrap();
    place.setup("--apply", 0);
    for _ in 0..2 {
        place.says("chmod 555 ../home/.claude", 0);
        place.setup("--remove", 1);
        place.says("chmod 755 ../home/.claude", 0);
    }
    place.setup("--remove", 0);
    assert_eq!(fs::read_to_string(settings(&place)).unwrap(), mine);

    // A folder in the place of the text, of the list, and nothing that can be read.
    for make in ["for f in *.json; do rm -f ${f%.json}.pre; mkdir ${f%.json}.pre; done", "for f in *.json; do rm $f; mkdir $f; done", "chmod 000 *.json *.pre; chmod 500 ."] {
        let place = Place::with(&[]);
        fs::write(settings(&place), mine).unwrap();
        place.setup("--apply", 0);
        let folder = place.says("find .. -name host-backups", 0);
        place.says(&format!("cd {} && {make}", folder.trim()), 0);
        let said = place.setup("--remove", 1);
        assert!(said.lines().last().unwrap().contains("so there is no backup") && said.contains("host-backups"), "{make}: {said}");
        let left = fs::read_to_string(settings(&place)).unwrap();
        let codex = fs::read_to_string(place.beside.join("home/.codex/hooks.json"));
        assert!(!left.contains("goodfence") && left.contains("\"a\":1") && !codex.is_ok_and(|text| text.contains("goodfence")), "{make}: {left} {said}");
        place.says(&format!("chmod -R u+rwX {}", folder.trim()), 0);
    }
}

/// The hook of a program with another name, and one inside a command of the person.
#[test]
fn remove_names_a_hook_that_setup_does_not_know_as_its_own() {
    let mine = "{\"a\":1}\n";
    let place = Place::with(&[]);
    let settings = place.beside.join("home/.claude/settings.json");
    fs::write(&settings, mine).unwrap();
    place.says("cp -L ../bin/goodfence ../bin/fence19", 0);
    let run = |how: &str| format!("plan=$(fence19 setup --host claude-code {how} --plan) && fence19 setup --host claude-code {how} --accept-plan \"${{plan##*plan-sha256: }}\"");
    place.says(&run("--apply"), 0);
    let with = fs::read_to_string(&settings).unwrap();
    assert!(with.contains("fence19 hook stop"), "{with}");
    // The backup gives it back, and a second removal does not bring the hook again.
    for _ in 0..2 {
        place.says(&run("--remove"), 0);
        assert_eq!(fs::read_to_string(&settings).unwrap(), mine);
    }
    for text in [with.replace("\"a\":1", "\"a\":2"), with.replace("fence19 hook", "timeout 9 goodfence hook"), with.replace("fence19 hook stop --host claude-code", "timeout 9 goodfence hook stop --no-cache --host=claude-code"), with.replace("fence19 hook stop --host claude-code", "timeout 9 goodfence hook stop")] {
        assert!(text.contains("hook stop") && text != with, "{text}");
        fs::write(&settings, &text).unwrap();
        for _ in 0..2 {
            let said = place.setup("--remove", 0);
            assert!(said.contains("settings.json") && said.contains("no entry of setup was present; 1 entry in Stop calls the goodfence hook and must be removed by hand"), "{said}");
            assert!(!said.contains("no Goodfence Stop hook present") && !said.contains("Stop #"), "{said}");
            assert!(!said.contains("timeout 9") && !said.contains("fence19"), "{said}");
            assert_eq!(fs::read_to_string(&settings).unwrap(), text);
        }
    }
    // The same words in a text run nothing.
    let command = "goodfence hook stop --host claude-code";
    for noted in [
        format!("{{\"env\":{{\"NOTE\":\"run {command}\"}}}}\n"), format!("{{\"mcpServers\":{{\"d\":{{\"command\":\"echo {command}\"}}}}}}\n"),
        "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"mine hook stop\"}]}]}}\n".to_owned(),
        "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"timeout 9 /opt/gf hook stop --host bogus\"}]}]}}\n".to_owned(),
        "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"timeout 9 goodfence hook stop --host other; echo --host claude-code\"}]}]}}\n".to_owned(),
    ] {
        fs::write(&settings, &noted).unwrap();
        assert!(!place.setup("--remove", 0).contains("must be removed by hand"), "{noted}");
        assert_eq!(fs::read_to_string(&settings).unwrap(), noted);
    }
    // Wrapped, compound, and shell-quoted hooks are never modified, named by file + event + count (never entry numbers), and never leak entry content.
    for foreign in [
        "timeout 9 /opt/gf hook stop --host claude",
        "timeout 9 goodfence hook stop; echo --host other",
        "timeout 9 goodfence hook stop && echo --host other",
        "timeout 9 goodfence hook stop || echo --host other",
        "timeout 9 goodfence hook stop | cat --host other",
        "timeout 9 goodfence hook stop # --host other",
        "sh -c 'goodfence hook stop'",
        "bash -lc \"cd /tmp && goodfence hook stop\"",
        "bash -eo pipefail -c 'goodfence hook stop'",
        "sudo goodfence hook stop",
        "nohup goodfence hook stop",
        "timeout -k 5 60 goodfence hook stop",
        "if true; then goodfence hook stop; fi",
        "wsl goodfence hook stop",
        "sh -c 'goodfence hook stop; echo done'",
        "cmd /c \"cd C:\\\\x && goodfence hook stop\"",
        "powershell -Command \"Write-Host hi; goodfence hook stop\"",
        "eval \"FOO=1; goodfence hook stop\"",
        "sh -c 'goodfence hook stop --host claude'",
        "echo goodfence hook stop",
    ] {
        let secret = "SECRET_TOKEN_DO_NOT_PRINT_42";
        let with_secret = format!("API_KEY={secret} {foreign}");
        let text = format!("{{\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":{}}}]}}]}}}}\n", serde_json::to_string(&with_secret).unwrap());
        fs::write(&settings, &text).unwrap();
        let plan_json = place.says("goodfence setup --host claude-code --remove --plan --json", 0);
        let said = place.setup("--host claude-code --remove", 0);
        for out in [&plan_json, &said] {
            assert!(out.contains("settings.json") && out.contains("1 entry in Stop calls the goodfence hook and must be removed by hand"), "{foreign}: {out}");
            assert!(!out.contains("no Goodfence Stop hook present") && !out.contains("Stop #"), "{foreign}: {out}");
            assert!(!out.contains(secret) && !out.contains(foreign), "{foreign}: {out}");
        }
        assert_eq!(fs::read_to_string(&settings).unwrap(), text);
    }
    // A quoted wrapper never blocks setup --apply (including alongside a plain entry, a sibling handler, or statusMessage);
    // --remove takes only our plain entry away, restores exact bytes, states setup's own entry was taken away, and leaks no secret.
    let secret = "SECRET_KEY_XYZ_98765";
    for initial in [
        format!("{{\"keep\":1.10,\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop'\"}}]}}]}}}}\n"),
        format!("{{\"keep\":1.10,\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop'\"}},{{\"type\":\"command\",\"command\":\"other-tool\"}}]}}]}}}}\n"),
        format!("{{\"keep\":1.10,\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop'\",\"statusMessage\":\"checking\"}}]}}]}}}}\n"),
    ] {
        let place = Place::with(&[]);
        let claude = place.beside.join("home/.claude/settings.json");
        let codex = place.beside.join("home/.codex/hooks.json");
        fs::write(&claude, &initial).unwrap();
        let applied = place.setup("--apply", 0);
        assert!(!applied.contains(secret) && applied.contains("setup's own entry stays; 1 entry in Stop calls the goodfence hook and must be removed by hand"), "{applied}");
        assert!(!applied.contains("Stop #"), "{applied}");
        assert!(codex.exists(), "codex must be set up beside a wrapped claude hook");
        let after_first = fs::read_to_string(&claude).unwrap();
        // Repeating apply beside both the wrapper and our plain entry stays clean (no ambiguous-owned).
        let again = place.setup("--host claude-code --apply", 0);
        assert!(!again.contains(secret) && again.contains("setup's own entry stays; 1 entry in Stop calls the goodfence hook"), "{again}");
        assert_eq!(fs::read_to_string(&claude).unwrap(), after_first);
        // Remove preview and execution both state setup's own entry was taken away, with no misleading entry number.
        let remove_plan = place.says("goodfence setup --host claude-code --remove --plan", 0);
        assert!(remove_plan.contains("setup's own entry was taken away; 1 entry in Stop calls the goodfence hook") && !remove_plan.contains("Stop #") && !remove_plan.contains(secret), "{remove_plan}");
        let removed = place.setup("--remove", 0);
        assert!(removed.contains("remove owned Goodfence Stop hook; setup's own entry was taken away; 1 entry in Stop calls the goodfence hook and must be removed by hand"), "{removed}");
        assert!(!removed.contains("no Goodfence Stop hook present") && !removed.contains(secret) && !removed.contains("Stop #"), "{removed}");
        assert_eq!(fs::read_to_string(&claude).unwrap(), initial);
        assert!(!codex.exists());
    }
    // Multiple foreign entries report an accurate count (not entry numbers), and Codex behaves the same way.
    let two = format!("{{\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop'\"}}]}},{{\"hooks\":[{{\"type\":\"command\",\"command\":\"sudo goodfence hook stop\"}}]}}]}}}}\n");
    let codex_hooks = place.beside.join("home/.codex/hooks.json");
    fs::write(&codex_hooks, &two).unwrap();
    let applied = place.setup("--host codex --apply", 0);
    assert!(applied.contains("hooks.json") && applied.contains("setup's own entry stays; 2 entries in Stop call the goodfence hook and must be removed by hand") && !applied.contains(secret) && !applied.contains("Stop #"), "{applied}");
    let removed = place.setup("--host codex --remove", 0);
    assert!(removed.contains("remove owned Goodfence Stop hook; setup's own entry was taken away; 2 entries in Stop call the goodfence hook and must be removed by hand") && !removed.contains(secret) && !removed.contains("Stop #"), "{removed}");
    assert_eq!(fs::read_to_string(&codex_hooks).unwrap(), two);

    // Refusal on an owned entry inside a matcher group still names any foreign entry beside it (keeping exit codes 2 / 1).
    let refused = format!("{{\"hooks\":{{\"Stop\":[{{\"matcher\":\"*\",\"hooks\":[{{\"type\":\"command\",\"command\":\"goodfence hook stop --host claude-code\"}}]}},{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} goodfence hook stop; true\"}}]}}]}}}}\n");
    fs::write(&settings, &refused).unwrap();
    let apply_err = place.says("goodfence setup --host claude-code --apply --plan", 2);
    assert!(apply_err.contains("settings.json") && apply_err.contains("setup's own entry stays; 1 entry in Stop calls the goodfence hook and must be removed by hand") && !apply_err.contains(secret), "{apply_err}");
    let remove_err = place.setup("--host claude-code --remove", 1);
    assert!(remove_err.contains("settings.json") && remove_err.contains("setup's own entry stays; 1 entry in Stop calls the goodfence hook and must be removed by hand") && !remove_err.contains(secret), "{remove_err}");
    assert_eq!(fs::read_to_string(&settings).unwrap(), refused);

    // Refusal beside a foreign entry when setup never had an entry of its own must not claim setup's own entry stays.
    let no_own = format!("{{\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} goodfence hook stop; true\"}}]}},123]}}}}\n");
    fs::write(&settings, &no_own).unwrap();
    let apply_no_own = place.says("goodfence setup --host claude-code --apply --plan", 2);
    assert!(apply_no_own.contains("no entry of setup was present; 1 entry in Stop calls the goodfence hook") && !apply_no_own.contains("setup's own entry stays") && !apply_no_own.contains(secret), "{apply_no_own}");
    let remove_no_own = place.setup("--host claude-code --remove", 1);
    assert!(remove_no_own.contains("no entry of setup was present; 1 entry in Stop calls the goodfence hook") && !remove_no_own.contains("setup's own entry stays") && !remove_no_own.contains(secret), "{remove_no_own}");
    assert_eq!(fs::read_to_string(&settings).unwrap(), no_own);

    // Print-only hosts use the same search on --remove: a pasted entry wrapped in `timeout 25 ` is never reported as absent.
    for (host, rel, event) in [
        ("gemini-cli", "home/.gemini/settings.json", "AfterAgent"),
        ("cursor", "home/.cursor/hooks.json", "stop"),
        ("vscode-copilot", "home/.copilot/hooks/goodfence.json", "agentStop"),
        ("windsurf", "home/.codeium/windsurf/hooks.json", "post_cascade_response"),
    ] {
        let preview = place.says(&format!("goodfence hook stop-config --host {host}"), 0);
        let wrapped = preview.replace("\"command\":\"", &format!("\"command\":\"API_KEY={secret} timeout 25 "));
        assert_ne!(wrapped, preview, "{host}: {preview}");
        let cfg = place.beside.join(rel);
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(&cfg, &wrapped).unwrap();
        let said = place.setup(&format!("--host {host} --remove"), 0);
        assert!(said.contains(cfg.file_name().unwrap().to_str().unwrap()), "{host}: {said}");
        assert!(!said.contains("nothing of goodfence is in it") && !said.contains(secret) && !said.contains("timeout 25"), "{host}: {said}");
        assert!(said.contains(&format!("1 entry in {event} calls the goodfence hook")) && said.contains("delete the entry with `goodfence hook stop`"), "{host}: {said}");
        assert_eq!(fs::read_to_string(&cfg).unwrap(), wrapped);
    }
}

#[test]
fn antigravity_remove_ignores_non_hook_settings_and_leaves_no_empty_entry() {
    let place = Place::with(&[]);
    let agy_dir = place.beside.join("home/.gemini/config");
    fs::create_dir_all(&agy_dir).unwrap();
    let hooks = agy_dir.join("hooks.json");
    for mine in [
        "{\"env\":{\"command\":\"echo goodfence hook stop --host antigravity\"}}\n",
        "{\"mcpServers\":{\"d\":{\"command\":\"echo goodfence hook stop --host antigravity\"}}}\n",
        "{\"notes\":[{\"command\":\"goodfence hook stop --host antigravity\"}]}\n",
    ] {
        fs::write(&hooks, mine).unwrap();
        assert!(!place.setup("--host antigravity --remove", 0).contains("must be removed by hand"), "{mine}");
        assert_eq!(fs::read_to_string(&hooks).unwrap(), mine);
        place.setup("--host antigravity --apply", 0);
        assert!(fs::read_to_string(&hooks).unwrap().contains("goodfence-stop"));
        place.setup("--host antigravity --remove", 0);
        assert_eq!(fs::read_to_string(&hooks).unwrap(), mine);
    }
    // Foreign hooks inside event arrays, matcher groups, or shell wrappers are never modified and name section + event + count without leaking secrets.
    let secret = "SECRET_AGY_TOKEN_777";
    for (place_name, foreign) in [
        ("other.Stop", format!("{{\"other\":{{\"Stop\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} timeout 9 goodfence hook stop --host antigravity\"}}]}}}}\n")),
        ("n.PostToolUse", format!("{{\"n\":{{\"PostToolUse\":[{{\"matcher\":\"*\",\"hooks\":[{{\"command\":\"API_KEY={secret} goodfence hook stop --host antigravity\"}}]}}]}}}}\n")),
        ("mine.Stop", format!("{{\"mine\":{{\"Stop\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop --host antigravity'\"}}]}}}}\n")),
        ("goodfence-stop.Stop", format!("{{\"goodfence-stop\":{{\"Stop\":[{{\"type\":\"command\",\"command\":\"API_KEY={secret} sh -c 'goodfence hook stop --host antigravity'\"}}]}}}}\n")),
    ] {
        fs::write(&hooks, &foreign).unwrap();
        let before_apply = place.setup("--host antigravity --remove", 0);
        assert!(before_apply.contains("hooks.json") && before_apply.contains(&format!("no entry of setup was present; 1 entry in {place_name} calls the goodfence hook and must be removed by hand")) && !before_apply.contains("no Goodfence Stop hook present") && !before_apply.contains(secret) && !before_apply.contains("#1"), "{before_apply}");
        assert_eq!(fs::read_to_string(&hooks).unwrap(), foreign);
        let applied = place.setup("--host antigravity --apply", 0);
        assert!(applied.contains(&format!("setup's own entry stays; 1 entry in {place_name} calls the goodfence hook")) && !applied.contains(secret) && !applied.contains("#1"), "{applied}");
        let removed = place.setup("--host antigravity --remove", 0);
        assert!(removed.contains(&format!("remove owned Goodfence Stop hook; setup's own entry was taken away; 1 entry in {place_name} calls the goodfence hook and must be removed by hand")), "{foreign}: {removed}");
        assert!(!removed.contains("no Goodfence Stop hook present") && !removed.contains(secret) && !removed.contains("#1"), "{foreign}: {removed}");
        if foreign.contains("\"goodfence-stop\"") {
            assert_eq!(fs::read_to_string(&hooks).unwrap(), foreign);
        }
    }
}

#[test]
fn a_renamed_program_is_entered_once_found_by_doctor_and_removed() {
    let place = Place::with(&[]);
    let settings = place.beside.join("home/.claude/settings.json");
    let mine = "{\r\n  \"keep\": 1.10\r\n}\r\n";
    fs::write(&settings, mine).unwrap();
    place.says("cp -L ../bin/goodfence ../bin/notgf", 0);
    let run = |how: &str, code: i32| {
        place.says(&format!("plan=$(notgf setup --host claude-code {how} --plan) && notgf setup --host claude-code {how} --accept-plan \"${{plan##*plan-sha256: }}\""), code)
    };
    run("--apply", 0);
    let first = fs::read_to_string(&settings).unwrap();
    assert_eq!(first.matches("notgf hook stop").count(), 1, "{first}");
    // A second apply does not duplicate the entry, and doctor finds it.
    run("--apply", 0);
    assert_eq!(fs::read_to_string(&settings).unwrap(), first);
    let doc = place.says("notgf doctor --install", 0);
    assert!(doc.contains("configured for claude-code"), "{doc}");
    // Even after user edits invalidate the backup, the renamed binary removes its own entry cleanly.
    let edited = first.replace("1.10", "2.20");
    fs::write(&settings, &edited).unwrap();
    run("--remove", 0);
    let after = fs::read_to_string(&settings).unwrap();
    assert!(!after.contains("notgf") && after.contains("2.20") && after.contains("\r\n"), "{after}");
    // Cheapest cheat: another path with the same basename is NOT treated as ours.
    let impostor = "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"/other/notgf hook stop --host claude-code\"}]}]}}\n";
    fs::write(&settings, impostor).unwrap();
    let said = run("--remove", 0);
    assert!(said.contains("settings.json") && said.contains("no entry of setup was present; 1 entry in Stop calls the goodfence hook and must be removed by hand"), "{said}");
    assert!(!said.contains("no Goodfence Stop hook present") && !said.contains("/other/notgf"), "{said}");
    assert_eq!(fs::read_to_string(&settings).unwrap(), impostor);
}

/// After the update the program of an old entry is gone, and the app lets every stop pass. Which entries are old ones of
/// ours is a table beside the code.
#[test]
fn an_old_hook_entry_is_named_and_the_command_repairs_it() {
    let place = Place::with(&[]);
    let settings = |host: &str, entry: &str| if host == "claude-code" {
        format!("{{\"mine\":1.10,\"hooks\":{{\"Stop\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"my-own stop\"}}]}},{{\"hooks\":[{{\"type\":\"command\",\"command\":{entry},\"timeout\":30}}]}}]}}}}\n")
    } else {
        format!("{{\"version\":1,\"mine\":1.10,\"hooks\":{{\"stop\":[{{\"command\":\"my-own stop\"}},{{\"command\":{entry},\"timeout\":30,\"loop_limit\":7}}]}}}}\n")
    };
    fs::create_dir_all(place.beside.join("home/.cursor")).unwrap();
    // Whether this Python still finds our module, only its start would show.
    place.says("mkdir ../venv && touch ../venv/python && chmod 755 ../venv/python", 0);
    let older = format!("{}/python -I -m goodfence", place.beside.join("venv").display());
    let json = |command: &str| serde_json::Value::from(command).to_string();
    let present = place.says("goodfence hook stop-config --host cursor", 0);
    let present: serde_json::Value = serde_json::from_str(&present).unwrap();
    let present = present["hooks"]["stop"][0]["command"].as_str().unwrap().trim_end_matches("cursor").to_owned();
    for (host, path) in [("claude-code", ".claude/settings.json"), ("cursor", ".cursor/hooks.json")] {
        let path = place.beside.join("home").join(path);
        for start in [older.as_str(), "/gone/bin/python -I -m goodfence", "/gone/goodfence", "'/gone/my tools/goodfence'"] {
            fs::write(&path, settings(host, &json(&format!("{start} hook stop --host {host}")))).unwrap();
            let (code, row) = if start == older { (0, "WARN stop-hooks: the entry for HOST is of an older version of goodfence, so") } else { (1, "FAIL stop-hooks: the entry for HOST names a program that is gone or") };
            let said = place.says("goodfence doctor --install", code);
            assert!(said.contains(&row.replace("HOST", host)) && !said.contains("configured for"), "{said}");
            place.follow(&said);
            assert_eq!(fs::read_to_string(&path).unwrap(), settings(host, &json(&format!("{present}{host}"))), "{start}");
            place.says("goodfence doctor --install", 0);
        }
        // An entry can also be too short of time, and one command repairs both.
        fs::write(&path, settings(host, &json(&format!("/gone/goodfence hook stop --host {host}"))).replace("\"timeout\":30", "\"timeout\":5")).unwrap();
        place.follow(&place.says("goodfence doctor --install", 1));
        assert_eq!(fs::read_to_string(&path).unwrap(), settings(host, &json(&format!("{present}{host}"))));
        // What somebody else wrote is theirs, and only they know what it starts.
        for start in ["goodfence", "uvx --from goodfence goodfence", "PATH=/gone goodfence", "cd /tmp && /gone/python -I -m goodfence", "/gone/python -m goodfence"] {
            let own = settings(host, &json(&format!("{start} hook stop --host {host}")));
            fs::write(&path, &own).unwrap();
            let said = place.says("goodfence doctor --install", 0);
            assert!(!said.contains(&format!("the entry for {host}")), "{said}");
        }
        // A command that only names us is no entry, and neither is another program with our words behind it.
        for command in ["echo goodfence".to_owned(), format!("/gone/not-goodfence hook stop --host {host}")] {
            fs::write(&path, settings(host, &json(&command))).unwrap();
            let said = place.says("goodfence doctor --install", 0);
            assert!(said.contains(&format!("{host} (")) && said.contains(": missing)") && said.contains("(run `goodfence setup`)"), "{said}");
        }
        // Setup refuses an entry with options of its owner, so it is no advice for that one.
        fs::write(&path, settings(host, &json(&format!("/gone/goodfence hook stop --host {host}"))).replacen("\"timeout\":30", "\"timeout\":30,\"mine\":1", 1)).unwrap();
        let said = place.says("goodfence doctor --install", 1);
        assert!(said.contains(&format!("Replace it by hand with the entry of this command: goodfence hook stop-config --host {host}")) && !said.contains("--apply"), "{said}");
        fs::remove_file(&path).unwrap();
    }
}

/// Somebody's instructions in every form that a program cannot read or change. All else goes, the hooks above all.
#[test]
fn remove_names_what_it_cannot_read_and_takes_the_rest() {
    let states = [
        ("rm F && ln -s nowhere F", "rm F"),
        ("rm F && ln -s CLAUDE.md F", "rm F"),
        ("rm F && mkdir F", "rmdir F"),
        ("rm F && mkfifo F", "rm F"),
        ("head -c 1100000 /dev/zero >> F", "rm F"),
        ("chmod 000 F", "chmod 600 F"),
        ("printf '\\377' >> F", "rm F"),
        ("mkdir ../far && mv F ../far/x && ln -s ../far/x F && chmod 555 ../far", "chmod 755 ../far"),
        ("mkdir ../far && mv F ../far/x && ln -s ../far/x F && chmod 000 ../far", "chmod 755 ../far"),
    ];
    for (make, repair) in states {
        let place = Place::with(&[]);
        let home = place.beside.join("home");
        let shell = |line: &str| place.says(&format!("cd {} && {}", home.join(".claude").display(), line.replace('F', "CLAUDE.md")), 0);
        place.says("goodfence skills install", 0);
        place.setup("--apply", 0);
        shell(make);
        let said = place.setup("--remove", 1);
        let last = said.lines().last().unwrap();
        let file = if make.contains("555") { "far/x" } else { ".claude/CLAUDE.md" };
        assert!(last.contains("1 place is left") && last.contains(file), "{make}: {said}");
        let left = |path: &str| fs::read_to_string(home.join(path)).is_ok_and(|text| text.contains("goodfence"));
        assert!(!left(".claude/settings.json") && !left(".codex/hooks.json") && !left(".codex/AGENTS.md"), "{make}: {said}");
        assert!(!home.join(".claude/skills/goodfence").is_symlink() && !home.join(".codex/skills/goodfence").is_symlink(), "{make}");
        shell(repair);
        place.setup("--remove", 0);
        assert!(!left(".claude/CLAUDE.md"), "{make}");
    }
}

/// The settings of one agent do not keep the hook of the other.
#[test]
fn remove_goes_past_settings_that_it_cannot_read() {
    for make in ["echo '{' > F", "rm F && ln -s nowhere F", "chmod 000 F", "chmod 666 F", "chmod 555 ."] {
        let place = Place::with(&[]);
        let home = place.beside.join("home");
        let shell = |line: &str| place.says(&format!("cd {} && {}", home.join(".claude").display(), line.replace('F', "settings.json")), 0);
        place.says("goodfence skills install", 0);
        place.setup("--apply", 0);
        shell(make);
        let said = place.setup("--remove", 1);
        assert!(said.lines().last().unwrap().contains(".claude/settings.json ("), "{make}: {said}");
        assert!(!home.join(".codex/hooks.json").exists(), "{make}: {said}");
        assert!(!home.join(".codex/AGENTS.md").exists() && !home.join(".codex/skills/goodfence").is_symlink(), "{make}: {said}");
        shell("chmod 755 .");
        // Setting up is no removal: it refuses what it cannot read, and writes nothing.
        if make.starts_with("echo") {
            place.says("goodfence setup --apply --plan", 2);
        }
    }
}

/// Two agents with one file, or one folder of skills. What is a link stays one that leads somewhere.
#[test]
fn remove_takes_what_two_agents_share_only_once() {
    let shares = [
        "ln -s ../.codex/AGENTS.md .claude/CLAUDE.md",
        "ln -s ../.claude/CLAUDE.md .codex/AGENTS.md",
        "mkdir .claude/skills && ln -s ../.claude/skills .codex/skills",
    ];
    for (share, words) in shares.iter().flat_map(|share| [(share, ""), (share, "# mine\n")]) {
        for remove in [vec!["--remove"], vec!["--remove --host codex", "--remove --host claude-code"]] {
            let place = Place::with(&[]);
            let home = place.beside.join("home");
            let files = [".claude/CLAUDE.md", ".codex/AGENTS.md"].map(|file| home.join(file));
            place.says(&format!("cd {} && {share}", home.display()), 0);
            files.iter().for_each(|file| fs::write(file, words).unwrap());
            place.says("goodfence skills install", 0);
            place.setup("--apply", 0);
            assert!(files.iter().all(|file| fs::read_to_string(file).unwrap().contains("goodfence:begin")));
            for _ in 0..2 {
                remove.iter().for_each(|how| drop(place.setup(how, 0)));
            }
            for file in &files {
                let now = fs::read_to_string(file);
                assert!(now.as_ref().is_ok_and(|text| text == words) || (now.is_err() && !file.is_symlink() && words.is_empty()), "{share}: {now:?}");
            }
            assert!(!home.join(".claude/skills/goodfence").is_symlink() && !home.join(".codex/skills/goodfence").is_symlink());
        }
    }
}

/// Every file and folder below, with its rights and its bytes.
fn everything(folder: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()) {
        let meta = entry.symlink_metadata().unwrap();
        if meta.is_dir() {
            found.extend(everything(&entry));
        }
        let bytes = if meta.is_file() { fs::read(&entry).unwrap() } else { Vec::new() };
        found.insert(entry, (meta.permissions().mode(), bytes));
    }
    found
}

#[test]
fn a_preview_changes_nothing() {
    for is_set_up in [false, true] {
        let place = Place::with(&[]);
        let home = place.beside.join("home");
        if is_set_up {
            place.says("goodfence skills install", 0);
            place.setup("--apply", 0);
            fs::create_dir_all(place.beside.join("state/hook-conversations/nameless-1")).unwrap();
        }
        let before = everything(&place.beside);
        for line in [
            "setup",
            "setup --apply --plan",
            "setup --plan --apply --json",
            "setup --remove --plan",
            "setup --rollback --plan",
            "skills install --dry-run",
            "hook test --host claude-code --preview",
            "doctor --install",
        ] {
            place.shell(&format!("X=1 goodfence {line}"));
            assert_eq!(everything(&place.beside), before, "{line}");
        }
        // The real thing still lets nameless agents hear again.
        fs::create_dir_all(home.join("x")).unwrap();
        place.setup("--apply", 0);
        assert!(!place.beside.join("state/hook-conversations/nameless-1").exists());
    }
}

#[test]
fn each_file_is_the_same_after_installing_and_removing() {
    let texts = ["", "\n", "# M", "# M\n", "# M\n\n", "x\n\n\n", "# A\r\n# B\n", "A\r\n", "A\r\n\r\n", "A\r\nB", "A\n\nB\r\n"];
    let settings = ["{}", "{\"a\": 1}\n", "{\r\n  \"hooks\": {}\r\n}", "{\"hooks\": {\"Stop\": []}}", "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"mine\"}]}]}}\n"];
    for (i, text) in texts.iter().enumerate() {
        let place = Place::with(&[]);
        let home = place.beside.join("home");
        let files = [(".claude/CLAUDE.md", *text), (".codex/AGENTS.md", *text), (".claude/settings.json", settings[i % settings.len()])];
        for (n, (path, body)) in files.iter().enumerate() {
            fs::write(home.join(path), body).unwrap();
            fs::set_permissions(home.join(path), fs::Permissions::from_mode([0o644, 0o600, 0o640][(i + n) % 3])).unwrap();
        }
        let of_person = |all: BTreeMap<PathBuf, (u32, Vec<u8>)>| {
            all.into_iter().filter(|(path, _)| [".claude", ".codex"].iter().any(|dir| path.parent() == Some(&home.join(dir))) && path.is_file()).collect::<Vec<_>>()
        };
        let before = of_person(everything(&home));
        place.says("goodfence skills install", 0);
        place.setup("--apply", 0);
        assert!(files.iter().all(|(path, _)| fs::read_to_string(home.join(path)).unwrap().contains("goodfence")), "{text:?}");
        let modes = |all: &[(PathBuf, (u32, Vec<u8>))]| all.iter().filter(|(path, _)| !path.ends_with("hooks.json")).map(|(_, (mode, _))| *mode).collect::<Vec<_>>();
        assert_eq!(modes(&of_person(everything(&home))), modes(&before), "{text:?}");
        place.setup("--remove", 0);
        assert_eq!(of_person(everything(&home)), before, "{text:?}");
    }
}

#[test]
fn a_read_only_file_stays_as_it_is() {
    let place = Place::with(&[]);
    let home = place.beside.join("home");
    let set = |path: &str, mode| fs::set_permissions(home.join(path), fs::Permissions::from_mode(mode)).unwrap();
    let state = |path: &str| (fs::read_to_string(home.join(path)).unwrap(), home.join(path).metadata().unwrap().permissions().mode() & 0o777);
    let files = [".claude/settings.json", ".claude/CLAUDE.md"];
    for path in files {
        fs::write(home.join(path), "{}").unwrap();
        set(path, 0o444);
    }
    assert!(place.says("goodfence skills install", 0).contains("read-only"));
    let said = place.says("goodfence setup --apply --plan", 2);
    assert!(said.contains(".claude/settings.json is read-only"), "{said}");
    assert!(files.iter().all(|path| state(path) == ("{}".to_owned(), 0o444)));
    assert!(!home.join(".codex/hooks.json").exists());
    // Set up, and closed by the person after that.
    files.iter().for_each(|path| set(path, 0o644));
    place.says("goodfence skills install", 0);
    place.setup("--apply", 0);
    files.iter().for_each(|path| set(path, 0o444));
    let closed = files.map(state);
    // Nothing is to be done, so nothing is refused.
    place.setup("--apply", 0);
    let said = place.setup("--remove", 1);
    assert!(said.lines().last().unwrap().contains("2 places are left") && files.iter().all(|path| said.lines().last().unwrap().contains(path)), "{said}");
    assert_eq!(files.map(state), closed);
    assert!(!home.join(".codex/hooks.json").exists() && !home.join(".claude/skills/goodfence").is_symlink());
}

/// A backup is for putting things back. Without one, the person still gets goodfence out.
#[test]
fn a_folder_of_backups_that_cannot_be_used_keeps_no_hook() {
    for make in ["chmod 555 B", "mv B elsewhere && ln -s elsewhere B", "rm -r B && echo x > B"] {
        let place = Place::with(&[]);
        let home = place.beside.join("home");
        place.says("goodfence skills install", 0);
        place.setup("--apply", 0);
        place.says(&format!("cd ../state && {}", make.replace('B', "host-backups")), 0);
        let said = place.setup("--remove", 1);
        assert!(said.lines().last().unwrap().contains("host-backups"), "{make}: {said}");
        let text = |path: &str| fs::read_to_string(home.join(path)).unwrap_or_default();
        assert!(!text(".claude/settings.json").contains("goodfence") && !text(".codex/hooks.json").contains("goodfence"), "{make}: {said}");
        assert!(!home.join(".claude/skills/goodfence").is_symlink() && !text(".claude/CLAUDE.md").contains("goodfence"), "{make}: {said}");
        // Setting up without a backup is refused as before.
        place.setup("--apply", 2);
    }
}

#[test]
fn migrate_deletes_only_a_leftover_of_its_own() {
    for policy in [OLDER, POLICY] {
        // Whatever is not the whole text may be the beginning of somebody's own.
        let own = ["# my own notes\n", "", "\n", "schema = 2", "\"main\"", &POLICY[..POLICY.len() - 1], &format!("{POLICY}\n")].map(|notes| (notes.to_owned(), true));
        for (notes, is_mine) in own.into_iter().chain([(POLICY.to_owned(), policy == OLDER)]) {
            let numbers = if policy == OLDER { NUMBERS } else { "" };
            let mut files = vec![(".goodfence/config.toml", policy)];
            files.extend(Some((".goodfence/baseline.toml", numbers)).filter(|(_, text)| !text.is_empty()));
            let place = Place::with(&files);
            let path = place.repo.root.join(".goodfence/config.toml.new");
            fs::write(&path, &notes).unwrap();
            place.says("X=1 goodfence migrate", 0);
            assert!(path.exists());
            let said = place.says("X=1 goodfence migrate --write", 0);
            assert_eq!(fs::read_to_string(&path).ok().as_deref(), is_mine.then_some(notes.as_str()), "{said}");
            assert!(!is_mine || said.contains("config.toml.new stays, because it is not from goodfence"), "{said}");
        }
    }
}

/// In a second project, which does not have the settings of the first.
const COMMIT: &str = "git -c user.name=t -c user.email=t@example.invalid commit -qm";

const OLD: [(&str, &str); 3] = [(".goodfence/baseline.toml", NUMBERS), (".goodfence/variants.toml", "schema = 1\n"), (".goodfence/waivers.toml", "schema = 1\n")];

/// As Git does it. What has a `.git` of its own is never judged as a part of the project around it.
#[test]
fn a_check_works_in_every_folder_of_the_project() {
    let place = Place::with(&[(".goodfence/config.toml", POLICY), ("src/deep/b.py", "import sys\n")]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.repo.write("src/deep/b.py", "import sys  # noqa\n");
    place.repo.commit("a muted warning");
    let top = place.says("goodfence check", 1);
    for line in ["cd src/deep && goodfence check", "goodfence check --root src", "cd src && goodfence check --root deep", "cd src && goodfence check --ci --target origin/main"] {
        assert_eq!(place.says(line, 1), top, "{line}");
    }
    place.says("git worktree add -q ../beside && cd ../beside/src && goodfence check", 1);
    place.says("cd .git && goodfence check", 2);
    place.says("cd .git/refs && goodfence check", 2);
    place.says("git init -q --bare src/bare.git && cd src/bare.git && goodfence check", 2);
    // A project of its own has no policy, and an empty `.git` makes no project.
    let own = place.says(&format!("git init -q src/own && cd src/own && touch x && git add x && {COMMIT} x && goodfence check"), 2);
    assert!(own.contains("goodfence init"), "{own}");
    place.says("mkdir -p src/deep/.git && cd src/deep && goodfence check", 2);
    // Nor does a policy of its own give way to the one above it.
    place.says("mkdir -p src/.goodfence && cp .goodfence/config.toml src/.goodfence && cd src && goodfence check", 2);
}

/// Git passes over some of them without a word, and the answer would be about another project than the person means.
#[test]
fn a_check_does_not_pass_over_a_broken_project_on_its_way_up() {
    let place = Place::with(&[(".goodfence/config.toml", POLICY), ("lib/src/deep/b.py", "import sys\n")]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.repo.write("lib/src/deep/b.py", "import sys  # noqa\n");
    place.repo.commit("a muted warning");
    let top = place.says("goodfence check", 1);
    let root = place.repo.root.canonicalize().unwrap();
    for (make, what) in [
        ("mkdir lib/.git", ".git"),
        ("touch lib/.git", ".git"),
        ("echo 'gitdir: /nowhere' > lib/.git", ".git"),
        ("mkdir lib/.goodfence && cp .goodfence/config.toml lib/.goodfence", ".goodfence"),
    ] {
        place.says(make, 0);
        for line in ["cd lib/src/deep && goodfence check", "goodfence check --root lib/src", "cd lib/src && goodfence check --ci --target origin/main"] {
            let said = place.says(line, 2);
            let named = format!("{} has a `{what}` but is no Git repository", root.join("lib").display());
            assert!(said.contains(&named) && said.contains(&format!("or run this in {}", root.display())), "{make}: {said}");
        }
        // Both ways out.
        place.says("goodfence check", 1);
        place.says(&format!("rm -r lib/{what}"), 0);
        assert_eq!(place.says("cd lib/src/deep && goodfence check", 1), top, "{make}");
    }
    // What lies beside the way or above the project is not on it.
    place.says("mkdir -p lib/other/.git ../.git && cd lib/src/deep && goodfence check", 1);
}

/// Git asks these files too, and `git add .goodfence` would leave the policy out without a word that anybody reads.
#[test]
fn init_sees_every_setting_with_which_git_leaves_the_policy_out() {
    let ways = [
        ("git config core.excludesFile ../rules", ""),
        ("git config include.path ../../more", ""),
        ("printf '[include]\n\tpath = more\n' > ../none", ""),
        ("printf '[includeIf \"gitdir:**\"]\n\tpath = more\n' > ../none", ""),
        ("git config extensions.worktreeConfig true && git config --worktree core.excludesFile ../rules", ""),
        ("true", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.excludesFile GIT_CONFIG_VALUE_0=../rules"),
        ("true", "GIT_CONFIG_NOSYSTEM=0 GIT_CONFIG_SYSTEM=$PWD/../more"),
        // A file in the repository itself.
        ("cp ../rules rules && git add rules && git commit -qm rules && git update-ref refs/remotes/origin/main HEAD && git config core.excludesFile rules", ""),
    ];
    for (make, with) in ways {
        for rule in [".goodfence/", "config.toml"] {
            let place = Place::with(&[]);
            fs::write(place.beside.join("rules"), format!("{rule}\n")).unwrap();
            fs::write(place.beside.join("more"), format!("[core]\n\texcludesFile = {}\n", place.beside.join("rules").display())).unwrap();
            place.says(make, 0);
            let said = place.says(&format!("{with} goodfence init --apply"), 2);
            assert!(said.contains("rules tells Git to leave out .goodfence/config.toml") && !place.repo.root.join(".goodfence").exists(), "{make} {with}: {said}");
            // The way out, as it stands there.
            let lines: Vec<_> = said.split('`').filter(|part| part.starts_with('!')).collect();
            assert_eq!(lines.len(), 2, "{said}");
            place.repo.write(".gitignore", &(lines.join("\n") + "\n"));
            place.repo.publish("an exception");
            place.says(&format!("{with} goodfence init --apply"), 0);
            place.says(&format!("export {with}; git add .goodfence && git ls-files --error-unmatch .goodfence/config.toml"), 0);
        }
    }
    // Rules about something else are nobody's business.
    let place = Place::with(&[]);
    fs::write(place.beside.join("rules"), "*.log\n").unwrap();
    place.says("git config core.excludesFile ../rules && goodfence init --apply", 0);
    // An empty name takes the place of every file, also of the one that Git reads without the setting.
    for (make, with) in [
        ("git config core.excludesFile ''", ""),
        ("printf '[core]\n\texcludesFile =\n' > ../none", ""),
        ("printf '[core]\n\texcludesFile = ../rules\n' > ../none && git config core.excludesFile ''", ""),
        ("true", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.excludesFile GIT_CONFIG_VALUE_0="),
    ] {
        let place = Place::with(&[]);
        place.says("mkdir -p ../home/.config/git && echo .goodfence/ | tee ../home/.config/git/ignore > ../rules", 0);
        assert!(place.says("goodfence init --apply", 2).contains("git/ignore tells Git to leave out"));
        place.says(make, 0);
        place.says(&format!("{with} goodfence init --apply"), 0);
        place.says(&format!("export X=1 {with}; git add .goodfence && git ls-files --error-unmatch .goodfence/config.toml"), 0);
    }
}

/// An empty file once became a policy that leaves out eighteen folders.
#[test]
fn settings_that_are_no_policy_are_not_called_one() {
    let bodies = [
        ("", "does not name its version"),
        ("# later\n", "does not name its version"),
        ("[size]\nfail_lines = 900\n", "does not name its version"),
        ("99", "line 1"),
        ("[[[", "line 1"),
        ("schema = 2\ntarget = [", "line 2"),
        ("schema = \"2\"\n", "line 1"),
        ("schema = 3\n", "newer goodfence"),
    ];
    for (body, reason) in bodies {
        for line in ["goodfence init", "X=1 goodfence migrate", "X=1 goodfence migrate --write"] {
            let place = Place::with(&[]);
            place.repo.write(".goodfence/config.toml", body);
            let said = place.says(line, 2);
            assert!(said.contains(reason) && !said.contains("version 1") && !said.contains("migrate --write"), "{body:?} {line}: {said}");
            assert_eq!(fs::read_to_string(place.repo.root.join(".goodfence/config.toml")).unwrap(), body);
            if reason.starts_with("does") {
                let first = said.split("Write `").nth(1).unwrap().split('`').next().unwrap();
                place.repo.write(".goodfence/config.toml", &format!("{first}\n{body}"));
                place.repo.publish("a policy");
                place.says("goodfence check", 0);
            }
        }
    }
    // Version 1 could do without the line, because it had numbers.
    let place = Place::with(&[OLD[0], OLD[1], OLD[2], (".goodfence/config.toml", "")]);
    place.says("X=1 goodfence migrate", 0);
}

#[test]
fn a_link_in_the_place_of_the_policy_is_named_in_one_sentence() {
    let place = Place::with(&[(".goodfence/config.toml", POLICY)]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.says("mv .goodfence rules && ln -s rules .goodfence", 0);
    place.repo.commit("a link");
    for command in ["check", "check --ci --target origin/main", "init", "migrate", "attach", "doctor"] {
        let said = place.shell(&format!("X=1 goodfence {command}")).1;
        assert!(said.contains("only from a real folder of this name") && !said.contains("goodfence 0.18") && !said.contains("--filter"), "{command}: {said}");
    }
    place.says("rm .goodfence && mv rules .goodfence", 0);
    place.repo.commit("the folder");
    place.says("goodfence check && goodfence check --ci --target origin/main", 0);
}

/// Nobody commits what a package manager put there, and the policy leaves it out.
#[test]
fn init_asks_nothing_about_folders_that_the_policy_leaves_out() {
    let make = |folder: &str| format!("git init -q {folder} && cd {folder} && echo 'a = 1' > b.py && git add b.py && {COMMIT} x");
    let place = Place::with(&[]);
    place.repo.write("node_modules/plain/a.js", "x()\n");
    place.says(&make("node_modules/own"), 0);
    place.says("goodfence init", 0);
    // The same beside it, where the policy looks.
    place.says(&make("lib/own"), 0);
    assert!(place.says("goodfence init", 2).contains("`lib/own`"));
    place.says("rm -r lib/own/.git", 0);
    assert!(place.says("goodfence init", 2).contains("lib/own/b.py"));
}

#[test]
fn init_names_what_it_cannot_read() {
    let place = Place::with(&[("bad.py", "def broken(:\n"), ("tool/run.sh", "echo 1\n")]);
    place.says(&format!("git init -q ../sub && cd ../sub && echo 1 > a && git add a && {COMMIT} x"), 0);
    place.says("git -c protocol.file.allow=always submodule --quiet add ../sub lib/sub.go && ln -s tool/run.sh run.sh && ln -s tool folder", 0);
    place.repo.publish("old things");
    let said = place.says("goodfence init", 0);
    for line in ["files with a mistake      1\n      bad.py (line 1: ", "submodules                1\n      lib/sub.go\n", "shell (1 file)", "folder -> tool"] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert!(!said.contains("Go ("), "{said}");
    let clean = Place::with(&[]).says("goodfence init", 0);
    assert!(!clean.contains("with a mistake") && !clean.contains("submodules"), "{clean}");
}

#[test]
fn each_refusal_of_init_and_attach_fits_the_state() {
    // A tag with the name of the branch.
    let place = Place::with(&[]);
    place.repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    place.repo.git(&["tag", "main"]);
    let said = place.says("goodfence init --target main", 2);
    let name = said.split('`').find(|part| part.starts_with("refs/heads/")).unwrap_or_else(|| panic!("{said}")).to_owned();
    place.says(&format!("goodfence init --target {name}"), 0);

    // A branch without a common commit.
    let place = Place::with(&[]);
    place.says("git switch -q --orphan other && echo 1 > x && git add x && git commit -qm x", 0);
    place.follow(&place.says("goodfence init", 2));
    place.says("goodfence init", 0);

    // A policy for this clone alone is there.
    let place = Place::with(&[]);
    place.says("goodfence init --local --apply", 0);
    let said = place.says("goodfence init --local", 2);
    assert!(said.contains("`goodfence detach` ends it") && !said.contains("everybody"), "{said}");
    let said = place.says("X=1 goodfence attach . --mode team --target origin/main", 2);
    assert!(said.contains("for this clone alone"), "{said}");
    place.says("X=1 goodfence attach", 0);
    assert!(place.says("goodfence init --local --workflow", 2).contains("leave --workflow or --local out"));

    // No commit yet.
    let place = Place::with(&[]);
    place.says("git init -q ../new", 0);
    for line in ["attach", "attach . --mode team --target main", "init"] {
        assert!(place.says(&format!("cd ../new && goodfence {line}"), 2).contains("commit your files first"), "{line}");
    }

    // Nobody but the owner merges without a server.
    let place = Place::with(&[(".goodfence/config.toml", "schema = 2\ntarget = \"main\"\n")]);
    place.repo.git(&["remote", "remove", "origin"]);
    place.repo.git(&["switch", "-q", "-c", "work"]);
    place.repo.write("a.py", "import os  # noqa\n");
    place.repo.commit("a muted warning");
    let said = place.says("goodfence accept", 2);
    assert!(said.contains("knows no server") && !said.contains("fetch"), "{said}");
}

#[test]
fn doctor_and_setup_say_what_is_there() {
    // A branch from before the policy, in a clone that is attached.
    let place = Place::with(&[]);
    place.repo.git(&["branch", "-q", "work"]);
    place.repo.write(".goodfence/config.toml", POLICY);
    place.repo.publish("a policy");
    place.repo.git(&["switch", "-q", "work"]);
    assert!(place.says("goodfence doctor", 0).contains("unattached"));
    place.says("goodfence attach . --target origin/main", 0);
    let said = place.says("goodfence doctor", 0);
    assert!(said.contains("that of origin/main judges it") && !said.contains("unattached") && !said.contains("cannot determine"), "{said}");

    // The state folder is open to others.
    place.says("goodfence hook test --host claude-code --preview; mkdir -p ../state && chmod 777 ../state", 0);
    for line in ["doctor", "doctor --install", "doctor --install --repo ."] {
        assert!(place.shell(&format!("goodfence {line}")).1.contains("WARN state: "), "{line}");
    }

    // Folders that the person moved, and our own second link.
    let place = Place::with(&[]);
    fs::remove_dir(place.beside.join("home/.claude")).unwrap();
    fs::create_dir_all(place.beside.join("moved/claude")).unwrap();
    let with = "export CLAUDE_CONFIG_DIR=$PWD/../moved/claude; X=1 goodfence";
    assert!(place.shell(&format!("{with} doctor --install")).1.contains("claude (missing)"));
    place.says(&format!("{with} skills install"), 0);
    let said = place.shell(&format!("{with} doctor --install")).1;
    assert!(said.contains("skills: installed for claude, codex") && !said.contains("skills-legacy"), "{said}");
    // Somebody's own one in the older place is still named.
    place.says("rm ../home/.codex/skills/goodfence && mkdir ../home/.codex/skills/goodfence", 0);
    assert!(place.shell("X=1 goodfence doctor --install").1.contains("skills-legacy: codex"));
    // Codex reads only the folder that its variable names.
    let moved = place.beside.join("moved/codex");
    fs::create_dir_all(&moved).unwrap();
    let with = format!("export CODEX_HOME={}; X=1 goodfence doctor --install", moved.display());
    assert!(!place.shell(&with).1.contains("skills-legacy"));
    fs::create_dir_all(moved.join("skills/goodfence")).unwrap();
    for remove in ["true", "rmdir ../home/.codex/skills/goodfence"] {
        place.says(remove, 0);
        let said = place.shell(&with).1;
        assert!(said.contains(&format!("skills-legacy: codex at {}\n", moved.join("skills/goodfence").display())), "{said}");
    }

    // An entry that a person pasted.
    fs::create_dir_all(place.beside.join("home/.cursor")).unwrap();
    let said = place.says("X=1 goodfence setup --host cursor --remove --plan", 0);
    assert!(said.contains("nothing of goodfence is in it") && !said.contains("paste"), "{said}");
    let entry = "{\"version\":1,\"hooks\":{\"stop\":[{\"command\":\"goodfence hook stop --host cursor\"}]}}\n";
    fs::write(place.beside.join("home/.cursor/hooks.json"), entry).unwrap();
    let said = place.says("X=1 goodfence setup --host cursor --remove --plan", 0);
    assert!(said.contains("delete the entry with `goodfence hook stop`"), "{said}");
}

/// Each state of a clone that goodfence refuses, and what makes it. The way out is in the refusal.
#[test]
fn a_clone_that_goodfence_cannot_read_is_told_how_to_change() {
    let states = [
        ("split index", "git update-index --split-index"),
        ("sparse", "git sparse-checkout set sub"),
        ("no files", "git config core.bare true"),
        ("other folder", "git config core.worktree .."),
        ("setting for a split index", "git config core.splitIndex true && git status"),
        ("program for diff", "git config diff.external x"),
        ("only noted", "echo 'x = 1' > new.py && git add -N new.py"),
        ("not looked at", "git update-index --assume-unchanged a.py && echo 'import re' > a.py"),
        ("replaced", "git replace HEAD $(git commit-tree HEAD^{tree} -m other)"),
        ("format of refs", "git config core.repositoryformatversion 1 && git config extensions.partialclone origin"),
    ];
    let mut stuck = Vec::new();
    for (name, make) in states {
        let place = Place::with(&[(".goodfence/config.toml", POLICY), ("sub/b.py", "import sys\n")]);
        place.serve();
        place.says(make, 0);
        let mut told = String::new();
        let is_out = (0..4).any(|_| {
            let (code, said) = place.shell("goodfence check");
            told += &said;
            code == 0 || {
                commands(&said).iter().for_each(|command| told += &format!("$ {command}\n{}", place.shell(command).1));
                false
            }
        });
        if !is_out {
            stuck.push(format!("{name}: {told}"));
        }
    }
    assert!(stuck.is_empty(), "{}", stuck.join("\n\n"));
}
