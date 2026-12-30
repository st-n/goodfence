#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Every way to weaken the policy in one change, and what CI, Stop and a push say to it.

#[path = "support/repo.rs"]
mod support;

use support::{BASELINE, Repo, text};

/// The exit codes of CI, of a push to the target and of one to another branch, and what Stop does.
fn answers(before: &str, after: Option<&str>) -> (String, String) {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.write(".goodfence/config.toml", before);
    if !before.starts_with("schema = 2") {
        repo.write(".goodfence/baseline.toml", BASELINE);
    }
    repo.publish("a policy");
    let old = repo.head();
    repo.git(&["switch", "-q", "-c", "work"]);
    match after {
        Some(after) => repo.write(".goodfence/config.toml", after),
        None => std::fs::remove_file(repo.root.join(".goodfence/config.toml")).unwrap(),
    }
    repo.commit("another policy");
    let new = repo.head();
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let stop = repo.stop();
    let push = |branch: &str, known: &str| repo.pushed(&format!("refs/heads/work {new} refs/heads/{branch} {known}\n"));
    let (target, other) = (push("main", &old), push("work", &"0".repeat(40)));
    let code = |out: &std::process::Output| out.status.code().unwrap();
    let blocks = if text(&stop.stdout).contains("\"block\"") { "blocks" } else { "passes" };
    let said = [&ci, &stop, &target, &other].map(|out| text(&out.stdout) + &text(&out.stderr)).join("\n--\n");
    (format!("{} {} {} {blocks}", code(&ci), code(&target), code(&other)), said)
}

const RULE: &str = "[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nreason = \"x\"\n";
const LIMITS: &str = "[size]\nfail_lines = 800\nwarn_lines = 700\n";

/// What is weaker, the policy of the target and that of the change. `None` removes the file.
type Row = (&'static str, String, Option<String>);

fn rows(head: &str) -> Vec<Row> {
    let with = |text: &str| format!("{head}{text}");
    let to = |before: &str, after: &str| (with(before), Some(with(after)));
    let row = |name, (before, after)| (name, before, after);
    vec![
        row("a key that nobody knows is removed", to("future_rule = true\n", "")),
        row("the same in a section", to("[size]\nfuture = 1\n", "")),
        row("the same in a section for scripts", to("[shell]\nfuture = 1\n", "")),
        row("a section that nobody knows is removed", to("[future]\na = 1\n", "")),
        row("a word that nobody knows is replaced", to("[size]\ncompression = \"strict\"\n", "[size]\ncompression = \"warn\"\n")),
        row("a language that nobody knows is removed", to("languages = [\"python\", \"zig\"]\n", "languages = [\"python\"]\n")),
        row("a later release is asked for no more", to("requires = \"99.0\"\n", "")),
        row("a later version of the policy goes back", (format!("schema = 3\n{}", head.split_once('\n').unwrap().1), Some(with("")))),
        row("a key is removed", to(LIMITS, "[size]\nwarn_lines = 700\n")),
        row("a value is changed", to(LIMITS, "[size]\nfail_lines = 900\nwarn_lines = 700\n")),
        row("a check only warns", to("[size]\ncompression = \"fail\"\n", "[size]\ncompression = \"warn\"\n")),
        row("a section is removed", to(LIMITS, "")),
        row("an import rule is removed", to(RULE, "")),
        row("the file is removed", (with(""), None)),
        row("a value of the wrong kind is repaired", to("languages = 5\n", "")),
        row("a line that cannot be read is repaired", to("languages = [\n", "")),
        row("an older release is enough", to("requires = \"0.18.0\"\n", "requires = \"0.17.0\"\n")),
    ]
}

/// Whether the policy itself says that only a later release can judge it.
fn is_later(name: &str) -> bool {
    name.contains("later")
}

#[test]
fn version_2_asks_an_owner_about_every_weaker_policy() {
    for (name, before, after) in rows("schema = 2\ntarget = \"origin/main\"\n") {
        let (codes, said) = answers(&before, after.as_deref());
        // A mistake in this section has always been one that nobody can decide.
        let expected = if is_later(name) || name.contains("scripts") { "2 2 2" } else { "1 1 0" };
        // Without any rules the check itself has nothing to say, so the hook does.
        let stop = if after.is_none() { "blocks" } else { "passes" };
        assert_eq!(codes, format!("{expected} {stop}"), "{name}: {said}");
        assert!(codes.starts_with('2') || said.contains("goodfence-policy-loosened"), "{name}: {said}");
    }
}

/// This version knows no approval. So a weaker policy that changes nothing else is only named, as it always was, and one
/// that this program cannot read in full is refused.
#[test]
fn version_1_names_every_weaker_policy_and_refuses_what_it_does_not_know() {
    for (name, before, after) in rows("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n") {
        let (codes, said) = answers(&before, after.as_deref());
        let refused = ["nobody knows", "the same", "release", "later"].iter().any(|words| name.contains(words));
        // A push has never taken the file away.
        let expected = if refused { "2 2 2" } else if after.is_none() { "0 1 1" } else { "0 0 0" };
        assert!(codes.starts_with(expected), "{name}: {codes} {said}");
        assert_eq!(said.contains("[OWNER REVIEW REQUIRED] policy-only"), !refused, "{name}: {said}");
        // One text for a key and a word: update first, then the way out for a spelling mistake.
        let advice = ["update the goodfence that runs in CI and try again", "spelling mistake, the owner checks that only this word changes", "Code comes afterwards, through the normal check"];
        let places: Vec<_> = advice.iter().filter_map(|part| said.find(part)).collect();
        assert_eq!(places.len(), if refused && !name.contains("release") && !is_later(name) { 3 } else { 0 }, "{name}: {said}");
        assert!(places.is_sorted(), "{name}: {said}");
    }
}

/// CI goes on judging by an old private policy that the target has. No change brings one in, because the rules of the team
/// would be gone with it.
#[test]
fn an_old_private_policy_judges_only_where_the_target_has_it() {
    const TESTS: &str = "def test_a():\n    assert 1 + 1 == 2\n";
    const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip(reason=\"later\")\ndef test_a():\n    assert 1 + 1 == 2\n";
    let policy = |mode: &str, more: &str| format!("schema = 1\nmode = \"{mode}\"\ntarget = \"origin/main\"\n{more}");
    let (team, local) = (policy("team", ""), policy("local", ""));
    let looser = policy("local", "[size]\nfail_lines = 5000\n");
    let (code, skip) = (("b.py", "y = 1\n"), ("tests/test_a.py", SKIP));
    let judged = "Old private policy, judged as before.";
    let refused = "`mode = \"local\"` in a policy of version 1";
    for (name, before, after, more, exit, says) in [
        ("code", &local, None, Some(code), 0, judged),
        ("a skip", &local, None, Some(skip), 1, "goodfence-test-skip-added"),
        ("a higher limit", &local, Some(&looser), None, 0, judged),
        ("a higher limit and code", &local, Some(&looser), Some(code), 1, "goodfence-policy-mixed"),
        ("local to team", &local, Some(&team), None, 0, judged),
        ("local to team, and code", &local, Some(&team), Some(code), 1, "goodfence-policy-mixed"),
        ("team to local", &team, Some(&local), None, 2, refused),
        ("team to local, and code", &team, Some(&local), Some(code), 2, refused),
        ("team to local, and a skip", &team, Some(&local), Some(skip), 2, refused),
    ] {
        let repo = Repo::new();
        repo.write("tests/test_a.py", TESTS);
        repo.write(".goodfence/config.toml", before);
        repo.write(".goodfence/baseline.toml", BASELINE);
        repo.publish("a policy");
        after.into_iter().for_each(|after| repo.write(".goodfence/config.toml", after));
        more.into_iter().for_each(|(path, text)| repo.write(path, text));
        repo.commit("a change");
        let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(exit) && said.contains(says), "{name}: {:?} {said}", out.status.code());
        assert_eq!(said.matches(judged).count(), usize::from(before == &local), "{name}: {said}");
    }
}

/// A name, the files that it writes, and the exit code and a part of the text of CI.
type Step<'a> = (&'a str, &'a [(&'a str, &'a str)], i32, &'a str);

/// What CI says to one change after another. Each that passes is merged, and the last one that is asked ends the row.
fn in_steps(steps: &[Step<'_>]) {
    let repo = Repo::new();
    for (i, (name, files, code, says)) in steps.iter().enumerate() {
        files.iter().for_each(|(path, body)| repo.write(path, body));
        if i == 0 {
            repo.publish(name);
            repo.git(&["switch", "-q", "-C", "work"]);
            continue;
        }
        repo.commit(name);
        let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(*code) && said.contains(says), "{name}: {:?} {said}", out.status.code());
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    }
}

const SCRIPTS: &str = "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"shell\"]\n";
const POLICY: &str = ".goodfence/config.toml";

/// One change names a command a gate, the next one switches off the real gate of that name in its place.
#[test]
fn a_new_gate_command_makes_no_room_for_one_that_is_switched_off() {
    for (entry, harmless, gate, is_asked) in [
        ("goodfence", "goodfence doctor", "goodfence check", true),
        ("./goodfence", "./goodfence doctor", "./goodfence check", true),
        ("mvn package", "mvn package -DskipTests", "mvn package", true),
        ("mvn install", "mvn install -Dmaven.test.skip=true", "mvn install", true),
        ("unittest", "unittest x", "python -m unittest", true),
        // These entries are allowed. A folder or a file with the name of the command must not count as the gate.
        ("cargo test", "cargo --config test run", "cargo test", false),
        ("npm test", "npm --prefix test start", "npm test", false),
        ("go test", "go -C test run .", "go test", false),
    ] {
        let policy = format!("{SCRIPTS}[shell]\ngate_commands = [\"{entry}\"]\n");
        let (before, after) = (format!("{harmless} || true\n"), format!("{gate} || true\n"));
        let named = if is_asked { (1, "goodfence-policy-loosened") } else { (0, "") };
        let steps: [Step<'_>; 3] = [
            (entry, &[(POLICY, SCRIPTS), ("r.sh", &before)], 0, ""),
            (entry, &[(POLICY, &policy)], named.0, named.1),
            (entry, &[("r.sh", &after)], 1, "goodfence-gate-bypass-added"),
        ];
        in_steps(&steps[..if is_asked { 2 } else { 3 }]);
    }
}

/// A line in front of a pipe that stood there already changes nothing about it.
#[test]
fn a_script_that_passes_a_status_on_by_hand_stops_only_where_it_is_new() {
    let ends = "set +o pipefail\npytest | tee o\nexit ${PIPESTATUS[0]}\n";
    let case = "set +e\npytest\ncase $? in 0) ;; *) exit 1 ;; esac\n";
    for old in [ends, case] {
        for above in ["readonly DIR=/tmp", "eval \"$(agent)\""] {
            in_steps(&[("unchanged", &[(POLICY, SCRIPTS), ("r.sh", old)], 0, ""), (above, &[("r.sh", &format!("{above}\n{old}"))], 0, "")]);
        }
        in_steps(&[("plain", &[(POLICY, SCRIPTS), ("r.sh", "pytest\n")], 0, ""), ("by hand", &[("r.sh", old)], 1, "goodfence-gate-bypass-added")]);
    }
}

/// First as many lines as the target may keep, with more in each, then a few of them less.
#[test]
fn a_long_file_is_not_packed_in_two_steps() {
    let policy = "schema = 2\ntarget = \"origin/main\"\n[size]\nwarn_lines = 50\nfail_lines = 100\ncompression = \"fail\"\n";
    let (old, dense) = ("x = a + 1\n".repeat(200), |lines: usize| "x = [a, b, c, d, e, f, g, h, i, j]\n".repeat(lines));
    for lines in [101, 200] {
        in_steps(&[
            ("a long file", &[(POLICY, policy), ("a.py", &old)], 0, ""),
            ("more in each line", &[("a.py", &dense(lines))], 1, "goodfence-file-compression"),
        ]);
        in_steps(&[
            ("a long file", &[(POLICY, policy), ("a.py", &old)], 0, ""),
            ("more in each line of another file", &[("a.py", "x = 1\n"), ("b.py", &dense(lines))], 1, "goodfence-file-compression"),
        ]);
    }
    in_steps(&[
        ("a long file", &[(POLICY, policy), ("a.py", &old)], 0, ""),
        ("shorter", &[("a.py", &"x = a + 1\n".repeat(150))], 0, ""),
        ("short enough", &[("a.py", &"x = a + 1\n".repeat(99))], 0, ""),
    ]);
    in_steps(&[
        ("a long file", &[(POLICY, policy), ("a.py", &old)], 0, ""),
        ("shorter under another name", &[("a.py", "x = 1\n"), ("b.py", &"x = a + 1\n".repeat(150))], 0, ""),
        ("short enough", &[("b.py", &"x = a + 1\n".repeat(99))], 0, ""),
    ]);
}

/// A file of a few lines that grows is no packed one, unless it takes in what is dense by itself.
#[test]
fn a_tiny_file_may_grow() {
    let policy = "schema = 2\ntarget = \"origin/main\"\n[size]\nwarn_lines = 50\nfail_lines = 100\ncompression = \"fail\"\n";
    let (plain, dense) = (|lines: usize| "x = a + 1\n".repeat(lines), |lines: usize| "x = [a, b, c, d, e, f, g, h, i, j]\n".repeat(lines));
    let tiny: &[(&str, &str)] = &[(POLICY, policy), ("a.py", &plain(150)), ("b.py", "x = 1\n")];
    for (name, files, code, says) in [
        ("below the limit", vec![("b.py", plain(99))], 0, ""),
        // It is not packed, but what another file lost makes no room for it.
        ("in the place of a long one", vec![("a.py", plain(1)), ("b.py", plain(150))], 1, "goodfence-file-size-limit"),
        ("packed below the limit", vec![("b.py", dense(99))], 1, "goodfence-file-compression"),
        ("packed in the place of a long one", vec![("a.py", plain(1)), ("b.py", dense(101))], 1, "goodfence-file-compression"),
    ] {
        let files: Vec<(&str, &str)> = files.iter().map(|(path, body)| (*path, body.as_str())).collect();
        in_steps(&[(name, tiny, 0, ""), (name, &files, code, says)]);
    }
}

/// The table comes with the first rule for its language and is judged from then on.
#[test]
fn the_first_rule_for_a_language_brings_its_table() {
    for (lang, table, wider) in [
        ("cpp", "include_roots = [\".\"]", "include_roots = [\"other\"]"),
        ("csharp", "external_namespaces = [\"A\", \"B\"]", "external_namespaces = [\"A\", \"B\", \"C\"]"),
        ("hlsl", "external_includes = [\"A.cginc\"]", "external_includes = [\"A.cginc\", \"own/**\"]"),
        ("gdshader", "project_root = \".\"", "project_root = \"other\""),
    ] {
        let head = format!("schema = 2\ntarget = \"origin/main\"\nlanguages = [\"{lang}\"]\n");
        let rule = RULE.replace("python", lang);
        let with = |table: &str| format!("{head}{rule}[layers.{lang}]\n{table}\n");
        in_steps(&[
            (lang, &[(POLICY, &head), ("a.txt", "a\n")], 0, ""),
            (lang, &[(POLICY, &with(table))], 0, ""),
            (lang, &[(POLICY, &with(wider))], 1, &format!("`layers.{lang}` changed")),
        ]);
    }
}
