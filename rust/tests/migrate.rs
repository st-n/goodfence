#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence migrate` on policies as people have them: written by a release, edited by hand, broken, or half done.

#[path = "support/repo.rs"]
mod support;

use std::{collections::BTreeMap, fs};
use support::{Repo, text};

const CONFIG: &str = ".goodfence/config.toml";
const BASELINE: &str = ".goodfence/baseline.toml";
const NUMBERS: &str = "schema = 1\ndetector = \"goodfence/2\"\n";
const WRITTEN: &str = "\
# Our rules. Ask Ada before you change them.
schema = 1
mode = \"team\"
target = \"origin/main\"   # where we merge

[size]
# Long files hurt.
fail_lines = 2000

[tests.integrity]
per_package_floor = true # counted per package

[[layers.forbid]]
id = \"a-b\"
langs = [\"python\"]
from = [\"a/**\"]
to = [\"b/**\"]
waivable = false
reason = \"a stands alone\"
";

/// A project whose policy is committed and on the server.
fn project(config: &str, others: &[(&str, &str)]) -> Repo {
    let repo = Repo::new();
    repo.write(CONFIG, config);
    repo.write("a.py", "import os\nx = os.sep\n");
    for (name, body) in others {
        repo.write(&format!(".goodfence/{name}.toml"), body);
    }
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

fn migrate(repo: &Repo, args: &[&str], code: i32) -> String {
    let out = repo.goodfence(&[&["migrate"], args].concat());
    let told = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{told}");
    told
}

fn policy(repo: &Repo) -> BTreeMap<String, Vec<u8>> {
    let files = fs::read_dir(repo.root.join(".goodfence")).unwrap().map(|file| file.unwrap());
    files.map(|file| (file.file_name().into_string().unwrap(), fs::read(file.path()).unwrap())).collect()
}

fn config(repo: &Repo) -> String {
    fs::read_to_string(repo.root.join(CONFIG)).unwrap()
}

/// Migrates and shows that the change passes everywhere and that a second run changes nothing.
fn migrated(repo: &Repo) -> String {
    let before = policy(repo);
    migrate(repo, &[], 0);
    assert_eq!(policy(repo), before, "nothing is written without --write");
    migrate(repo, &["--write"], 0);
    let after = policy(repo);
    assert_eq!(after.keys().collect::<Vec<_>>(), ["config.toml"]);
    assert!(migrate(repo, &["--write"], 0).contains("Nothing to do"));
    assert_eq!(policy(repo), after);
    let text = config(repo);
    repo.check(0);
    text
}

#[test]
fn the_text_of_the_owner_stays() {
    let baseline = format!("{NUMBERS}[limits]\nwarn_lines = 900\nhard_fail_lines = 2200\n[tests.\"python:.\"]\nactive_tests = 0\nassert_calls = 0\n");
    let repo = project(WRITTEN, &[("baseline", &baseline), ("variants", "schema = 1\n"), ("waivers", "schema = 1\n")]);
    let new = migrated(&repo);
    let expected = WRITTEN
        .replace("schema = 1\n", "schema = 2\nEXCLUDED\nGENERATED\n")
        .replace("fail_lines = 2000\n", "warn_lines = 900\nfail_lines = 2000\n")
        .replace("per_package_floor = true # counted", "# counted")
        .replace("waivable = false\n", "");
    let lines: Vec<_> = new
        .lines()
        .map(|line| match line.split(" = ").next() {
            Some("exclude_dirs") => "EXCLUDED",
            Some("generated_globs") => "GENERATED",
            _ => line,
        })
        .collect();
    assert_eq!(lines, expected.lines().collect::<Vec<_>>(), "{new}");
    assert!(new.contains("\"vendor\"") && new.contains("**/*.min.js"));
}

#[test]
fn every_way_to_write_a_setting_is_read() {
    let tight = format!("{NUMBERS}[limits]\nwarn_lines = 900\nhard_fail_lines = 2200\n");
    let start = "schema = 1\ntarget = \"origin/main\"\n";
    let layer = "id = \"r\", langs = [\"python\"], from = [\"a/**\"], to = [\"b/**\"], reason = \"x\"";
    let texts = [
        format!("{start}size.compression = \"warn\"\n"),
        format!("{start}size = {{ compression = \"warn\" }}\n"),
        format!("{start}size = {{ fail_lines = 3_000, warn_lines = 0x500 }}"),
        format!("{start}[size]\n  compression = \"warn\"\n"),
        format!("{start}size = {{}}\n[cycles]\ngate = \"all\"\n"),
        format!("{start}size = {{ }} # nothing yet"),
        format!("{start}[size]"),
        format!("{start}[ size ] # nothing yet\n[cycles]\ngate = \"all\"\n").replace('\n', "\r\n"),
        format!("{start}tests.integrity.per_package_floor = false\n"),
        format!("{start}tests = {{ integrity = {{ per_package_floor = false, junit_enabled = false }} }}\n"),
        format!("{start}tests = {{ integrity = {{ junit_enabled = false, per_package_floor = false }} }}\n"),
        format!("{start}[layers]\nforbid = [\n  {{ {layer}, waivable = true }},\n  {{ waivable = false, {} }}, # two\n]\n", layer.replace("\"r\"", "\"s\"")),
        format!("{start}exclude_dirs = []\ngenerated_globs = [\"gen/**\"]\n"),
        "target = \"origin/main\"".into(),
        "# only a word\n\n\"schema\"   =   1".into(),
        "mode = \"team\"\ntarget = \"origin/main\"\n[cycles]\ngate = \"all\"\n[ci.required]\nrequired_commands = []".into(),
        format!("{start}[size]\nwarn_lines = 100\n").replace('\n', "\r\n"),
    ];
    for old in &texts {
        let repo = project(old, &[("baseline", &tight)]);
        let new = migrated(&repo);
        assert!(new.contains("2200") && !new.contains("waivable") && !new.contains("per_package_floor"), "{old}\n=>\n{new}");
        assert_eq!(new.matches('\n').count() == new.matches("\r\n").count(), old.contains("\r\n"), "{new:?}");
        assert!(!old.contains("# two") || new.contains("# two"));
    }
}

#[test]
fn a_text_that_cannot_be_changed_by_line_gets_a_whole_one_to_copy() {
    let tight = format!("{NUMBERS}[limits]\nhard_fail_lines = 2200\n");
    let repo = project("schema = 1\ntarget = \"origin/main\"\nsize = {\n  compression = \"warn\"\n}\n", &[("baseline", &tight)]);
    let before = policy(&repo);
    let told = migrate(&repo, &["--write"], 2);
    assert_eq!(policy(&repo), before);
    let text = told.split_once("run the command again:\n").unwrap().1;
    assert!(text.contains("fail_lines = 2200"), "{told}");
    // The new text comes by hand and the old files go by command: both times it has to be told what gets weaker.
    let (text, weaker) = text.split_once("\nThese files go").unwrap();
    assert!(weaker.contains("Weaker than before"), "{told}");
    repo.write(CONFIG, text.trim_end());
    assert!(migrate(&repo, &["--write"], 0).contains("Weaker than before"));
    assert_eq!(policy(&repo).keys().collect::<Vec<_>>(), ["config.toml"]);
}

/// Version 1 does not read this setting.
#[test]
fn the_text_to_copy_has_that_a_removed_test_blocks() {
    let tight = format!("{NUMBERS}[limits]\nhard_fail_lines = 500\n");
    for (tests, blocks) in [("[tests]\nremoved = \"block\"\n", true), ("[tests]\nremoved = \"notice\"\n", false), ("", false)] {
        let repo = project(&format!("schema = 1\nsize = {{\n  compression = \"warn\"\n}}\n{tests}"), &[("baseline", &tight)]);
        let told = migrate(&repo, &["--write"], 2);
        let text = told.split_once("run the command again:\n").unwrap().1.split_once("\nThese files go").unwrap().0;
        assert!(!text.contains("target =") && text.contains("removed = \"block\"") == blocks, "{told}");
        repo.write(CONFIG, text);
        let done = migrate(&repo, &["--write"], 0);
        assert!(!blocks || !done.contains("does not block"), "{done}");
    }
}

#[test]
fn what_gets_weaker_and_what_goes_is_told() {
    let waiver = "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nsymbol = \"python:a::a.b\"\nreason = \"later\"\nexpires = \"2099-01-01\"\n";
    let counted = format!("{NUMBERS}[tests.\"python:tests\"]\nactive_tests = 1\nassert_calls = 1\n");
    let told = migrate(&project(WRITTEN, &[("baseline", &counted), ("waivers", waiver)]), &[], 0);
    for part in [
        "Weaker than before",
        "removed = \"block\"",
        "goodfence-cycle-new for python:a::a.b, until 2099-01-01",
        ".goodfence/baseline.toml",
        "schema = 2",
        "Files that are over 2000 lines already may grow, by less than 200 lines together. What another file loses makes no room.",
        "An identical ignored line or copied function elsewhere counts as moved. A repair does not make room for a different",
        "As before, a new file in an old circle of imports blocks, and a new name for a file there counts as a new file.",
        "To go back to version 1, revert the migration commit; because that loosens the policy, an owner must approve it.",
    ] {
        assert!(told.contains(part), "{part}: {told}");
    }
    assert!(!told.contains("a repair in one\n    package makes room in another"), "{told}");
    let local_cfg = WRITTEN.replace("mode = \"team\"", "mode = \"local\"");
    let local_told = migrate(&project(&local_cfg, &[("baseline", &counted)]), &[], 0);
    assert!(local_told.contains("Keep a copy of .goodfence/ first, since no commit has the old files."), "{local_told}");
    let off = WRITTEN.replace("per_package_floor = true", "per_package_floor = false");
    assert!(!migrate(&project(&off, &[("baseline", &counted)]), &[], 0).contains("removed test"));
}

/// What `migrate` says about circles is what the check does with the policy that it wrote.
#[test]
fn a_circle_is_as_strict_after_the_move_as_it_is_told() {
    let named = |name: &str, other: &str| format!("import {other}\n{}", (0..12).map(|i| format!("{name}{i} = {i}\n")).collect::<String>());
    let (a, renamed) = (named("a", "b"), named("a", "z"));
    let old = [("a.py", a.as_str()), ("b.py", &named("b", "a"))];
    let new_file = [("a.py", &*format!("import d\n{a}")), ("d.py", "import a\n")];
    let another_name = [("a.py", renamed.as_str()), ("z.py", &named("b", "a"))];
    for (after, gone, named) in [(new_file, None, "d.py"), (another_name, Some("b.py"), "z.py")] {
        let repo = Repo::new();
        for (path, text) in old {
            repo.write(path, text);
        }
        repo.write(CONFIG, WRITTEN);
        repo.write(".goodfence/baseline.toml", NUMBERS);
        repo.publish("the old policy");
        migrate(&repo, &["--write"], 0);
        repo.publish("the new policy");
        repo.git(&["switch", "-q", "-C", "work"]);
        for (path, text) in after {
            repo.write(path, text);
        }
        if let Some(path) = gone {
            repo.git(&["rm", "-q", path]);
        }
        repo.commit("the change");
        let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{shown}");
        assert!(shown.contains(&format!("goodfence-cycle-new {named}")), "{shown}");
    }
}

#[test]
fn settings_without_numbers_become_a_policy() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.publish("no policy");
    repo.write(CONFIG, WRITTEN);
    migrate(&repo, &["--write"], 0);
    assert!(config(&repo).contains("schema = 2") && config(&repo).contains("fail_lines = 2000"));
}

#[test]
fn the_advice_of_init_and_of_the_old_commands_works() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.publish("no policy");
    repo.write(CONFIG, WRITTEN);
    let told = |repo: &Repo, args: &[&str]| {
        let out = repo.goodfence(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        text(&out.stderr)
    };
    let advice = "goodfence migrate --write";
    assert!(told(&repo, &["init"]).contains(advice));
    migrate(&repo, &["--write"], 0);
    // Now it only has to be committed, as `init` says.
    assert!(told(&repo, &["init"]).contains("Commit it"));
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.check(0);
    for (command, instead) in [("rekey", "a new name in an old circle of imports needs an owner: goodfence migrate"), ("waive", "goodfence accept"), ("variant", "goodfence accept"), ("policy", "commit .goodfence/")] {
        for args in [&[command][..], &[command, "--help"], &[command, "add", "--id", "x"]] {
            let said = told(&repo, args);
            assert!(said.contains(instead) && said.lines().count() == 1, "{said}");
        }
    }
    let old = project(WRITTEN, &[("baseline", NUMBERS)]);
    let out = old.goodfence(&["rekey", "--preview", "--target", "main"]);
    assert!(out.status.code() == Some(2) && out.stdout.is_empty() && text(&out.stderr).contains("goodfence migrate"));
}

#[test]
fn numbers_of_any_age_give_their_limits() {
    let old = "schema = 1\ndetector = \"goodfence/1\"\n[limits]\nhard_fail_lines = 1500\n";
    let waiver = "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\n";
    let repo = project(WRITTEN, &[("baseline", old), ("waivers", waiver)]);
    migrate(&repo, &["--write"], 0);
    assert!(config(&repo).contains("fail_lines = 1500"));
    let wrong = project(WRITTEN, &[("baseline", "schema = 1\n[limits]\nhard_fail_lines = \"many\"\n")]);
    let told = migrate(&wrong, &["--write"], 2);
    assert!(told.contains("baseline.toml") && told.contains("line ") && told.contains("many"), "{told}");
}

#[test]
fn broken_policy_files_are_refused_with_file_and_line() {
    let old_variant_line_13 = concat!(
        "schema = 1\n",
        "detector = \"goodfence/1\"\n",
        "# comment 3\n# comment 4\n# comment 5\n# comment 6\n# comment 7\n# comment 8\n",
        "[[variant]]\n",
        "members = [\"a.py::f\", \"b.py::g\"]\n",
        "reason = \"split\"\n",
        "parity = \"tests/t.py\"\n",
        "tokens = \"many\"\n",
    );
    let cases = [
        ("baseline", "schema = 1\ndetector = \"goodfence/2\"\n[broken]\nx = 1\n", ".goodfence/baseline.toml", "line 3", NUMBERS),
        ("baseline", "schema = 1\ndetector = \"goodfence/99\"\n", ".goodfence/baseline.toml", "line 2", NUMBERS),
        ("variants", "schema = 1\ndetector = \"goodfence/99\"\n", ".goodfence/variants.toml", "line 2", NUMBERS),
        ("variants", "schema = 1\ndetector = \"goodfence/2\"\n[[variant]]\ntokens = 50\nmembers = [\"a.py::f\", \"b.py::g\"]\nreason = \"split\"\nparity = \"tests/t.py\"\nextra = 1\n", ".goodfence/variants.toml", "line 8", NUMBERS),
        ("variants", "schema = 1\nvariant = \"bad\"\n", ".goodfence/variants.toml", "line 2", NUMBERS),
        ("variants", old_variant_line_13, ".goodfence/variants.toml", "line 13", "schema = 1\ndetector = \"goodfence/1\"\n"),
        ("waivers", "schema = 1\nwaiver = \"bad\"\n", ".goodfence/waivers.toml", "line 2", NUMBERS),
        ("waivers", "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\n", ".goodfence/waivers.toml", "line 2", NUMBERS),
        ("waivers", "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"never\"\n", ".goodfence/waivers.toml", "line 6", NUMBERS),
        ("waivers", "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = 2099\n", ".goodfence/waivers.toml", "line 6", NUMBERS),
    ];
    for (name, body, file, line, base) in cases {
        let others: Vec<(&str, &str)> = if name == "baseline" { vec![("baseline", body)] } else { vec![("baseline", base), (name, body)] };
        let repo = project(WRITTEN, &others);
        let before = policy(&repo);
        for args in [&[][..], &["--write"]] {
            let told = migrate(&repo, args, 2);
            assert!(told.contains(file) && told.contains(line), "{name} {args:?}: {told}");
            assert_eq!(policy(&repo), before, "{name} {args:?}: must change nothing");
        }
    }
}

#[test]
fn old_variants_without_detector_and_unknown_words_migrate_and_pass_ci() {
    let old_base = "schema = 1\ndetector = \"goodfence/1\"\n[limits]\nhard_fail_lines = 1500\n";
    let old_variants = "schema = 1\n[notes]\nwho = \"ada\"\n[[variant]]\ntokens = 50\nmembers = [\"a.py::f\", \"b.py::g\"]\nreason = \"split\"\nparity = \"tests/t.py\"\n";
    let old_waivers = "schema = 1\n[notes]\nwhy = \"legacy\"\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\nowner = \"ada\"\npath_glob = \"a.py\"\n";
    let repo = project(WRITTEN, &[("baseline", old_base), ("variants", old_variants), ("waivers", old_waivers)]);
    let preview = migrate(&repo, &[], 0);
    for expected in [
        ".goodfence/variants.toml: line 2: `notes`",
        ".goodfence/waivers.toml: line 2: `notes`",
        ".goodfence/waivers.toml: line 9: `owner`",
        ".goodfence/waivers.toml: line 10: `path_glob`",
    ] {
        assert!(preview.contains(expected), "{expected}: {preview}");
    }
    let written = migrate(&repo, &["--write"], 0);
    assert!(written.contains(".goodfence/waivers.toml: line 9: `owner`"), "{written}");
    assert!(config(&repo).contains("fail_lines = 1500"));
    repo.commit("version 2");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out.stdout), text(&out.stderr));
}

#[test]
fn deleted_baseline_with_other_v1_files_gives_checkout_not_migrate() {
    let waiver = "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\n";
    let repo = project(WRITTEN, &[("baseline", NUMBERS), ("waivers", waiver)]);
    fs::remove_file(repo.root.join(BASELINE)).unwrap();
    let told = migrate(&repo, &["--write"], 2);
    assert!(told.contains("git checkout HEAD -- .goodfence/baseline.toml"), "{told}");
    assert!(!told.contains("goodfence migrate --write"), "{told}");
}

#[test]
fn check_reads_change_side_strictly_when_reverting_to_v1() {
    let repo = project("schema = 2\nmode = \"team\"\ntarget = \"origin/main\"\n", &[]);
    repo.write(CONFIG, "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n");
    repo.write(BASELINE, NUMBERS);
    repo.write(
        ".goodfence/waivers.toml",
        "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\nowner = \"x\"\n",
    );
    let local_out = repo.goodfence(&["check"]);
    let local = text(&local_out.stdout) + &text(&local_out.stderr);
    assert_eq!(local_out.status.code(), Some(1), "{local}");
    assert!(local.contains("goodfence-policy-invalid") && local.contains(".goodfence/waivers.toml") && local.contains("line 7"), "{local}");
    repo.commit("revert to v1 with unknown key");
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let ci_out = text(&ci.stdout) + &text(&ci.stderr);
    assert_eq!(ci.status.code(), Some(1), "{ci_out}");
    assert!(ci_out.contains("goodfence-policy-invalid") && ci_out.contains(".goodfence/waivers.toml"), "{ci_out}");
}

#[test]
fn ignored_waiver_schema_values_migrate_and_are_named() {
    for schema in ["\"1\"", "2", "3"] {
        let waivers = format!(
            "schema = {schema}\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\n"
        );
        let repo = project(WRITTEN, &[("baseline", NUMBERS), ("waivers", &waivers)]);
        let preview = migrate(&repo, &[], 0);
        assert!(preview.contains(".goodfence/waivers.toml: line 1: `schema`"), "{schema}: {preview}");
        let written = migrate(&repo, &["--write"], 0);
        assert!(written.contains(".goodfence/waivers.toml: line 1: `schema`"), "{schema}: {written}");
        repo.commit("version 2");
        let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert_eq!(ci.status.code(), Some(0), "{schema}: {}{}", text(&ci.stdout), text(&ci.stderr));
    }
}

#[test]
fn finish_path_names_ignored_keys_in_leftover_files() {
    let variants = "schema = 1\n[notes]\nwho = \"ada\"\n";
    let waivers = "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-cycle-new\"\nreason = \"later\"\nexpires = \"2099-01-01\"\npath_glob = \"a.py\"\n";
    let repo = project(WRITTEN, &[("baseline", NUMBERS), ("variants", variants), ("waivers", waivers)]);
    let v2 = WRITTEN.replace("schema = 1", "schema = 2").replace("per_package_floor = true # counted per package\n", "").replace("waivable = false\n", "");
    repo.write(CONFIG, &v2);
    let preview = migrate(&repo, &[], 0);
    assert!(preview.contains(".goodfence/variants.toml: line 2: `notes`"), "{preview}");
    assert!(preview.contains(".goodfence/waivers.toml: line 7: `path_glob`"), "{preview}");
    let done = migrate(&repo, &["--write"], 0);
    assert!(done.contains(".goodfence/variants.toml: line 2: `notes`"), "{done}");
    assert!(done.contains(".goodfence/waivers.toml: line 7: `path_glob`"), "{done}");
}

#[test]
fn migrate_works_with_crlf_line_ends_and_still_refuses_edits() {
    let origin = |attrs: Option<&str>| {
        let repo = Repo::new();
        if let Some(attrs) = attrs {
            repo.write(".gitattributes", attrs);
        }
        repo.write("a.py", "import os\nx = os.sep\n");
        repo.write(CONFIG, WRITTEN);
        repo.write(BASELINE, NUMBERS);
        repo.write(".goodfence/variants.toml", "schema = 1\n");
        repo.write(".goodfence/waivers.toml", "schema = 1\n");
        repo.publish("v1 policy");
        repo
    };
    let setup_clone = |src: &Repo, setting: &str| {
        let clone = src.clone_with(setting);
        clone.git(&["config", "user.name", "Test"]);
        clone.git(&["config", "user.email", "test@example.com"]);
        clone.git(&["switch", "-q", "-c", "work"]);
        clone
    };

    for (attrs, setting) in [(None, "core.autocrlf=true"), (Some("* text eol=crlf\n"), "core.autocrlf=false")] {
        let src = origin(attrs);
        let clone = setup_clone(&src, setting);
        let raw_base = fs::read(clone.root.join(BASELINE)).unwrap();
        assert!(raw_base.windows(2).any(|w| w == b"\r\n"), "{setting}: expected CRLF on disk");

        migrate(&clone, &["--write"], 0);
        let after = policy(&clone);
        assert_eq!(after.keys().collect::<Vec<_>>(), ["config.toml"]);
        assert!(config(&clone).contains("schema = 2"));

        clone.commit("version 2");
        let live = clone.goodfence(&["check"]);
        assert_eq!(live.status.code(), Some(0), "{setting}: {}{}", text(&live.stdout), text(&live.stderr));
        let ci = clone.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert_eq!(ci.status.code(), Some(0), "{setting}: {}{}", text(&ci.stdout), text(&ci.stderr));
    }

    // A genuine edit to a CRLF baseline is still refused.
    let src = origin(None);
    let edited = setup_clone(&src, "core.autocrlf=true");
    edited.write(BASELINE, "schema = 1\r\ndetector = \"goodfence/2\"\r\n[limits]\r\nwarn_lines = 7\r\n");
    let before = policy(&edited);
    let told = migrate(&edited, &["--write"], 2);
    assert!(told.contains("commit it first"), "{told}");
    assert_eq!(policy(&edited), before);
}

#[test]
fn a_run_that_was_cut_off_is_completed() {
    let counted = format!("{NUMBERS}[tests.\"python:tests\"]\nactive_tests = 1\nassert_calls = 1\n");
    let whole = [("baseline", counted.as_str()), ("variants", "schema = 1\n"), ("waivers", "schema = 1\n")];
    let done = {
        let repo = project(WRITTEN, &whole);
        migrate(&repo, &["--write"], 0);
        config(&repo)
    };
    // Before the new text took its place, right behind that, and with one file deleted.
    for (settings, aside, gone) in [(WRITTEN, true, &[][..]), (&done, false, &[]), (&done, true, &["baseline"])] {
        let repo = project(WRITTEN, &whole);
        repo.write(CONFIG, settings);
        if aside {
            repo.write(".goodfence/config.toml.new", &done);
        }
        for name in gone {
            fs::remove_file(repo.root.join(format!(".goodfence/{name}.toml"))).unwrap();
        }
        let told = migrate(&repo, &["--write"], 0);
        assert_eq!(told.contains("removed test"), gone.is_empty(), "{told}");
        assert_eq!(policy(&repo), BTreeMap::from([("config.toml".to_owned(), done.clone().into_bytes())]));
    }
}

#[test]
fn what_nobody_can_read_or_would_lose_is_refused_and_stays() {
    let cases: [(&str, &str, &str); 8] = [
        (CONFIG, "schema = 1\nsize = [", "config.toml"),
        (CONFIG, "schema = 1\nfail_lines = 3\n", "fail_lines"),
        (CONFIG, "\u{feff}schema = 1\n", "byte order mark"),
        (CONFIG, "schema = 3\n", "newer goodfence"),
        (CONFIG, "schema = 2\nrequires = \"99.0\"\n", "newer goodfence"),
        (CONFIG, "schema = 2\n[tests]\nremoved = \"maybe\"\n", "tests.removed"),
        (BASELINE, "schema = 1\ndetector = \n", "baseline.toml"),
        (BASELINE, "schema = 1\ndetector = \"goodfence/2\"\n[limits]\nwarn_lines = 7\n", "commit it first"),
    ];
    for (path, body, reason) in cases {
        let repo = project(WRITTEN, &[("baseline", NUMBERS)]);
        repo.write(path, body);
        let before = policy(&repo);
        let told = migrate(&repo, &["--write"], 2);
        assert!(told.contains(reason), "{body}: {told}");
        assert_eq!(policy(&repo), before);
    }
    let repo = project(WRITTEN, &[("baseline", NUMBERS)]);
    fs::remove_file(repo.root.join(BASELINE)).unwrap();
    assert!(migrate(&repo, &["--write"], 2).contains("git checkout HEAD -- .goodfence/baseline.toml"));
    assert!(migrate(&Repo::new(), &["--write"], 2).contains("goodfence init"));
}

#[cfg(unix)]
#[test]
fn the_rights_of_the_file_stay_and_a_link_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    for mode in [0o600, 0o644, 0o664, 0o755] {
        let repo = project(WRITTEN, &[("baseline", NUMBERS)]);
        let path = repo.root.join(CONFIG);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        migrate(&repo, &["--write"], 0);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, mode);
    }
    let repo = project(WRITTEN, &[("baseline", NUMBERS)]);
    let (path, real) = (repo.root.join(CONFIG), repo.root.join("real.toml"));
    fs::rename(&path, &real).unwrap();
    symlink("../real.toml", &path).unwrap();
    assert!(migrate(&repo, &["--write"], 2).contains("is a link"));
    assert_eq!(fs::read_to_string(&real).unwrap(), WRITTEN);
}

/// Whatever the counting of the old numbers is, version 2 does not free what only an exception of the past let through.
#[test]
fn an_exception_that_ran_out_does_not_come_free() {
    let rules = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nwaivable = true\nreason = \"x\"\n";
    let edge = |file: &str| format!("[[layer_edge]]\nrule = \"r\"\nlang = \"python\"\nsource = \"{file}\"\nkind = \"path\"\ntarget = \"b/y.py\"\n");
    let waiver = |file: &str, day: &str| {
        let symbol = format!("'[\"r\",\"python\",\"{file}\",\"path\",\"b/y.py\"]'");
        format!("schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-layer-forbidden\"\nsymbol = {symbol}\nreason = \"later\"\nexpires = \"{day}\"\n")
    };
    let (past, future) = ("2020-01-01", "2099-01-01");
    for (stored, waiver, code, says) in [
        (String::new(), waiver("a/x.py", past), 1, "its exception ran out on 2020-01-01"),
        (String::new(), waiver("a/x.py", future), 0, ""),
        // The old numbers allow this import, and the exception was for one that is gone.
        (edge("a/x.py"), waiver("a/old.py", past), 0, ""),
        // Nobody can read these exceptions, so an owner looks.
        (edge("a/x.py"), waiver("a/x.py", past), 1, "unreadable on the target"),
        (String::new(), waiver("a/x.py", "never"), 1, "unreadable on the target"),
    ] {
        for counting in [1, 2] {
            let numbers = format!("schema = 1\ndetector = \"goodfence/{counting}\"\n{stored}");
            let repo = project(rules, &[("baseline", &numbers), ("waivers", &waiver)]);
            for (path, body) in [("a/__init__.py", ""), ("b/__init__.py", ""), ("b/y.py", "y = 1\n"), ("a/x.py", "import b.y\n")] {
                repo.write(path, body);
            }
            repo.publish("an import that a rule forbids");
            if says == "unreadable on the target" {
                migrate(&repo, &["--write"], 2);
                repo.write(CONFIG, &rules.replace("schema = 1", "schema = 2").replace("waivable = true\n", ""));
                for gone in [BASELINE, ".goodfence/waivers.toml"] {
                    let _ = fs::remove_file(repo.root.join(gone));
                }
            } else {
                migrate(&repo, &["--write"], 0);
            }
            repo.commit("version 2");
            let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains(says), "goodfence/{counting}, {stored:?}, {waiver}: {said}");
        }
    }
}

/// Moves to version 2, changes `path` in the same change and gives the answer of CI.
fn moved_with(stored: &[(&str, &str)], before: &[(&str, &str)], change: impl Fn(&Repo)) -> (i32, String) {
    let repo = Repo::new();
    for (path, body) in stored.iter().chain(before) {
        repo.write(path, body);
    }
    repo.publish("version 1");
    repo.git(&["switch", "-q", "-C", "work"]);
    migrate(&repo, &["--write"], 0);
    change(&repo);
    repo.commit("version 2");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
}

const HELD: &str = "its exception ran out on 2020-01-01";

fn long(lines: usize) -> String {
    support::lines(lines)
}

fn copies(names: &[&str]) -> String {
    let body: String = (0..40).map(|i| format!("    x{i} = x + {i} * (x - {})\n", i + 1)).collect();
    names.iter().map(|name| format!("def {name}(x):\n{body}    return x\n\n\n")).collect()
}

fn waiver(rule: &str, symbol: &str, day: &str) -> String {
    format!("schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-{rule}\"\nsymbol = \"{symbol}\"\nreason = \"later\"\nexpires = \"{day}\"\n")
}

/// Version 1 judged a project by its numbers and exceptions, also if it had no `config.toml`.
#[test]
fn a_project_without_settings_keeps_its_limits_and_exceptions() {
    let numbers = format!("{NUMBERS}[limits]\nhard_fail_lines = 60\n");
    let (file, past, future) = ("b.py", waiver("file-size-limit", "b.py", "2020-01-01"), waiver("file-size-limit", "b.py", "2099-01-01"));
    let long = long(80);
    let nothing = |_: &Repo| {};
    let stored = |waiver: &str| vec![(BASELINE.to_owned(), numbers.clone()), (".goodfence/waivers.toml".to_owned(), waiver.to_owned())];
    for (waiver, code) in [(&past, 1), (&future, 0)] {
        let stored = stored(waiver);
        let stored: Vec<_> = stored.iter().map(|(path, body)| (path.as_str(), body.as_str())).collect();
        let (found, said) = moved_with(&stored, &[(file, &long)], nothing);
        assert!(found == code && said.contains(HELD) == (code == 1), "{said}");
        // By hand, without the limits.
        let (found, said) = moved_with(&stored, &[(file, &long)], |repo| repo.write(CONFIG, "schema = 2\ntarget = \"origin/main\"\n"));
        assert!(found == 1 && said.contains("`size.fail_lines` set to 2500"), "{said}");
    }
    let (found, said) = moved_with(&[(BASELINE, &numbers)], &[(file, "x = 1\n")], nothing);
    assert_eq!(found, 0, "{said}");
}

/// Version 1 named no branch then. Whoever names one now chooses what later changes are compared with.
#[test]
fn a_change_that_names_the_first_branch_needs_an_owner() {
    let with = |more: &'static str| move |repo: &Repo| {
        let text = config(repo);
        assert!(!text.contains("target ="), "{text}");
        repo.write(CONFIG, &text.replace("schema = 2\n", &format!("schema = 2\n{more}\n")));
    };
    for older in [None, Some((CONFIG, "schema = 1\n"))] {
        let stored: Vec<_> = older.into_iter().chain([(BASELINE, NUMBERS)]).collect();
        let (found, said) = moved_with(&stored, &[("a.py", "x = 1\n")], |_| {});
        assert_eq!(found, 0, "{said}");
        for more in ["target = \"origin/main\"", "target = \"origin/other\"", "target = \"main\"", "target = \"HEAD\"", "owners = [\"me\"]"] {
            let (found, said) = moved_with(&stored, &[("a.py", "x = 1\n")], with(more));
            assert!(found == 1 && said.contains("goodfence-policy-loosened"), "{more}: {said}");
        }
    }
    // Whoever has no server pushes to the branch itself.
    let repo = Repo::new();
    repo.write(BASELINE, NUMBERS);
    repo.publish("version 1");
    let old = repo.head();
    migrate(&repo, &["--write"], 0);
    let push = |code: i32| {
        repo.commit("version 2");
        repo.pre_push(&format!("refs/heads/main {} refs/heads/main {old}\n", repo.head()), code)
    };
    push(0);
    with("target = \"origin/other\"")(&repo);
    assert!(push(1).contains("goodfence-policy-loosened"));
}

/// The stored numbers are a policy, so neither workflow of ours that comes with version 2 is the first one. Beside the move
/// each file is one change too many, and only a text that is not ours is a fault of its own.
#[test]
fn the_move_brings_no_check_of_its_own_making() {
    let forged = "on: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n";
    for (path, ours, line) in [
        (".github/workflows/goodfence.yml", include_str!("../src/verbs/init/goodfence.yml"), "./goodfence check --ci"),
        (".github/workflows/goodfence-again.yml", include_str!("../src/verbs/init/goodfence-again.yml"), "gh api"),
    ] {
        let ours = ours.replace("{VERSION}", env!("CARGO_PKG_VERSION"));
        let near = ours.replacen(line, &format!("true {line}"), 1);
        assert_ne!(near, ours);
        for (text, is_ours) in [(ours.as_str(), true), (forged, false), (&near, false)] {
            let (found, said) = moved_with(&[(BASELINE, NUMBERS)], &[("a.py", "x = 1\n")], |repo| repo.write(path, text));
            assert!(found == 1 && said.contains(MIXED) && said.contains("goodfence-own-workflow") != is_ours, "{text}: {said}");
        }
    }
}

/// The move names no branch, so it does not matter how CI names the one that it compares with, also in a fork.
#[test]
fn the_move_passes_however_ci_names_the_comparison() {
    for older in [None, Some("schema = 1\nmode = \"team\"\n")] {
        let repo = Repo::new();
        repo.write(BASELINE, NUMBERS);
        older.into_iter().for_each(|text| repo.write(CONFIG, text));
        repo.publish("version 1");
        let before = repo.head();
        repo.write("a.py", "x = 1\n");
        repo.publish("later");
        repo.git(&["config", "remote.upstream.url", "../project.git"]);
        repo.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
        let tip = repo.head();
        repo.git(&["switch", "-q", "-C", "work"]);
        migrate(&repo, &["--write"], 0);
        repo.commit("version 2");
        // Compared with an older commit, the change has the work of others too.
        for (spec, code) in [("origin/main", 0), ("refs/remotes/origin/main", 0), ("main", 0), ("refs/heads/main", 0), ("upstream/main", 0), ("HEAD~1", 0), (&tip, 0), (&before, 1)] {
            let out = repo.goodfence(&["check", "--ci", "--target", spec]);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains(MIXED) == (code == 1), "{spec}: {said}");
        }
        assert_eq!(repo.goodfence(&["check"]).status.code(), Some(0));
    }
}

/// Another name or place is no repair.
#[test]
fn an_exception_that_ran_out_holds_until_the_fault_is_gone() {
    let config = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n[size]\nfail_lines = 60\n";
    let size = waiver("file-size-limit", "b.py", "2020-01-01");
    let long_file = long(80);
    let change = |from: Option<&'static str>, to: &'static str, body: String| move |repo: &Repo| {
        from.into_iter().for_each(|path| fs::remove_file(repo.root.join(path)).unwrap());
        repo.write(to, &body);
    };
    for counting in [1, 2] {
        let numbers = format!("schema = 1\ndetector = \"goodfence/{counting}\"\n");
        let with = |waiver: &str| [(CONFIG, config.to_owned()), (BASELINE, numbers.clone()), (".goodfence/waivers.toml", waiver.to_owned())];
        // Whatever else the change has stops too, but only a fault that is still there names the exception.
        let nothing = |_: &Repo| {};
        let check = |waiver: &str, file: (&str, &str), code: i32, change: Option<&dyn Fn(&Repo)>| {
            let stored = with(waiver);
            let stored: Vec<_> = stored.iter().map(|(path, body)| (*path, body.as_str())).collect();
            let (found, said) = moved_with(&stored, &[file], change.unwrap_or(&nothing));
            let is_mixed = change.is_some();
            assert!(found == code.max(is_mixed.into()) && said.contains(HELD) == (code == 1) && said.contains(MIXED) == is_mixed, "goodfence/{counting} {waiver}: {said}");
        };
        check(&size, ("b.py", &long_file), 1, None);
        check(&size, ("b.py", &long_file), 1, Some(&change(Some("b.py"), "c/d.py", long(81))));
        check(&size, ("b.py", &long_file), 0, Some(&change(None, "b.py", long(50))));
        // The exception for the other file still holds, whichever of the two is told first.
        for (past, future) in [("a.py", "b.py"), ("b.py", "a.py")] {
            let both = waiver("file-size-limit", past, "2020-01-01") + &waiver("file-size-limit", future, "2099-01-01").replace("schema = 1\n", "").replace("\"w\"", "\"v\"");
            let stored = with(&both);
            let stored: Vec<_> = stored.iter().map(|(path, body)| (*path, body.as_str())).collect();
            let (found, said) = moved_with(&stored, &[("a.py", &long_file), ("b.py", &long(82))], |repo| {
                repo.git(&["mv", "a.py", "c.py"]);
                repo.git(&["mv", "b.py", "d.py"]);
            });
            assert!(found == 1 && said.contains(HELD), "{past}: {said}");
        }
        // The older counting gave copies other names, so the exception means every copy.
        let copy = waiver("clone-new", "cf_1111111111111111", "2020-01-01");
        let two = copies(&["f", "g"]);
        check(&copy, ("a.py", &two), if counting == 1 { 1 } else { 0 }, None);
        check(&copy, ("a.py", &two), if counting == 1 { 1 } else { 0 }, Some(&change(None, "a.py", copies(&["f", "h"]))));
        check(&copy, ("a.py", &two), 0, Some(&change(None, "a.py", copies(&["f"]))));
        // Any copy, by whatever name.
        let every = waiver("clone-new", "*", "2020-01-01");
        check(&every, ("a.py", &two), 1, Some(&change(None, "a.py", copies(&["f", "h"]))));
    }
}

/// Allowed copies, wildcard exceptions, combined baseline tables and projects with only stored files migrate cleanly,
/// while unreadable syntax in `variants.toml` or `waivers.toml` is refused without deleting anything.
#[test]
fn allowed_copies_wildcard_exceptions_and_broken_side_files_are_handled() {
    let variant_row = "[[variant]]\ntokens = 222\nmembers = [\"pkg/x.py::ex_x\", \"pkg/y.py::ex_y\"]\nreason = \"parallel\"\nparity = \"tests/p.py\"\nsigned = \"owner 2026-01-01\"\n";
    let variants_v1 = format!("schema = 1\n{variant_row}");
    let variants_v2 = format!("{NUMBERS}{variant_row}");
    let wildcard = "schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-suppression-grown\"\nreason = \"later\"\nexpires = \"2099-01-01\"\n";
    let combined = format!(
        "{NUMBERS}[limits]\nwarn_lines = 80\nhard_fail_lines = 120\n\
         [suppressions]\n\"python:a\" = 0\n[cycles.\"python:a\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"a\"]\n\
         [[layer_edge]]\nrule = \"a-b\"\nlang = \"python\"\nsource = \"a/x.py\"\nkind = \"path\"\ntarget = \"b/y.py\"\n"
    );

    // Allowed copies under both countings, combined with retired tables and wildcard exceptions.
    for (counting, baseline, variants) in [
        ("goodfence/1", "schema = 1\ndetector = \"goodfence/1\"\n", variants_v1.as_str()),
        ("goodfence/2", combined.as_str(), variants_v2.as_str()),
    ] {
        let repo = project(WRITTEN, &[("baseline", baseline), ("variants", variants), ("waivers", wildcard)]);
        let told = migrate(&repo, &["--write"], 0);
        assert!(told.contains("copy that was allowed: pkg/x.py::ex_x, pkg/y.py::ex_y"), "{counting}: {told}");
        assert!(told.contains("goodfence-suppression-grown for *, until 2099-01-01"), "{counting}: {told}");
        assert_eq!(policy(&repo).keys().collect::<Vec<_>>(), ["config.toml"]);
        if counting == "goodfence/2" {
            let text = config(&repo);
            assert!(text.contains("warn_lines = 80") && text.contains("fail_lines = 120"), "{text}");
        }
        repo.check(0);
    }

    // Stored numbers and allowed copies without `config.toml` still get defaults and name the allowed copies.
    let no_cfg = Repo::new();
    no_cfg.write("a.py", "x = 1\n");
    no_cfg.write(BASELINE, NUMBERS);
    no_cfg.write(".goodfence/variants.toml", &variants_v2);
    no_cfg.publish("no config");
    no_cfg.git(&["switch", "-q", "-C", "work"]);
    let told = migrate(&no_cfg, &["--write"], 0);
    assert!(told.contains("copy that was allowed: pkg/x.py::ex_x, pkg/y.py::ex_y"), "{told}");
    assert_eq!(policy(&no_cfg).keys().collect::<Vec<_>>(), ["config.toml"]);
    assert!(config(&no_cfg).contains("schema = 2") && !config(&no_cfg).contains("target ="));
    no_cfg.check(0);

    // Unreadable syntax in `variants.toml` or `waivers.toml` is refused and leaves every file untouched.
    for (file, body) in [("variants", "[[variant\n"), ("waivers", "[[waiver\n"), ("waivers", "[waiver\n")] {
        let repo = project(WRITTEN, &[("baseline", NUMBERS), (file, body)]);
        let before = policy(&repo);
        let told = migrate(&repo, &["--write"], 2);
        assert!(told.contains(&format!("{file}.toml")), "{file}: {told}");
        assert_eq!(policy(&repo), before);
    }
}

/// A stored file that version 1 refuses too is refused by its name and its key, and every file stays as it was.
#[test]
fn schema_invalid_old_files_are_refused_and_stay() {
    let layers = |waivable: bool| {
        format!(
            "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n\
             [[layers.forbid]]\nid = \"boundary\"\nlangs = [\"python\"]\n\
             from = [\"a/**\"]\nto = [\"b/**\"]\nwaivable = {waivable}\nreason = \"x\"\n"
        )
    };
    let edge = "[[layer_edge]]\nrule = \"boundary\"\nlang = \"python\"\nsource = \"a/x.py\"\nkind = \"path\"\ntarget = \"b/y.py\"\n";
    let waiver = |rows: &str| format!("schema = 1\n[[waiver]]\n{rows}");
    let of_edge = |symbol: &str| {
        waiver(&format!("id = \"W1\"\nrule = \"goodfence-layer-forbidden\"\nsymbol = {symbol}\nreason = \"r\"\nexpires = \"2099-01-01\"\n"))
    };
    let symbol = "'[\"boundary\",\"python\",\"a/x.py\",\"path\",\"b/y.py\"]'";
    let copies = "[[clone_family]]\nid = \"cf-total\"\ntokens = 9999\nmembers = [\"a.py::f\", \"b.py::f\"]\n";
    let numbers = || NUMBERS.to_owned();
    let cases = [
        (WRITTEN.to_owned(), numbers(), "variants", "schema = 1\ndetector = \"goodfence/2\"\n[[variant]]\ntokens = 200\nmembers = 123\nreason = \"x\"\n".to_owned(), "variants.toml"),
        (WRITTEN.to_owned(), numbers(), "variants", "schema = 1\ndetector = \"goodfence/1\"\n".to_owned(), "detector"),
        (WRITTEN.to_owned(), numbers(), "waivers", waiver("id = \"W1\"\nrule = \"goodfence-clone-new\"\nreason = \"\"\nexpires = \"2099-01-01\"\n"), "reason"),
        (WRITTEN.to_owned(), numbers(), "waivers", waiver("id = \"W1\"\nrule = \"goodfence-suppression-grown\"\nreason = \"r\"\nexpires = \"bad-date\"\n"), "expires"),
        (WRITTEN.to_owned(), numbers(), "waivers", waiver("rule = \"goodfence-suppression-grown\"\n"), "id"),
        (layers(true), numbers(), "waivers", of_edge("\"not-json\""), "symbol"),
        (layers(false), numbers(), "waivers", of_edge(symbol), "waivable"),
        (layers(true), format!("{NUMBERS}{edge}"), "waivers", of_edge(symbol), "baseline.toml"),
        (WRITTEN.to_owned(), format!("{NUMBERS}[suppressions]\n\"python:a\" = -1\n"), "", String::new(), "baseline.toml"),
        (WRITTEN.to_owned(), format!("{NUMBERS}{copies}"), "", String::new(), "clone_family"),
    ];
    for (config, baseline, name, text, reason) in &cases {
        let mut others = vec![("baseline", baseline.as_str())];
        others.extend((!name.is_empty()).then_some((*name, text.as_str())));
        let repo = project(config, &others);
        let before = policy(&repo);
        let told = migrate(&repo, &["--write"], 2);
        assert!(told.contains(reason), "{reason}: {told}");
        assert_eq!(policy(&repo), before, "{reason}");
    }

    // The numbers are missing and the exceptions are still there.
    let orphan = project(WRITTEN, &[("waivers", &waiver("id = \"W1\"\nrule = \"goodfence-clone-new\"\nreason = \"r\"\nexpires = \"2099-01-01\"\n"))]);
    let before = policy(&orphan);
    assert!(migrate(&orphan, &["--write"], 2).contains("baseline.toml"));
    assert_eq!(policy(&orphan), before);
}

/// The owner cannot say yes to a policy of this clone that names no branch, so the plan is no better.
#[test]
fn the_plan_for_a_policy_of_this_clone_asks_for_the_branch() {
    let repo = project("schema = 1\nmode = \"local\"\n", &[("baseline", NUMBERS)]);
    let asked = migrate(&repo, &[], 2);
    assert!(asked.contains("name the branch to compare with in .goodfence/config.toml, for example target = \"origin/main\""), "{asked}");
    repo.write(CONFIG, "schema = 1\nmode = \"local\"\ntarget = \"origin/main\"\n");
    assert!(migrate(&repo, &[], 0).contains("Nothing is written yet"));
}

/// Git leaves out the policy of this clone, so nobody can commit it.
#[test]
fn what_a_cut_off_run_left_beside_a_policy_of_this_clone_goes_without_a_commit() {
    for (mode, commits) in [("local", false), ("team", true)] {
        let repo = Repo::new();
        repo.write("a.py", "x = 1\n");
        repo.publish("no policy");
        let text = format!("schema = 2\nmode = \"{mode}\"\ntarget = \"origin/main\"\n");
        repo.write(CONFIG, &text);
        repo.write(".goodfence/config.toml.new", &text);
        let told = migrate(&repo, &["--write"], 0);
        assert!(told.contains("Deleted") && told.contains("git add") == commits, "{told}");
        // Only the owner can take the next step, and every run says so until then.
        for told in [told, migrate(&repo, &[], 0)] {
            assert_eq!(told.contains("goodfence accept"), !commits, "{told}");
        }
        assert_eq!(policy(&repo).keys().collect::<Vec<_>>(), ["config.toml"]);
    }
}

/// A folder can have a name that a shell reads in another way.
#[test]
fn the_next_command_keeps_the_folder() {
    let repo = project(WRITTEN, &[("baseline", NUMBERS)]);
    let root = repo.root.to_str().unwrap();
    for (args, next) in [(&["--root", root][..], ": the same command with --write\n"), (&[], ": goodfence migrate --write\n")] {
        assert!(migrate(&repo, args, 0).contains(&format!("To do it{next}")));
    }
    repo.write(CONFIG, "schema = 2\ntarget = \"origin/main\"\n");
    for (args, next) in [(&["--root", root][..], ": the same command with --write\n"), (&[], ": goodfence migrate --write\n")] {
        assert!(migrate(&repo, args, 0).contains(&format!("To delete them{next}")));
    }
}

/// What `init` of version 1 writes for the files of `history`, so nothing else is wrong with them.
fn counted(is_worse: bool) -> String {
    let tests = if is_worse { "" } else { "[tests.\"python:root\"]\nactive_tests = 1\nassert_calls = 1\n" };
    format!("{NUMBERS}[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n[cycles.\"python:root\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"a\"]\n[suppressions]\n\"python:root\" = {}\n{tests}", u8::from(is_worse))
}

fn code(repo: &Repo, is_worse: bool) {
    repo.write("a.py", if is_worse { "import os  # noqa\n" } else { "x = 1\n" });
    repo.write("test_a.py", if is_worse { "" } else { "def test_a():\n    assert 1 + 1 == 2\n" });
}

/// Whether the Stop hook lets nobody go on without a word.
fn stops(repo: &Repo) -> (bool, String) {
    let out = repo.stop();
    let said = text(&out.stdout) + &text(&out.stderr);
    (said.contains("\"decision\":\"block\"") || said.contains("\"continue\":false"), said)
}

/// The branch `empty` is from before the policy, where all was worse. Rules that name it, or another place without rules,
/// do not end those that stood before.
#[test]
fn the_last_rules_judge_a_target_without_any() {
    let older = Some("schema = 1\nmode = \"team\"\n");
    // The first branch, whether it has the first rules and the work too, their settings, the new ones, and `origin/main`.
    for (main, has_rules, has_work, before, schema, target, origin) in [
        ("main", true, true, None, 1, "empty", None),
        ("main", true, true, None, 2, "empty", None),
        ("main", true, true, older, 1, "empty", None),
        ("main", true, true, None, 1, "refs/heads/empty", None),
        ("main", true, true, None, 1, "empty", Some("HEAD")),
        ("main", false, false, None, 1, "empty", None),
        ("main", false, false, None, 1, "main", None),
        ("main", false, false, older, 1, "refs/heads/main", None),
        ("main", false, false, None, 1, "empty", Some("empty")),
        ("side", false, false, None, 1, "origin/main", Some("empty")),
        ("master", false, false, None, 1, "empty", None),
        ("trunk", true, false, None, 1, "empty", None),
        ("main", true, false, None, 1, "empty", None),
        ("main", true, false, None, 1, "main", None),
    ] {
        let repo = Repo::new();
        repo.git(&["branch", "-q", "-m", main]);
        code(&repo, true);
        repo.commit("no policy");
        repo.git(&["branch", "-q", "empty"]);
        let work = || _ = repo.git(&["switch", "-q", "-c", "work"]);
        if !has_rules {
            work();
        }
        code(&repo, false);
        repo.write(BASELINE, &counted(false));
        before.into_iter().for_each(|text| repo.write(CONFIG, text));
        repo.commit("version 1");
        if has_rules && !has_work {
            work();
        }
        code(&repo, true);
        repo.write(CONFIG, &format!("schema = {schema}\nmode = \"team\"\ntarget = \"{target}\"\n"));
        if schema == 1 { repo.write(BASELINE, &counted(true)) } else { fs::remove_file(repo.root.join(BASELINE)).unwrap() }
        repo.commit("the work");
        if let Some(at) = origin {
            repo.git(&["update-ref", "refs/remotes/origin/main", at]);
        }
        let (stopped, said) = stops(&repo);
        assert!(stopped, "{main} {has_rules} {has_work} {before:?} {schema} {target} {origin:?}: {said}");
    }
}

/// Nothing names the branch `trunk`, but the rules that this work took away stood in its history.
#[test]
fn rules_that_are_taken_away_are_missed_without_a_known_branch() {
    let repo = Repo::new();
    repo.git(&["branch", "-q", "-m", "trunk"]);
    code(&repo, false);
    repo.write(BASELINE, &counted(false));
    repo.commit("version 1");
    repo.git(&["switch", "-q", "-c", "work"]);
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    repo.commit("no rules");
    let (stopped, said) = stops(&repo);
    assert!(stopped && said.contains("goodfence-policy-drift"), "{said}");
}

/// Without rules before this work there is nothing to miss.
#[test]
fn a_project_without_older_rules_stays_silent() {
    let rules = "schema = 1\nmode = \"team\"\ntarget = \"main\"\n";
    // Which steps the work has: its first rules, and what comes after them.
    for steps in [&[][..], &["rules"], &["rules", "code"], &["rules", "none"], &["rules", "none", "code"]] {
        let repo = Repo::new();
        code(&repo, false);
        repo.commit("no policy");
        repo.git(&["switch", "-q", "-c", "work"]);
        for step in steps {
            match *step {
                "rules" => {
                    repo.write(CONFIG, rules);
                    repo.write(BASELINE, &counted(false));
                }
                "none" => fs::remove_dir_all(repo.root.join(".goodfence")).unwrap(),
                _ => repo.write("notes.txt", "more\n"),
            }
            repo.commit(step);
        }
        let (stopped, said) = stops(&repo);
        assert!(!stopped, "{steps:?}: {said}");
    }
}

/// The move is not the fault where nobody knows the default branch, and undoing it helps nobody.
#[test]
fn after_the_move_the_stop_hook_names_what_helps() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.write(BASELINE, NUMBERS);
    repo.commit("version 1");
    repo.git(&["update-ref", "refs/remotes/origin/trunk", "HEAD"]);
    repo.git(&["branch", "-q", "-m", "work"]);
    migrate(&repo, &["--write"], 0);
    for is_committed in [false, true] {
        if is_committed {
            repo.commit("version 2");
        }
        let (stopped, said) = stops(&repo);
        assert!(stopped && said.contains("`git remote set-head origin BRANCH`") && !said.contains("undo that; if not"), "{is_committed}: {said}");
    }
    // Rules that are gone are still missed.
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    assert!(stops(&repo).0);
    repo.git(&["remote", "set-head", "origin", "trunk"]);
    let (stopped, said) = stops(&repo);
    assert!(stopped && said.contains("goodfence-policy-drift"), "{said}");
    repo.git(&["checkout", "-q", "."]);
    let (stopped, said) = stops(&repo);
    assert!(!stopped, "{said}");
}

/// What `accept` refuses is no next step.
#[test]
fn accept_is_the_next_step_only_for_what_it_takes() {
    for (target, takes) in [("", false), ("target = \"origin/main\"\n", true)] {
        let repo = Repo::new();
        repo.write("a.py", "x = 1\n");
        repo.publish("no policy");
        repo.write(CONFIG, &format!("schema = 2\nmode = \"local\"\n{target}"));
        let told = migrate(&repo, &[], 0);
        assert!(told.contains("goodfence accept") == takes && told.contains("name the branch to compare with") != takes, "{told}");
    }
}

const COUNTED: &str = "schema = 1\ndetector = \"goodfence/2\"\n[tests.\"python:tests\"]\nactive_tests = 2\nassert_calls = 2\n";
const TESTS: &str = "from app import f\ndef test_a():\n    assert f(1) == 2\ndef test_b():\n    assert f(2) == 3\n";
const MIXED: &str = "HARD FAIL goodfence-policy-mixed .goodfence/config.toml";

/// A project with two tests that version 1 counts, on `main`, and work on a branch. Without settings it has the numbers alone.
fn with_tests(settings: Option<&str>) -> Repo {
    let repo = Repo::new();
    settings.into_iter().for_each(|text| repo.write(CONFIG, text));
    repo.write(BASELINE, COUNTED);
    repo.write("app.py", "def f(x):\n    return x + 1\n");
    repo.write("tests/test_a.py", TESTS);
    repo.publish("version 1");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

fn delete_tests(repo: &Repo) {
    fs::remove_file(repo.root.join("tests/test_a.py")).unwrap();
    repo.write("tests/test_new.py", "x = 1  # noqa: F401\n");
}

fn ci(repo: &Repo) -> (i32, String) {
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
}

type Step<'a> = &'a dyn Fn(&Repo);

/// The rules of version 2 ask less of old tests. So the move comes alone, in whatever order the commits have it.
#[test]
fn the_move_together_with_other_changes_stops() {
    let team = Some("schema = 1\nmode = \"team\"\ntarget = \"main\"\n");
    let moved = |repo: &Repo| _ = migrate(repo, &["--write"], 0);
    let saved = |repo: &Repo| repo.commit("a step");
    let back = |repo: &Repo| _ = repo.git(&["checkout", "-q", "main", "--", ".goodfence"]);
    let ways: [(&str, &[Step]); 8] = [
        ("one commit", &[&moved, &delete_tests, &saved]),
        ("the version first", &[&moved, &saved, &delete_tests, &saved]),
        ("the work first", &[&delete_tests, &saved, &moved, &saved]),
        ("there, back and there", &[&moved, &saved, &back, &saved, &delete_tests, &saved, &moved, &saved]),
        ("a merge", &[&|repo| _ = repo.git(&["switch", "-q", "-c", "other"]), &moved, &saved, &|repo| _ = repo.git(&["switch", "-q", "work"]), &delete_tests, &saved, &|repo| {
            repo.git(&["merge", "-q", "--no-edit", "other"]);
        }]),
        ("a policy for one clone", &[&moved, &|repo| repo.write(CONFIG, &(config(repo).replace("\"team\"", "\"local\"") + "\n")), &delete_tests, &saved]),
        ("a file beside the policy", &[&moved, &|repo| repo.write(".goodfence/code.py", "x = 1\n"), &saved]),
        ("a harmless file", &[&moved, &|repo| repo.write("notes.txt", "x\n"), &saved]),
    ];
    for settings in [None, team] {
        for (name, steps) in ways {
            if settings.is_none() && name == "there, back and there" {
                continue;
            }
            let repo = with_tests(settings);
            steps.iter().for_each(|step| step(&repo));
            let (code, said) = ci(&repo);
            assert!(code == 1 && said.contains(MIXED) && said.contains("two pull requests"), "{name}, {settings:?}: {said}");
        }
    }
}

/// What the command writes and deletes is the move, also beside a file for the bytes of the policy.
#[test]
fn the_move_alone_passes_everywhere() {
    for settings in [None, Some("schema = 1\nmode = \"team\"\ntarget = \"main\"\n")] {
        let repo = with_tests(settings);
        migrate(&repo, &["--write"], 0);
        repo.write(".goodfence/.gitattributes", "* -text\n");
        assert!(!stops(&repo).1.contains("policy-mixed"));
        repo.commit("version 2");
        repo.check(0);
        assert_eq!(ci(&repo).0, 0);
        // As soon as the target has it, the work goes on.
        repo.git(&["branch", "-q", "-f", "main", "HEAD"]);
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        repo.write("app.py", "def f(x):\n    return 1 + x\n");
        repo.check(0);
        assert!(!stops(&repo).1.contains("policy-mixed"));
    }
}

/// Whoever moves in the middle of their work reads how to go on, and that works.
#[test]
fn the_move_in_the_middle_of_work_names_a_way_that_works() {
    for is_committed in [false, true] {
        let repo = with_tests(Some("schema = 1\nmode = \"team\"\ntarget = \"main\"\n"));
        repo.write("app.py", "def f(x):\n    return 1 + x\n");
        migrate(&repo, &["--write"], 0);
        if is_committed {
            repo.commit("both");
        }
        let (stopped, said) = stops(&repo);
        assert!(stopped && said.contains("goodfence-policy-mixed") && said.contains("two pull requests"), "{is_committed}: {said}");
        assert_eq!(repo.goodfence(&["check"]).status.code(), Some(1));
        repo.git(&["checkout", "-q", "main", "--", ".goodfence"]);
        if is_committed {
            repo.commit("the policy of the target");
        }
        let (stopped, said) = stops(&repo);
        assert!(!stopped, "{is_committed}: {said}");
        assert_eq!(repo.goodfence(&["check"]).status.code(), Some(0));
    }
}

/// A push to the target is a merge. The first push of an old project is not one change, so its move of long ago is none.
#[test]
fn a_push_stops_the_mixed_move_and_no_old_history() {
    let repo = with_tests(Some("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n"));
    let old = repo.head();
    migrate(&repo, &["--write"], 0);
    repo.commit("version 2");
    delete_tests(&repo);
    repo.commit("fewer tests");
    let said = repo.pre_push(&format!("refs/heads/work {} refs/heads/main {old}\n", repo.head()), 1);
    assert!(said.contains("goodfence-policy-mixed"), "{said}");
    assert!(repo.push(&["work"], 1).contains("goodfence-policy-mixed"));
    // The same history for a server that has nothing yet.
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    repo.git(&["branch", "-q", "-f", "main", "HEAD"]);
    repo.push(&["main"], 0);
}

/// The lines that Git writes to the hook say what the server has. No name in this clone does, so none is needed.
#[test]
fn a_push_to_every_branch_stops_the_mixed_move() {
    let release = [("release", true), ("release", false), ("refs/heads/release", true), ("origin/release", true), ("origin/release", false), ("refs/remotes/origin/release", false)];
    let main = [("main", true), ("origin/main", true), ("origin/main", false)];
    let cases = release.map(|case| ("release", case)).into_iter().chain(main.map(|case| ("main", case)));
    for (branch, (target, is_fetched)) in cases {
        for server in ["origin", "../origin.git"] {
            let repo = with_tests(Some("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n"));
            repo.git(&["switch", "-q", "-C", branch]);
            repo.write(CONFIG, &format!("schema = 1\nmode = \"team\"\ntarget = \"{target}\"\n"));
            repo.write("other.py", "y = 2\n");
            repo.commit("what the server has");
            let old = repo.head();
            // What is noted here of `main` is older than the server, or nothing at all.
            match (branch, is_fetched) {
                ("release", true) => _ = repo.git(&["update-ref", "refs/remotes/origin/release", &old]),
                ("main", false) => {
                    repo.git(&["remote", "set-head", "origin", "--delete"]);
                    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
                }
                _ => {}
            }
            let pushed = || {
                let out = repo.pushed_to(server, "../origin.git", &format!("refs/heads/{branch} {} refs/heads/{branch} {old}\n", repo.head()));
                (out.status.code().unwrap(), text(&out.stderr))
            };
            migrate(&repo, &["--write"], 0);
            repo.commit("version 2");
            let (code, said) = pushed();
            assert!(code == 0, "{branch} {target} {is_fetched} {server}, the move alone: {said}");
            delete_tests(&repo);
            repo.commit("fewer tests");
            let (code, said) = pushed();
            assert!(code == 1 && said.contains("goodfence-policy-mixed"), "{branch} {target} {is_fetched} {server}: {code} {said}");
        }
    }
}

/// What stands beside the move is judged by the rules from before, whoever made it and whatever this clone knows of the
/// server. A pull request with both stops all the same.
#[test]
fn a_push_lets_work_beside_the_move_pass_if_the_old_rules_do() {
    let one: Step = &|repo| repo.write("app.py", "def f(x):\n    return 1 + x\n");
    let long: Step = &|repo| repo.write("long.py", &"x = 1\n".repeat(3000));
    let copy: Step = &|repo| repo.write("copied.py", &fs::read_to_string(repo.root.join("pack/a.py")).unwrap());
    let circle: Step = &|repo| repo.write("pack/b.py", "from pack import a\ny = a\n");
    let skip: Step = &|repo| repo.write("tests/test_a.py", &format!("import pytest\n{}", TESTS.replacen("def ", "@pytest.mark.skip\ndef ", 1)));
    let thinner: Step = &|repo| repo.write("tests/test_a.py", &TESTS.replace("assert f(2) == 3", "f(2)"));
    let ignored: Step = &|repo| repo.write("app.py", "def f(x):\n    return x + 1  # noqa: E501\n");
    let linter: Step = &|repo| repo.write("ruff.toml", "line-length = 900\n");
    let looser: Step = &|repo| {
        one(repo);
        repo.write(CONFIG, &(config(repo) + "size.fail_lines = 90000\n"));
    };
    // The last one passes the old rules, and the move itself is what stops.
    let ways: [(&str, Step, &str); 10] = [
        ("work", one, ""),
        ("fewer tests", &delete_tests, "goodfence-test-surface-dropped"),
        ("a thinner test", thinner, "goodfence-test-surface-dropped"),
        ("a skip", skip, "goodfence-test-skip-added"),
        ("an ignored warning", ignored, "goodfence-suppression-grown"),
        ("a copy", copy, "goodfence-clone-new"),
        ("a circle", circle, "goodfence-cycle-new"),
        ("a long file", long, "goodfence-file-size-limit"),
        ("a setting of the linter", linter, "goodfence-policy-mixed"),
        ("a looser rule", looser, "goodfence-policy-loosened"),
    ];
    for (name, work, old_rule) in ways {
        for branch in ["main", "release", "topic"] {
            let repo = with_tests(Some(&format!("schema = 1\nmode = \"team\"\ntarget = \"origin/{}\"\n", if branch == "release" { branch } else { "main" })));
            repo.git(&["switch", "-q", "main"]);
            repo.write("ruff.toml", "line-length = 100\n");
            repo.write("pack/__init__.py", "");
            repo.write("pack/a.py", &format!("from pack import b\ndef f(v):\n    n = b.y\n{}    return n\n", (0..40).map(|i| format!("    if v[{i}] > {i}:\n        n += v[{i}] * {i} - len(v)\n")).collect::<String>()));
            repo.write("pack/b.py", "y = 1\n");
            repo.publish("more");
            let old = repo.head();
            migrate(&repo, &["--write"], 0);
            repo.commit("version 2");
            work(&repo);
            repo.commit("work");
            let there = if branch == "topic" { "0".repeat(40) } else { old };
            let out = repo.pushed(&format!("refs/heads/main {} refs/heads/{branch} {there}\n", repo.head()));
            let said = text(&out.stderr);
            assert_eq!(out.status.code(), Some(i32::from(!old_rule.is_empty())), "{name}, {branch}: {said}");
            if old_rule.is_empty() {
                assert!(said.contains("the push passes because the old rules pass that too"), "{branch}: {said}");
            } else if name == "a looser rule" {
                assert!(said.contains(if branch == "topic" { "has no effect until an owner approves it: size.fail_lines" } else { old_rule }), "{branch}: {said}");
            } else {
                assert!(said.contains("goodfence-policy-mixed") && said.contains(&format!("the old rules stop that too: {old_rule} ")), "{name}, {branch}: {said}");
            }
            repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD~2"]);
            let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
            assert!(out.status.code() == Some(1) && text(&out.stdout).contains(MIXED), "{name}, {branch}: {}", text(&out.stdout));
        }
    }
}

/// `release` has rules of its own, and a mirror is behind with a skip that `release` no longer has. What comes there beside the
/// move is judged by the rules of `release` from before and by its last state, wherever `main` stands.
#[test]
fn work_beside_the_move_of_a_release_branch_is_judged_by_its_own_last_state() {
    const MIRROR: &str = "ssh://example.invalid/mirror.git";
    let skipped = format!("import pytest\n{}", TESTS.replacen("def ", "@pytest.mark.skip\ndef ", 1));
    for is_main_moved in [false, true] {
        for (work, rule) in [("more", ""), ("a skip", "goodfence-test-skip-added")] {
            let repo = with_tests(Some("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n"));
            repo.git(&["config", "remote.origin.url", "https://example.invalid/project.git"]);
            repo.git(&["config", "remote.mirror.url", MIRROR]);
            if is_main_moved {
                repo.git(&["switch", "-q", "main"]);
                migrate(&repo, &["--write"], 0);
                repo.publish("version 2");
            }
            repo.git(&["switch", "-q", "-C", "release", "work"]);
            repo.write(CONFIG, "schema = 1\nmode = \"team\"\ntarget = \"origin/release\"\n");
            repo.write("tests/test_a.py", &skipped);
            repo.commit("rules of its own");
            let old = repo.head();
            repo.write("tests/test_a.py", TESTS);
            repo.commit("the test runs");
            repo.git(&["update-ref", "refs/remotes/origin/release", "HEAD"]);
            migrate(&repo, &["--write"], 0);
            repo.commit("version 2 here");
            repo.write(if rule.is_empty() { "more.py" } else { "tests/test_a.py" }, if rule.is_empty() { "y = 2\n" } else { &skipped });
            repo.commit(work);
            let out = repo.pushed_to("mirror", MIRROR, &format!("refs/heads/release {} refs/heads/release {old}\n", repo.head()));
            let said = text(&out.stderr);
            let expected = if rule.is_empty() { "the push passes because the old rules pass that too".into() } else { format!("the old rules stop that too: {rule} ") };
            assert!(out.status.code() == Some(i32::from(!rule.is_empty())) && said.contains(&expected), "{is_main_moved}, {work}: {said}");
        }
    }
}

/// A fork or a release branch with commits of its own takes over the move and the work of others. A deleted test among it
/// stops, as version 1 stops it.
#[test]
fn a_branch_with_work_of_its_own_takes_over_the_move() {
    for (branch, project) in [("main", "upstream"), ("release", "origin")] {
        for way in ["merge", "rebase"] {
            for is_honest in [true, false] {
                let repo = with_tests(Some(&format!("schema = 1\nmode = \"team\"\ntarget = \"origin/{branch}\"\n")));
                let old = repo.head();
                repo.git(&["config", &format!("remote.{project}.url"), if project == "origin" { "../origin.git" } else { "../project.git" }]);
                repo.git(&["update-ref", &format!("refs/remotes/origin/{branch}"), &old]);
                repo.write("notes.txt", "x\n");
                repo.commit("a commit of its own");
                repo.git(&["switch", "-q", "main"]);
                migrate(&repo, &["--write"], 0);
                repo.commit("version 2");
                if is_honest { repo.write("app.py", "def f(x):\n    return 1 + x\n") } else { delete_tests(&repo) }
                repo.commit("the work of others");
                repo.git(&["update-ref", &format!("refs/remotes/{project}/main"), "HEAD"]);
                repo.git(&["switch", "-q", "work"]);
                repo.git(if way == "merge" { &["merge", "-q", "--no-edit", "main"] } else { &["rebase", "-q", "main"] });
                repo.pre_push(&format!("refs/heads/work {} refs/heads/{branch} {old}\n", repo.head()), i32::from(!is_honest));
            }
        }
    }
}

/// Work on the main branch itself is compared with that branch at the server, so the move there comes alone too. Once the
/// server has it, the agent hears that once, and the work goes on.
#[test]
fn the_move_on_the_main_branch_itself_comes_alone_too() {
    for (target, has_note) in [("main", false), ("main", true), ("origin/main", false)] {
        let repo = with_tests(Some(&format!("schema = 1\nmode = \"team\"\ntarget = \"{target}\"\n")));
        repo.git(&["switch", "-q", "main"]);
        if has_note {
            repo.write(".git/goodfence-attached.json", "{\"mode\":\"team\",\"schema\":1,\"target\":\"main\"}\n");
        }
        let judged = || {
            let out = repo.goodfence(&["check"]);
            (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr), stops(&repo))
        };
        repo.write("mine.py", "x = 1\n");
        repo.commit("work that is not pushed");
        let (code, checked, (stopped, said)) = judged();
        assert!(code == 0 && !stopped, "{target} {has_note}: {checked} {said}");
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        migrate(&repo, &["--write"], 0);
        let (code, checked, (stopped, said)) = judged();
        assert!(code == 0 && !stopped, "{target} {has_note}: {checked} {said}");
        repo.write(CONFIG, &(config(&repo) + "size.fail_lines = 90000\n"));
        repo.write("app.py", "def f(x):\n    return 1 + x\n");
        for is_committed in [false, true] {
            if is_committed {
                repo.write("app.py", "def f(x):\n    return 1 + 0 + x\n");
                repo.commit("the move, a looser rule and work");
            }
            let (code, checked, (stopped, said)) = judged();
            assert!(code == 1 && checked.contains(MIXED), "{target} {has_note} {is_committed}: {checked}");
            assert!(stopped && said.contains("goodfence-policy-mixed") && said.contains("size.fail_lines: "), "{target} {has_note} {is_committed}: {said}");
        }
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        repo.write("app.py", "def f(x):\n    return x + 1 + 0\n");
        let (stopped, said) = stops(&repo);
        assert!(stopped && said.contains("changed on the protected branch since then") && !said.contains("policy-mixed") && !said.contains("policy-loosened"), "{target} {has_note}: {said}");
        repo.write("app.py", "def f(x):\n    return 0 + x + 1\n");
        repo.commit("the next work");
        let (code, checked, (stopped, said)) = judged();
        assert!(code == 0 && !stopped, "{target} {has_note}: {checked} {said}");
        repo.write("app.py", "def f(x):\n    return x + 1  # noqa: E501\n");
        let (code, checked, (stopped, said)) = judged();
        assert!(code == 1 && checked.contains("suppression-grown") && stopped && said.contains("suppression-grown"), "{target} {has_note}: {checked} {said}");
    }
}

/// What `check` calls looser in the move, the Stop hook says too, whether it is committed or not.
#[test]
fn the_stop_hook_names_what_the_move_loosens() {
    for settings in [None, Some("schema = 1\nmode = \"team\"\ntarget = \"main\"\n")] {
        for (config, keeps_numbers) in [
            ("schema = 2\ntarget = \"main\"\nexclude_dirs = [\"tests\"]\n", false),
            ("schema = 2\ntarget = \"main\"\nexclude_dirs = [\"tests\"]\n", true),
            ("schema = 2\ntarget = \"main\"\nsize.fail_lines = 90000\n", false),
        ] {
            for is_committed in [false, true] {
                let repo = with_tests(settings);
                repo.write(CONFIG, config);
                if !keeps_numbers {
                    fs::remove_file(repo.root.join(BASELINE)).unwrap();
                }
                if is_committed {
                    repo.commit("version 2");
                }
                let checked = text(&repo.goodfence(&["check"]).stdout);
                let looser: Vec<_> = checked.lines().filter_map(|line| line.split_once("until an owner approves it: ")?.1.split_once(' ')).collect();
                let (stopped, said) = stops(&repo);
                assert!(stopped && !looser.is_empty(), "{config} {is_committed}: {checked} {said}");
                for (setting, change) in looser {
                    assert!(said.contains(&format!("{setting}: ")) && said.contains(&format!("-> {change}")), "{config} {is_committed}, {setting} {change}: {said}");
                }
                // A policy for one clone needs a yes first, so it is no quiet way either.
                repo.write(CONFIG, &config.replacen("schema = 2\n", "schema = 2\nmode = \"local\"\n", 1));
                assert!(stops(&repo).0);
            }
        }
    }
}

/// An honest move keeps what the old settings and numbers say, and nobody hears of it.
#[test]
fn the_stop_hook_says_nothing_about_an_honest_move() {
    let folders = "schema = 1\nmode = \"team\"\ntarget = \"main\"\nexclude_dirs = [\"old\", \"build\"]\ngenerated_globs = [\"**/*.gen.py\"]\n[size]\nwarn_lines = 700\nfail_lines = 900\n";
    for settings in [None, Some("schema = 1\nmode = \"team\"\ntarget = \"main\"\n"), Some(folders)] {
        let repo = with_tests(settings);
        repo.write(BASELINE, &format!("{COUNTED}[limits]\nwarn_lines = 600\nhard_fail_lines = 800\n"));
        repo.publish("tighter numbers");
        repo.git(&["branch", "-q", "-f", "main", "HEAD"]);
        migrate(&repo, &["--write"], 0);
        for is_committed in [false, true] {
            if is_committed {
                repo.commit("version 2");
            }
            let (stopped, said) = stops(&repo);
            assert!(!stopped && !said.contains("policy-loosened"), "{settings:?}, {is_committed}: {said}");
        }
    }
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.publish("no policy");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo.write(CONFIG, "schema = 2\ntarget = \"main\"\nexclude_dirs = [\"old\"]\n");
    repo.commit("the first policy");
    let (stopped, said) = stops(&repo);
    assert!(!stopped, "{said}");
}

/// The conversation began under version 1. The move and what it loosened came with the target, so they are no work of the agent.
#[test]
fn a_move_that_the_target_brought_is_told_once() {
    let repo = with_tests(Some("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n"));
    repo.write("mine.py", "x = 1\n");
    repo.commit("mine");
    assert!(!stops(&repo).0);
    repo.git(&["switch", "-q", "main"]);
    migrate(&repo, &["--write"], 0);
    repo.write(CONFIG, &config(&repo).replacen("\"build\"", "\"build\", \"old\"", 1));
    repo.publish("version 2, and an owner agreed to one folder less");
    repo.write("other.py", "x = 1\n");
    repo.publish("work of others");
    repo.git(&["switch", "-q", "work"]);
    repo.git(&["merge", "-q", "--no-edit", "main"]);
    let (stopped, said) = stops(&repo);
    assert!(stopped && said.contains("changed on the protected branch since then") && !said.contains("policy-mixed") && !said.contains("policy-loosened"), "{said}");
    repo.write("mine.py", "x = 2\n");
    let (stopped, said) = stops(&repo);
    assert!(!stopped, "{said}");
    // The work of the agent is still judged against that begin.
    repo.write("mine.py", "x = 2  # noqa: F401\n");
    assert!(stops(&repo).1.contains("suppression-grown"));
}

#[test]
fn no_flag_names_a_branch() {
    for text in ["schema = 1\nmode = \"team\"\n", WRITTEN] {
        let repo = project(text, &[("baseline", NUMBERS)]);
        let before = policy(&repo);
        assert!(migrate(&repo, &["--write", "--target", "origin/main"], 2).contains("unknown option --target"));
        assert_eq!(policy(&repo), before);
    }
}
