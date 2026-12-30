use super::*;
use crate::{
    authority::{Config, FILES},
    verbs::import_session::tests::Project,
};
use std::fs;

const POLICY: &str = "schema = 1\nmode = \"team\"\nlanguages = [\"csharp\"]\n";
const MARKER: &str = "Assets/Game.asmdef";
const MANUAL: &str = "\n[[layers.forbid]]\nid = \"custom\"\nlangs = [\"csharp\"]\nfrom = [\"Tools/**\"]\nto = [\"Assets/**\"]\nreason = \"Extra rule.\"\n";

fn project() -> Project {
    let project = Project::with(&[
        (FILES[0], POLICY),
        (MARKER, r#"{"name":"Game","references":["Missing"]}"#),
        ("Assets/Player.cs", "class Player {}"),
    ]);
    project.init();
    project
}

fn run(project: &Project, purpose: Purpose, code: i32) -> Answer {
    let answer = execute(&project.root, purpose, || ()).unwrap();
    assert_eq!(answer.code, code, "{answer:?}");
    // Only then may its lines be lost.
    assert_eq!(answer.done, purpose == Purpose::Write && code == 0, "{answer:?}");
    answer
}

fn refusal(project: &Project, purpose: Purpose) -> String {
    execute(&project.root, purpose, || ()).unwrap_err().message
}

fn says(answer: &Answer, part: &str) -> bool {
    answer.lines.iter().any(|line| line.contains(part))
}

#[test]
fn a_proposal_is_a_policy_and_changes_nothing() {
    let project = project();
    let answer = run(&project, Purpose::Propose, 0);
    let config = Config::parse(&[(FILES[0].to_owned(), answer.tables.clone().into_bytes())].into()).unwrap();
    assert!(config.layers().csharp.as_ref().unwrap().unity);
    assert_eq!(config.rules(), managed_rules());
    for line in ["assemblies=1 scripts=1 references=1", "runtime source=2 destination=2", "unresolved external Assets/Game.asmdef:1 Missing", "unresolved=1 notices=0"] {
        assert!(says(&answer, line), "{line}: {answer:?}");
    }
    assert_eq!(project.policy(), POLICY);

    // The rules are the same for every project, whatever its assemblies are.
    project.put(MARKER, r#"{"name":"Different","references":["UnityEditor"]}"#);
    let other = run(&project, Purpose::Propose, 0);
    assert_eq!(other.tables, answer.tables);
    assert!(says(&other, "unresolved=0"));
}

#[test]
fn a_rule_is_written_as_it_is_read() {
    let [editor, ..] = managed_rules();
    let odd = crate::graph::Rule {
        id: "odd \"name\"".into(),
        except_from: vec!["\u{e4}/**".into()],
        dev: false,
        waivable: true,
        to_role: None,
        ..editor
    };
    let rules = [&managed_rules()[..], &[odd]].concat();
    #[derive(serde::Deserialize)]
    struct Written {
        layers: Layers,
    }
    let read: Written = toml::from_str(&tables::rules(&rules)).unwrap();
    assert_eq!(read.layers.forbid, rules);
}

#[test]
fn writing_appends_once_and_is_verified_from_the_commit() {
    for policy in [format!("{POLICY}{MANUAL}# preserve this"), format!("{POLICY}{MANUAL}").replace('\n', "\r\n")] {
        let project = project();
        project.put(FILES[0], &policy);
        project.commit();
        assert!(says(&run(&project, Purpose::Verify, 1), "review Unity disabled"));

        let written = run(&project, Purpose::Write, 0);
        assert!(says(&written, "Config updated.") && written.tables.is_empty());
        let config = project.policy();
        let end = if policy.contains('\r') { "\r\n" } else { "\n" };
        assert!(config.starts_with(&policy) && config.ends_with(end));
        assert_eq!(config.matches('\n').count(), config.matches(end).count());
        assert_eq!(config.matches("[[layers.forbid]]").count(), 5);

        let time = || fs::metadata(project.root.join(FILES[0])).unwrap().modified().unwrap();
        let before = time();
        assert!(says(&run(&project, Purpose::Write, 0), "Config already matches."));
        assert_eq!((project.policy(), time()), (config, before));

        assert!(says(&run(&project, Purpose::Verify, 1), "review worktree-policy"));
        project.commit();
        assert!(says(&run(&project, Purpose::Verify, 0), "verified"));
        // What is not in the commit does not count.
        project.put(MARKER, "{");
        run(&project, Purpose::Verify, 0);
        assert!(refusal(&project, Purpose::Propose).contains("Assets/Game.asmdef: unity-json"));
    }
}

#[test]
fn settings_that_a_person_wrote_stay() {
    let project = project();
    let policy = format!("{POLICY}[layers.csharp]\nunity = true\nexternal_assemblies = [\"Missing\"]\n{MANUAL}");
    project.put(FILES[0], &policy);
    project.commit();
    // Unity is on, and nothing keeps the editor out of the game yet.
    assert!(says(&run(&project, Purpose::Verify, 1), "review managed rules"));
    assert!(says(&run(&project, Purpose::Write, 0), "unresolved=0"));
    let written = project.policy();
    assert!(written.starts_with(&policy) && written.matches("[layers.csharp]").count() == 1);
    project.commit();
    run(&project, Purpose::Verify, 0);
}

#[test]
fn only_what_the_policy_lacks_is_shown_for_pasting() {
    let project = project();
    let tables = run(&project, Purpose::Propose, 0).tables;
    let (settings, rules) = tables.split_at(tables.find("[[layers.forbid]]").unwrap());
    for (there, shown) in [(tables.clone(), ""), (format!("{settings}{MANUAL}"), rules)] {
        let policy = format!("{POLICY}{there}");
        project.put(FILES[0], &policy);
        let answer = run(&project, Purpose::Propose, 0);
        assert_eq!(answer.tables, shown);
        assert_eq!(says(&answer, "has these rules already"), shown.is_empty());
        project.put(FILES[0], policy + &answer.tables);
        project.commit();
        run(&project, Purpose::Verify, 0);
    }
}

#[cfg(unix)]
#[test]
fn the_policy_keeps_its_rights() {
    use std::os::unix::fs::PermissionsExt;
    for rights in [0o600, 0o640, 0o755] {
        let project = project();
        let path = project.root.join(FILES[0]);
        fs::set_permissions(&path, fs::Permissions::from_mode(rights)).unwrap();
        run(&project, Purpose::Write, 0);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, rights);
    }
}

#[test]
fn only_what_a_killed_run_left_is_deleted_and_both_are_told() {
    let project = project();
    run(&project, Purpose::Write, 0);
    let written = project.policy();
    let place = |name: &str| format!(".goodfence/{name}");
    // The same name can belong to somebody: an empty file, a copy of the old policy, notes.
    let others = [(".gf-tmp-7-1", ""), (".gf-tmp-7-2", POLICY), (".gf-tmp-7-3", "notes"), (".gf-tmp-x", &written[..]), ("copy.toml", &written[..])];
    let names = |project: &Project| {
        let mut names: Vec<_> = fs::read_dir(project.root.join(".goodfence")).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    };
    project.put(FILES[0], POLICY);
    others.iter().for_each(|(name, text)| project.put(&place(name), text));
    project.put(&place(".gf-tmp-7-0"), &written);
    project.commit();
    let before = names(&project);
    run(&project, Purpose::Propose, 0);
    assert_eq!(names(&project), before, "a proposal changes no file");

    let answer = run(&project, Purpose::Write, 0);
    assert_eq!(project.policy(), written);
    assert_eq!(names(&project), [".gf-tmp-7-1", ".gf-tmp-7-2", ".gf-tmp-7-3", ".gf-tmp-x", "config.toml", "copy.toml"]);
    assert!(says(&answer, "Deleted .goodfence/.gf-tmp-7-0: a run that was cut off left it."), "{answer:?}");
    for (name, _) in &others[..3] {
        assert!(says(&answer, &format!(".goodfence/{name} looks like the rest of a run")), "{answer:?}");
    }
    // A copy of the policy that was there before this run can be somebody's own.
    project.put(&place(".gf-tmp-8-0"), &written);
    assert!(says(&run(&project, Purpose::Write, 0), ".goodfence/.gf-tmp-8-0 looks like the rest of a run"));
    assert!(project.root.join(place(".gf-tmp-8-0")).exists());
}

#[cfg(all(unix, feature = "failpoints"))]
#[test]
fn the_folder_is_written_to_the_disk_with_the_new_policy_in_it() {
    use std::sync::{Arc, Mutex};
    let _serial = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let project = project();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (log, path, writer) = (seen.clone(), project.root.join(FILES[0]), std::thread::current().id());
    crate::failpoints::install("atomic_write_folder_synced", Box::new(move |_| {
        if std::thread::current().id() == writer {
            log.lock().unwrap().push(fs::read_to_string(&path).unwrap());
        }
    }));
    let result = execute(&project.root, Purpose::Write, || ());
    crate::failpoints::clear("atomic_write_folder_synced");
    result.unwrap();
    assert_eq!(seen.lock().unwrap().last(), Some(&project.policy()));
}

#[test]
fn a_policy_that_does_not_fit_is_never_written_over() {
    let project = project();
    let many = |count| (0..count).map(|i| MANUAL.replace("custom", &format!("manual-{i}"))).collect::<String>();
    for (tables, reason) in [
        (format!("[layers.csharp]\nunity = false\n{MANUAL}"), "manual replacement"),
        (format!("[layers.csharp]\nexternal_assemblies = [\"Example\"]\n{MANUAL}"), "manual replacement"),
        (MANUAL.replace("custom", "unity-legacy"), "conflicting unity- rule"),
        (many(253), "policy-limit"),
        ("[layers]\nforbid = []\n".into(), "cannot append"),
    ] {
        let policy = POLICY.to_owned() + &tables;
        project.put(FILES[0], &policy);
        let written = run(&project, Purpose::Write, 1);
        assert!(says(&written, reason) && written.tables.is_empty(), "{reason}: {written:?}");
        let proposed = run(&project, Purpose::Propose, 1);
        assert!(says(&proposed, reason) && proposed.tables.starts_with("# Partial proposal"), "{reason}: {proposed:?}");
        assert_eq!(project.policy(), policy);
    }
    project.put(FILES[0], POLICY.to_owned() + &many(252));
    run(&project, Purpose::Write, 0);

    project.put(FILES[0], POLICY.replace("csharp", "python"));
    assert!(says(&run(&project, Purpose::Propose, 1), "C# disabled"));
    assert!(refusal(&project, Purpose::Write).contains("`languages`"));
    fs::remove_file(project.root.join(FILES[0])).unwrap();
    assert!(refusal(&project, Purpose::Write).contains("existing config"));
    run(&project, Purpose::Propose, 0);
    assert!(!project.root.join(FILES[0]).exists());
}

#[test]
fn a_part_of_the_rules_is_refused_with_the_way_out() {
    let project = project();
    run(&project, Purpose::Write, 0);
    let good = project.policy();
    for broken in [
        good.rsplit_once("[[layers.forbid]]").unwrap().0.to_owned(),
        good.replace("editor code.", "different code."),
        good.clone() + "waivable = true\n",
        good.clone() + &MANUAL.replace("custom", "unity-custom"),
    ] {
        project.put(FILES[0], &broken);
        project.commit();
        for purpose in [Purpose::Propose, Purpose::Write, Purpose::Verify] {
            let refusal = refusal(&project, purpose);
            assert!(refusal.contains("remove the rules `unity-...`"), "{refusal}");
        }
        assert_eq!(project.policy(), broken);
    }
    // What the refusal says works, with a rule of the owner for C# and without one.
    let settings = &good[..good.find("[[layers.forbid]]").unwrap()];
    for (rest, rules) in [(POLICY.to_owned(), 4), (format!("{settings}{MANUAL}"), 5)] {
        project.put(FILES[0], &rest);
        run(&project, Purpose::Write, 0);
        assert_eq!(project.policy().matches("[[layers.forbid]]").count(), rules);
        project.commit();
        run(&project, Purpose::Verify, 0);
    }
}

#[test]
fn what_changes_before_the_end_refuses_the_run() {
    type Change = fn(&Project);
    let changes: [(&str, Change); 5] = [
        ("commit", |p| p.git(&["commit", "-q", "--allow-empty", "-m", "y"])),
        ("assembly", |p| p.put(MARKER, r#"{"name":"Changed"}"#)),
        ("new script", |p| p.put("Assets/Extra.cs", "")),
        ("waivers", |p| p.put(FILES[3], "schema = 1\n")),
        ("config", |p| p.put(FILES[0], p.policy() + "# somebody else\n")),
    ];
    for (what, change) in changes {
        for purpose in [Purpose::Propose, Purpose::Verify, Purpose::Write] {
            let project = project();
            let mut after = String::new();
            let result = execute(&project.root, purpose, || {
                change(&project);
                after = project.policy();
            });
            assert!(result.is_err(), "{what} {purpose:?}");
            assert_eq!(project.policy(), after, "{what} {purpose:?}");
        }
    }
}

#[cfg(feature = "failpoints")]
#[test]
fn the_old_policy_is_in_place_until_the_new_one_is_complete() {
    use std::sync::{Arc, Mutex};
    let _serial = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let project = project();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (log, folder, writer) = (seen.clone(), project.root.join(".goodfence"), std::thread::current().id());
    crate::failpoints::install("atomic_write_before_rename", Box::new(move |_| {
        // The other tests write at the same time.
        if std::thread::current().id() == writer {
            let mut texts: Vec<_> = fs::read_dir(&folder).unwrap().map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap()).collect();
            texts.sort_by_key(String::len);
            log.lock().unwrap().extend(texts);
        }
    }));
    let result = execute(&project.root, Purpose::Write, || ());
    crate::failpoints::clear("atomic_write_before_rename");
    result.unwrap();
    assert_eq!(*seen.lock().unwrap(), [POLICY.to_owned(), project.policy()]);
}

#[test]
fn a_broken_project_is_refused_with_the_file_and_without_its_text() {
    let project = project();
    project.put(MARKER, r#"{"name":"Game","references":["Other"]}"#);
    project.put("Assets/Other/Other.asmdef", r#"{"name":"Other","references":["Game"]}"#);
    let refused = refusal(&project, Purpose::Propose);
    assert!(refused.contains("unity-assembly-cycle ('Game', 'Other')"), "{refused}");
    project.put("Assets/Other/Other.asmdef", r#"{"name":"Other","secret":"DO_NOT_PRINT"}"#);
    let refused = refusal(&project, Purpose::Write);
    assert!(refused.contains("Assets/Other/Other.asmdef") && !refused.contains("DO_NOT_PRINT"), "{refused}");
    // A long name does not fill the terminal.
    project.put("Assets/Other/Other.asmdef", r#"{"name":"Other"}"#);
    project.put("Assets/More/More.asmdef", format!(r#"{{"name":"More","references":["{}"]}}"#, "x".repeat(8000)));
    let shown = run(&project, Purpose::Propose, 0);
    assert!(says(&shown, "unresolved=1"));
    assert!(shown.lines.iter().all(|line| line.len() < 1024), "{shown:?}");
    assert_eq!(project.policy(), POLICY);

    let empty = Project::with(&[(FILES[0], POLICY), ("Packages/manifest.json", "{\"dependencies\":{}}")]);
    assert!(refusal(&empty, Purpose::Propose).contains("Assets: unity-missing-assets"));
}

#[cfg(unix)]
#[test]
fn an_assembly_behind_a_link_is_refused() {
    let project = project();
    fs::remove_file(project.root.join(MARKER)).unwrap();
    std::os::unix::fs::symlink("Player.cs", project.root.join(MARKER)).unwrap();
    assert!(refusal(&project, Purpose::Write).contains("Assets/Game.asmdef: symlink"));
    assert_eq!(project.policy(), POLICY);
}

#[test]
fn a_script_is_not_read() {
    let project = project();
    project.put("Assets/Player.cs", b"\xff\0");
    run(&project, Purpose::Propose, 0);
}

#[test]
fn a_person_learns_which_roles_are_not_certain() {
    let project = project();
    assert!(!says(&run(&project, Purpose::Propose, 0), "count as"));
    project.put("Assets/Tool/Tool.asmdef", r#"{"name":"Tool","includePlatforms":["Editor"]}"#);
    project.put("Assets/Tool/Link/Link.asmref", r#"{"reference":"UnityEditor"}"#);
    project.put("Assets/Tool/Link/A.cs", "");
    let joined = run(&project, Purpose::Propose, 0);
    assert!(says(&joined, "Assets/Tool/Link/Link.asmref joins UnityEditor, which is not in the repository"), "{joined:?}");

    // An assembly in `Assets` reaches every folder below it, so nothing is open there.
    fs::remove_file(project.root.join(MARKER)).unwrap();
    // `Assets/Plugins/Editor` is a folder of Unity's own, and only new versions keep it out of the assembly above.
    project.put("Assets/Plugins/P.asmdef", r#"{"name":"P"}"#);
    project.put("Assets/Plugins/Editor/B.cs", "");
    project.put("Assets/Plugins/Editor/C.cs", "");
    let both = run(&project, Purpose::Propose, 0);
    assert!(says(&both, "depends on the version of Unity or on a package: 2, such as Assets/Plugins/Editor/B.cs"), "{both:?}");
}

#[test]
fn a_policy_of_this_clone_has_to_be_accepted_first() {
    let project = project();
    project.put(FILES[0], POLICY.replace("team", "local"));
    project.put(FILES[1], "schema = 1\ndetector = \"goodfence/2\"\n");
    assert!(refusal(&project, Purpose::Write).contains("accepted"));
    project.accept();
    assert!(says(&run(&project, Purpose::Write, 0), "Only this clone has the policy"));
    assert!(refusal(&project, Purpose::Write).contains("accepted"));
}

#[test]
fn options_have_one_meaning() {
    let answer = |line: &str| parse(&line.split_whitespace().map(str::to_owned).collect::<Vec<_>>()).map_err(|e| e.message);
    for (line, reason) in [
        ("--write --verify", "not allowed with"),
        ("--verify --write", "not allowed with"),
        ("--root", "missing"),
        ("--root --write", "missing"),
        ("--write=yes", "unknown option"),
        ("--rootless", "unknown option"),
        ("Game", "unknown option"),
    ] {
        assert!(answer(line).err().unwrap_or_default().contains(reason), "{line}");
    }
    assert_eq!(answer("").unwrap(), (".".into(), Purpose::Propose));
    assert_eq!(answer("--root a --verify").unwrap(), ("a".into(), Purpose::Verify));
    assert_eq!(answer("--write --root=a=b").unwrap(), ("a=b".into(), Purpose::Write));
}
