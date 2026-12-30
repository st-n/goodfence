#![cfg(target_os = "linux")] // Where the workflows run, with its bash.
#![allow(clippy::disallowed_methods)] // Drives the real binary, Git, bash and jq.
//! The workflow that hands the comments of owners to `check --ci`, and the one that starts it again. Their own steps run
//! here, with the answers of GitHub played by a stand-in for `gh`. What GitHub itself decides (events, rights, names of a queue) no test here can show.

#[path = "support/repo.rs"]
mod support;

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};
use support::{Repo, text};

const POLICY: &str = "schema = 2\ntarget = \"origin/main\"\nowners = [\"Ada\"]\n";
const IGNORED: &str = "import os\nx = os.sep  # type: ignore[attr-defined]\n";

/// Read when the test runs, so that a planted fault needs no build.
fn file(name: &str) -> String {
    fs::read_to_string(format!("{}/src/verbs/init/{name}.yml", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn workflow() -> String {
    file("goodfence")
}

/// The lines that are not comments.
fn code(file: &str) -> Vec<&str> {
    file.lines().filter(|line| !line.trim_start().starts_with('#')).collect()
}

struct Step {
    name: String,
    env: BTreeMap<String, String>,
    run: String,
}

/// The value after `key:`, with the lines of a block that is `deep` in the file.
fn value<'a>(value: &str, deep: usize, lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>) -> String {
    let value = value.trim().trim_matches('"');
    if value != "|" {
        return value.into();
    }
    let mut block = String::new();
    while let Some(line) = lines.next_if(|line| line.is_empty() || line.starts_with(&" ".repeat(deep + 2))) {
        block += line.get(deep + 2..).unwrap_or("");
        block.push('\n');
    }
    block
}

/// The `env` of a whole file.
fn shared_env(file: &str) -> BTreeMap<String, String> {
    let mut lines = file.lines().skip_while(|line| *line != "env:").skip(1).peekable();
    let mut env = BTreeMap::new();
    while let Some(line) = lines.next_if(|line| line.starts_with("  ")) {
        if let Some((key, text)) = line.trim().split_once(':').filter(|_| !line.trim().starts_with('#')) {
            env.insert(key.into(), value(text, 2, &mut lines));
        }
    }
    env
}

/// The steps in the one form that the files have.
fn steps(file: &str) -> Vec<Step> {
    let mut lines = file.lines().skip_while(|line| *line != "    steps:").skip(1).peekable();
    let mut steps: Vec<Step> = vec![];
    while let Some(line) = lines.next() {
        if let Some(name) = line.strip_prefix("      - name: ") {
            steps.push(Step { name: name.into(), env: BTreeMap::new(), run: String::new() });
            continue;
        }
        let deep = if line.starts_with("          ") { 10 } else { 8 };
        let Some((key, text)) = line.get(deep..).and_then(|line| line.split_once(':')).filter(|_| !line.trim_start().starts_with('#')) else { continue };
        let value = value(text, deep, &mut lines);
        let step = steps.last_mut().unwrap();
        match (deep, key) {
            (10, _) => drop(step.env.insert(key.into(), value)),
            (_, "run") => step.run = value,
            (_, "env" | "shell" | "id") => {}
            _ => panic!("the test does not know `{line}`"),
        }
    }
    assert!(!steps.is_empty());
    steps
}

fn comment(kind: &str, login: &str, body: &str) -> Value {
    json!({"author": {"__typename": kind, "login": login}, "body": body, "createdAt": "2026-12-23T21:57:03Z", "lastEditedAt": null, "includesCreatedEdit": false})
}

/// What GitHub answers for a request to `target`, one page for each list of comments.
fn answer(target: &str, reopened: Option<&str>, pages: &[Vec<Value>]) -> Vec<Value> {
    let total: usize = pages.iter().map(Vec::len).sum();
    let nodes: Vec<_> = reopened.iter().map(|at| json!({"createdAt": at})).collect();
    let page = |(i, comments): (usize, &Vec<Value>)| {
        json!({"data": {"repository": {"databaseId": 7, "pullRequest": {
            "state": "OPEN", "baseRefName": target,
            "timelineItems": {"nodes": nodes},
            "comments": {"totalCount": total, "pageInfo": {"hasNextPage": i + 1 < pages.len(), "endCursor": "c"}, "nodes": comments},
        }}}})
    };
    pages.iter().enumerate().map(page).collect()
}

/// A run of the workflow for the last commit of `repo`, which is also the server.
struct Run<'a> {
    repo: &'a Repo,
    answer: Vec<Value>,
    gh_fails: bool,
    unproven: bool,
    event: BTreeMap<&'static str, String>,
}

struct Done {
    folder: PathBuf,
    /// The step that failed.
    failed: Option<String>,
    shown: String,
    /// What the stand-in for `gh` was asked, with `token` in front if it had one.
    asked: String,
}

impl<'a> Run<'a> {
    fn new(repo: &'a Repo, answer: Vec<Value>) -> Self {
        let event = [
            ("github.token", "secret".to_owned()),
            ("github.repository", "team/project".into()),
            ("github.repository_id", "7".into()),
            ("github.event.pull_request.number", "12".into()),
            ("github.event.merge_group.head_ref", String::new()),
            ("github.event.merge_group.base_ref", String::new()),
            ("github.event.merge_group.base_sha", String::new()),
            ("github.server_url }}/${{ github.repository", repo.root.to_str().unwrap().into()),
            ("github.event.merge_group.head_sha || github.event.pull_request.head.sha", repo.head()),
        ];
        Self { repo, answer, gh_fails: false, unproven: false, event: event.into() }
    }

    fn go(&self) -> Done {
        let folder = self.repo.root.with_file_name("runner");
        let _ = fs::remove_dir_all(&folder);
        let (work, bin) = (folder.join("work"), folder.join("bin"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&bin).unwrap();
        let program = |path: PathBuf, text: String| {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let at = folder.display();
        fs::create_dir_all(folder.join("release/goodfence")).unwrap();
        program(folder.join("release/goodfence/goodfence"), format!("#!/bin/bash\nenv > {at}/seen\nexec {} \"$@\"\n", env!("CARGO_BIN_EXE_goodfence")));
        let pages: String = self.answer.iter().map(Value::to_string).collect();
        fs::write(folder.join("answer"), pages).unwrap();
        let (fails, unproven) = (i32::from(self.gh_fails), i32::from(self.unproven));
        program(bin.join("gh"), format!(
            "#!/bin/bash\necho \"${{GH_TOKEN:+token }}$1 $2 ${{*: -1}}\" >> {at}/asked\ncase \"$1 $2\" in\n\
             'release download') tar -czf \"${{*: -1}}\" -C {at}/release goodfence;;\n\
             'attestation verify') exit {unproven};;\n'api graphql') cat {at}/answer; exit {fails};;\n\
             'auth git-credential') ;;\n*) exit 9;;\nesac\n"
        ));
        let mut done = Done { folder: folder.clone(), failed: None, shown: String::new(), asked: String::new() };
        for step in steps(&workflow()) {
            let script = folder.join("step.sh");
            fs::write(&script, &step.run).unwrap();
            let mut bash = Command::new("bash");
            bash.args(["--noprofile", "--norc", "-eo", "pipefail"]).arg(&script).current_dir(&work).env_clear();
            bash.env("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())).env("HOME", &folder).env("CI", "true");
            for (key, value) in &step.env {
                let value = match value.strip_prefix("${{ ").and_then(|value| value.strip_suffix(" }}")) {
                    Some(asked) => self.event.get(asked).unwrap_or_else(|| panic!("the test does not know `{asked}`")),
                    None => value,
                };
                bash.env(key, value);
            }
            let out = bash.output().unwrap();
            done.shown += &(text(&out.stdout) + &text(&out.stderr));
            if !out.status.success() {
                done.failed = Some(step.name);
                break;
            }
        }
        done.asked = fs::read_to_string(folder.join("asked")).unwrap();
        done
    }
}

/// A policy with an owner on the target, and a request that ignores a warning.
fn project() -> Repo {
    let repo = Repo::new();
    repo.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    repo.write(".goodfence/config.toml", POLICY);
    repo.write("a.py", "import os\nx = os.sep\n");
    repo.commit("the project");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("b.py", IGNORED);
    repo.commit("an ignore");
    repo
}

/// The line that the run without a comment prints.
fn line(repo: &Repo, target: &str) -> String {
    let done = Run::new(repo, answer(target, None, &[vec![]])).go();
    assert_eq!(done.failed.as_deref(), Some("Check"), "{}", done.shown);
    done.shown.lines().find(|line| line.starts_with("goodfence approve ")).unwrap_or_else(|| panic!("{}", done.shown)).to_owned()
}

#[test]
fn a_comment_of_an_owner_lets_the_finding_through() {
    let repo = project();
    let body = line(&repo, "main") + "\r\n";
    // On the second page, among others.
    let others: Vec<_> = (0..100).map(|i| comment("User", "eve", &format!("$(touch pwned) `touch pwned` {i}"))).collect();
    let done = Run::new(&repo, answer("main", None, &[others, vec![comment("User", "ada", &body)]])).go();
    assert_eq!(done.failed, None, "{}", done.shown);
    assert!(done.shown.contains("1 waived"), "{}", done.shown);
    // Nothing of the request is on the disk, and the program that reads it has no token.
    let names = |folder: &str| -> Vec<_> { fs::read_dir(done.folder.join(folder)).unwrap().map(|file| file.unwrap().file_name().into_string().unwrap()).collect() };
    assert_eq!(names("work/project"), [".git"]);
    assert!(!names("work").contains(&"pwned".to_owned()));
    let seen = fs::read_to_string(done.folder.join("seen")).unwrap();
    assert!(!seen.contains("secret"), "{seen}");
    // Its words cannot give orders to GitHub.
    let (before, _) = done.shown.split_once("::stop-commands::").unwrap();
    assert!(!before.contains("waived"));
}

#[test]
fn other_comments_approve_nothing() {
    let repo = project();
    let body = line(&repo, "main");
    let with = |key: &str, value: Value| {
        let mut comment = comment("User", "ada", &body);
        comment[key] = value;
        comment
    };
    for (why, reopened, comment) in [
        ("a stranger", None, comment("User", "eve", &body)),
        ("an app with the name of the owner", None, comment("Bot", "ada", &body)),
        ("an imported name", None, comment("Mannequin", "ada", &body)),
        ("a deleted account", None, with("author", Value::Null)),
        ("edited", None, with("lastEditedAt", json!("2026-12-23T22:00:00Z"))),
        ("edited at once", None, with("includesCreatedEdit", json!(true))),
        ("before the last reopening", Some("2026-12-23T22:00:00Z"), comment("User", "ada", &body)),
        ("more than the line", None, comment("User", "ada", &format!("Yes.\n{body}"))),
    ] {
        let done = Run::new(&repo, answer("main", reopened, &[vec![comment]])).go();
        assert_eq!(done.failed.as_deref(), Some("Check"), "{why}: {}", done.shown);
        assert!(done.shown.contains("suppression-grown"), "{why}: {}", done.shown);
    }
    let after = answer("main", Some("2026-12-23T20:00:00Z"), &[vec![comment("User", "ada", &body)]]);
    assert_eq!(Run::new(&repo, after).go().failed, None);
}

#[test]
fn an_answer_that_is_not_whole_approves_nothing() {
    let repo = project();
    let body = line(&repo, "main");
    let whole = || answer("main", None, &[vec![comment("User", "ada", &body)], vec![comment("User", "eve", "hello")]]);
    assert_eq!(Run::new(&repo, whole()).go().failed, None);
    let request = "/data/repository/pullRequest";
    let set = |page: usize, at: &str, value: Value| {
        let mut pages = whole();
        *pages[page].pointer_mut(&format!("{request}{at}")).unwrap() = value;
        pages
    };
    let without = |key: &str| {
        let mut pages = whole();
        pages[0].pointer_mut(&format!("{request}/comments/nodes/0")).unwrap().as_object_mut().unwrap().remove(key).unwrap();
        pages
    };
    let mut errors = whole();
    errors[0]["errors"] = json!([{"message": "Resource not accessible by integration"}]);
    let mut elsewhere = whole();
    elsewhere[0]["data"]["repository"]["databaseId"] = json!(8);
    let unknown = |nodes: Value| {
        let mut pages = whole();
        for page in &mut pages {
            page["data"]["repository"]["pullRequest"]["timelineItems"]["nodes"] = nodes.clone();
        }
        pages
    };
    let mut closed = whole();
    for page in &mut closed {
        page["data"]["repository"]["pullRequest"]["state"] = json!("CLOSED");
    }
    for (why, pages) in [
        ("nothing at all", vec![]),
        ("an error beside the data", errors),
        ("the last page is missing", whole()[..1].to_vec()),
        ("a comment is missing", set(1, "/comments/nodes", json!([]))),
        ("a comment that nobody may read", set(1, "/comments/nodes/0", Value::Null)),
        ("no word about edits", without("lastEditedAt")),
        ("no word about an edit at once", without("includesCreatedEdit")),
        ("no word about the author", without("author")),
        ("another repository", elsewhere),
        ("no such request", set(0, "", Value::Null)),
        ("closed", closed),
        ("another target meanwhile", set(1, "/baseRefName", json!("other"))),
        ("reopened, but not when", unknown(json!([{"createdAt": null}]))),
        ("reopened, but nobody may read it", unknown(json!([null]))),
        ("no word about a reopening", unknown(Value::Null)),
    ] {
        let done = Run::new(&repo, pages).go();
        assert_eq!(done.failed.as_deref(), Some("Read the comments"), "{why}: {}", done.shown);
    }
    let run = Run { gh_fails: true, ..Run::new(&repo, whole()) };
    assert_eq!(run.go().failed.as_deref(), Some("Read the comments"));
}

#[test]
fn a_queue_is_judged_with_the_comments_of_its_own_request() {
    let repo = project();
    // Another request goes first. What it brought is no matter of this one.
    let entry = repo.head();
    repo.write("c.py", &IGNORED.replace('x', "y"));
    repo.commit("the next one");
    let queued = |name: &str, target: &str, pages| {
        let mut run = Run::new(&repo, pages);
        run.event.insert("github.event.pull_request.number", String::new());
        run.event.insert("github.event.merge_group.head_ref", name.into());
        run.event.insert("github.event.merge_group.base_ref", target.into());
        run.event.insert("github.event.merge_group.base_sha", entry.clone());
        run.go()
    };
    let name = format!("refs/heads/gh-readonly-queue/main/pr-34-{entry}");
    let done = queued(&name, "refs/heads/main", answer("main", None, &[vec![]]));
    assert!(done.shown.contains("1 blocking") && done.asked.contains("graphql number=34"), "{}{}", done.shown, done.asked);
    let line = done.shown.lines().find(|line| line.starts_with("goodfence approve ")).unwrap().to_owned();
    assert!(line.contains(" +1 in c.py "), "the entry before is judged too: {line}");
    let approved = || answer("main", None, &[vec![comment("User", "ada", &line)]]);
    assert_eq!(queued(&name, "refs/heads/main", approved()).failed, None);
    for (name, target) in [
        (name.as_str(), "refs/heads/other"),
        ("refs/heads/gh-readonly-queue/main/34", "refs/heads/main"),
        ("refs/heads/gh-readonly-queue/main/pr-34-1/../x", "refs/heads/main"),
    ] {
        assert_eq!(queued(name, target, approved()).failed.as_deref(), Some("Read the comments"), "{name} {target}");
    }
}

#[test]
fn a_program_that_nobody_can_vouch_for_never_starts() {
    let repo = project();
    let run = Run { unproven: true, ..Run::new(&repo, answer("main", None, &[vec![]])) };
    let done = run.go();
    assert_eq!(done.failed.as_deref(), Some("Get goodfence"));
    assert!(!done.folder.join("work/goodfence").exists() && !done.folder.join("seen").exists());
}

#[test]
fn the_name_of_a_branch_is_no_command() {
    let repo = project();
    let target = "rel/$(touch${IFS}pwned)'`touch${IFS}pwned`\"";
    repo.git(&["branch", target, "main"]);
    let body = line(&repo, target);
    let done = Run::new(&repo, answer(target, None, &[vec![comment("User", "ada", &body)]])).go();
    assert_eq!(done.failed, None, "{}", done.shown);
    assert!(!done.folder.join("work/pwned").exists() && !done.folder.join("work/project/pwned").exists());
}

/// What the file asks of GitHub. Each line here holds a door shut that no run in this test can try.
#[test]
fn the_file_asks_for_as_little_as_possible() {
    let file = workflow();
    let code = code(&file);
    let has = |part: &str| code.iter().any(|line| line.contains(part));
    let events: Vec<_> = code.iter().skip_while(|line| **line != "on:").skip(1).take_while(|line| !line.is_empty()).copied().collect();
    assert_eq!(events, [
        "  pull_request_target:",
        "    types: [opened, reopened, synchronize, edited]",
        "  merge_group:",
        "    types: [checks_requested]",
    ]);
    let rights: Vec<_> = code.iter().filter(|line| line.ends_with(": read") || line.contains("write") || line.contains("permissions")).map(|line| line.trim()).collect();
    assert_eq!(rights, ["permissions: {}", "permissions:", "contents: read", "pull-requests: read"]);
    for (part, why) in [
        (" if: ", "a job that is left out counts as passed"),
        ("continue-on-error", "a step that fails has to stop the run"),
        ("uses:", "no foreign program"),
        ("secrets", "no secret"),
        ("checkout", "no file of the request on the disk"),
    ] {
        assert!(!has(part), "{part}: {why}");
    }
    for step in steps(&workflow()) {
        assert!(!step.run.contains("${{"), "`{}` puts a text of somebody else into a command", step.name);
        assert_eq!(step.env.contains_key("GH_TOKEN"), step.name != "Check", "{}", step.name);
    }
}

/// The program can read its own workflow, so a request that weakens it is a finding.
#[test]
fn a_request_that_takes_the_check_out_is_a_finding() {
    let repo = project();
    repo.git(&["switch", "-q", "main"]);
    let file = ".github/workflows/goodfence.yml";
    repo.write(file, &workflow());
    repo.publish("the workflow");
    repo.git(&["switch", "-q", "-c", "weaker"]);
    for (from, to) in [("./goodfence check --ci", "true ./goodfence check --ci"), ("          ./goodfence check --ci --root project --target \"$base\" --approvals request.json\n", "")] {
        repo.write(file, &workflow().replace(from, to));
        let out = repo.goodfence(&["check"]);
        assert_eq!(out.status.code(), Some(1), "{}{}", text(&out.stdout), text(&out.stderr));
    }
}

/// GitHub for the workflow that starts the check again. What it knows is a file, and each question about runs lets one of
/// them go on: `requested`, `in_progress`, `completed`. For so many questions as `lasts` says none does, and then an
/// `other` comment starts the first one again. So many answers as `late` says do not know yet that it was started again.
/// The statuses in `later` come when a run is started again. Before the question `comes_before`, somebody takes another
/// approval back, whose first job has `seen` the newest run of that moment. The answer to the first mark that it `loses`
/// never comes, but the mark is there.
const GITHUB: &str = r#"#!/usr/bin/env -S python3 -I
import json, os, re, sys, urllib.parse
place = os.path.dirname(os.path.abspath(__file__)) + "/../github.json"
github, args = json.load(open(place)), sys.argv[1:]
fields = dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg in ("-f", "-F"))
path = next(arg for arg in args[1:] if arg == "graphql" or arg.startswith("repos/"))
github["asked"].append(("POST " if "POST" in args else "") + path)
if len(github["asked"]) == github.get("comes_before"):
    newest = github["runs"][0]
    github["seen"] = f"{newest['id']}/{newest['run_attempt']}"
    github["statuses"].append({"id": 900, "sha": "aaaa", "context": "goodfence", "state": "pending"})
def end(answer, code=0):
    json.dump(github, open(place, "w"))
    if code == 0: print(json.dumps(answer))
    sys.exit(code)
for broken in github["broken"]:
    if re.search(broken, github["asked"][-1]): end(None, 1)
url = urllib.parse.urlparse(path)
query = dict(urllib.parse.parse_qsl(url.query))
if path == "graphql":
    if github["asked"].count(path) > 1: github["request"]["headRefOid"] = github.get("moves", github["request"]["headRefOid"])
    end({"data": {"repository": {"pullRequest": github["request"]}}})
if url.path == "repos/team/project/actions/workflows/goodfence.yml/runs":
    size, page = int(query["per_page"]), int(query["page"])
    runs = json.loads(json.dumps(github["runs"][(page - 1) * size:page * size]))
    if "late" in github and github["runs"][0]["run_attempt"] > 1:
        github["late"] -= 1
        if github["late"] > 0: runs[0].update(run_attempt=1, status="completed")
    github["lasts"] = github.get("lasts", 0) - 1
    if github["lasts"] == 0 and github.pop("other", None):
        github["runs"][0].update(run_attempt=2, status="requested")
    for run in github["runs"] if github["lasts"] <= 0 else []:
        run["status"] = {"requested": "in_progress"}.get(run["status"], "completed")
    end({"total_count": len(github["runs"]), "workflow_runs": runs})
if found := re.fullmatch(r"repos/team/project/actions/runs/(\d+)/rerun", path):
    run = next(run for run in github["runs"] if run["id"] == int(found[1]))
    if run["status"] != "completed" or run["run_attempt"] > 50: end(None, 1)
    run["status"], run["run_attempt"] = "requested", run["run_attempt"] + 1
    github["statuses"] += github.pop("later", [])
    end({})
if found := re.fullmatch(r"repos/team/project/statuses/(\w+)", path):
    status = {"id": 100 + len(github["statuses"]), "sha": found[1], "context": fields["context"], "state": fields["state"]}
    github["statuses"].append(status)
    lost = status["state"] == github.get("loses")
    if lost: del github["loses"]
    end(status, int(lost))
if found := re.fullmatch(r"repos/team/project/commits/(\w+)/statuses", url.path):
    end([status for status in reversed(github["statuses"]) if status["sha"] == found[1]])
end(None, 9)
"#;

const NEWEST: &str = "aaaa";

fn run_of(id: u32, title: &str, status: &str) -> Value {
    json!({"id": id, "run_attempt": 1, "display_title": title, "event": "pull_request_target", "status": status, "created_at": "2026-12-24T10:00:00Z"})
}

/// Request 12 with its newest commit, and a finished check for it.
fn github() -> Value {
    json!({
        "asked": [], "broken": [], "statuses": [],
        "runs": [run_of(5, "goodfence 12 aaaa", "completed"), run_of(4, "goodfence 12 0000", "completed")],
        "request": {
            "number": 12, "state": "OPEN", "createdAt": "2026-12-24T09:00:00Z", "headRefOid": NEWEST, "mergeQueueEntry": null,
            "baseRef": {"target": {"file": {"object": {"text": POLICY, "isTruncated": false}}}},
        },
    })
}

struct Again {
    code: i32,
    shown: String,
    github: Value,
}

impl Again {
    fn attempts(&self, id: u32) -> u64 {
        self.github["runs"].as_array().unwrap().iter().find(|run| run["id"] == id).unwrap()["run_attempt"].as_u64().unwrap()
    }
    fn restarts(&self) -> usize {
        self.github["asked"].as_array().unwrap().iter().filter(|asked| asked.as_str().unwrap().ends_with("/rerun")).count()
    }
    /// The states of the mark on a commit, the oldest first.
    fn marks(&self, commit: &str) -> Vec<&str> {
        let marks = self.github["statuses"].as_array().unwrap().iter().filter(|mark| mark["sha"] == commit && mark["context"] == "goodfence");
        marks.map(|mark| mark["state"].as_str().unwrap()).collect()
    }
}

/// One job of the workflow. Its answer also has what the job gives to the next one.
fn job(name: &str, action: &str, author: &str, states: &str, github: &Value) -> (Again, String) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let folder = std::env::temp_dir().join(format!("goodfence-again-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(folder.join("bin")).unwrap();
    fs::write(folder.join("bin/gh"), GITHUB).unwrap();
    fs::set_permissions(folder.join("bin/gh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(folder.join("github.json"), github.to_string()).unwrap();
    fs::write(folder.join("output"), "").unwrap();
    let file = file("goodfence-again");
    let (first, second) = file.split_once("\n  again:\n").unwrap();
    let [step] = &steps(if name == "mark" { first } else { second })[..] else { panic!("one step") };
    fs::write(folder.join("step.sh"), &step.run).unwrap();
    let mut bash = Command::new("timeout");
    bash.args(["20", "bash", "--noprofile", "--norc", "-eo", "pipefail", "step.sh"]).current_dir(&folder).env_clear();
    bash.env("PATH", format!("{}:{}", folder.join("bin").display(), std::env::var("PATH").unwrap()));
    for (key, value) in shared_env(&file).iter().chain(&step.env) {
        let value = match value.as_str() {
            "${{ github.token }}" => "secret",
            "${{ github.repository }}" => "team/project",
            "${{ github.event.issue.number }}" => "12",
            "${{ github.event.action }}" => action,
            "${{ github.event.comment.user.login }}" => author,
            "${{ needs.mark.outputs.states }}" => states,
            "${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}" => "https://github.com/team/project/actions/runs/1",
            other => {
                assert!(!other.contains("${{"), "the test does not know `{other}`");
                other
            }
        };
        bash.env(key, value);
    }
    let out = bash.env("PAUSE", "0.01").env("GITHUB_OUTPUT", folder.join("output")).output().unwrap();
    let github = serde_json::from_slice(&fs::read(folder.join("github.json")).unwrap()).unwrap();
    let output = fs::read_to_string(folder.join("output")).unwrap();
    fs::remove_dir_all(&folder).unwrap();
    let done = Again { code: out.status.code().unwrap(), shown: text(&out.stdout) + &text(&out.stderr), github };
    (done, output.trim().strip_prefix("states=").unwrap_or("").to_owned())
}

/// What happens after a comment of `author` was `created`, `edited` or `deleted`.
fn again(action: &str, author: &str, github: &Value) -> Again {
    let (marked, states) = job("mark", action, author, "", github);
    if states.is_empty() {
        return marked;
    }
    assert_eq!(marked.code, 0, "{}", marked.shown);
    let (done, _) = job("again", action, author, &states, &marked.github);
    Again { shown: marked.shown + &done.shown, ..done }
}

#[test]
fn a_comment_of_an_owner_starts_the_newest_check_again() {
    for (action, marks) in [("created", vec![]), ("edited", vec!["pending", "success"]), ("deleted", vec!["pending", "success"])] {
        let done = again(action, "ADA", &github());
        assert_eq!((done.code, done.attempts(5), done.attempts(4)), (0, 2, 1), "{action}: {}", done.shown);
        assert_eq!(done.marks(NEWEST), marks, "{action}");
        // A merge has to be stopped before anything else can fail.
        let asked = done.github["asked"].as_array().unwrap();
        assert!(action == "created" || asked[1] == "POST repos/team/project/statuses/aaaa", "{asked:?}");
    }
}

#[test]
fn a_stranger_starts_nothing() {
    for action in ["created", "edited", "deleted"] {
        let done = again(action, "eve", &github());
        assert_eq!((done.code, done.restarts(), done.marks(NEWEST).len()), (0, 0, 0), "{action}: {}", done.shown);
        assert!(!done.github["asked"].to_string().contains("POST"), "{action}");
    }
    // A policy that cannot be read names nobody.
    for (key, value) in [("text", json!("owners = [\"ada\"")), ("isTruncated", json!(true)), ("text", Value::Null)] {
        let mut github = github();
        github["request"]["baseRef"]["target"]["file"]["object"][key] = value;
        let done = again("created", "ada", &github);
        assert!(done.code != 0 && done.restarts() == 0, "{key}: {}", done.shown);
    }
}

#[test]
fn a_run_is_found_after_any_number_of_newer_ones() {
    for newer in [99, 100, 250] {
        let mut github = github();
        let runs = github["runs"].as_array_mut().unwrap();
        runs.splice(0..0, (0..newer).map(|i| run_of(1000 + i, &format!("goodfence 7 {i}"), "completed")));
        let done = again("deleted", "ada", &github);
        assert_eq!((done.code, done.attempts(5)), (0, 2), "{newer}: {}", done.shown);
    }
}

#[test]
fn a_workflow_of_the_request_is_not_taken_for_the_check() {
    let mut github = github();
    let mut own = run_of(9, "goodfence 12 aaaa", "completed");
    own["event"] = json!("pull_request");
    github["runs"].as_array_mut().unwrap().insert(0, own);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.attempts(9), done.attempts(5)), (0, 1, 2), "{}", done.shown);
}

/// The old green must not decide, whatever goes wrong after a yes was taken back.
#[test]
fn a_check_that_does_not_start_again_stops_the_merge() {
    let mut used_up = github();
    used_up["runs"][0]["run_attempt"] = json!(51);
    let mut no_run = github();
    no_run["runs"].as_array_mut().unwrap().remove(0);
    let mut old = no_run.clone();
    // Beyond these, no run can be one of this request. More pages would only cost time.
    old["runs"] = (0..100).map(|i| json!({"id": 1000 + i, "run_attempt": 1, "display_title": "goodfence 7 x", "event": "pull_request_target", "status": "completed", "created_at": "2026-12-24T08:00:00Z"})).collect();
    let broken = |what: &str| {
        let mut github = github();
        github["broken"] = json!([what]);
        github
    };
    for (why, github) in [("50 restarts are used up", used_up), ("no run", no_run), ("only older runs", old), ("no right to start", broken("/rerun$")), ("no list", broken("/runs\\?"))] {
        let done = again("deleted", "ada", &github);
        assert_eq!((done.code, done.marks(NEWEST)), (1, vec!["pending"]), "{why}: {}", done.shown);
        assert!(!done.github["asked"].to_string().contains("page=2") || why == "no run", "{why}");
    }
    // Without the right to mark, it starts at least, and says that something is wrong.
    let done = again("deleted", "ada", &broken("^POST .*/statuses/"));
    assert_eq!((done.code, done.attempts(5)), (1, 2), "{}", done.shown);
    // The next comment of an owner repairs what was left.
    let mut left = github();
    left["statuses"] = json!([{"id": 1, "sha": NEWEST, "context": "goodfence", "state": "pending"}, {"id": 2, "sha": NEWEST, "context": "other", "state": "pending"}]);
    let done = again("created", "ada", &left);
    assert_eq!((done.code, done.marks(NEWEST)), (0, vec!["pending", "success"]), "{}", done.shown);
    // Where nothing was left, there is nothing to repair.
    for (context, state, marks) in [("other", "pending", vec![]), ("goodfence", "success", vec!["success"])] {
        left["statuses"] = json!([{"id": 1, "sha": NEWEST, "context": context, "state": state}]);
        assert_eq!(again("created", "ada", &left).marks(NEWEST), marks, "{context}");
    }
}

#[test]
fn a_check_that_still_goes_on_is_started_again_after_it() {
    let mut github = github();
    github["runs"][0]["status"] = json!("requested");
    github["lasts"] = json!(8);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.attempts(5), done.restarts(), done.marks(NEWEST)), (0, 2, 1, vec!["pending", "success"]), "{}", done.shown);
    // Another comment has started it meanwhile. That run reads this change too, and only 50 restarts are allowed.
    github["other"] = json!(true);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.attempts(5), done.restarts(), done.marks(NEWEST)), (0, 2, 0, vec!["pending", "success"]), "{}", done.shown);
}

/// Until GitHub shows the new run, the old green is what counts.
#[test]
fn the_mark_stays_until_the_new_run_is_there() {
    let mut github = github();
    github["late"] = json!(6);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.restarts(), done.marks(NEWEST), &done.github["late"]), (0, 1, vec!["pending", "success"], &json!(0)), "{}", done.shown);
}

/// Both runs are in one group at GitHub, where the later one stops the other.
#[test]
fn an_older_commit_never_stops_the_check_of_a_newer_one() {
    let mut github = github();
    github["moves"] = json!("cccc");
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.restarts()), (0, 0), "{}", done.shown);
}

#[test]
fn a_second_comment_keeps_its_own_mark() {
    let mut github = github();
    // Somebody else deletes another comment while the first restart is on its way.
    github["later"] = json!([{"id": 900, "sha": NEWEST, "context": "goodfence", "state": "pending"}]);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.marks(NEWEST)), (0, vec!["pending", "pending"]), "{}", done.shown);
}

/// A second approval is taken back at any moment while the job for the first one goes on.
#[test]
fn an_older_job_never_ends_with_success_over_a_newer_mark() {
    let (marked, states) = job("mark", "deleted", "ada", "", &github());
    let begin = marked.github["asked"].as_array().unwrap().len();
    let alone = job("again", "deleted", "ada", &states, &marked.github).0;
    let end = alone.github["asked"].as_array().unwrap().len();
    assert!(end - begin >= 8, "{}", alone.github["asked"]);
    for moment in begin + 1..=end {
        let mut github = marked.github.clone();
        github["comes_before"] = json!(moment);
        let older = job("again", "deleted", "ada", &states, &github).0;
        let before = &alone.github["asked"][moment - 1];
        assert_eq!(older.code, 0, "{before}: {}", older.shown);
        // Only a run that began after the second mark may take it away.
        let started = older.attempts(5) > older.github["seen"].as_str().unwrap()[2..].parse().unwrap();
        assert!(started || older.marks(NEWEST).last() == Some(&"pending"), "{before}: {:?}", older.marks(NEWEST));
        let states = format!("12 aaaa {}", older.github["seen"].as_str().unwrap());
        let newer = job("again", "deleted", "ada", &states, &older.github).0;
        assert_eq!((newer.code, newer.marks(NEWEST).last()), (0, Some(&"success")), "{before}: {}", newer.shown);
        // Each job starts one run at most, and has to where none began after its mark.
        assert!(newer.attempts(5) == 3 || started && newer.attempts(5) == 2, "{before}: {}", newer.shown);
    }
}

#[test]
fn a_success_that_is_written_twice_is_one() {
    let mut github = github();
    github["loses"] = json!("success");
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.marks(NEWEST)), (0, vec!["pending", "success", "success"]), "{}", done.shown);
}

/// It stopped between its success and the look afterwards. The job for the second approval is the next in the queue.
#[test]
fn a_mark_that_a_dead_job_has_covered_comes_back() {
    let mut github = github();
    github["statuses"] = json!([
        {"id": 1, "sha": NEWEST, "context": "goodfence", "state": "pending"},
        {"id": 2, "sha": NEWEST, "context": "goodfence", "state": "pending"},
        {"id": 3, "sha": NEWEST, "context": "goodfence", "state": "success"},
    ]);
    let done = job("again", "deleted", "ada", "12 aaaa 5/1", &github).0;
    assert_eq!((done.code, done.attempts(5), &done.marks(NEWEST)[3..]), (0, 2, &["pending", "success"][..]), "{}", done.shown);
    github["broken"] = json!(["/rerun$"]);
    let done = job("again", "deleted", "ada", "12 aaaa 5/1", &github).0;
    assert_eq!((done.code, done.marks(NEWEST).last()), (1, Some(&"pending")), "{}", done.shown);
}

#[test]
fn a_closed_request_starts_nothing() {
    for state in ["CLOSED", "MERGED"] {
        let mut github = github();
        github["request"]["state"] = json!(state);
        let done = again("deleted", "ada", &github);
        assert_eq!((done.code, done.github["asked"].as_array().unwrap().len()), (0, 1), "{state}: {}", done.shown);
    }
}

#[test]
fn a_request_in_the_queue_is_stopped_there_too() {
    let mut github = github();
    github["request"]["mergeQueueEntry"] = json!({"headCommit": {"oid": "bbbb"}});
    let mut queued = run_of(6, "goodfence queue bbbb", "completed");
    queued["event"] = json!("merge_group");
    github["runs"].as_array_mut().unwrap().insert(0, queued);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.attempts(5), done.attempts(6)), (0, 2, 2), "{}", done.shown);
    assert_eq!((done.marks(NEWEST), done.marks("bbbb")), (vec!["pending", "success"], vec!["pending", "success"]));
    // Each stands for itself.
    github["runs"].as_array_mut().unwrap().remove(0);
    let done = again("deleted", "ada", &github);
    assert_eq!((done.code, done.marks(NEWEST), done.marks("bbbb")), (1, vec!["pending", "success"], vec!["pending"]), "{}", done.shown);
}

#[test]
fn the_restart_asks_for_as_little_as_possible() {
    let file = file("goodfence-again");
    let code = code(&file);
    let after = |start: &str, n: usize| -> Vec<&str> { code.iter().skip_while(|line| **line != start).skip(1).take(n).map(|line| line.trim()).collect() };
    assert_eq!(after("on:", 3), ["issue_comment:", "types: [created, edited, deleted]", ""]);
    let rights: Vec<_> = code.iter().skip_while(|line| **line != "jobs:").filter(|line| line.ends_with(": read") || line.ends_with(": write") || line.ends_with("steps:")).map(|line| line.trim()).collect();
    assert_eq!(rights, [
        "actions: read", "contents: read", "pull-requests: read", "statuses: write", "steps:",
        "actions: write", "contents: read", "pull-requests: read", "statuses: write", "steps:",
    ]);
    assert_eq!(code.iter().filter(|line| line.contains("permissions")).collect::<Vec<_>>(), [&"permissions: {}", &"    permissions:", &"    permissions:"]);
    for part in [" uses:", "secrets", "checkout", "git ", "cancel-in-progress", "continue-on-error"] {
        assert!(!code.iter().any(|line| line.contains(part)), "{part}");
    }
    // Only the job behind the question for the owner has a queue, where nobody takes the place of another.
    let (first, second) = file.split_once("\n  again:\n").unwrap();
    assert!(!first.contains("concurrency"));
    assert!(second.starts_with(
        "    needs: mark\n    if: needs.mark.outputs.states != ''\n    # One after the other, because only this job says that a merge may go on. Whoever is no owner stays out of the queue.\n    \
         concurrency:\n      group: goodfence-again-${{ needs.mark.outputs.states != '' && github.event.issue.number || github.run_id }}\n      queue: max\n"
    ), "{second}");
    // The text of a comment is only compared, and by GitHub.
    let bodies: Vec<_> = code.iter().filter(|line| line.contains("body")).collect();
    assert!(matches!(bodies[..], [line] if line.starts_with("    if: ")), "{bodies:?}");
    for part in ["github.event.issue.pull_request && ", "github.event.issue.state == 'open' && ", "github.event.comment.user.type == 'User' && ", "github.event.changes.body.from, 'goodfence approve '"] {
        assert!(bodies[0].contains(part), "{part}");
    }
    assert!([first, second].iter().all(|job| steps(job).iter().all(|step| !step.run.contains("${{"))) && !shared_env(&file)["TOOLS"].contains("${{"));
    // Both files have to agree on the name of a run.
    assert!(workflow().contains("\nrun-name: \"goodfence ${{ github.event.pull_request.number || 'queue' }} ${{ github.event.merge_group.head_sha || github.event.pull_request.head.sha }}\"\n"));
}
