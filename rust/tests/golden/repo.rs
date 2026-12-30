//! Builds the repository of a case and asks a program for its answer.

use crate::case::{Case, Place, Run, Tree};
use goodfence_native::supervisor::{ChildRawOutput, ChildSpec, run_child_with_stdin_and_deadline};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A built case: `top/repo` is the repository, `top` also holds the files outside it.
pub struct Built {
    pub top: PathBuf,
    pub(crate) ids: Vec<String>,
    state: PathBuf,
}

/// goodfence refuses a state folder in a Git work tree, and `target` lies in one.
fn state() -> PathBuf {
    std::env::temp_dir().join(format!("golden-state-{}", std::process::id()))
}

/// Starts a program in the repository. The settings and the state of the user do not reach it.
pub(crate) fn start_with_state(program: &str, args: Vec<String>, top: &Path, state_dir: &Path, input: &[u8]) -> ChildRawOutput {
    let home = |rest: &str| top.join("home").join(rest).to_string_lossy().into_owned();
    let nothing = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let env = [
        ("HOME", home("")),
        ("USERPROFILE", home("")),
        ("XDG_CONFIG_HOME", home("config")),
        ("GOODFENCE_STATE_DIR", state_dir.to_string_lossy().into_owned()),
        ("GOODFENCE_NO_LOCAL_METRICS", "1".into()),
        ("CI", String::new()), // Where it is set, nothing is cached, and the comparison with a cache compares nothing.
        ("GIT_CONFIG_NOSYSTEM", "1".into()),
        ("GIT_CONFIG_GLOBAL", nothing.into()),
    ];
    let spec = ChildSpec {
        exe: program.into(),
        args,
        cwd: top.join("repo"),
        env_overrides: env.into_iter().map(|(name, value)| (name.to_owned(), value)).collect(),
        stdout_limit: 16 << 20,
        stderr_limit: 1 << 20,
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    run_child_with_stdin_and_deadline(&spec, Some(input), deadline).expect("the program starts and ends")
}

fn start(program: &str, args: Vec<String>, top: &Path, input: &[u8]) -> ChildRawOutput {
    start_with_state(program, args, top, &state(), input)
}

/// The names of a case may be ones that the system cannot store. Git objects can hold them everywhere, so Git gets no say
/// about names here. The repository does not keep these settings, else the program would see them too.
pub(crate) fn git(top: &Path, args: &[&str], input: &[u8]) {
    let every_name = ["-c", "core.protectNTFS=false", "-c", "core.protectHFS=false"];
    let out = start("git", every_name.iter().chain(args).map(|arg| (*arg).to_owned()).collect(), top, input);
    assert!(out.exit_code == Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn write(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("create folder");
    fs::write(path, data).expect("write file");
}

pub(crate) fn write_tree(root: &Path, tree: &Tree) {
    for (name, entry) in tree {
        let path = root.join(name);
        match entry.mode {
            "160000" => fs::create_dir_all(&path).expect("create folder"),
            #[cfg(unix)]
            "120000" => {
                use std::os::unix::ffi::OsStrExt;
                fs::create_dir_all(path.parent().expect("a parent")).expect("create folder");
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&entry.data), &path).expect("link");
            }
            _ => write(&path, &entry.data),
        }
        #[cfg(unix)]
        if entry.mode == "100755" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("make executable");
        }
    }
}

/// The input of `git fast-import`. Author and date are fixed, so the commit IDs are the same on every machine.
fn history(case: &Case) -> Vec<u8> {
    let index = case.index.iter().map(|tree| (tree, vec![], vec!["refs/golden/index".to_owned()]));
    let commits = case.commits.iter().map(|c| (&c.tree, c.parents.clone(), c.refs.clone())).chain(index);
    let mut out = Vec::new();
    for (i, (tree, parents, refs)) in commits.enumerate() {
        let number = i + 1;
        let time = 1_700_000_000 + number;
        if parents.is_empty() {
            // Without this line, fast-import would continue the history of the reference.
            out.extend_from_slice(b"reset refs/golden/new\n");
        }
        write!(out, "commit refs/golden/new\nmark :{number}\ncommitter Dev <dev@example.com> {time} +0000\ndata 0\n").unwrap();
        for (i, parent) in parents.iter().enumerate() {
            writeln!(out, "{} :{parent}", if i == 0 { "from" } else { "merge" }).unwrap();
        }
        out.extend_from_slice(b"deleteall\n");
        for (name, entry) in tree {
            let name = serde_json::to_string(name).expect("a name");
            if entry.mode == "160000" {
                writeln!(out, "M 160000 {} {name}", String::from_utf8_lossy(&entry.data)).unwrap();
            } else {
                write!(out, "M {} inline {name}\ndata {}\n", entry.mode, entry.data.len()).unwrap();
                out.extend_from_slice(&entry.data);
                out.push(b'\n');
            }
        }
        for name in &refs {
            if let Some(name) = name.strip_prefix("tag object ") {
                write!(out, "tag {name}\nfrom :{number}\ntagger Dev <dev@example.com> {time} +0000\ndata 0\n").unwrap();
                continue;
            }
            let name = if name.starts_with("refs/") { name.clone() } else { format!("refs/heads/{name}") };
            write!(out, "reset {name}\nfrom :{number}\n\n").unwrap();
        }
    }
    out
}

fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create folder");
    for entry in fs::read_dir(from).expect("read folder") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

/// Prepares a Git folder with one empty commit for `Built::copy`, and returns its path.
pub fn prepare(top: &Path) -> PathBuf {
    let admin = init(top, false);
    git(top, &["fast-import", "--quiet"], b"commit refs/heads/main\ncommitter Dev <dev@example.com> 1700000000 +0000\ndata 0\n");
    git(top, &["read-tree", "HEAD"], b"");
    admin
}

/// Moves the Git folder away from the repository. Returns the folder that now belongs to the worktree alone.
fn relocate(top: &Path, place: Place) -> PathBuf {
    let usual = top.join("repo/.git");
    let admin = match place {
        Place::Usual | Place::Nowhere => return usual,
        Place::Outside => top.join("git"),
        Place::Linked => top.join("main/.git/worktrees/repo"),
    };
    if place == Place::Linked {
        let common = top.join("main/.git");
        fs::create_dir_all(top.join("main")).expect("create folder");
        fs::rename(&usual, &common).expect("move the Git folder");
        fs::create_dir_all(&admin).expect("create folder");
        for name in ["HEAD", "index"] {
            fs::rename(common.join(name), admin.join(name)).expect("move file");
        }
        write(&common.join("HEAD"), b"ref: refs/heads/main\n");
        write(&admin.join("commondir"), b"../..\n");
        write(&admin.join("gitdir"), format!("{}\n", slashes(&usual)).as_bytes());
    } else {
        fs::rename(&usual, &admin).expect("move the Git folder");
    }
    write(&usual, format!("gitdir: {}\n", slashes(&admin)).as_bytes());
    admin
}

/// The path as Git writes it on every system.
fn slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// An empty repository, as `git init` makes it.
fn init(top: &Path, sha256: bool) -> PathBuf {
    let admin = top.join("repo/.git");
    for folder in ["objects/info", "objects/pack", "refs/heads", "refs/tags"] {
        fs::create_dir_all(admin.join(folder)).expect("create folder");
    }
    fs::create_dir_all(top.join("home")).expect("create folder");
    write(&admin.join("HEAD"), b"ref: refs/heads/main\n");
    let format = if sha256 { "1\n[extensions]\n\tobjectformat = sha256\n[core]" } else { "0" };
    let bits = if cfg!(windows) { "false\n\tsymlinks = false" } else { "true" };
    let config = format!("[core]\n\trepositoryformatversion = {format}\n\tbare = false\n\tfilemode = {bits}\n");
    write(&admin.join("config"), config.as_bytes());
    admin
}

/// Whether a test can make the terminal at which a person accepts a policy. Windows has neither `setsid` nor `script`,
/// macOS lacks the first and has another `script`.
pub(crate) fn has_terminal(system: &str) -> bool {
    system == "linux"
}

impl Built {
    /// A copy of the prepared Git folder with untracked files. That takes far less time than calling Git.
    pub fn copy(prepared: &Path, files: &Tree, top: PathBuf) -> Self {
        fs::create_dir_all(top.join("home")).expect("create folder");
        copy_folder(prepared, &top.join("repo/.git"));
        write_tree(&top.join("repo"), files);
        Built { top, ids: Vec::new(), state: state() }
    }

    pub fn new(case: &Case, top: PathBuf) -> Self {
        Self::new_with_state(case, top, state())
    }

    pub fn new_with_state(case: &Case, top: PathBuf, state_dir: PathBuf) -> Self {
        if case.place == Place::Nowhere {
            fs::create_dir_all(top.join("repo")).expect("create folder");
            write_tree(&top.join("repo"), &case.worktree);
            fs::create_dir_all(top.join("home")).expect("create folder");
            let built = Built { top, ids: Vec::new(), state: state_dir };
            built.write_filled(&built.top, &case.outside);
            return built;
        }
        let repo = top.join("repo");
        let admin = init(&top, case.sha256);
        git(&top, &["fast-import", "--quiet", "--export-marks=../marks"], &history(case));

        let marks = fs::read_to_string(top.join("marks")).expect("marks");
        let mut ids: Vec<_> = marks.lines().map(|l| l[1..].split_once(' ').expect("a mark")).collect();
        ids.sort_by_key(|(number, _)| number.parse::<usize>().expect("a number"));
        let ids: Vec<String> = ids.into_iter().map(|(_, id)| id.to_owned()).collect();
        fs::remove_dir_all(admin.join("refs/golden")).expect("remove helper references");

        let mut built = Built { top, ids, state: state_dir };
        let head = match case.head.strip_prefix("commit ") {
            Some(number) => built.ids[number.parse::<usize>().expect("a number") - 1].clone(),
            None => format!("ref: refs/heads/{}", case.head),
        };
        write(&admin.join("HEAD"), format!("{head}\n").as_bytes());
        for line in &case.symbolic {
            let (name, target) = line.split_once(" -> ").expect("a symbolic reference");
            write(&admin.join(name), format!("ref: {target}\n").as_bytes());
        }
        write_tree(&repo, &case.worktree);
        let index = if case.index.is_some() { built.ids.pop().expect("a commit") } else { "HEAD".into() };
        git(&built.top, &["read-tree", &index], b"");
        git(&built.top, &["update-index", "-q", "--refresh", "--unmerged", "--ignore-missing"], b"");
        for line in &case.config {
            let (key, value) = line.split_once('=').unwrap_or((line, "true"));
            git(&built.top, &["config", "--add", key, &built.fill(value)], b"");
        }
        let admin = relocate(&built.top, case.place);
        built.write_filled(&admin, &case.inside_git);
        built.write_filled(&built.top, &case.outside);
        built.accept();
        built
    }

    /// `accepted.toml` outside the repository is the policy that the owner accepted for this clone alone. A person accepts
    /// at a terminal, which `script` makes. Without one nothing is accepted, and only `--ci` still gives the recorded answer.
    fn accept(&self) {
        let accepted = self.top.join("accepted.toml");
        if !accepted.exists() || !has_terminal(std::env::consts::OS) {
            return;
        }
        let (folder, aside) = (self.top.join("repo/.goodfence"), self.top.join("aside"));
        let there = folder.exists();
        if there {
            fs::rename(&folder, &aside).expect("move the policy away");
        }
        fs::create_dir_all(&folder).expect("create folder");
        fs::copy(&accepted, folder.join("config.toml")).expect("copy the policy");
        let command = format!("printf 'y\\n' | script -qec '{} accept' /dev/null", env!("CARGO_BIN_EXE_goodfence"));
        // `script` ends its whole process group, so it gets one of its own.
        let out = start_with_state("setsid", ["-w", "sh", "-c", &command].map(str::to_owned).into(), &self.top, &self.state, b"");
        assert!(String::from_utf8_lossy(&out.stdout).contains("Written down"), "{}", String::from_utf8_lossy(&out.stdout));
        fs::remove_dir_all(&folder).expect("remove folder");
        if there {
            fs::rename(&aside, &folder).expect("move the policy back");
        }
    }

    fn write_filled(&self, root: &Path, tree: &Tree) {
        for (name, entry) in tree {
            match std::str::from_utf8(&entry.data) {
                Ok(text) => write(&root.join(name), self.fill(text).as_bytes()),
                Err(_) => write(&root.join(name), &entry.data),
            }
        }
    }

    /// Puts the real folder and commit IDs in place of `{T}` and `{commit-N}`.
    pub(crate) fn fill(&self, text: &str) -> String {
        let mut text = text.replace("{T}", &slashes(&self.top));
        for (i, id) in self.ids.iter().enumerate() {
            text = text.replace(&format!("{{commit-{}}}", i + 1), id);
        }
        text
    }

    fn unfill(&self, text: &str) -> String {
        let mut text = text.replace(&*self.top.to_string_lossy(), "{T}");
        for (i, id) in self.ids.iter().enumerate() {
            text = text.replace(id, &format!("{{commit-{}}}", i + 1));
        }
        text
    }

    /// The answer of `engine` (a program and its first arguments), and the reason that it gives for a refusal.
    pub fn ask(&self, engine: &[String], run: &Run) -> (Vec<String>, String) {
        let args: Vec<String> = run.args.iter().map(|arg| self.fill(arg)).collect();
        // `--output` names a file for the answer. Another program must not find it there from the run before.
        let path = args.iter().position(|arg| arg == "--output").and_then(|i| args.get(i + 1));
        let path = path.map(|path| self.top.join("repo").join(path));
        let before = path.as_ref().and_then(|path| fs::read(path).ok());
        let out = start_with_state(&engine[0], engine[1..].iter().cloned().chain(args).collect(), &self.top, &self.state, b"");
        let written = path.as_ref().and_then(|path| fs::read(path).ok()).filter(|now| before.as_ref() != Some(now));
        if let (Some(path), Some(_)) = (&path, &written) {
            match before {
                Some(before) => fs::write(path, before).expect("restore the file"),
                None => fs::remove_file(path).expect("remove the report"),
            }
        }
        let stdout = self.unfill(&String::from_utf8_lossy(&out.stdout));
        let stderr = self.unfill(&String::from_utf8_lossy(&out.stderr));
        let json = |text: &str| serde_json::from_str::<Value>(text).unwrap_or_default();
        let reason = json(&stdout)["error"].as_str().map_or(stderr, str::to_owned);
        let code = out.exit_code.map_or("killed".to_owned(), |code| code.to_string());
        let decided = code == "0" || code == "1";
        let mut answer = vec![format!("exit {code}")];
        if !decided || code == "1" && cause(&reason) == LACKS {
            answer[0] += &format!(" ({})", cause(&reason));
        }
        let wants = |option: &str, value: &str| run.args.windows(2).any(|pair| pair[0] == option && pair[1] == value);
        let asked = run.args.iter().any(|arg| arg == "--json") || wants("--format", "json");
        if !decided && asked && path.is_none() && !json(&stdout).is_object() {
            answer.push("no JSON on standard output".into());
        }
        if path.is_some() {
            let report = written.map(|report| self.unfill(&String::from_utf8_lossy(&report)));
            answer.push(if report.is_some() { "report written".into() } else { "no report".into() });
            if let Some(report) = report {
                answer.extend(content(&run.args, &json(&report), &report));
            }
        } else if decided {
            answer.extend(content(&run.args, &json(&stdout), &stdout));
        }
        (answer, reason)
    }
}

/// The program lacks an option, a table of the policy or a whole mode. Then it has not decided the case, even if its
/// exit code is the expected one.
const LACKS: &str = "not supported";

/// The message does not say why. No recorded answer has this cause, so such a refusal never equals one.
pub const UNKNOWN: &str = "no known cause";

/// A command that does nothing any more but to say what replaces it.
const GONE: &str = "the command is gone";

/// Why a program refuses to decide, by words of its message (without backticks). The first entry that fits counts.
/// Messages of the form `'file': some-code` have the code as their cause.
const CAUSES: [(&str, &str); 53] = [
    ("goodfence-unsupported-native", LACKS),
    ("not supported yet", LACKS),
    ("use the Python CLI", LACKS),
    ("unsupported argument", LACKS),
    ("unknown or incomplete argument", LACKS),
    ("expected --format json or text", LACKS),
    ("unsupported configuration", LACKS),
    ("local pin verification unavailable", LACKS),
    ("native authority requires goodfence/2", LACKS),
    ("unknown field cpp", LACKS),
    ("unknown field csharp", LACKS),
    ("unknown field hlsl", LACKS),
    ("[ci] cannot set", "setting of [ci]"),
    ("ci.required_commands", "setting of [ci]"),
    ("tests.integrity.oracle_globs", "setting of oracle_globs"),
    ("self-referential team target", "target is the change itself"),
    ("ambiguous or missing target", "target not found"),
    ("missing target: ", "target not found"),
    ("Needed a single revision", "target not found"),
    ("means two things", "target not found"),
    ("--target: the value is missing", "target not found"),
    ("requires an explicit --target", "no --target"),
    ("cannot determine protected target ref", "no protected target"),
    ("requires an independently anchored target", "no protected target"),
    ("the policy is in no commit yet", "no protected target"),
    ("this policy needs a newer goodfence", "the policy needs a newer version"),
    ("a newer goodfence may know it", "the policy needs a newer version"),
    ("this repository has no policy yet", "no policy"),
    ("merge conflict between", "merge conflict"),
    ("prospective merge conflict", "merge conflict"),
    ("monitored path is not a regular file", "not a regular file"),
    ("in no Git repository", "no usable Git repository"),
    // The folder of the test lies below a `.git` that is none, so that no repository around it counts.
    ("cannot read .git, or a folder that it names", "no usable Git repository"),
    ("path collision", "names that differ only in case"),
    ("nonportable Git path", "nonportable name"),
    ("nonportable component", "nonportable name"),
    ("Win32 device name", "nonportable name"),
    ("unsupported filter attribute", "Git filter"),
    ("unsupported working-tree-encoding attribute", "encoding set for Git"),
    ("layer language coverage", "language of a layer rule left out"),
    ("cannot verify lease or report destination", "lease or place of the report"),
    ("invalid or unstable compilation database", "compilation database"),
    ("cpp-import refused: invalid policy", "policy file"),
    ("cpp-import refused: ", "arguments"),
    ("this command is gone", GONE),
    ("a policy of version 2 has no rows for imports", "no layer rows in version 2"),
    ("unrecognized arguments", "arguments"),
    ("not allowed with argument", "arguments"),
    ("orphan rule ID", "policy file"),
    ("unknown root field", "policy file"),
    ("unknown field layer_edges", "policy file"),
    ("requires exactly id, rule, symbol", "policy file"),
    ("TOML parse error", "policy file"),
];

fn cause(reason: &str) -> String {
    let reason = reason.replace('`', "");
    if let Some((_, cause)) = CAUSES.iter().find(|(words, _)| reason.contains(words)) {
        return (*cause).to_owned();
    }
    let codes = reason.split("': ").skip(1).map(|rest| {
        rest.split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '-').next().unwrap_or("")
    });
    codes.filter(|code| code.contains('-')).last().unwrap_or(UNKNOWN).to_owned()
}

/// The set of findings in sorted order, the facts, or the text of a command that has neither.
fn content(args: &[String], json: &Value, stdout: &str) -> Vec<String> {
    if let Some(found) = json["findings"].as_array().or(json["runs"][0]["results"].as_array()) {
        let mut lines: Vec<String> = found.iter().map(finding).collect();
        lines.sort();
        lines.dedup();
        return lines;
    }
    let has = |wanted: &str| args.iter().any(|arg| arg == wanted);
    match args[0].as_str() {
        "facts" => stdout.lines().skip(1).flat_map(facts).collect(),
        "check" | "lease-check" if has("--json") => vec!["no list of findings".into()],
        // Text for people. Its form may change.
        "check" | "lease-check" => Vec::new(),
        _ => stdout.lines().map(|line| format!("> {line}").trim_end().to_owned()).collect(),
    }
}

/// A value as one word group: a text with unusual characters becomes a JSON string.
fn plain(value: &Value) -> String {
    let odd = |c: char| c.is_control() || c == '"' || c == '\\' || !c.is_ascii();
    match value {
        Value::String(text) if text.is_empty() => "-".into(),
        Value::String(text) if !text.contains(odd) => text.clone(),
        value => value.to_string(),
    }
}

/// One line for the file, then one for every fact that `facts` gives about it.
fn facts(line: &str) -> Vec<String> {
    let json: Value = serde_json::from_str(line).expect("a line of facts");
    let of = |row: &Value, keys: &[&str]| keys.iter().map(|key| plain(&row[*key])).collect::<Vec<_>>().join(" ");
    let mut lines = vec![format!("file {}", of(&json, &["path", "language", "role"]))
        + &format!(" lines {} tokens {}", json["line_count"], json["token_count"])];
    let rows = |key: &str| json[key].as_array().cloned().unwrap_or_default();
    for row in rows("functions") {
        let digest: String = plain(&row["body_digest"]).chars().take(12).collect();
        lines.push(format!("  function {} lines {}-{} statements {} tokens {} weight {} body {digest}", plain(&row["symbol"]),
            row["start_line"], row["end_line"], row["statement_count"], row["body_tokens"], row["clone_weight"]));
    }
    lines.extend(rows("imports").iter().map(|row| {
        "  import ".to_owned() + &row.as_array().expect("a row").iter().map(plain).collect::<Vec<_>>().join(" ")
    }));
    for row in rows("edges") {
        for site in row["sites"].as_array().expect("sites") {
            let at = site.as_array().expect("a site").iter().map(plain).collect::<Vec<_>>().join(" ");
            lines.push(format!("  edge {} at {at}", of(&row, &["rule", "kind", "target"])));
        }
    }
    for (name, key, columns) in [
        ("skip", "skips", ["line", "rule", "symbol", "actual"]),
        ("suppression", "suppressions", ["line", "kind", "lint", "package"]),
        ("error", "errors", ["line", "cause", "rule", "detail"]),
    ] {
        lines.extend(rows(key).iter().map(|row| format!("  {name} {}", of(row, &columns))));
    }
    lines
}

/// Version-2 counted finding symbols whose single line can stand for several places.
const COUNTED: [&str; 8] = [
    "long files ",
    "wide ignores ",
    "ignored codes ",
    "wider ignores ",
    "copies ",
    "layer imports ",
    "unresolved layer imports ",
    "files out of reach of ",
];

/// The excess count for a version-2 counted finding when it stands for more than one place.
fn counted_amount(json: &Value, sarif: bool) -> Option<u64> {
    let parse_pair = |expected: &str, actual: &str| -> Option<u64> {
        let old: u64 = expected.strip_prefix("<= ").unwrap_or(expected).parse().ok()?;
        let new: u64 = actual.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
        let delta = new.saturating_sub(old);
        (delta > 1).then_some(delta)
    };
    if !sarif {
        let sym = json["symbol"].as_str()?;
        if !COUNTED.iter().any(|prefix| sym.starts_with(prefix)) {
            return None;
        }
        return parse_pair(json["expected"].as_str()?, json["actual"].as_str()?);
    }
    let msg = json["message"]["text"].as_str()?;
    if !COUNTED.iter().any(|prefix| msg.starts_with(prefix)) {
        return None;
    }
    let rest = msg.split_once(": expected ")?.1;
    let (expected, actual) = rest.split_once(", actual ")?;
    parse_pair(expected, actual)
}

/// `HARD FAIL rule file:line symbol`, or `error rule file:line` in SARIF.
/// Version-2 counted findings that stand for more than one place append ` +<amount>`.
pub(crate) fn finding(json: &Value) -> String {
    let place = &json["locations"][0]["physicalLocation"];
    let sarif = json["ruleId"].is_string();
    let [severity, rule, file, line] = if sarif {
        [&json["level"], &json["ruleId"], &place["artifactLocation"]["uri"], &place["region"]["startLine"]]
    } else {
        [&json["severity"], &json["rule"], &json["file"], &json["line"]]
    };
    let mut file = plain(file);
    if file.contains(' ') && !file.starts_with('"') {
        file = format!("\"{file}\"");
    }
    let symbol = if sarif { String::new() } else { format!(" {}", plain(&json["symbol"])) };
    let amount = counted_amount(json, sarif).map_or_else(String::new, |n| format!(" +{n}"));
    format!("{} {} {file}:{line}{symbol}{amount}", plain(severity), plain(rule))
}
