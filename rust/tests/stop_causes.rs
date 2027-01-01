#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Every cause of a Stop that could not decide × every host: the exact answer, from a real state. Then the step that the
//! answer names is taken in that very state, and the hook has to work again.

use goodfence_native::stop::Cause;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const HOSTS: [&str; 9] = ["claude", "claude-code", "codex", "gemini-cli", "antigravity", "cursor", "vscode-copilot", "windsurf", ""];
const POLICY: &str = "mkdir -p .goodfence && cd .goodfence \
    && printf 'schema = 1\\nmode = \"team\"\\ntarget = \"origin/main\"\\n' > config.toml \
    && printf 'schema = 1\\ndetector = \"goodfence/2\"\\n' > baseline.toml \
    && printf 'schema = 1\\n' | tee variants.toml > waivers.toml";
const SKIP: &str = "printf '@pytest.mark.skip(reason=\"later\")\\ndef test_double():\\n    assert 2 * 2 == 4\\n' > tests/test_app.py";

/// What makes the hook undecided, besides the commands that prepare the repository.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    Repository,
    Message,
    StateFolder,
    Turns,
    NoThreads,
    /// The host ends the hook before the check is done.
    Ended,
    #[cfg(feature = "failpoints")]
    Hangs,
}

struct Row {
    cause: &'static str,
    fault: Fault,
    /// Shell commands that make the state.
    state: &'static str,
    lead: &'static str,
    what: &'static str,
    step: &'static str,
    /// The reason in the words of the program, for people. `@` is the repository.
    detail: &'static str,
    /// Commands from `step`, with their exit code and a part of what they print.
    tries: &'static [(&'static str, i32, &'static str)],
    /// The rest of the step, as shell commands.
    mend: &'static str,
}

const NOT_CHECKED: &str = "this work was NOT checked";
const SETTINGS: (&str, &str) = (
    "this clone has a Git setting that goodfence does not support",
    "`git config --local --list` shows the settings; remove `diff.external` or an unknown `extensions` entry, or use the check in CI",
);
const REPOSITORY: (&str, &str) = (
    "the Git data of this clone is missing or damaged, or has a form that goodfence cannot read",
    "`git fsck` names the damage, if there is any; a fresh clone helps",
);
const TARGET: (&str, &str) = (
    "the protected branch is not known or missing here, or shares no commit with this branch",
    "if it is not known, `git remote set-head origin BRANCH` or `target` in `.goodfence/config.toml` names it; else run `git fetch`, then merge the protected branch into this one, with `--allow-unrelated-histories` if they share no commit",
);
const NO_POLICY: (&str, &str) = (
    "the goodfence policy is missing or not committed here, or is not on the protected branch",
    "`git log --oneline --all -- .goodfence` shows whether and where it is committed; the owner commits it and merges it into the protected branch",
);
const ACCESS: (&str, &str) = (
    "other users can write to this folder, a folder above it belongs to one of them or can be changed by them, or goodfence has no right to open a folder or file that it needs",
    "`goodfence check` names the folder or file; `ls -ld . .git ..` shows who may do what, and `chmod go-w . .git` takes the right to write from other users",
);
const LATE: (&str, &str) = ("the check did not finish in time", "`goodfence check` runs without a time limit");
const FINDS: (&str, i32, &str) = ("goodfence check", 1, "goodfence-test-skip-added");
const FRESH: &str = "git clone -q . ../fresh && cp tests/test_app.py ../fresh/tests/ && rm -rf .git && mv ../fresh/.git .git";

const ROWS: &[Row] = &[
    Row {
        cause: "payload", fault: Fault::Message, state: SKIP, lead: NOT_CHECKED,
        what: "goodfence cannot read the message of the agent app, or the message names no folder",
        step: "`goodfence hook test --host claude-code --preview` (with the name of the app) shows whether goodfence itself works; if it passes, goodfence or the app needs an update",
        detail: "malformed hook JSON payload on stdin",
        tries: &[("goodfence hook test --host claude-code --preview", 0, "transport-tested")], mend: "true",
    },
    Row {
        cause: "settings", fault: Fault::Repository, state: "git config diff.external /nonexistent/program", lead: NOT_CHECKED,
        what: SETTINGS.0, step: SETTINGS.1, detail: "unsupported setting `diff.external` in the Git configuration of this repository: remove it",
        tries: &[("git config --local --list", 0, "diff.external=")], mend: "git config --unset diff.external",
    },
    Row {
        cause: "settings", fault: Fault::Repository, state: "git config extensions.unknown true", lead: NOT_CHECKED,
        what: SETTINGS.0, step: SETTINGS.1, detail: "unsupported setting `extensions.unknown` in the Git configuration of this repository: remove it",
        tries: &[("git config --local --list", 0, "extensions.unknown=")], mend: "git config --unset extensions.unknown",
    },
    Row {
        cause: "repository", fault: Fault::Repository, state: "printf garbage > .git/index", lead: NOT_CHECKED,
        what: REPOSITORY.0, step: REPOSITORY.1, detail: "cannot read `.git/index`: delete it and run `git reset`, which writes a new one and keeps your files",
        tries: &[("git fsck", 128, "index")], mend: FRESH,
    },
    Row {
        cause: "repository", fault: Fault::Repository, state: "mv .git ../away", lead: NOT_CHECKED,
        what: REPOSITORY.0, step: REPOSITORY.1, detail: "a goodfence policy is here, but its Git repository is gone",
        tries: &[("git fsck", 128, "not a git repository")], mend: "mv ../away .git",
    },
    Row {
        cause: "target", fault: Fault::Repository, lead: NOT_CHECKED,
        state: "git clone -q --bare . ../origin.git && git remote add origin ../origin.git && git update-ref -d refs/remotes/origin/main",
        what: TARGET.0, step: TARGET.1, detail: "cannot resolve protected team target `origin/main`",
        tries: &[("git fetch", 0, "")], mend: "git merge -q origin/main",
    },
    Row {
        cause: "target", fault: Fault::Repository, lead: NOT_CHECKED,
        state: "git remote add origin ../origin.git && printf 'schema = 2\\n' > .goodfence/config.toml && git rm -q .goodfence/baseline.toml && git add .goodfence && git commit -qm moved && git update-ref refs/remotes/origin/trunk HEAD~1 && git update-ref -d refs/remotes/origin/main",
        what: TARGET.0, step: TARGET.1,
        detail: "the default branch of `origin` is not known here. Without a network write its name in the place of BRANCH in `git remote set-head origin BRANCH`. Else the server says it: git remote set-head origin --auto",
        tries: &[], mend: "git remote set-head origin trunk",
    },
    Row {
        cause: "target", fault: Fault::Repository, state: "git checkout -q --orphan alone && git commit -qm alone", lead: NOT_CHECKED,
        what: TARGET.0, step: TARGET.1, detail: "no common commit with the protected target: merge it into this branch",
        tries: &[("git fetch", 0, "")], mend: "git merge -q --allow-unrelated-histories -m joined origin/main",
    },
    Row {
        cause: "policy", fault: Fault::Repository, lead: NOT_CHECKED,
        state: "git rm -rq --cached .goodfence && git commit -qm none && git update-ref refs/remotes/origin/main HEAD",
        what: NO_POLICY.0, step: NO_POLICY.1, detail: "uncommitted team policy",
        tries: &[("git log --oneline --all -- .goodfence", 0, "none")],
        mend: "git add -f .goodfence && git commit -qm policy && git update-ref refs/remotes/origin/main HEAD",
    },
    Row {
        cause: "update", fault: Fault::Repository, lead: NOT_CHECKED,
        state: "sed 's/^schema = 1/schema = 3/' .goodfence/config.toml > ../newer.toml && cp ../newer.toml .goodfence/config.toml && git commit -qam newer && git update-ref refs/remotes/origin/main HEAD",
        what: "the goodfence policy here needs a newer goodfence",
        step: "update goodfence, do not edit the policy; `goodfence upgrade` prints the command",
        detail: "this policy needs a newer goodfence; update goodfence, do not edit the policy (`goodfence upgrade` prints the command)",
        // What `goodfence upgrade` prints depends on where the program lies.
        tries: &[],
        mend: "git reset -q --mixed HEAD~1 && git checkout -q .goodfence && git update-ref refs/remotes/origin/main HEAD~1",
    },
    Row {
        cause: "attachment", fault: Fault::Repository, state: "echo '{' > .git/goodfence-attached.json", lead: NOT_CHECKED,
        what: "the note about this clone in `.git/goodfence-attached.json` is damaged or names another target",
        step: "delete that file; a policy in the repository works without it", detail: "invalid attachment marker",
        tries: &[], mend: "rm .git/goodfence-attached.json",
    },
    Row {
        cause: "refused", fault: Fault::Repository, state: "echo '*.py filter=unknown' > .gitattributes", lead: NOT_CHECKED,
        what: "the check refused this repository", step: "`goodfence check` prints the reason; if that is the Git configuration, look for a `filter` in `.gitattributes`",
        detail: "checker configuration/git error: unsupported filter attribute for `tests/test_app.py`",
        tries: &[("goodfence check", 2, "unsupported filter attribute for `tests/test_app.py`")], mend: "rm .gitattributes",
    },
    Row {
        cause: "access", fault: Fault::Repository, state: "chmod 777 .", lead: NOT_CHECKED,
        what: ACCESS.0, step: ACCESS.1, detail: "SEC-02 0o002 world-writable on @",
        tries: &[("ls -ld . .git ..", 0, "drwxrwxrwx"), ("chmod go-w . .git", 0, "")], mend: "true",
    },
    Row {
        cause: "access", fault: Fault::Repository, state: "chmod 777 .git", lead: NOT_CHECKED,
        what: ACCESS.0, step: ACCESS.1, detail: "everybody can change `@/.git`: run `chmod o-w @/.git`",
        tries: &[("ls -ld . .git ..", 0, "drwxrwxrwx"), ("chmod go-w . .git", 0, "")], mend: "true",
    },
    Row {
        cause: "access", fault: Fault::Repository, state: "chmod 0 .git/refs", lead: NOT_CHECKED,
        what: ACCESS.0, step: ACCESS.1, detail: "goodfence may not open `@/.git/refs`: Permission denied (os error 13)",
        tries: &[("goodfence check", 2, "goodfence may not open `"), ("ls -ld . .git ..", 0, "drwxr-xr-x")], mend: "chmod 755 .git/refs",
    },
    Row {
        cause: "access", fault: Fault::Repository, state: "chmod 600 .git", lead: NOT_CHECKED,
        what: ACCESS.0, step: ACCESS.1, detail: "goodfence may not open `@/.git/objects`: Permission denied (os error 13)",
        tries: &[("goodfence check", 2, "goodfence may not open `"), ("ls -ld . .git ..", 0, "drw-------")], mend: "chmod 755 .git",
    },
    Row {
        cause: "folders", fault: Fault::Repository, lead: NOT_CHECKED,
        state: "mkdir ../kept closed && mv .git .goodfence ../kept && chmod 0 closed",
        what: "goodfence could not look into every folder below the one that the agent was started in",
        step: "start the agent in the repository that it works on",
        detail: "not every folder below @ was looked at: one of them cannot be opened; start the agent in the repository",
        tries: &[], mend: "chmod 755 closed && mv ../kept/.git ../kept/.goodfence .",
    },
    Row {
        cause: "busy", fault: Fault::Repository, state: "git repack -adq && mv .git/objects/pack/*.pack ../away.pack", lead: NOT_CHECKED,
        what: "files, branches or packs of Git changed during the check",
        step: "wait until no Git command runs; if it stays, `git fsck` names what is missing",
        detail: "`.git/objects/pack` changed during the check: run it again",
        tries: &[("git fsck", 10, "missing")], mend: "mv ../away.pack \"$(ls .git/objects/pack/*.idx | sed s/idx$/pack/)\"",
    },
    Row {
        cause: "state", fault: Fault::StateFolder, state: "git checkout -q tests/test_app.py",
        lead: "this work was checked without findings, but only in part",
        what: "goodfence cannot use its private state folder", step: "`goodfence doctor --install` names the reason",
        detail: "private state directory required",
        tries: &[("goodfence doctor --install", 0, "the Stop hook cannot use its state folder (")], mend: "chmod 700 ../state-*",
    },
    Row {
        cause: "deadline", fault: Fault::Ended, state: SKIP, lead: NOT_CHECKED, what: LATE.0, step: LATE.1,
        detail: "no answer from the check", tries: &[FINDS], mend: "true",
    },
    #[cfg(feature = "failpoints")]
    Row {
        cause: "deadline", fault: Fault::Hangs, state: SKIP, lead: NOT_CHECKED, what: LATE.0, step: LATE.1,
        detail: "Stop deadline exceeded", tries: &[FINDS], mend: "true",
    },
    Row {
        cause: "engine", fault: Fault::NoThreads, state: SKIP, lead: NOT_CHECKED,
        what: "the goodfence program failed", step: "`goodfence check` shows whether it fails outside the hook too",
        detail: "Resource temporarily unavailable (os error EAGAIN)", tries: &[FINDS], mend: "true",
    },
    Row {
        cause: "turns", fault: Fault::Turns, state: SKIP, lead: "this work was checked",
        what: "findings remain, and this repository had 32 correction rounds without a clean check",
        step: "`goodfence check` lists the findings", detail: "Stop re-arm limit reached", tries: &[FINDS], mend: "true",
    },
];

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One repository, and beside it a state folder for each host.
struct Place {
    base: PathBuf,
    repo: PathBuf,
}

impl Place {
    fn new(base: PathBuf) -> Self {
        let repo = base.join("repo");
        fs::create_dir_all(repo.join("tests")).unwrap();
        let this = Self { base, repo };
        this.done("umask 022; chmod 755 .. . tests; git init -q -b main; chmod 755 .git");
        this.done(POLICY);
        this.done("printf 'def test_double():\\n    assert 2 * 2 == 4\\n' > tests/test_app.py; git add -Af; git commit -qm base");
        this.done("git update-ref refs/remotes/origin/main HEAD; git checkout -qb work; git commit -q --allow-empty -m work");
        this.done(SKIP);
        this
    }

    fn command(&self, program: &str, state: &str) -> Command {
        let own = Path::new(env!("CARGO_BIN_EXE_goodfence")).parent().unwrap().display().to_string();
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.repo).env_clear().env("PATH", format!("{own}:{}", std::env::var("PATH").unwrap()))
            .env("HOME", &self.base).env("TMPDIR", &self.base).env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .env("GOODFENCE_STATE_DIR", self.base.join(state))
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for who in ["AUTHOR", "COMMITTER"] {
            cmd.env(format!("GIT_{who}_NAME"), "t").env(format!("GIT_{who}_EMAIL"), "t@example.invalid");
        }
        cmd
    }

    fn shell(&self, line: &str) -> Output {
        self.command("sh", "state-claude-code").args(["-c", &format!("set -e; umask 022; {line}")]).output().unwrap()
    }

    fn done(&self, line: &str) {
        let done = self.shell(line);
        assert!(done.status.success(), "{line}: {}", String::from_utf8_lossy(&done.stderr));
    }

    fn hook(&self, host: &str, fault: Fault, state: &str) -> Output {
        let mut cmd = self.command("goodfence", state);
        cmd.args(["hook", "stop"]);
        if !host.is_empty() {
            cmd.args(["--host", host]);
        }
        match fault {
            Fault::NoThreads => {
                let one = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
                // SAFETY: a plain system call with a valid pointer, allowed after `fork`.
                unsafe { cmd.pre_exec(move || { libc::setrlimit(libc::RLIMIT_NPROC, &one); Ok(()) }) };
            }
            #[cfg(feature = "failpoints")]
            Fault::Hangs => { cmd.args(["--deadline-ms", "300"]).env("GOODFENCE_FAILPOINT_SPEC", "stop_inspect=sleep:5000"); }
            _ => {}
        }
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        if fault == Fault::Ended {
            let caught = || {
                let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
                let mask = status.lines().find_map(|l| l.strip_prefix("SigCgt:")).map(|m| u64::from_str_radix(m.trim(), 16).unwrap());
                mask.is_some_and(|mask| mask & (1 << (libc::SIGTERM - 1)) != 0)
            };
            // macOS does not tell what a program catches. The hook does it first of all, and then waits for its message.
            if cfg!(target_os = "macos") {
                std::thread::sleep(std::time::Duration::from_millis(1500));
            } else {
                while !caught() {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            // SAFETY: the child is not reaped yet, so the number is still its own.
            unsafe { libc::kill(child.id().cast_signed(), libc::SIGTERM) };
            return child.wait_with_output().unwrap(); // The message never came, and the pipe is still open.
        }
        let repo = &self.repo;
        let message = json!({
            "conversationId": "c", "conversation_id": "c", "session_id": "c", "sessionId": "c", "trajectory_id": "c", "cwd": repo,
            "workspace_roots": [repo], "terminationReason": "NO_TOOL_CALL", "status": "completed", "stop_hook_active": false,
        });
        let message = if fault == Fault::Message { "{".to_owned() } else { message.to_string() };
        let _ = stdin.write_all(message.as_bytes()); // A refusal may come before stdin is read.
        drop(stdin);
        child.wait_with_output().unwrap()
    }

    /// One block, whose count of rounds is then set to the limit.
    fn spend_the_turns(&self, host: &str, state: &str) {
        self.hook(host, Fault::Repository, state);
        for file in fs::read_dir(self.base.join(state).join("hook-rearms")).unwrap().map(|f| f.unwrap().path()) {
            if file.extension().is_some_and(|e| e == "json") {
                fs::write(file, "{\"schema\":1,\"rearms\":33}\n").unwrap();
            }
        }
    }
}

/// `(exit code, stdout, stderr)` as the contract of each host wants it. Only the texts of the row go in.
fn expected(host: &str, row: &Row, repo: &Path) -> (i32, String, String) {
    let step = if row.cause == "payload" && !host.is_empty() {
        let name = if host == "claude" { "claude-code" } else { host };
        format!("`goodfence hook test --host {name} --preview` shows whether goodfence itself works; if it passes, goodfence or the app needs an update")
    } else {
        row.step.to_owned()
    };
    let sentence = format!("{}: {}. Next step: {step}.", row.lead, row.what);
    let task = if row.cause == "turns" {
        "Tell the user which findings are open, with the next step."
    } else {
        "This is not a pass. If one of your changes caused it, undo that change. Otherwise change nothing, and tell the user this message with the next step."
    };
    let notice = format!("goodfence stop hook: {sentence} {task} This message comes once, the next stop is let through.");
    let mut detail = row.detail.replace('@', &repo.display().to_string()).replace("EAGAIN", &libc::EAGAIN.to_string());
    // An agent app may name several folders, so its answer says which one is meant. For `Folders` the reason does.
    // The first three apps get their message read by the check of the repository, the others before it.
    let is_read_before = row.fault == Fault::Message && !["claude", "claude-code", "codex"].contains(&host);
    if !host.is_empty() && row.fault != Fault::Ended && row.cause != "folders" && !is_read_before {
        detail = format!("{detail} (in {})", repo.display());
    }
    if row.fault == Fault::Message && !["claude", "claude-code", "codex", ""].contains(&host) {
        detail = format!("malformed {host} Stop payload: {detail}");
    }
    let record = |value: Value| (0, value);
    let (code, out) = match host {
        // Such an app can only make the agent go on, and nobody goes on over clean work. The log has the reason.
        "antigravity" | "cursor" | "vscode-copilot" if row.cause == "state" => record(json!({})),
        "claude" | "claude-code" | "codex" | "gemini-cli" => {
            record(json!({"continue": false, "stopReason": format!("Owner required: {sentence} ({detail})")}))
        }
        "antigravity" => record(json!({"decision": "continue", "reason": notice})),
        "cursor" => record(json!({"followup_message": notice})),
        "vscode-copilot" => record(json!({"decision": "block", "reason": notice})),
        "windsurf" => record(json!({})),
        _ => (2, Value::Null),
    };
    let out = if code == 2 { "goodfence: Stop refused, the reason is on stderr\n".into() } else { format!("{out}\n") };
    let log = format!("goodfence stop hook: {sentence}\n");
    // An ended hook has no time for more than one line.
    (code, out, if row.fault == Fault::Ended { log } else { format!("goodfence stop hook: {detail}\n{log}") })
}

fn try_row(base: PathBuf, row: &Row) -> Vec<String> {
    let place = Place::new(base);
    place.done(row.state);
    let mut bad = Vec::new();
    for host in HOSTS {
        // This host only logs. It never makes the agent go on, so it has no rounds to count.
        if row.fault == Fault::Turns && host == "windsurf" {
            continue;
        }
        // Without an app there is only the one folder, and nothing is searched.
        if row.cause == "folders" && host.is_empty() {
            continue;
        }
        let state = format!("state-{}", if host.is_empty() { "direct" } else { host });
        match row.fault {
            Fault::StateFolder => {
                fs::create_dir(place.base.join(&state)).unwrap();
                fs::set_permissions(place.base.join(&state), fs::Permissions::from_mode(0o777)).unwrap();
            }
            Fault::Turns => place.spend_the_turns(host, &state),
            _ => {}
        }
        let answer = place.hook(host, row.fault, &state);
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let mut out = text(&answer.stdout);
        // The order of the keys means nothing. The rest is compared to the byte.
        if let Ok(record) = serde_json::from_str::<Value>(&out) {
            assert_eq!(out.matches('\n').count(), 1, "{out}");
            out = format!("{record}\n");
        }
        let (got, want) = ((answer.status.code().unwrap_or(-1), out, text(&answer.stderr)), expected(host, row, &place.repo));
        if got != want {
            bad.push(format!("{} × {host:?} after `{}`\n   got {got:?}\n  want {want:?}", row.cause, row.state));
        }
    }
    for (command, code, prints) in row.tries {
        assert!(row.step.contains(&format!("`{command}`")), "`{command}` is no part of the step for {}", row.cause);
        let done = place.shell(command);
        let all = String::from_utf8_lossy(&done.stdout).into_owned() + &String::from_utf8_lossy(&done.stderr);
        if done.status.code() != Some(*code) || !all.contains(prints) {
            bad.push(format!("{} after `{}`: `{command}` ended with {:?}: {all}", row.cause, row.state, done.status.code()));
        }
    }
    let mended = place.shell(row.mend);
    // The folder with the bad rights is the one that was mended. Everywhere else a new one shows that the hook works.
    let state = if row.fault == Fault::StateFolder { "state-claude-code" } else { "state-after" };
    let after = place.hook("claude-code", Fault::Repository, state);
    let works = if row.fault == Fault::StateFolder {
        after.status.code() == Some(0) && after.stdout.is_empty() && after.stderr.is_empty()
    } else {
        String::from_utf8_lossy(&after.stdout).contains("[goodfence-test-skip-added] tests/test_app.py")
    };
    if !mended.status.success() || !works {
        bad.push(format!("{} after `{}`: the step does not help: {mended:?} {after:?}", row.cause, row.state));
    }
    bad
}

#[test]
fn every_cause_gives_every_host_its_exact_answer_and_a_step_that_helps() {
    let named: BTreeSet<_> = ROWS.iter().map(|row| row.cause).collect();
    assert_eq!(named, Cause::ALL.iter().map(|cause| cause.id()).collect(), "a cause without a state, or a state without a cause");
    let scratch = Scratch(std::env::temp_dir().canonicalize().unwrap().join(format!("gf-stop-causes-{}", std::process::id())));
    fs::create_dir_all(&scratch.0).unwrap();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let bad: Vec<String> = std::thread::scope(|scope| {
        let work = || {
            let mut bad = Vec::new();
            while let Some((i, row)) = Some(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)).and_then(|i| Some((i, ROWS.get(i)?))) {
                bad.extend(try_row(scratch.0.join(i.to_string()), row));
            }
            bad
        };
        let threads: Vec<_> = (0..4).map(|_| scope.spawn(work)).collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    assert!(bad.is_empty(), "{} wrong:\n{}", bad.len(), bad.join("\n"));
}

/// When `.goodfence` is removed and a read-rejected ACL error occurs on `.git/config`,
/// `~/.gitconfig`, or a worktree `.git` pointer, Stop must still refuse fail-closed rather
/// than mistaking the unsafe ACL for an unattached repository.
#[test]
fn removed_policy_with_unsafe_git_config_or_pointer_refuses() {
    let scratch = Scratch(std::env::temp_dir().canonicalize().unwrap().join(format!("gf-stop-removed-acl-{}", std::process::id())));
    fs::create_dir_all(&scratch.0).unwrap();
    let run_stop = |home: &Path, repo: &Path| -> String {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
        cmd.args(["hook", "stop", "--host", "claude-code"])
            .current_dir(repo)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", home)
            .env("TMPDIR", home)
            .env("GOODFENCE_STATE_DIR", home.join("state"))
            .env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let payload = json!({"session_id": "s1", "cwd": repo, "stop_hook_active": false}).to_string();
        let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let chmod = |p: &Path, mode: u32| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    // 1. World-writable `.git/config` after `git rm -rfq .goodfence`.
    {
        let place = Place::new(scratch.0.join("cfg"));
        place.done("git rm -rfq .goodfence");
        chmod(&place.repo.join(".git/config"), 0o666);
        let out = run_stop(&place.base, &place.repo);
        chmod(&place.repo.join(".git/config"), 0o644);
        assert!(out.contains("\"continue\":false"), "world-writable .git/config: {out}");
    }
    // 2. World-writable `~/.gitconfig` after `git rm -rfq .goodfence`.
    {
        let place = Place::new(scratch.0.join("homecfg"));
        place.done("git rm -rfq .goodfence");
        let cfg = place.base.join(".gitconfig");
        fs::write(&cfg, "[user]\n\tname = t\n").unwrap();
        chmod(&cfg, 0o666);
        let out = run_stop(&place.base, &place.repo);
        chmod(&cfg, 0o644);
        assert!(out.contains("\"continue\":false"), "world-writable ~/.gitconfig: {out}");
    }
    // 3. World-writable linked-worktree `.git` pointer after `git rm -rfq .goodfence`.
    {
        let place = Place::new(scratch.0.join("ptr"));
        let wt = place.base.join("wt");
        place.done(&format!("git worktree add -q -b wtb '{}' work", wt.display()));
        place.done(&format!("git -C '{}' rm -rfq .goodfence", wt.display()));
        chmod(&wt.join(".git"), 0o666);
        let out = run_stop(&place.base, &wt);
        chmod(&wt.join(".git"), 0o644);
        assert!(out.contains("\"continue\":false"), "world-writable .git pointer: {out}");
    }
}
