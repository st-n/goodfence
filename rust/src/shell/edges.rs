#![forbid(unsafe_code)]
//! Bash/POSIX shell suppressions, `source` edges, and function/clone extractor for v0.13.0 Shard A.

use std::collections::HashSet;

use crate::authority::script::{EdgeStatus, ImportEdge, Match, ScriptConfig};
use crate::shell::lex::Word;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimpleCmd {
    pub line: u32,
    pub words: Vec<Word>,
    pub assigns: Vec<Word>,
    pub here: Vec<Word>,
    pub redir: Vec<(String, String)>,
    pub fns: Vec<String>,
    pub inline_subs: Vec<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub mark: String,
    pub line: u32,
    pub fn_info: Option<(String, u32)>,
    pub hdr_parts: Vec<String>,
    pub hdr_subs: Vec<usize>,
    pub hdr_words: Vec<(String, bool)>,
    pub pats: Vec<(String, bool, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item { Cmd(SimpleCmd), Mark(Mark) }

pub fn is_opener(s: &str) -> bool { expected_closer(s).is_some() }
pub fn expected_closer(s: &str) -> Option<&'static str> {
    Some(match s {
        "if" => "fi", "while" | "until" | "for" | "select" => "done",
        "case" => "esac", "{" => "}", "(" => ")", _ => return None,
    })
}
pub fn is_closer(s: &str) -> bool { matches!(s, "fi" | "done" | "esac" | "}" | ")") }
pub fn is_segment(s: &str) -> bool { matches!(s, "then" | "else" | "elif" | "do") }
pub fn is_redir(s: &str) -> bool { matches!(s, "<" | ">" | ">>" | "<<" | "<<-" | "<<<" | "<&" | ">&" | "<>" | ">|" | "&>" | "&>>") }

pub(crate) fn is_shell_name(s: &str) -> bool { matches!(s, "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh") }
pub(crate) fn is_tool(s: &str) -> bool {
    matches!(
        s, "pytest" | "py.test" | "tox" | "nox" | "ctest" | "goodfence" | "shellcheck" | "mypy"
            | "pyright" | "ruff" | "flake8" | "pylint" | "eslint" | "tsc" | "jest" | "vitest"
            | "mocha" | "golangci-lint" | "pre-commit" | "bats" | "gotestsum" | "rspec" | "phpunit"
    )
}
pub(crate) fn sub_cmds(tool: &str) -> Option<&'static [&'static str]> {
    Some(match tool {
        "cargo" => &["test", "check", "clippy", "nextest", "build", "deny", "audit", "fmt", "miri"],
        "go" => &["test", "vet", "build"],
        "npm" | "pnpm" => &["test", "t"],
        "yarn" | "bun" | "bazel" | "zig" | "xcodebuild" => &["test"],
        "make" | "just" => &["test", "check", "lint", "verify", "ci"],
        "ninja" => &["test", "check"],
        "dotnet" | "swift" => &["test", "build"],
        "gradle" | "gradlew" => &["test", "check", "build"],
        "mvn" => &["test", "verify", "package", "install"],
        "deno" => &["test", "lint", "check"],
        _ => return None,
    })
}
pub(crate) fn is_multi_sub(s: &str) -> bool { matches!(s, "make" | "ninja" | "gradle" | "gradlew" | "mvn" | "bazel" | "just") }
pub(crate) fn is_mod(s: &str) -> bool {
    matches!(s, "pytest" | "unittest" | "mypy" | "ruff" | "tox" | "nox" | "goodfence" | "flake8" | "pylint" | "pyright")
}
pub(crate) fn is_stem(s: &str) -> bool {
    matches!(s, "test" | "tests" | "check" | "checks" | "gate" | "gates" | "verify" | "lint" | "ci" | "selftest")
}
pub(crate) fn is_run2(a: &str, b: &str) -> bool {
    matches!((a, b), ("uv" | "poetry" | "pipenv" | "pdm" | "hatch" | "npm" | "pnpm" | "yarn" | "bun", "run") | ("pnpm", "exec"))
}
pub(crate) fn is_interp(b: &str) -> bool {
    matches!(b, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "node" | "perl" | "ruby" | "pwsh")
        || b.strip_prefix("python").is_some_and(|r| r.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
}
fn is_builtin_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(base, "test" | "[" | "check") && is_system_tool_path(path, base)
}
fn has_script_ext(base: &str) -> bool {
    matches!(base.rsplit_once('.').map(|(_, e)| e), Some("sh" | "bash" | "py" | "ps1" | "js" | "mjs" | "pl" | "rb"))
}
/// Whether the name of a script says that it checks something.
pub(crate) fn stem_name(path: &str) -> bool {
    if is_builtin_path(path) { return false; }
    let base = path.trim_end_matches('/').rsplit('/').next().unwrap_or(path);
    base.to_ascii_lowercase().split(['-', '_', '.']).any(is_stem) && (path.contains('/') || has_script_ext(base))
}
/// The same for a script that is run: one in a folder of tests runs them, whatever its own name.
pub fn stem_gate(path: &str) -> bool {
    let dir = path.rsplit('/').nth(1).unwrap_or_default();
    stem_name(path) || matches!(dir, "test" | "tests") && !is_builtin_path(path)
}
/// Whether a script of the project's own, called by its name, runs tests: `yarn test:unit`, `make race-test`. A name that
/// begins with a variable is not known, and the reader of PowerShell gives the name of the variable instead.
pub(crate) fn is_test_script(tool: &str, name: &str) -> bool {
    matches!(tool, "npm" | "pnpm" | "yarn" | "bun" | "make" | "just") && !name.starts_with('$') && name.split([':', '-', '_']).any(|part| matches!(part, "test" | "tests"))
}
/// The wrapper that a project keeps for Maven is Maven.
pub(crate) fn tool_name(base: &str) -> &str { if base == "mvnw" { "mvn" } else { base } }
/// `xcodebuild` can build and test in two steps. The second one is the test.
pub(crate) fn sub_name<'a>(tool: &str, sub: &'a str) -> &'a str {
    if (tool, sub) == ("xcodebuild", "test-without-building") { "test" } else { sub }
}
/// Whether a subcommand of a tool with known ones is a gate. Told to leave the tests out, `mvn package` only builds.
pub(crate) fn is_gate_sub(tool: &str, sub: &str, words: &[String]) -> bool {
    // The reader of PowerShell gives options in small letters.
    let leaves_out = |w: &String| {
        matches!(w.to_ascii_lowercase().as_str(), "-dskiptests" | "-dskiptests=true" | "-dmaven.test.skip" | "-dmaven.test.skip=true")
    };
    let builds_only = matches!((tool, sub), ("mvn", "package" | "install")) && words.iter().any(leaves_out);
    sub_cmds(tool).is_some_and(|subs| subs.contains(&sub)) && !builds_only || is_test_script(tool, sub)
}
/// Commands of the shell, and programs that print, move or compare files: a word `test` after them names a file, a variable
/// or a text.
const FILE_TOOLS: &[&str] = &[
    "echo", "printf", "cd", "pushd", "ls", "cat", "mkdir", "rm", "rmdir", "cp", "mv", "touch", "chmod", "chown", "ln",
    "tee", "find", "grep", "test", "[", "[[", "unset", "local", "export", "readonly", "declare", "typeset", "read", "alias",
    "unalias", "type", "hash", "which", "diff", "cmp", "git", "sort", "head", "tail", "wc", "sed", "awk", "stat",
    "rg", "jq", "ggrep", "gsed",
];
fn is_system_tool_path(first: &str, base: &str) -> bool {
    const DIRS: &[&str] = &[
        "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
        "/opt/homebrew/bin/", "/opt/local/bin/", "/run/current-system/sw/bin/",
    ];
    let one_seg = |s: &str| !s.is_empty() && !s.contains('/') && s != "." && s != "..";
    !first.contains('/')
        || DIRS.iter().any(|dir| first.strip_prefix(dir) == Some(base))
        || first.strip_prefix("/nix/store/")
            .and_then(|rest| rest.strip_suffix(base)?.strip_suffix("/bin/"))
            .is_some_and(one_seg)
        || ["/opt/homebrew/opt/", "/usr/local/opt/"].iter().any(|dir| {
            first.strip_prefix(dir)
                .and_then(|rest| rest.strip_suffix(base)?.strip_suffix("/libexec/gnubin/"))
                .is_some_and(one_seg)
        })
}
/// The gate of a program with a command of its own for tests, as `node --test`, `playwright test` or `flutter test`: the
/// word right behind its name is `test` or `tests`, or it has the option `--test`. Behind another option the word can be
/// the value of that option, as in `git -C test status`, so `flutter -v test` is missed. Tools with known subcommands
/// are left to [`sub_cmds`]. This name goes before the `gate_commands` of a policy: else a new entry `deploy` would take the gate
/// `deploy test` and count it like any other `deploy`.
pub(crate) fn test_runner(words: &[String]) -> Option<String> {
    let first = words.first()?.replace('\\', "/");
    let base = first.rsplit('/').next().unwrap_or(&first);
    // A script of the project can have the name of such a program.
    if FILE_TOOLS.contains(&base) && is_system_tool_path(&first, base) || is_tool(base) || is_mod(base) || sub_cmds(tool_name(base)).is_some() || stem_gate(&first) {
        return None;
    }
    if words[1..].iter().any(|w| w == "--test") {
        return Some(format!("{base} --test"));
    }
    let sub = words.get(1)?;
    matches!(sub.as_str(), "test" | "tests").then(|| format!("{base} {sub}"))
}
pub(crate) fn is_cmd_v(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0] == b'-' && b[1..].iter().all(|c| matches!(c, b'p' | b'v' | b'V')) && b[1..].iter().any(|c| matches!(c, b'v' | b'V'))
}
pub(crate) fn split_var_name(raw: &str) -> &str { raw.split(['[', '+', '=']).next().unwrap_or(raw) }
pub(crate) fn shebang_has_e(src: &str) -> bool {
    let first = src.split('\n').next().unwrap_or("");
    if !first.starts_with("#!") { return false; }
    let bytes = first.as_bytes();
    let mut i = 2;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') { i += 1; }
            if i < bytes.len() && bytes[i] == b'-' {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    if bytes[j] == b'e' { return true; }
                    j += 1;
                }
            }
        } else { i += 1; }
    }
    false
}

#[derive(Clone, Copy)]
struct OptSpec {
    short_arg: &'static str, long_arg: &'static [&'static str], skip_assign: bool, pos_skip: usize,
    split_short: Option<u8>, split_long: Option<&'static str>,
    known_short: Option<&'static str>, known_long: Option<&'static [&'static str]>,
}

fn wrap_spec(name: &str) -> Option<OptSpec> {
    const EMPTY: &[&str] = &[];
    const ENV_LONG: &[&str] = &["--unset", "--chdir", "--argv0"];
    const ENV_KNOWN: &[&str] = &["--ignore-environment", "--null", "--debug", "--unset", "--chdir", "--argv0", "--split-string"];
    const SUDO_LONG: &[&str] = &[
        "--user", "--group", "--host", "--prompt", "--close-from", "--command-timeout",
        "--role", "--type", "--other-user", "--chdir", "--chroot",
    ];
    const TIMEOUT_LONG: &[&str] = &["--signal", "--kill-after"];
    const NICE_LONG: &[&str] = &["--adjustment"];
    const IONICE_LONG: &[&str] = &["--class", "--classdata", "--pid"];
    const STDBUF_LONG: &[&str] = &["--input", "--output", "--error"];
    const XARGS_LONG: &[&str] = &[
        "--replace", "--max-args", "--max-procs", "--max-lines",
        "--delimiter", "--arg-file", "--max-chars", "--eof", "--process-slot-var",
    ];
    const FLOCK_LONG: &[&str] = &["--timeout", "--wait", "--conflict-exit-code", "--command"];
    const TIME_LONG: &[&str] = &["--format", "--output"];
    let base = OptSpec {
        short_arg: "", long_arg: EMPTY, skip_assign: false, pos_skip: 0,
        split_short: None, split_long: None, known_short: None, known_long: None,
    };
    Some(match name {
        "env" => OptSpec {
            short_arg: "uCa", long_arg: ENV_LONG, skip_assign: true,
            split_short: Some(b'S'), split_long: Some("--split-string"),
            known_short: Some("i0vuCaS"), known_long: Some(ENV_KNOWN), ..base
        },
        "sudo" => OptSpec { short_arg: "ughpCTrtUDR", long_arg: SUDO_LONG, skip_assign: true, ..base },
        "timeout" => OptSpec { short_arg: "sk", long_arg: TIMEOUT_LONG, pos_skip: 1, ..base },
        "nice" => OptSpec { short_arg: "n", long_arg: NICE_LONG, ..base },
        "ionice" => OptSpec { short_arg: "cnp", long_arg: IONICE_LONG, ..base },
        "stdbuf" => OptSpec { short_arg: "ioe", long_arg: STDBUF_LONG, ..base },
        "xargs" => OptSpec { short_arg: "InPLdasE", long_arg: XARGS_LONG, ..base },
        "exec" => OptSpec { short_arg: "a", ..base },
        "doas" => OptSpec { short_arg: "uC", ..base },
        "flock" => OptSpec { short_arg: "wEc", long_arg: FLOCK_LONG, pos_skip: 1, ..base },
        "time" => OptSpec { short_arg: "fo", long_arg: TIME_LONG, ..base },
        "taskset" | "chrt" => OptSpec { pos_skip: 1, ..base },
        "command" | "builtin" | "busybox" | "nohup" | "setsid" | "xvfb-run" | "caffeinate" => base,
        _ => return None,
    })
}

fn match_long_opt(name: &str, spec: OptSpec) -> &'static str {
    if spec.split_long == Some(name) { return "split"; }
    if spec.long_arg.contains(&name) { return "arg"; }
    let known = spec.known_long.unwrap_or(&[]);
    if known.contains(&name) || name.len() <= 2 { return "flag"; }
    let mut hits: Vec<&str> = Vec::new();
    for &o in known.iter().chain(spec.long_arg).chain(spec.split_long.iter()) {
        if o.starts_with(name) && !hits.contains(&o) { hits.push(o); }
    }
    if spec.split_long.is_some_and(|s| hits.len() == 1 && hits[0] == s) { return "split"; }
    if hits.iter().any(|h| spec.long_arg.contains(h) || spec.split_long == Some(*h)) { return "arg"; }
    "flag"
}

fn is_env_assign(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') { return false; }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
    i < b.len() && b[i] == b'='
}

pub(crate) fn split_ascii_ws(s: &str) -> Vec<String> {
    s.split([' ', '\t', '\r']).filter(|p| !p.is_empty()).map(str::to_string).collect()
}

fn splice_split(rem: &mut Vec<(String, bool)>, idx: usize, text: Option<String>, span: usize, splits: &mut usize) -> (bool, usize) {
    if let Some(t) = text && *splits < 8 {
        *splits += 1;
        let parts: Vec<(String, bool)> = split_ascii_ws(&t).into_iter().map(|p| (p, false)).collect();
        rem.splice(idx..idx + span, parts);
        return (true, 0);
    }
    (false, span)
}

pub(crate) fn strip_wrappers(words: &[(String, bool)], strict: bool) -> (Vec<(String, bool)>, bool) {
    let mut cur: Vec<(String, bool)> = words.to_vec();
    let mut clean = true;
    for _ in 0..32 {
        if cur.is_empty() || cur[0].1 { break; }
        let base = cur[0].0.rsplit('/').next().unwrap_or(&cur[0].0).to_string();
        let Some(spec) = wrap_spec(&base) else { break };
        let mut rem: Vec<(String, bool)> = cur.split_off(1);
        let (mut idx, mut splits) = (0usize, 0usize);
        let mut flock_cmd: Option<(String, bool)> = None;
        let k_short = spec.known_short.unwrap_or(spec.short_arg);
        let k_long = spec.known_long.unwrap_or(spec.long_arg);
        while idx < rem.len() {
            let (val, dyn_p) = (rem[idx].0.clone(), rem[idx].1);
            if dyn_p || val == "--" { if !dyn_p && val == "--" { idx += 1; } break; }
            if base == "env" && val == "-" { idx += 1; continue; }
            if !val.starts_with('-') || val == "-" { break; }
            if base == "command" && is_cmd_v(&val) { return (Vec::new(), false); }
            if val.starts_with("--") {
                let (name, rhs_opt) = match val.split_once('=') { Some((n, r)) => (n, Some(r)), None => (val.as_str(), None) };
                let kind = match_long_opt(name, spec);
                if strict && !k_long.contains(&name) { clean = false; }
                if kind == "split" {
                    let text = if let Some(r) = rhs_opt { Some(r.to_string()) }
                        else if idx + 1 < rem.len() && !rem[idx + 1].1 { Some(rem[idx + 1].0.clone()) } else { None };
                    let span = if rhs_opt.is_some() { 1 } else { (rem.len() - idx).min(2) };
                    let (ok, step) = splice_split(&mut rem, idx, text, span, &mut splits);
                    clean &= ok; idx += step; continue;
                }
                if kind == "arg" {
                    if base == "flock" && name.len() > 2 && "--command".starts_with(name) {
                        flock_cmd = if let Some(r) = rhs_opt { Some((r.to_string(), false)) } else { rem.get(idx + 1).cloned() };
                    }
                    if rhs_opt.is_none() {
                        clean &= idx + 1 < rem.len(); idx += (rem.len() - idx).min(2);
                    } else { idx += 1; }
                } else { idx += 1; }
                continue;
            }
            let cluster = &val.as_bytes()[1..];
            let mut step = 1usize;
            for (pos, &ch) in cluster.iter().enumerate() {
                if strict && !k_short.as_bytes().contains(&ch) { clean = false; }
                if spec.split_short == Some(ch) {
                    let tail = &val[pos + 2..];
                    let text = if !tail.is_empty() { Some(tail.to_string()) }
                        else if idx + 1 < rem.len() && !rem[idx + 1].1 { Some(rem[idx + 1].0.clone()) } else { None };
                    let span = if !tail.is_empty() { 1 } else { (rem.len() - idx).min(2) };
                    let (ok, st) = splice_split(&mut rem, idx, text, span, &mut splits);
                    clean &= ok; step = st; break;
                }
                if spec.short_arg.as_bytes().contains(&ch) {
                    if base == "flock" && ch == b'c' {
                        let tail = &val[pos + 2..];
                        flock_cmd = if !tail.is_empty() { Some((tail.to_string(), false)) } else { rem.get(idx + 1).cloned() };
                    }
                    if pos + 1 == cluster.len() { clean &= idx + 1 < rem.len(); step = (rem.len() - idx).min(2); }
                    break;
                }
            }
            idx += step;
        }
        if spec.skip_assign { while idx < rem.len() && is_env_assign(&rem[idx].0) { idx += 1; } }
        if spec.pos_skip > 0 { clean &= idx + spec.pos_skip <= rem.len(); idx = (idx + spec.pos_skip).min(rem.len()); }
        if base == "flock" {
            if let Some(fc) = flock_cmd {
                cur = vec![("sh".to_string(), false), ("-c".to_string(), false), fc];
                continue;
            }
            if idx < rem.len() && !rem[idx].1 {
                let (f0, rhs_opt) = match rem[idx].0.split_once('=') { Some((n, r)) => (n, Some(r)), None => (rem[idx].0.as_str(), None) };
                if f0 == "-c" || (f0.starts_with("--") && f0.len() > 2 && "--command".starts_with(f0)) {
                    let arg = if let Some(r) = rhs_opt { Some((r.to_string(), false)) } else { rem.get(idx + 1).cloned() };
                    if let Some(a) = arg {
                        cur = vec![("sh".to_string(), false), ("-c".to_string(), false), a];
                        continue;
                    }
                }
            }
        }
        cur = rem.split_off(idx);
    }
    (cur, clean)
}

pub(crate) fn parse_shell_cmd(args: &[(String, bool)]) -> (bool, bool, Option<&(String, bool)>) {
    let (mut has_c, mut has_s, mut i, n) = (false, false, 0, args.len());
    while i < n {
        let (val, dyn_p) = (&args[i].0, args[i].1);
        if dyn_p { break; }
        if val == "--" || val == "-" { i += 1; break; }
        if val.starts_with("--") {
            i += if !val.contains('=') && matches!(val.as_str(), "--rcfile" | "--init-file") && i + 1 < n { 2 } else { 1 };
        } else if val.len() > 1 && (val.starts_with('-') || val.starts_with('+')) {
            let sign = val.as_bytes()[0];
            let cluster = &val.as_bytes()[1..];
            let mut step = 1;
            for (pos, &ch) in cluster.iter().enumerate() {
                if matches!(ch, b'o' | b'O') { step = if pos + 1 == cluster.len() && i + 1 < n { 2 } else { 1 }; break; }
                if sign == b'-' && ch == b'c' { has_c = true; }
                else if sign == b'-' && ch == b's' { has_s = true; }
            }
            i += step;
        } else { break; }
    }
    (has_c, has_s, args.get(i))
}

pub(crate) enum PyCmd<'a> { Mod(String, &'a [(String, bool)]), Script(&'a str), None }

pub(crate) fn parse_python_cmd(args: &[(String, bool)]) -> PyCmd<'_> {
    let (mut i, n) = (0, args.len());
    while i < n {
        let (val, dyn_p) = (&args[i].0, args[i].1);
        if dyn_p { return PyCmd::Script(val.as_str()); }
        if val == "--" { i += 1; break; }
        if val == "-" || !val.starts_with('-') { break; }
        if val.starts_with("--") {
            i += if !val.contains('=') && val == "--check-hash-based-pycs" && i + 1 < n { 2 } else { 1 };
            continue;
        }
        let cluster = &val.as_bytes()[1..];
        let mut step = 1;
        for (pos, &ch) in cluster.iter().enumerate() {
            if matches!(ch, b'W' | b'X') { step = if pos + 1 == cluster.len() && i + 1 < n { 2 } else { 1 }; break; }
            if ch == b'c' { return PyCmd::None; }
            if ch == b'm' {
                let tail = &val[pos + 2..];
                if !tail.is_empty() { return PyCmd::Mod(tail.to_string(), &args[i + 1..]); }
                if i + 1 < n && !args[i + 1].1 { return PyCmd::Mod(args[i + 1].0.clone(), &args[i + 2..]); }
                return PyCmd::None;
            }
        }
        i += step;
    }
    args.get(i).map_or(PyCmd::None, |x| PyCmd::Script(x.0.as_str()))
}

pub(crate) fn parse_other_interp<'a>(base: &str, args: &'a [(String, bool)]) -> Option<&'a str> {
    let (mut i, n) = (0, args.len());
    while i < n {
        let (val, dyn_p) = (&args[i].0, args[i].1);
        if dyn_p { return Some(val.as_str()); }
        if val == "--" { i += 1; break; }
        if val == "-" || !val.starts_with('-') { break; }
        if base == "pwsh" {
            let low = val.to_ascii_lowercase();
            if matches!(low.as_str(), "-c" | "-command") { return None; }
            if matches!(low.as_str(), "-f" | "-file") { return args.get(i + 1).map(|x| x.0.as_str()); }
            i += 1; continue;
        }
        if val.starts_with("--") {
            let name = val.split('=').next().unwrap_or(val);
            if base == "node" && matches!(name, "--eval" | "--print") { return None; }
            let node_arg = base == "node"
                && matches!(name, "--require" | "--import" | "--loader" | "--conditions" | "--env-file" | "--input-type");
            i += if node_arg && !val.contains('=') && i + 1 < n { 2 } else { 1 };
            continue;
        }
        let cluster = &val.as_bytes()[1..];
        let mut step = 1;
        for (pos, &ch) in cluster.iter().enumerate() {
            if (base == "node" && matches!(ch, b'e' | b'p')) || (base == "perl" && matches!(ch, b'e' | b'E')) || (base == "ruby" && ch == b'e') {
                return None;
            }
            if (base == "node" && matches!(ch, b'r' | b'C'))
                || (base == "perl" && ch == b'I')
                || (base == "ruby" && matches!(ch, b'E' | b'I' | b'r' | b'C'))
            {
                step = if pos + 1 == cluster.len() && i + 1 < n { 2 } else { 1 };
                break;
            }
        }
        i += step;
    }
    args.get(i).map(|x| x.0.as_str())
}

fn norm_posix(base_dir: &str, rel: &str) -> Option<String> {
    let combined = if base_dir.is_empty() {
        rel.to_string()
    } else {
        format!("{base_dir}/{rel}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop()?;
        } else {
            parts.push(seg);
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn is_script_dir_arg_raw(raw: &str) -> bool {
    matches!(
        raw,
        "$0" | "\"$0\"" | "${BASH_SOURCE}" | "\"${BASH_SOURCE}\"" | "${BASH_SOURCE[0]}"
            | "\"${BASH_SOURCE[0]}\"" | "$BASH_SOURCE" | "\"$BASH_SOURCE\""
    )
}

fn script_relative_tail<'a>(w: &'a Word, items_by_list: &[Vec<Item>]) -> Option<&'a str> {
    if !w.dyn_part || !w.val.starts_with("\0/") || w.val[1..].contains('\0') {
        return None;
    }
    if ["\"${BASH_SOURCE%/*}\"/", "\"${BASH_SOURCE[0]%/*}\"/"].iter().any(|dir| w.raw.starts_with(dir)) {
        return Some(&w.val[2..]);
    }
    let raw = if w.raw.len() >= 2 && w.raw.starts_with('"') && w.raw.ends_with('"') {
        &w.raw[1..w.raw.len() - 1]
    } else {
        w.raw.as_str()
    };
    if raw.starts_with("${BASH_SOURCE%/*}/") || raw.starts_with("${BASH_SOURCE[0]%/*}/") {
        return Some(&w.val[2..]);
    }
    if w.subs.len() == 1
        && let Some(items) = items_by_list.get(w.subs[0])
    {
        let cmds: Vec<&SimpleCmd> = items
            .iter()
            .filter_map(|it| match it {
                Item::Cmd(c) => Some(c),
                Item::Mark(_) => None,
            })
            .collect();
        if cmds.len() == 1 && cmds[0].assigns.is_empty() {
            let cw = &cmds[0].words;
            if let Some(w0) = cw.first()
                && !w0.dyn_part
                && w0.val == "dirname"
            {
                let mut idx = 1;
                if idx < cw.len() && !cw[idx].dyn_part && cw[idx].val == "--" {
                    idx += 1;
                }
                if idx + 1 == cw.len() && is_script_dir_arg_raw(&cw[idx].raw) {
                    return Some(&w.val[2..]);
                }
            }
        }
    }
    None
}

fn resolve_static_source<F>(
    rel: &str,
    script_dir: &str,
    source_roots: &[String],
    lookup: &mut F,
) -> (EdgeStatus, Option<String>)
where
    F: FnMut(&str) -> Match,
{
    let mut checked: HashSet<String> = HashSet::new();
    if let Some(first) = norm_posix(script_dir, rel) {
        let m = lookup(&first);
        checked.insert(first);
        match m {
            Match::One(p) => return (EdgeStatus::Resolved, Some(p)),
            Match::Many => return (EdgeStatus::Unresolved, None),
            Match::None => {}
        }
    }
    let mut matches: HashSet<String> = HashSet::new();
    for root in source_roots {
        let mut clean = root.replace('\\', "/");
        let trimmed = clean.trim_matches('/');
        if trimmed == "." {
            clean.clear();
        } else {
            clean = trimmed.to_string();
        }
        let Some(cand) = norm_posix(&clean, rel) else { continue };
        if !checked.insert(cand.clone()) {
            continue;
        }
        match lookup(&cand) {
            Match::Many => return (EdgeStatus::Unresolved, None),
            Match::One(p) => {
                matches.insert(p);
            }
            Match::None => {}
        }
    }
    if matches.len() == 1 {
        (EdgeStatus::Resolved, matches.into_iter().next())
    } else {
        (EdgeStatus::Unresolved, None)
    }
}

pub fn edge_status_rank(s: EdgeStatus) -> &'static str {
    match s {
        EdgeStatus::External => "external",
        EdgeStatus::Resolved => "resolved",
        EdgeStatus::Unresolved => "unresolved",
    }
}

pub fn extract_edges<F>(
    items_by_list: &[Vec<Item>],
    path: &str,
    config: &ScriptConfig,
    lookup: &mut F,
) -> Vec<ImportEdge>
where
    F: FnMut(&str) -> Match,
{
    let norm_path = path.replace('\\', "/");
    let script_dir = norm_path.rsplit_once('/').map_or("", |(d, _)| d);
    let mut edges = Vec::new();
    for items in items_by_list {
        for it in items {
            let Item::Cmd(cmd) = it else { continue };
            let words = &cmd.words;
            if words.is_empty() {
                continue;
            }
            let mut idx = 0;
            while idx < words.len() && !words[idx].dyn_part {
                match words[idx].val.as_str() {
                    "builtin" => {
                        idx += 1;
                    }
                    "command" => {
                        if idx + 1 < words.len()
                            && !words[idx + 1].dyn_part
                            && is_cmd_v(&words[idx + 1].val)
                        {
                            idx = words.len();
                            break;
                        }
                        idx += 1;
                        if idx < words.len() && !words[idx].dyn_part && words[idx].val == "--" {
                            idx += 1;
                        }
                    }
                    _ => break,
                }
            }
            if idx >= words.len()
                || words[idx].dyn_part
                || !matches!(words[idx].val.as_str(), "source" | ".")
            {
                continue;
            }
            let mut arg_idx = idx + 1;
            if arg_idx < words.len() && !words[arg_idx].dyn_part && words[arg_idx].val == "--" {
                arg_idx += 1;
            }
            let Some(operand) = words.get(arg_idx) else { continue };
            let (status, target) = if let Some(tail) = script_relative_tail(operand, items_by_list) {
                match norm_posix(script_dir, tail) {
                    None => (EdgeStatus::Unresolved, None),
                    Some(cand) => match lookup(&cand) {
                        Match::One(p) => (EdgeStatus::Resolved, Some(p)),
                        Match::None | Match::Many => (EdgeStatus::Unresolved, None),
                    },
                }
            } else if operand.dyn_part || operand.val.is_empty() {
                (EdgeStatus::Unresolved, None)
            } else if operand.val.starts_with('/') {
                (EdgeStatus::External, None)
            } else {
                resolve_static_source(&operand.val, script_dir, &config.source_roots, lookup)
            };
            edges.push(ImportEdge {
                line: cmd.line,
                raw: operand.raw.clone(),
                kind: "source".to_string(),
                target,
                status,
            });
        }
    }
    edges.sort_by(|a, b| {
        (
            a.line,
            &a.raw,
            &a.kind,
            edge_status_rank(a.status),
            a.target.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.line,
                &b.raw,
                &b.kind,
                edge_status_rank(b.status),
                b.target.as_deref().unwrap_or(""),
            ))
    });
    edges
}

pub(crate) fn unwrap_cmd_words(words: &[Word]) -> &[Word] {
    let mut i = 0;
    while i < words.len() && !words[i].dyn_part {
        let b = words[i].val.rsplit('/').next().unwrap_or(&words[i].val);
        if matches!(b, "command" | "builtin") && i + 1 < words.len() {
            i += if i + 2 < words.len() && !words[i + 1].dyn_part && words[i + 1].val == "--" { 2 } else { 1 };
            continue;
        }
        break;
    }
    &words[i..]
}

pub(crate) fn cmd_head(c: &SimpleCmd) -> &str {
    let w = unwrap_cmd_words(&c.words);
    w.first().filter(|x| !x.dyn_part).map_or("", |x| x.val.rsplit('/').next().unwrap_or(&x.val))
}

pub(crate) fn exit_arg_word(uw: &[Word]) -> Option<&Word> {
    if uw.len() <= 1 { return None; }
    if !uw[1].dyn_part && uw[1].val == "--" { uw.get(2) } else { Some(&uw[1]) }
}

pub(crate) fn trunc_chars(s: &str, limit: usize) -> String {
    s.chars().take(limit).collect()
}

pub(crate) fn is_status_var_word(w: &Word) -> bool {
    w.dyn_part && w.val == "\0" && w.parts.len() == 1 && w.parts[0] == "?" && w.subs.is_empty() && w.arith.is_empty()
}

pub(crate) fn unwrap_status_words(words: &[Word]) -> (&[Word], bool) {
    const STATUS_WRAPS: &[&str] = &["env", "exec", "command", "builtin", "nohup", "time", "setsid"];
    const ENV_LONG: &[&str] = &["--unset", "--chdir", "--argv0"];
    let (mut i, mut is_exec, n) = (0usize, false, words.len());
    for _ in 0..16 {
        if i >= n || words[i].dyn_part { break; }
        let b = words[i].val.rsplit('/').next().unwrap_or(&words[i].val);
        if !STATUS_WRAPS.contains(&b) { break; }
        is_exec |= b == "exec";
        let mut j = i + 1;
        while j < n && !words[j].dyn_part {
            let v = words[j].val.as_str();
            if v == "--" || !v.starts_with('-') || (v == "-" && b != "env") {
                if v == "--" { j += 1; }
                break;
            }
            let takes = (b == "exec" && v == "-a")
                || (b == "time" && matches!(v, "-f" | "-o" | "--format" | "--output"))
                || (b == "env" && (matches!(v, "-u" | "-C" | "-a") || ENV_LONG.contains(&v)
                    || (v.starts_with("--") && !v.contains('=') && v.len() > 2 && ENV_LONG.iter().any(|o| o.starts_with(v)))));
            j += if takes { (n - j).min(2) } else { 1 };
        }
        while b == "env" && j < n && is_env_assign(&words[j].val) {
            j += 1;
        }
        i = j;
    }
    (&words[i..], is_exec)
}

pub(crate) fn set_flags(w: &[&str]) -> (Option<bool>, Option<bool>) {
    let (mut e, mut p) = (None, None);
    let mut k = 0;
    while k < w.len() {
        let b = w[k].as_bytes();
        // The rest are arguments of the script. A variable can still hold an option.
        // A sign alone in front of an option ends nothing.
        if !w[k].contains('\0') && w[k] != "+" && (b.len() < 2 || !matches!(b[0], b'+' | b'-') || w[k].starts_with("--")) { break; }
        if b.len() > 1 && matches!(b[0], b'+' | b'-') {
            let on = b[0] == b'-';
            if b[1..].contains(&b'e') { e = Some(on); }
            if b[1..].contains(&b'o') && k + 1 < w.len() {
                k += 1;
                if w[k] == "errexit" { e = Some(on); }
                if w[k] == "pipefail" { p = Some(on); }
            }
        }
        k += 1;
    }
    (e, p)
}

pub(crate) fn tool_opt_args(tool: &str) -> &'static [&'static str] {
    match tool {
        "cargo" => &["-Z", "-C", "--config", "--manifest-path", "--target-dir", "--color"],
        "go" => &["-C"],
        "npm" | "pnpm" | "yarn" | "bun" => &["-C", "--prefix", "--dir", "--cwd"],
        "uv" => &["-p", "--python", "--directory", "--project", "--config-file", "--env-file"],
        "npx" => &["-p", "--package", "-c"],
        "bunx" => &["-p", "--package"],
        "uvx" => &["-p", "--python", "--from", "--with", "--directory"],
        _ => &[],
    }
}

pub(crate) const RUN2_OPT_ARGS: &[&str] = &[
    "-p", "-w", "--with", "--python", "--group", "--extra", "--directory", "--project",
    "--env-file", "--with-editable", "--with-requirements", "--only-group",
];

pub(crate) fn skip_lead_opts<'b>(args: &'b [(String, bool)], opt_args: &[&str]) -> &'b [(String, bool)] {
    let mut i = 0;
    while i < args.len() && !args[i].1 && (args[i].0.starts_with('-') || args[i].0.starts_with('+')) {
        let tok = args[i].0.as_str();
        if tok == "--" { return &args[i + 1..]; }
        i += if opt_args.contains(&tok) && i + 1 < args.len() { 2 } else { 1 };
    }
    &args[i..]
}

pub(crate) fn shopt_flags(w: &[&str]) -> (Option<bool>, Option<bool>) {
    let (mut has_o, mut mode, mut names, mut i) = (false, None, Vec::new(), 0);
    while i < w.len() {
        let a = w[i];
        if a == "--" {
            names.extend_from_slice(&w[i + 1..]);
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a[1..].contains('o') { has_o = true; }
            if a[1..].contains('s') { mode = Some(true); }
            else if a[1..].contains('u') { mode = Some(false); }
        } else {
            names.push(a);
        }
        i += 1;
    }
    if has_o && let Some(m) = mode {
        (names.contains(&"errexit").then_some(m), names.contains(&"pipefail").then_some(m))
    } else {
        (None, None)
    }
}
