//! The pre-push hook of a clone. A hook is ours only if every byte is as one of our programs writes it: any other
//! belongs to the owner, and it is neither replaced nor removed.
use super::checkout::{Checkout, Layout, rewrite_as};
use crate::{
    git,
    graph::{invalid, sha256},
    stop::adapter::verified_hook_exe_str,
    supervisor::{ChildSpec, foreign::{self, is_executable}, verified_current_exe},
    types::FenceResult,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) const NAME: &str = "pre-push";
const LIMIT: u64 = 64 << 10;
/// What the first releases wrote.
const OLDEST: &str = "#!/usr/bin/env bash\nset -euo pipefail\ngoodfence hook pre-push\n";
/// Husky, simple-git-hooks and lefthook own the hook file; each of them passes on Git's arguments and stdin.
const BY_HAND: &str = "; add `goodfence hook pre-push \"$@\"` to your own pre-push hook";

/// As Python's `shlex.quote`, which the installed hooks were written with.
fn quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(plain) { text.to_owned() } else { format!("'{}'", text.replace('\'', "'\"'\"'")) }
}

fn native_body(exe: &str) -> String {
    let exe = quote(exe);
    format!("[ -x {exe} ] || {{ echo 'goodfence: native binary missing; re-run upgrade' >&2; exit 2; }}\nexec {exe} hook pre-push \"$@\"\n")
}

fn native(exe: &str, digest: &str) -> String {
    let body = native_body(exe);
    let own = sha256(body.as_bytes());
    format!("#!/bin/sh\n# goodfence-managed-hook: native/v1\n# goodfence-binary-sha256: {digest}\n# goodfence-hook-body-sha256: {own}\n{body}")
}

fn python(exe: &str, arguments: &str) -> String {
    let exe = quote(exe);
    format!(
        "#!/bin/sh\n[ -x {exe} ] || {{ echo 'goodfence: Python interpreter missing; re-run goodfence attach' >&2; exit 2; }}\n\
         exec {exe} -E -P -m goodfence hook pre-push{arguments}\n"
    )
}

/// The program that one of our hooks starts.
fn program(hook: &[u8]) -> Option<PathBuf> {
    let text = str::from_utf8(hook).ok()?;
    let command = text.lines().last()?.strip_prefix("exec ")?;
    let tails = [" -E -P -m goodfence hook pre-push \"$@\"", " -E -P -m goodfence hook pre-push", " hook pre-push \"$@\""];
    let quoted = tails.iter().find_map(|tail| command.strip_suffix(tail))?;
    let exe = match quoted.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')) {
        Some(inner) => inner.replace("'\"'\"'", "'"),
        None => quoted.to_owned(),
    };
    let digest = text.lines().nth(2)?.strip_prefix("# goodfence-binary-sha256: ").unwrap_or_default();
    let is_digest = digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let from_native = || {
        let whole = native(&exe, digest);
        let own = whole.lines().nth(3).unwrap_or_default();
        // The first native release did not write the digest of the body.
        is_digest && (text == whole || text == whole.replacen(&format!("{own}\n"), "", 1))
    };
    let ours = [" \"$@\"", ""].iter().any(|arguments| text == python(&exe, arguments)) || from_native();
    (ours && Path::new(&exe).is_absolute()).then(|| exe.into())
}

pub(crate) fn is_ours(hook: &[u8]) -> bool {
    hook == OLDEST.as_bytes() || program(hook).is_some()
}

/// The hooks folder that the settings of the user, the system or the repository name instead of the usual one. Only Git
/// knows all places where that can stand.
fn custom_folder(clone: &Checkout) -> FenceResult<Option<String>> {
    let git = foreign::find_git(&clone.admin.closed)?;
    let spec = ChildSpec {
        exe: git.file.clone(),
        args: ["config", "--type=path", "--get", "core.hooksPath"].map(str::to_owned).to_vec(),
        cwd: clone.top.clone(),
        env_overrides: vec![
            ("LC_ALL".into(), "C".into()),
            ("GIT_DIR".into(), crate::custody::paths::plain(clone.admin.git.path().to_path_buf()).to_string_lossy().into_owned()),
            ("GIT_WORK_TREE".into(), crate::custody::paths::plain(clone.top.clone()).to_string_lossy().into_owned()),
            ("GIT_COMMON_DIR".into(), crate::custody::paths::plain(clone.admin.common.path().to_path_buf()).to_string_lossy().into_owned()),
        ],
        stdout_limit: 1 << 16,
        stderr_limit: 1 << 16,
    };
    let out = foreign::start_git(&git, spec, "", None, Instant::now() + Duration::from_secs(5))?;
    match out.exit_code {
        Some(1) => Ok(None),
        Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim_end_matches(['\r', '\n']).to_owned())),
        _ => Err(invalid("cannot determine core.hooksPath")),
    }
}

/// `git -c` and the environment can name another hooks folder for one command only.
fn environment_warning() -> &'static str {
    let global = std::env::var_os("GIT_CONFIG_GLOBAL").is_some_and(|v| v != "/dev/null");
    if global || ["SYSTEM", "COUNT", "PARAMETERS"].iter().any(|k| std::env::var_os(format!("GIT_CONFIG_{k}")).is_some()) {
        "\n  WARNING: Git environment configuration may use another hooks path"
    } else {
        ""
    }
}

/// Write the hook, or say why not. Only a hook of ours is replaced.
pub(super) fn install(clone: &Checkout) -> FenceResult<String> {
    Ok(place(clone)? + environment_warning())
}

/// Whether Git finds a hook of ours that it can start.
pub(super) fn stands(clone: &Checkout) -> FenceResult<bool> {
    let ours = git::optional(&clone.admin.git, &format!("hooks/{NAME}"), LIMIT)?.is_some_and(|hook| is_ours(&hook));
    Ok(ours && is_executable(&clone.git_path("hooks").join(NAME)))
}

fn place(clone: &Checkout) -> FenceResult<String> {
    match clone.layout {
        Layout::Main => {}
        Layout::Linked => return Ok("skipped pre-push hook (linked worktree gitfile; shared hooks untouched)".into()),
        Layout::Separate => return Ok("skipped pre-push hook (submodule/separate-git-dir layout)".into()),
    }
    if let Some(folder) = custom_folder(clone)? {
        return Ok(format!("skipped pre-push hook (custom core.hooksPath={folder}){BY_HAND}"));
    }
    let path = clone.git_path("hooks").join(NAME);
    if let Err(e) = clone.judge(&path) {
        return Ok(format!("skipped pre-push hook ({})", e.message));
    }
    let exe = verified_hook_exe_str(&verified_current_exe()?)?;
    let digest = sha256(&std::fs::read(&exe).map_err(|e| invalid(format!("cannot read {exe}: {e}")))?);
    // The shell of Git for Windows does not know the long form of a path.
    let body = native(exe.strip_prefix(r"\\?\").unwrap_or(&exe), &digest);
    let taken = || format!("skipped pre-push hook (already exists at {}){BY_HAND}", path.display());
    let Ok(hooks) = clone.admin.git.ensure_profile_dir("hooks") else { return Ok(taken()) };
    let old = match hooks.lookup_child(NAME)? {
        None => None,
        Some(_) => match git::optional(&hooks, NAME, LIMIT) {
            Ok(Some(old)) if is_ours(&old) => Some(old),
            _ => return Ok(taken()),
        },
    };
    let is_new = old.as_deref() != Some(body.as_bytes());
    let written = rewrite_as(&hooks, NAME, |mode| Some(mode.map_or(0o755, runnable)), |now| (now == old.as_deref()).then(|| body.into_bytes()))?;
    let what = match (old, written) {
        (None, true) => "installed pre-push hook",
        // Somebody else was faster.
        (None, false) => return Ok(taken()),
        (Some(_), true) if is_new => "upgraded pre-push hook",
        (Some(_), true) => "repaired pre-push hook, which could not run,",
        (Some(_), false) => "pre-push hook unchanged",
    };
    Ok(format!("{what} at {}", path.display()))
}

/// Git skips a hook that its owner may not run, and says so only in passing. Whoever may read it may run it then.
fn runnable(mode: u32) -> u32 {
    if cfg!(not(unix)) || mode & 0o100 != 0 { mode } else { mode | 0o500 | (mode & 0o444) >> 2 }
}

/// How to renew one of our hooks. `attach` writes only in the main checkout, and there through no link.
fn renewal(path: &Path) -> String {
    let hooks = path.parent().unwrap_or(path);
    let is_main = hooks.parent().and_then(|git| git.canonicalize().ok()).is_some_and(|git| git.ends_with(".git"));
    if path.is_symlink() || hooks.is_symlink() || !is_main {
        return format!("by hand, put `goodfence hook pre-push \"$@\"` in place of the lines of {}", path.display());
    }
    "`goodfence attach --pre-push` in the main checkout renews it".into()
}

/// The row of `goodfence doctor`.
pub(crate) fn health(clone: &Checkout) -> (&'static str, String) {
    let warn = |text: &str| ("WARN", format!("hooks: {text}"));
    let unchecked = |text: &str| warn(&format!("{text}. Goodfence did not check it; `git push --dry-run` starts it and shows its errors"));
    match custom_folder(clone) {
        Err(_) => return warn("cannot determine effective core.hooksPath"),
        Ok(Some(folder)) => return unchecked(&format!("custom core.hooksPath={folder} overrides repository hooks")),
        Ok(None) => {}
    }
    let path = clone.common_path("hooks").join(NAME);
    if !path.is_file() {
        return warn("no pre-push hook (opt-in via `goodfence attach --pre-push`)");
    }
    if !is_executable(&path) {
        return warn("pre-push present but disabled");
    }
    let mut hook = Vec::new();
    // What the limit cuts off is not ours any more.
    let read = std::fs::File::open(&path).and_then(|file| file.take(LIMIT).read_to_end(&mut hook));
    if read.is_err() || !is_ours(&hook) {
        return unchecked("unrecognised pre-push hook");
    }
    // Only the present form has this line, and the first releases left the choice of the program to `PATH`.
    let is_older = !String::from_utf8_lossy(&hook).contains("\n# goodfence-hook-body-sha256: ");
    match program(&hook).map_or(Some(foreign::OLDER), |exe| foreign::doubt(&exe, is_older)) {
        Some((level, what)) => (level, format!("hooks: the pre-push hook {what}; {}", renewal(&path))),
        None => ("OK", "hooks: pre-push present (pre-push)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_hook_is_ours_only_if_every_byte_is() {
        // On Windows only a path with a drive is absolute.
        let exe = if cfg!(windows) { "C:\\it's here\\goodfence.exe" } else { "/opt/it's here/goodfence" };
        let whole = native(exe, DIGEST);
        let old: String = whole.split_inclusive('\n').enumerate().filter(|(i, _)| *i != 3).map(|(_, line)| line).collect();
        for ours in [whole.clone(), old.clone(), python(exe, ""), python(exe, " \"$@\"")] {
            assert_eq!(program(ours.as_bytes()), Some(exe.into()), "{ours}");
            for other in [format!("{ours}echo mine\n"), ours.replace("exit 2", "exit 0"), ours.replace('\n', "\r\n"), ours.trim_end().to_owned()] {
                assert!(!is_ours(other.as_bytes()), "{other}");
            }
        }
        assert!(!is_ours(whole.replace(DIGEST, "0").as_bytes()));
        assert!(!is_ours(native("goodfence", DIGEST).as_bytes()), "a name that PATH decides");
        assert!(is_ours(OLDEST.as_bytes()) && !is_ours(b"") && !is_ours(b"#!/bin/sh\nexec pre-commit hook-impl\n"));
    }

    #[test]
    fn quotes_as_python_does() {
        for (text, quoted) in [("/usr/bin/a-b_c", "/usr/bin/a-b_c"), ("a b", "'a b'"), ("it's", "'it'\"'\"'s'"), ("", "''"), ("ü", "'ü'")] {
            assert_eq!(quote(text), quoted);
        }
    }
}
