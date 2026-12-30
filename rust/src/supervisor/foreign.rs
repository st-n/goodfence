#![forbid(unsafe_code)]
//! The one place that finds and starts a program that is not goodfence itself.
//!
//! A repository must not choose what runs: neither by a program in a folder on `PATH`, nor by Git settings, templates
//! or hooks that arrive in the environment. Nor by the folder that a program starts in, or by `PATH` once more: a Git can
//! be a script, whose first line leaves its shell to `PATH`, or stand for a manager that asks its folder for a version.
use super::{ChildRawOutput, ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, run_scrubbed, runtime::THROUGH_PROJECT, verify_found_exe};
use crate::types::{Closed, ErrorKind, FenceError, FenceResult};
use std::path::{Path, PathBuf};
use std::time::Instant;

const GIT: &str = if cfg!(windows) { "git.exe" } else { "git" };
const NULL: &str = "/dev/null"; // Git for Windows maps this name to its own null device.
const GIT_FLAGS: [&str; 14] = [
    "--no-optional-locks", "--no-replace-objects",
    "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null",
    "-c", "diff.external=", "-c", "protocol.allow=never", "-c", "core.attributesFile=/dev/null",
];
const GIT_ENV: [(&str, &str); 6] = [
    ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_SYSTEM", NULL), ("GIT_CONFIG_GLOBAL", NULL),
    ("GIT_TERMINAL_PROMPT", "0"), ("GIT_ATTR_NOSYSTEM", "1"), ("LC_ALL", "C"),
];

/// Where a system or its package manager puts programs.
const USUAL: [&str; 4] = ["/usr/local/bin", "/opt/homebrew/bin", "/bin", "/usr/bin"];

/// A program that is there but may not run, and the end of the sentence that says why.
pub(crate) type Skipped = (PathBuf, String);

/// All programs called `name`: those on `PATH`, in its order, and then those in the usual places.
fn programs(name: &str) -> impl Iterator<Item = PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path: Vec<_> = std::env::split_paths(&path).filter(|dir| !dir.as_os_str().is_empty()).map(|dir| dir.join(name)).collect();
    on_path.into_iter().chain(USUAL.map(|dir| Path::new(dir).join(name))).filter(|exe| exe.is_file())
}

/// A text of others for one line on a terminal: escaped, and cut between two signs if it is long.
pub(crate) fn short(text: &str) -> String {
    let (mut out, mut left) = (String::new(), 200);
    for sign in text.chars() {
        let sign = crate::stop::display::safe_display_text(sign.encode_utf8(&mut [0; 4]));
        let Some(rest) = usize::checked_sub(left, sign.chars().count()) else { return out + "…" };
        out.push_str(&sign);
        left = rest;
    }
    out
}

/// The end of a message that no program was fit: which ones were skipped, in one short line.
pub(crate) fn name_skipped(skipped: &[Skipped]) -> String {
    const SHOWN: usize = 3;
    let mut rows: Vec<_> = skipped.iter().take(SHOWN).map(|(exe, why)| format!("`{}`{}", short(&exe.to_string_lossy()), short(why))).collect();
    if skipped.len() > SHOWN {
        rows.push(format!("and {} more", skipped.len() - SHOWN));
    }
    if rows.is_empty() { String::new() } else { format!("; skipped: {}", rows.join(", ")) }
}

fn missing(name: &str, skipped: &[Skipped]) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, "goodfence-program-missing", format!("no trusted `{name}` found on PATH{}", name_skipped(skipped)))
}

#[cfg(unix)]
pub(crate) fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
pub(crate) fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// What is wrong with a hook that goodfence wrote: the level of its row in `doctor`, and the words for it.
pub(crate) type Doubt = (&'static str, &'static str);
pub(crate) const DEAD: Doubt = ("FAIL", "names a program that is gone or cannot be started");
/// Whether it still works, only a start would show, and a project can have chosen the program. So nobody guesses.
pub(crate) const OLDER: Doubt = ("WARN", "is of an older version of goodfence");

/// Whether Windows finds a path on the drive of the system or in the home of the user. Any other one can lead to a server,
/// and a look there already tells it who the user is.
pub(crate) fn is_own_place(path: &str, system: &str, home: &str) -> bool {
    let [path, system, home] = [path, system, home].map(|text| text.replace('/', "\\").to_lowercase());
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    [system, home].iter().any(|top| !top.is_empty() && path.strip_prefix(top.as_str()).is_some_and(|rest| rest.starts_with('\\')))
}

pub(crate) fn doubt(exe: &Path, is_older: bool) -> Option<Doubt> {
    let var = |name| std::env::var(name).unwrap_or_default();
    let may_look = !cfg!(windows) || is_own_place(&exe.to_string_lossy(), &var("SystemDrive"), &var("USERPROFILE"));
    if may_look && !is_executable(exe) { Some(DEAD) } else { is_older.then_some(OLDER) }
}

/// A program that was looked up and checked. The file starts, because the name can lead elsewhere by now. It is told the
/// name, because one file can serve as several programs.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub file: PathBuf,
    pub name: PathBuf,
}

pub(crate) fn checked(name: PathBuf, closed: &Closed) -> FenceResult<Found> {
    let is_usual = name.parent().is_some_and(|dir| USUAL.iter().any(|usual| dir == Path::new(usual)));
    let folders = closed.around(is_usual).ok_or_else(|| {
        let why = "a bare or damaged repository starts only programs in folders of the system such as /usr/bin; run this in an intact checkout";
        FenceError::new(ErrorKind::CustodyEscape, "goodfence-exe-unknown-project", why)
    })?;
    // Not every member of a group is in the lists of this computer, so for Git no group counts as the user's own.
    let is_strict = cfg!(unix) && name.file_name() == Some(GIT.as_ref());
    Ok(Found { file: crate::custody::paths::plain(verify_found_exe(&name, is_strict, folders)?), name })
}

/// The first program called `name` that may run and that nobody else can replace.
pub(crate) fn find_program(name: &str, closed: &Closed) -> FenceResult<Found> {
    let mut skipped = Vec::new();
    find(name, closed, &mut skipped).ok_or_else(|| missing(name, &skipped))
}

/// The first Git that may run and that nobody else can replace. It neither lies in one of the `closed` folders nor is
/// reached through one.
pub(crate) fn find_git(closed: &Closed) -> FenceResult<Found> {
    find_program(GIT, closed)
}

/// The same. Each Git that is passed over on the way goes to `skipped`.
pub(crate) fn find_git_in(closed: &Closed, skipped: &mut Vec<Skipped>) -> FenceResult<Found> {
    find(GIT, closed, skipped).ok_or_else(|| missing(GIT, skipped))
}

fn find(name: &str, closed: &Closed, skipped: &mut Vec<Skipped>) -> Option<Found> {
    first_fit(programs(name), closed, skipped)
}

/// The program called `name` from the usual places of the system, whatever `PATH` says. `/usr/bin` and `/bin` come first,
/// because 0.18.0 knew no others.
#[cfg(not(windows))]
pub(crate) fn find_of_system(name: &str) -> FenceResult<Found> {
    let mut skipped = Vec::new();
    let usual = USUAL.iter().rev().map(|dir| Path::new(dir).join(name)).filter(|exe| exe.is_file());
    first_fit(usual, &Closed::new(None), &mut skipped).ok_or_else(|| {
        let why = "in the folders of the system such as /usr/bin, and the test of a hook starts no other; install it or put a link to it there";
        FenceError::new(ErrorKind::IoRefusal, "goodfence-program-missing", format!("no trusted `{name}` {why}{}", name_skipped(&skipped)))
    })
}

fn first_fit(programs: impl Iterator<Item = PathBuf>, closed: &Closed, skipped: &mut Vec<Skipped>) -> Option<Found> {
    for program in programs {
        let program = checked(program.clone(), closed).map_err(|e| {
            let link = if e.code == THROUGH_PROJECT { " is" } else { ":" };
            (program, format!("{link} {}", e.message))
        });
        // One file can have several names. The last reason is the one that decided.
        let place = |exe: &Path| exe.canonicalize().unwrap_or_else(|_| exe.to_owned());
        let real = place(program.as_ref().map_or_else(|(exe, _)| exe, |program| &program.name));
        skipped.retain(|(known, _)| place(known) != real);
        match program {
            Ok(program) => return Some(program),
            Err(program) => skipped.push(program),
        }
    }
    None
}

/// Where Git starts, and its `PATH`: folders of the system alone, as in 0.18.0.
#[cfg(unix)]
pub(crate) fn system_place() -> (PathBuf, String) {
    use std::os::unix::fs::MetadataExt;
    let ours = [0, crate::sys::current_euid()];
    let is_safe = |dir: &&str| Path::new(dir).metadata().is_ok_and(|st| st.is_dir() && ours.contains(&st.uid()) && st.mode() & 0o022 == 0);
    let path = ["/bin", "/usr/bin"].into_iter().filter(is_safe).collect::<Vec<_>>().join(":");
    // An empty `PATH` would mean the present folder.
    (crate::sys::system_folder(), if path.is_empty() { NULL.into() } else { path })
}

/// The same. Git for Windows adds its own folders to `PATH` itself.
#[cfg(windows)]
fn system_place() -> (PathBuf, String) {
    let system = crate::sys::system_folder();
    let path = format!(r"{0}\System32;{0}", system.display());
    (system, path)
}

/// The only start of Git. `spec.cwd` is the folder that it works in, and Git learns that from an argument. Inherited
/// variables whose names start with `scrub` do not reach it.
pub(crate) fn start_git(git: &Found, mut spec: ChildSpec, scrub: &str, input: Option<&[u8]>, deadline: Instant) -> FenceResult<ChildRawOutput> {
    let (start, path) = system_place();
    let at = crate::custody::paths::plain(std::mem::replace(&mut spec.cwd, start));
    let at = at.to_str().ok_or_else(|| FenceError::new(ErrorKind::UnsafePathName, "goodfence-git-folder", "the path of the folder for Git is not UTF-8"))?;
    spec.args.splice(..0, ["-C".to_owned(), at.to_owned()]);
    spec.env_overrides.push(("PATH".into(), path));
    run_scrubbed(&spec, &git.name, scrub, input, deadline)
}

/// Run Git without inherited `GIT_*`, user or system settings, hooks or transports. `env` adds variables.
pub(crate) fn run_git(git: &Found, cwd: &Path, args: &[&str], env: &[(&str, &str)], deadline: Instant) -> FenceResult<()> {
    let spec = ChildSpec {
        exe: git.file.clone(),
        args: GIT_FLAGS.iter().chain(args).map(|s| (*s).to_owned()).collect(),
        cwd: cwd.to_owned(),
        env_overrides: GIT_ENV.iter().chain(env).map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    };
    let out = start_git(git, spec, "GIT_", None, deadline)?;
    if out.exit_code == Some(0) { return Ok(()); }
    let why = crate::stop::display::safe_display_text(&String::from_utf8_lossy(&out.stderr));
    Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-git-failed", format!("git {args:?} failed: {why}")))
}
