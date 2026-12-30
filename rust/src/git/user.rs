#![forbid(unsafe_code)]
//! Reads Git's settings with all that they include. Of the user's own settings, only those are taken that decide which
//! files Git reports as changed.
use super::*;
use admin::Admin;
use crate::custody::open::{Foreign, Said};
use gix_attributes::glob::wildmatch;

const DEPTH: usize = 10; // As in Git.

pub(super) fn refuse(place: &str, why: &str) -> FenceError {
    let message = format!("cannot follow the Git settings in {place}: {why}");
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-lease-invalid", message)
}

fn quoted(path: &Path) -> String {
    format!("`{}`", path.display())
}

fn variable(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| admin::boolean(&v.to_ascii_lowercase()).unwrap_or(true))
}

/// Git skips missing and inaccessible settings. A file named *by* settings supplies data, never settings.
fn read(path: &Path, foreign: Foreign) -> Result<Option<Said>> {
    Custody::of(Role::Read).settings(path, foreign).map_err(|e| {
        if e.kind == ErrorKind::IoRefusal { refuse(&quoted(path), &e.message) } else { e }
    })
}

/// The section in lower case, its name if it has one, and the setting in lower case.
pub(super) type Key<'a> = (&'a str, Option<&'a str>, &'a str);

/// Takes settings in the order in which Git reads them. Of two values for one setting, the later one counts.
pub(super) trait Take: Clone + PartialEq {
    /// `value` is `None` for a key without `=`, which means `true`.
    fn set(&mut self, key: Key, value: Option<&[u8]>, reader: &Reader, place: &Place) -> Result<()>;

    /// `other` holds only under a condition that nobody here can judge, and it differs.
    fn doubt(&mut self, other: Self, why: String) -> Result<()>;
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Settings {
    excludes: Option<PathBuf>,
    attributes: Option<PathBuf>,
    autocrlf: Option<bool>,
    filemode: Option<bool>,
    ignorecase: Option<bool>,
    symlinks: Option<bool>,
    /// Settings that depend on a condition that nobody here can judge, with the reason. A later value settles it.
    doubts: BTreeMap<&'static str, String>,
}

impl Take for Settings {
    fn set(&mut self, (section, sub, name): Key, value: Option<&[u8]>, reader: &Reader, place: &Place) -> Result<()> {
        let boolean = || match value {
            None => Ok(true),
            Some(v) => admin::boolean(&String::from_utf8_lossy(v).to_ascii_lowercase())
                .map_err(|_| refuse(&place.name(), &format!("bad boolean value for `core.{name}`"))),
        };
        let known = match (section, sub, name) {
            ("core", None, "autocrlf") => {
                let input = value.is_some_and(|v| v.eq_ignore_ascii_case(b"input"));
                self.autocrlf = Some(input || boolean()?);
                "autocrlf"
            }
            ("core", None, "filemode") => {
                self.filemode = Some(boolean()?);
                "filemode"
            }
            ("core", None, "ignorecase") => {
                self.ignorecase = Some(boolean()?);
                "ignorecase"
            }
            ("core", None, "symlinks") => {
                self.symlinks = Some(boolean()?);
                "symlinks"
            }
            ("core", None, "excludesfile") => {
                let Some(path) = reader.path(value, "core.excludesfile", place)? else { return Ok(()) };
                self.excludes = Some(path);
                "excludesfile"
            }
            ("core", None, "attributesfile") => {
                let Some(path) = reader.path(value, "core.attributesfile", place)? else { return Ok(()) };
                self.attributes = Some(path);
                "attributesfile"
            }
            _ => return Ok(()),
        };
        self.doubts.remove(known);
        Ok(())
    }

    fn doubt(&mut self, other: Self, why: String) -> Result<()> {
        for (name, same) in [
            ("excludesfile", self.excludes == other.excludes),
            ("attributesfile", self.attributes == other.attributes),
            ("autocrlf", self.autocrlf == other.autocrlf),
            ("filemode", self.filemode == other.filemode),
            ("ignorecase", self.ignorecase == other.ignorecase),
            ("symlinks", self.symlinks == other.symlinks),
        ] {
            if !same {
                self.doubts.insert(name, why.clone());
            }
        }
        self.doubts.extend(other.doubts);
        Ok(())
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct User {
    /// The patterns of `core.excludesFile`, or of the file that Git takes without this setting.
    pub ignored: Vec<u8>,
    /// The file that Git asks, also one inside the repository.
    pub ignore_file: Option<PathBuf>,
    /// The attributes of the user. Those of the repository count more. No variable names the file of the machine, so it would
    /// always be a guess and does not count.
    pub attributes: Vec<Vec<u8>>,
    /// Settings that the live check could not judge, but that change nothing here.
    pub warnings: Vec<String>,
    files: Settings,
    command: Settings,
}

impl User {
    /// `git -c` and the environment count more than the repository, and the repository more than the user's files.
    pub fn autocrlf(&self, repository: Option<bool>) -> bool {
        self.command.autocrlf.or(repository).or(self.files.autocrlf).unwrap_or(false)
    }

    /// How the names and modes on disk compare with the recorded ones.
    pub fn apply(&self, cfg: &mut admin::Config) {
        cfg.filemode = self.command.filemode.or(cfg.own_filemode).or(self.files.filemode).unwrap_or(true);
        cfg.case_fold = self.command.ignorecase.or(cfg.own_case_fold).or(self.files.ignorecase).unwrap_or(false);
        // Git for Windows makes links only where a setting asks for them.
        cfg.symlinks = self.command.symlinks.or(cfg.own_symlinks).or(self.files.symlinks).unwrap_or(!cfg!(windows));
    }
}

pub(super) struct Reader<'a> {
    home: Option<PathBuf>,
    git_dir: &'a Path,
    branch: Option<String>,
    pub warnings: Vec<String>,
    foreign: Foreign,
    /// Whether anything asks for another file, there or not.
    pub includes: bool,
    /// Every file that was read, or that was named and is not there.
    pub seen: blake3::Hasher,
}

/// Where a setting stands. A relative include starts at the folder of its file.
pub(super) struct Place<'a> {
    pub file: Option<&'a Path>,
    pub depth: usize,
}

impl Place<'_> {
    pub fn name(&self) -> String {
        self.file.map_or_else(|| "the environment".into(), quoted)
    }
}

/// The home folder of another account of this machine.
fn home_of(name: &str) -> Option<PathBuf> {
    let table = if cfg!(unix) { std::fs::read_to_string("/etc/passwd").ok()? } else { return None };
    let mut rows = table.lines().map(|row| row.split(':').collect::<Vec<_>>());
    rows.find(|row| row.len() > 5 && row[0] == name).map(|row| PathBuf::from(row[5]))
}

fn slashes(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    Some(if cfg!(windows) { text.trim_start_matches(r"\\?\").replace('\\', "/") } else { text.into() })
}

fn home() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    // For Git, an empty name is a folder too: `~/x` is then `/x`.
    let home = home.map(|home| if home.as_os_str().is_empty() { "/".into() } else { home });
    home.or_else(|| variable("USERPROFILE").filter(|_| cfg!(windows)))
}

/// What a condition asks, without what it compares with: a URL there can hold a login.
fn question(condition: &str) -> &str {
    let end = condition.match_indices(':').nth(usize::from(condition.starts_with("hasconfig:"))).map(|(at, _)| at);
    &condition[..end.unwrap_or(0)]
}

/// `dir/` stands for everything below it.
fn whole_folder(pattern: &mut String) {
    if pattern.ends_with('/') {
        pattern.push_str("**");
    }
}

impl<'a> Reader<'a> {
    pub fn new(git_dir: &'a Path, branch: Option<String>) -> Self {
        Self { home: home(), git_dir, branch, warnings: Vec::new(), foreign: Foreign::Refuse, includes: false, seen: blake3::Hasher::new() }
    }

    fn expand(&self, value: &str, place: &Place) -> Result<PathBuf> {
        let Some(rest) = value.strip_prefix('~') else {
            if value.starts_with("%(") {
                return Err(refuse(&place.name(), "a path starts with `%(`"));
            }
            return Ok(value.into());
        };
        let (name, rest) = rest.split_once('/').unwrap_or((rest, ""));
        let home = if name.is_empty() { self.home.clone() } else { home_of(name) };
        home.map(|h| h.join(rest)).ok_or_else(|| refuse(&place.name(), "a path starts with `~`, and no home folder is known for it"))
    }

    fn text<'v>(&self, value: Option<&'v [u8]>, key: &str, place: &Place) -> Result<&'v str> {
        let value = value.ok_or_else(|| refuse(&place.name(), &format!("missing value for `{key}`")))?;
        str::from_utf8(value).map_err(|_| refuse(&place.name(), "a path is not UTF-8"))
    }

    /// `None`: a path that says itself that it may be missing.
    pub fn path(&self, value: Option<&[u8]>, key: &str, place: &Place) -> Result<Option<PathBuf>> {
        let text = self.text(value, key, place)?;
        let optional = text.strip_prefix(":(optional)");
        let path = self.expand(optional.unwrap_or(text), place)?;
        Ok(Some(path).filter(|p| optional.is_none() || p.symlink_metadata().is_ok()))
    }

    fn matches(pattern: &str, text: &str, fold: bool) -> bool {
        let mut mode = wildmatch::Mode::NO_MATCH_SLASH_LITERAL;
        if fold {
            mode |= wildmatch::Mode::IGNORE_CASE;
        }
        gix_attributes::glob::wildmatch(pattern.into(), text.into(), mode)
    }

    fn in_git_dir(&self, pattern: &str, place: &Place, fold: bool) -> Result<bool> {
        // No repository is asked about, and `**` would fit even that.
        if self.git_dir.as_os_str().is_empty() { return Ok(false); }
        let mut pattern = slashes(&self.expand(pattern, place)?).ok_or_else(|| refuse(&place.name(), "a path is not UTF-8"))?;
        whole_folder(&mut pattern);
        let mut folder = String::new();
        if let Some(rest) = pattern.strip_prefix("./") {
            // The folder of the file is meant literally, whatever characters it has.
            let real = place.file.and_then(|f| f.canonicalize().ok());
            let Some(dir) = real.as_deref().and_then(Path::parent).and_then(slashes) else { return Ok(false) };
            folder = dir + "/";
            pattern = rest.into();
        } else if !Path::new(&pattern).is_absolute() {
            pattern = format!("**/{pattern}");
        }
        let places = [self.git_dir.canonicalize().ok(), Some(self.git_dir.to_owned())];
        Ok(places.iter().flatten().filter_map(|p| slashes(p)).any(|text| {
            let same = |a: &str| if fold { a.eq_ignore_ascii_case(&folder) } else { a == folder };
            text.get(..folder.len()).is_some_and(same) && Self::matches(&pattern, &text[folder.len()..], fold)
        }))
    }

    /// `None`: this program cannot judge the condition.
    fn holds(&self, condition: &str, place: &Place) -> Result<Option<bool>> {
        Ok(match condition.split_once(':') {
            Some(("gitdir", pattern)) => Some(self.in_git_dir(pattern, place, false)?),
            Some(("gitdir/i", pattern)) => Some(self.in_git_dir(pattern, place, true)?),
            Some(("onbranch", pattern)) => {
                let mut pattern = pattern.to_owned();
                whole_folder(&mut pattern);
                Some(self.branch.as_ref().is_some_and(|b| Self::matches(&pattern, b, false)))
            }
            _ => None,
        })
    }

    fn include<T: Take>(&mut self, condition: Option<&str>, value: Option<&[u8]>, place: &Place, into: &mut T) -> Result<()> {
        self.includes = true;
        let known = condition.map_or(Ok(Some(true)), |c| self.holds(c, place))?;
        if known == Some(false) {
            return Ok(());
        }
        let path = self.expand(self.text(value, "include.path", place)?, place)?;
        let path = match place.file.and_then(Path::parent) {
            Some(dir) => dir.join(path),
            None if path.is_absolute() => path,
            None => return Err(refuse(&place.name(), "a relative include needs a file")),
        };
        if known.is_some() {
            return self.load(&path, place.depth + 1, into);
        }
        let condition = question(condition.unwrap_or_default());
        let mut other = into.clone();
        self.load(&path, place.depth + 1, &mut other)?;
        if other == *into {
            self.warnings.push(format!("skipped a Git include with the condition `{condition}` in {}", place.name()));
            return Ok(());
        }
        into.doubt(other, format!("cannot judge the condition `{condition}` of `{}`", path.display()))
    }

    fn row<T: Take>(&mut self, key: Key, value: Option<&[u8]>, place: &Place, into: &mut T) -> Result<()> {
        let (section, name) = (key.0.to_ascii_lowercase(), key.2.to_ascii_lowercase());
        match (section.as_str(), key.1, name.as_str()) {
            ("include", None, "path") => self.include(None, value, place, into),
            ("includeif", Some(condition), "path") => self.include(Some(condition), value, place, into),
            key => into.set(key, value, self, place),
        }
    }

    pub fn rows<T: Take>(&mut self, bytes: &Said, place: &Place, into: &mut T) -> Result<()> {
        let parsed = gix_config::File::from_bytes_no_includes(bytes, gix_config::file::Metadata::api(), Default::default())
            .map_err(|_| refuse(&place.name(), "syntax error"))?;
        for section in parsed.sections() {
            let name = String::from_utf8_lossy(section.header().name());
            let sub = section.header().subsection_name().map(|s| String::from_utf8_lossy(s));
            for (key, value) in section.body() {
                let bare = value.is_empty() && section.body().value_implicit(&key) == Some(None);
                self.row((&name, sub.as_deref(), &key), (!bare).then_some(&value[..]), place, into)?;
            }
        }
        Ok(())
    }

    fn load<T: Take>(&mut self, file: &Path, depth: usize, into: &mut T) -> Result<()> {
        let bytes = read(file, self.foreign)?;
        frame(&mut self.seen, file.as_os_str().as_encoded_bytes());
        frame(&mut self.seen, &[u8::from(bytes.is_some())]);
        let Some(bytes) = bytes else { return Ok(()) };
        frame(&mut self.seen, &bytes);
        if depth > DEPTH {
            return Err(refuse(&quoted(file), "too many nested includes"));
        }
        self.rows(&bytes, &Place { file: Some(file), depth }, into)
    }

    /// `git -c` hands its settings to a hook in `GIT_CONFIG_PARAMETERS`. They count more than `GIT_CONFIG_COUNT`.
    fn environment<T: Take>(&mut self, into: &mut T) -> Result<()> {
        let wrong = |name: &str| refuse("the environment", &format!("`{name}` is not valid"));
        let mut rows = Vec::new();
        let count = std::env::var("GIT_CONFIG_COUNT").unwrap_or_default();
        let count = if count.is_empty() { 0 } else { count.parse::<u16>().map_err(|_| wrong("GIT_CONFIG_COUNT"))? };
        for i in 0..count {
            let field = |kind: &str| {
                let name = format!("GIT_CONFIG_{kind}_{i}");
                std::env::var(&name).map_err(|_| wrong(&name))
            };
            rows.push((field("KEY")?, Some(field("VALUE")?)));
        }
        if let Some(text) = std::env::var_os("GIT_CONFIG_PARAMETERS") {
            let text = text.into_string().map_err(|_| wrong("GIT_CONFIG_PARAMETERS"))?;
            rows.extend(parameters(&text).ok_or_else(|| wrong("GIT_CONFIG_PARAMETERS"))?);
        }
        for (key, value) in rows {
            let (section, rest) = key.split_once('.').ok_or_else(|| wrong(&key))?;
            let (sub, name) = rest.rsplit_once('.').map_or((None, rest), |(sub, name)| (Some(sub), name));
            self.row((section, sub, name), value.as_deref().map(str::as_bytes), &Place { file: None, depth: 0 }, into)?;
        }
        Ok(())
    }
}

/// One word in the quotes of `sq_quote`: `'` and `!` stand outside of them, after a backslash.
fn word(text: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut rest = text.strip_prefix('\'')?;
    loop {
        let (part, after) = rest.split_once('\'')?;
        out.push_str(part);
        let Some(next) = ["\\''", "\\!'"].iter().find_map(|e| after.strip_prefix(e)) else { return Some((out, after)) };
        out.push(if after.starts_with("\\'") { '\'' } else { '!' });
        rest = next;
    }
}

/// `'key'='value'`, `'key'=` for a key alone, or `'key=value'` from an older Git.
fn parameters(text: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut rows = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let (key, after) = word(rest)?;
        let (row, after) = match after.strip_prefix('=') {
            Some(value) if value.starts_with('\'') => word(value).map(|(value, after)| ((key, Some(value)), after))?,
            Some(after) => ((key, None), after),
            None => (key.split_once('=').map_or_else(|| (key.clone(), None), |(k, v)| (k.into(), Some(v.into()))), after),
        };
        if !after.is_empty() && !after.starts_with(' ') {
            return None;
        }
        rows.push(row);
        rest = after.trim_start();
    }
    Some(rows)
}

/// The folder `etc` that belongs to the first Git in `dirs`. Git for Windows and Homebrew keep the settings of the
/// machine beside the program: `Git/cmd/git.exe` and `Git/ucrt64/bin/git.exe` both read `Git/etc/gitconfig`, although
/// `Git/ucrt64/etc` exists too. A link that leads elsewhere, such as `~/bin/git`, reads the settings of the Git it leads to.
fn installed(dirs: impl Iterator<Item = PathBuf>, program: &str) -> Option<PathBuf> {
    dirs.filter(|dir| dir.join(program).is_file()).find_map(|dir| {
        let real = dir.join(program).canonicalize().ok()?;
        let leads_away = !real.starts_with(dir.parent()?.canonicalize().ok()?);
        let dir = if leads_away { real.parent()? } else { &dir };
        // Git puts its folder of commands before `PATH` when it starts a hook.
        let mut root = if dir.ends_with("libexec/git-core") { dir.parent()?.parent()? } else { dir.parent()? };
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
        if matches!(name.as_str(), "usr" | "mingw64" | "mingw32" | "ucrt64" | "clang64" | "clangarm64") {
            root = root.parent()?;
        }
        Some(root.join("etc")).filter(|etc| etc.is_dir())
    })
}

/// Where the settings of the machine are. `None`: a Windows computer on which no Git can be found.
fn machine() -> Option<PathBuf> {
    let path = variable("PATH").unwrap_or_default();
    let on_path = std::env::split_paths(&path).filter(|dir| dir.is_absolute()).collect::<Vec<_>>().into_iter();
    if cfg!(windows) {
        let usual = [
            ("ProgramFiles", "Git/cmd"),
            ("ProgramW6432", "Git/cmd"),
            ("LOCALAPPDATA", "Programs/Git/cmd"),
            ("USERPROFILE", "scoop/apps/git/current/cmd"),
        ];
        let usual = usual.into_iter().filter_map(|(name, dir)| variable(name).map(|base| base.join(dir)));
        return installed(on_path.chain(usual), "git.exe");
    }
    if is_packaged() {
        return Some("/etc".into());
    }
    let own = installed(on_path, "git").filter(|etc| ["gitconfig", "gitattributes"].iter().any(|f| etc.join(f).is_file()));
    Some(own.unwrap_or_else(|| "/etc".into()))
}

/// A Git from the packages of a Linux system reads `/etc/gitconfig`, so there the place is no guess. A script of the same
/// name may start any other one.
fn is_packaged() -> bool {
    let path = variable("PATH").unwrap_or_default();
    let first = std::env::split_paths(&path).map(|dir| dir.join("git")).find(|git| git.is_absolute() && git.is_file());
    let real = first.and_then(|git| git.canonicalize().ok());
    cfg!(target_os = "linux")
        && real.is_some_and(|git| {
            // openSUSE keeps the program in a folder of its own.
            let known = ["/usr/bin/git", "/usr/lib/git-core/git", "/usr/libexec/git-core/git", "/usr/lib/git/git", "/usr/libexec/git/git"];
            known.iter().any(|known| git == Path::new(known))
                && std::fs::File::open(&git).is_ok_and(|mut file| {
                    let mut start = [0; 2];
                    std::io::Read::read_exact(&mut file, &mut start).is_ok() && start != *b"#!"
                })
        })
}

/// The folder of the user's own settings for Git.
fn own_folder() -> Option<PathBuf> {
    variable("XDG_CONFIG_HOME").or_else(|| home().map(|h| h.join(".config"))).map(|c| c.join("git"))
}

/// The files with the settings that no repository has a part in, in the order in which Git reads them.
struct Outside {
    files: Vec<PathBuf>,
    /// The first one is that of the machine, and its place is a guess.
    guessed: bool,
    /// Nobody knows where that of the machine is.
    unknown: bool,
}

fn outside() -> Outside {
    let mut found = Outside { files: Vec::new(), guessed: false, unknown: false };
    if !on("GIT_CONFIG_NOSYSTEM") {
        let named = std::env::var_os("GIT_CONFIG_SYSTEM").map(PathBuf::from);
        let machine = if named.is_none() { machine() } else { None };
        found.guessed = machine.is_some();
        let file = named.or_else(|| machine.map(|etc| etc.join("gitconfig")));
        found.unknown = file.is_none();
        found.files.extend(file);
    }
    match std::env::var_os("GIT_CONFIG_GLOBAL") {
        Some(file) => found.files.push(file.into()),
        None => {
            found.files.extend(own_folder().map(|c| c.join("config")));
            found.files.extend(home().map(|h| h.join(".gitconfig")));
        }
    }
    found
}

/// What `safe.directory` says about one checkout.
#[cfg(unix)]
#[derive(Clone, PartialEq)]
struct Trust<'a> {
    top: &'a Path,
    given: bool,
}

#[cfg(unix)]
impl Take for Trust<'_> {
    fn set(&mut self, key: Key, value: Option<&[u8]>, reader: &Reader, place: &Place) -> Result<()> {
        if key != ("safe", None, "directory") { return Ok(()); }
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            self.given = false;
            return Ok(());
        };
        let Some(path) = reader.path(Some(value), "safe.directory", place)? else { return Ok(()) };
        self.given |= value == b"*" || match path.to_str().and_then(|text| text.strip_suffix("/*")) {
            _ if !path.is_absolute() && path != Path::new(".") => false,
            Some(above) => Path::new(&format!("{above}/")).canonicalize().is_ok_and(|above| self.top != above && self.top.starts_with(above)),
            None => path.canonicalize().is_ok_and(|path| path == self.top),
        };
        Ok(())
    }

    fn doubt(&mut self, other: Self, _: String) -> Result<()> {
        self.given &= other.given;
        Ok(())
    }
}

/// Whether this user told Git to trust the checkout `top` of somebody else. Whoever owns it writes the settings of the
/// repository, so for Git they have no say here, and conditions that ask about the repository do not hold.
#[cfg(unix)]
pub(super) fn trusts(top: &Path) -> Result<bool> {
    let mut outside = outside();
    // The Git on `PATH`, beside which that file lies, can be one of the project.
    if outside.guessed && outside.files[0].canonicalize().is_ok_and(|file| file.starts_with(top)) { outside.files.remove(0); }
    let mut reader = Reader { foreign: Foreign::PassOver, ..Reader::new(Path::new(""), None) };
    let mut trust = Trust { top, given: false };
    for file in &outside.files { reader.load(file, 0, &mut trust)?; }
    reader.environment(&mut trust)?;
    Ok(trust.given)
}

pub(super) fn settings(a: &Admin) -> Result<User> {
    let config = own_folder();
    let Outside { files, guessed, unknown } = outside();
    let mut reader = Reader::new(a.admin_path(), a.cfg.branch.clone());
    reader.warnings.extend(a.cfg.warnings.iter().cloned());
    let (mut own, mut command) = (Settings::default(), Settings::default());
    // Where the file of the machine is, is a guess, and a wrong one must neither hide a change nor stop the check. So only
    // line ends and links count from it, and only on Windows, where every Git sets them there. Its ignore file only tells.
    // If it may name one that nobody here can tell, Git may not ask the usual one of the user, so that one hides nothing.
    let mut guess = None;
    for (at, file) in files.iter().enumerate() {
        let is_guessed = at == 0 && guessed;
        match reader.load(file, 0, &mut own) {
            Err(why) if is_guessed && (why.kind != ErrorKind::UnsafeAcl || !is_packaged()) => {
                own = Settings { excludes: Some(PathBuf::new()), ..Settings::default() };
                reader.warnings.push(format!("the settings of the machine do not count here: {why}"));
            }
            other => other?,
        }
        if is_guessed {
            guess = own.excludes.take().or_else(|| own.doubts.contains_key("excludesfile").then(PathBuf::new));
            own.doubts.retain(|name, _| cfg!(windows) && matches!(*name, "autocrlf" | "symlinks"));
            let (autocrlf, symlinks) = if cfg!(windows) { (own.autocrlf, own.symlinks) } else { (None, None) };
            own = Settings { autocrlf, symlinks, doubts: own.doubts, ..Settings::default() };
        }
    }
    reader.environment(&mut command)?;
    let mut warnings = reader.warnings;
    if unknown && command.autocrlf.or(a.cfg.autocrlf).or(own.autocrlf).is_none() {
        warnings.push(
            "cannot find the installation of Git with its settings: `core.autocrlf` counts as `false`, and if that is wrong, \
             unchanged files look changed; set it with `git config --global core.autocrlf true`".into(),
        );
    }
    let excludes = command.excludes.as_ref().or(a.cfg.excludes.as_ref());
    let is_told = |file: &PathBuf| !file.as_os_str().is_empty() && is_packaged();
    let is_guess = excludes.is_none() && own.excludes.is_none() && guess.as_ref().is_some_and(|file| !is_told(file));
    own.excludes = own.excludes.or(guess);
    let attributes = command.attributes.as_ref().or(a.cfg.attributes.as_ref());
    // Only a value that is used in the end matters.
    let settled = |name: &str| match name {
        "excludesfile" => excludes.is_some(),
        "attributesfile" => attributes.is_some(),
        "autocrlf" => command.autocrlf.or(a.cfg.autocrlf).is_some(),
        "filemode" => command.filemode.or(a.cfg.own_filemode).is_some(),
        "ignorecase" => command.ignorecase.or(a.cfg.own_case_fold).is_some(),
        "symlinks" => command.symlinks.or(a.cfg.own_symlinks).is_some(),
        _ => true,
    };
    let open = own.doubts.iter().filter(|(name, _)| !settled(name)).chain(&command.doubts);
    if let Some((name, why)) = open.into_iter().next() {
        return Err(refuse("your configuration", &format!("{why}, and it sets `core.{name}`")));
    }
    let chosen = |first: Option<&PathBuf>, own: &Option<PathBuf>, name: &str| {
        first.or(own.as_ref()).cloned().or_else(|| config.as_ref().map(|c| c.join(name)))
    };
    let load = |file: Option<PathBuf>| match file {
        Some(file) => Ok(read(&a.path.join(file), Foreign::Take)?.map(Said::into_bytes).unwrap_or_default()),
        None => Ok(Vec::new()),
    };
    // A repository must not choose which of its files are looked at, and it could if it held this file.
    let checkout = a.path.canonicalize();
    let ignore_file = chosen(excludes, &own.excludes, "ignore");
    // An empty name is no file, and Git does not go back to its usual one then.
    let ignore_file = ignore_file.filter(|file| !file.as_os_str().is_empty()).map(|file| a.path.join(file));
    if let Some(file) = ignore_file.as_ref().filter(|file| is_guess && file.is_file()) {
        warnings.push(format!(
            "the ignore file {} from the settings of the machine hides nothing here, because goodfence cannot be sure that your Git \
             reads it; if it does, name it in your own settings: `git config --global core.excludesFile <that file>`",
            crate::stop::display::safe_display_text(&file.display().to_string())
        ));
    }
    let ignore = ignore_file.clone().filter(|_| !is_guess).filter(|file| {
        a.path.join(file).canonicalize().is_ok_and(|file| checkout.as_ref().is_ok_and(|top| !file.starts_with(top)))
    });
    Ok(User {
        ignored: load(ignore)?,
        ignore_file,
        attributes: vec![load(chosen(attributes, &own.attributes, "attributes"))?],
        warnings,
        files: own,
        command,
    })
}

/// Everybody who looks at the disk needs these, not only a check. One that cannot follow the settings says so itself.
/// Only those that somebody else can write are refused here, for every command.
pub(super) fn settle(a: &mut Admin) -> Result<()> {
    match settings(a) {
        Ok(user) => user.apply(&mut a.cfg),
        Err(e) if e.kind == ErrorKind::UnsafeAcl => return Err(e),
        Err(_) => {}
    }
    Ok(())
}

/// The user's own ignore patterns, or none if their settings cannot be followed.
pub(crate) fn ignored(a: &Admin) -> Vec<u8> {
    settings(a).map(|user| user.ignored).unwrap_or_default()
}

/// The ignore file that Git asks for every repository of this person, or that this repository names in its settings.
pub(crate) fn ignore_file(a: &Admin) -> Result<Option<PathBuf>> {
    settings(a).map(|user| user.ignore_file)
}

#[cfg(test)]
pub(super) fn read_for_test(
    file: &Path,
    home: &Path,
    git_dir: &Path,
    branch: Option<&str>,
) -> std::result::Result<(Option<PathBuf>, Option<bool>), ()> {
    let mut reader = Reader { home: Some(home.to_owned()), ..Reader::new(git_dir, branch.map(str::to_owned)) };
    let mut settings = Settings::default();
    reader.load(file, 0, &mut settings).map_err(|_| ())?;
    Ok((settings.excludes, settings.autocrlf))
}

#[cfg(test)]
#[test]
fn reads_the_quotes_of_git() {
    let text = r"'core.autocrlf'='true' 'a.b'\''c.d'='x y' 'e.f'= 'g.h=i=j' 'k.l'";
    let rows = parameters(text).unwrap();
    let rows: Vec<_> = rows.iter().map(|(k, v)| (k.as_str(), v.as_deref())).collect();
    assert_eq!(
        rows,
        [("core.autocrlf", Some("true")), ("a.b'c.d", Some("x y")), ("e.f", None), ("g.h", Some("i=j")), ("k.l", None)],
    );
    assert!(parameters("'open").is_none() && parameters("'a'b").is_none() && parameters("a=b").is_none());
}

#[cfg(test)]
#[test]
fn finds_the_settings_beside_the_program() {
    let root = std::env::temp_dir().join(format!("gf-installed-{}", std::process::id()));
    let make = |dir: &str| {
        let dir = root.join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };
    let with_git = |dir: &str| {
        std::fs::write(make(dir).join("git.exe"), "").unwrap();
        root.join(dir)
    };
    let (etc, brew) = (make("Program Files/Git/etc"), make("brew/etc"));
    let (empty, shim) = (make("empty"), with_git("shims/bin"));
    make("Program Files/Git/ucrt64/etc");
    for dir in ["Git/ucrt64/bin", "Git/ucrt64/libexec/git-core", "Git/cmd", "Git/bin", "Git/mingw64/bin", "Git/usr/bin", "Git/ClangArm64/bin"] {
        let dirs = [empty.clone(), shim.clone(), with_git(&format!("Program Files/{dir}")), with_git("brew/bin")];
        assert_eq!(installed(dirs.into_iter(), "git.exe"), Some(etc.clone()), "{dir}");
    }
    assert_eq!(installed([with_git("brew/bin")].into_iter(), "git.exe"), Some(brew));
    assert_eq!(installed([empty, shim].into_iter(), "git.exe"), None);
    // A Git in `cmd` beside it belongs to somebody else.
    let (sdk, _) = (with_git("work/sdk/bin"), (with_git("work/cmd"), make("work/etc")));
    assert_eq!(installed([sdk].into_iter(), "git.exe"), None);
    #[cfg(unix)]
    {
        let (links, _) = (make("own/bin"), make("own/etc"));
        std::os::unix::fs::symlink(root.join("Program Files/Git/usr/bin/git.exe"), links.join("git.exe")).unwrap();
        assert_eq!(installed([links].into_iter(), "git.exe"), Some(etc.canonicalize().unwrap()));
        // Homebrew's link stays inside its own folder.
        let (cellar, linked, _) = (with_git("linked/Cellar/git/2/bin"), make("linked/etc"), make("linked/bin"));
        std::os::unix::fs::symlink(cellar.join("git.exe"), root.join("linked/bin/git.exe")).unwrap();
        assert_eq!(installed([root.join("linked/bin")].into_iter(), "git.exe"), Some(linked));
    }
    std::fs::remove_dir_all(root).unwrap();
}
