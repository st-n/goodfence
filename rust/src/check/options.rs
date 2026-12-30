//! The options of `check`, and those of `facts`, which are nearly the same.
use super::{publish::Destination, render::Format, report::{Channel, Report}};
use crate::{
    authority,
    custody::paths::has_link,
    git::admin::{Owner, is_other_name_of_head},
    graph::invalid,
    stop::{authority::{discover_checkout, holds_policy}, safe_display_text},
    types::{FenceError, FenceResult},
};
use std::{iter::Peekable, path::{Path, PathBuf}};

#[derive(Clone, Debug)]
pub struct CheckArgs {
    pub root: PathBuf,
    pub target: Option<String>,
    pub as_of: Option<String>,
    pub ci: bool,
    pub json: bool,
    pub no_cache: bool,
    pub workers: Option<usize>,
    pub junit: Option<PathBuf>,
    /// Judge the work with the policy of the target, whatever its own policy files say. The Stop hook reports those.
    pub base_policy: bool,
    /// The request with its comments, from the workflow.
    pub approvals: Option<PathBuf>,
    /// The Stop hook asks, not a person.
    pub for_stop: bool,
    /// Somebody reads the facts about the change, and not only the verdict.
    pub with_facts: bool,
}

impl CheckArgs {
    pub(super) const fn channel(&self) -> Channel {
        if self.ci {
            Channel::Ci
        } else if self.for_stop {
            Channel::Stop
        } else {
            Channel::Check
        }
    }
}
#[derive(Clone, Debug)]
pub struct CheckOptions {
    pub args: CheckArgs,
    pub format: Format,
    pub output: Option<Destination>,
    pub lease: Option<PathBuf>,
}

/// A mistake in the options. The answer keeps the format and the file that were asked for, before or behind it.
#[derive(Clone, Debug)]
pub struct Usage {
    pub error: FenceError,
    pub format: Format,
    pub output: Option<Destination>,
}

impl Usage {
    /// What is printed for it, as for every other check that gives no verdict.
    pub(super) fn report(&self) -> Report {
        Report::new(Err(self.error.clone()), ".".into(), Channel::Check, false)
    }
}

/// `argv` are the arguments behind `check`.
pub fn parse(argv: &[String]) -> Result<CheckOptions, Box<Usage>> {
    let mut options = Options::new();
    let mut words = split_options(argv).peekable();
    let (mut asked, mut mistake) = (Asked::default(), None);
    // Reading goes on behind a mistake, and the first one is reported.
    while let Err(error) = options.words("check", &mut words, &mut asked) {
        mistake.get_or_insert(error);
    }
    let raw_root = options.check.args.root.clone();
    mistake = mistake.or(options.settle("check", &asked).err());
    let mut check = options.check;
    // The mistake can be in the root itself. Then nobody knows which project was meant.
    let root = mistake.is_none().then_some(raw_root.as_path());
    let place = (!asked.dup_output)
        .then_some(asked.output)
        .flatten()
        .map(|path| match &check.lease {
            Some(lease) => Destination::of_lease(&path, &check.args.root, lease),
            None => Destination::new(&path, root),
        });
    match place.transpose() {
        Ok(output) => check.output = output,
        // Whoever asks with a lease learns first that nothing can be written there, whatever else is wrong.
        Err(error) if check.lease.is_some() => mistake = Some(error),
        Err(error) => {
            mistake.get_or_insert(error);
        }
    }
    match mistake {
        None => Ok(check),
        Some(error) => Err(Box::new(Usage { error, format: check.format, output: check.output })),
    }
}

/// For options that name a file to write or a permission: with two of them, nobody can say which one was meant. Of every
/// other option the last value counts, so that a wrapper can have one of its own before those of the caller.
pub(crate) fn once<T>(place: &mut Option<T>, flag: &str, value: T) -> FenceResult<()> {
    if place.is_some() {
        return Err(invalid(format!("`{flag}`: may be given only once")));
    }
    *place = Some(value);
    Ok(())
}

/// The project that `folder` belongs to, as Git finds it. The insides of a Git folder belong to none, and a folder with a
/// `.git` or a policy of its own is asked itself, however broken that is: another policy never takes the place of its own.
/// On the way up such a folder is refused, because Git may pass over it without a word.
pub(crate) fn project(folder: PathBuf) -> FenceResult<PathBuf> {
    if !folder.is_dir() {
        return Ok(folder);
    }
    let folder = crate::custody::acl::resolve_user_dir(&folder)?;
    let has_git = |dir: &Path| dir.join(".git").symlink_metadata().is_ok();
    let top = if has_git(&folder) { None } else { discover_checkout(&folder, Owner::Trusted).ok().flatten() };
    let Some(top) = top else { return Ok(folder) };
    // Windows writes a resolved path in another way (`\\?\C:\...`), so both are resolved.
    let (real, end) = (folder.canonicalize().unwrap_or_default(), top.canonicalize().unwrap_or_else(|_| top.clone()));
    for dir in real.ancestors().take_while(|dir| **dir != end) {
        if ["HEAD", "objects"].iter().all(|name| dir.join(name).exists()) {
            return Ok(folder);
        }
        let what = if has_git(dir) { "a `.git`" } else if holds_policy(dir) { "a `.goodfence`" } else { continue };
        let [dir, top] = [dir, top.as_path()].map(|dir| safe_display_text(&dir.to_string_lossy()));
        return Err(invalid(format!(
            "{dir} has {what} but is no Git repository (in no Git repository of its own), so it is not clear whether this folder belongs to it or to {top}. \
             If it is left over, delete it; or run this in {top}"
        )));
    }
    Ok(top)
}

/// What only all options together decide.
#[derive(Default)]
struct Asked {
    /// `--json` may only repeat it.
    format: Option<Format>,
    /// Whether it is a safe place depends on `--root`.
    output: Option<String>,
    dup_output: bool,
    /// Whether `--base` named the target.
    base: bool,
}

pub(super) struct Options {
    pub check: CheckOptions,
    pub tree: Option<String>,
    pub with_check: bool,
}

/// Read `--option=value` as `--option value`, as Python's argument parser does.
pub(crate) fn split_options(argv: &[String]) -> impl Iterator<Item = &str> {
    argv.iter().flat_map(|arg| match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => [Some(name), Some(value)],
        _ => [Some(arg.as_str()), None],
    }).flatten()
}

impl Options {
    pub fn new() -> Self {
        let args = CheckArgs {
            root: ".".into(),
            target: None,
            as_of: None,
            ci: false,
            json: false,
            no_cache: false,
            workers: None,
            junit: None,
            base_policy: false,
            for_stop: false,
            with_facts: false,
            approvals: None,
        };
        Self {
            check: CheckOptions { args, format: Format::Text, output: None, lease: None },
            tree: None,
            with_check: false,
        }
    }

    pub fn read<'a>(&mut self, command: &str, it: impl Iterator<Item = &'a str>) -> FenceResult<()> {
        let mut asked = Asked::default();
        self.words(command, &mut it.peekable(), &mut asked)?;
        self.settle(command, &asked)
    }

    /// Reads up to the end or to the first mistake.
    fn words<'a>(&mut self, command: &str, it: &mut Peekable<impl Iterator<Item = &'a str>>, asked: &mut Asked) -> FenceResult<()> {
        let Self { check: CheckOptions { args, lease, .. }, tree, with_check } = self;
        args.with_facts = command == "facts";
        while let Some(flag) = it.next() {
            let mut value = || {
                it.next_if(|s| !s.is_empty() && !s.starts_with("--"))
                    .ok_or_else(|| invalid(format!("`{flag}`: the value is missing; see `goodfence --help`")))
            };
            match flag {
                "--root" => args.root = value()?.into(),
                "--target" => args.target = Some(value()?.into()),
                "--base" if command == "check" => (args.target, asked.base) = (Some(value()?.into()), true),
                "--as-of" => args.as_of = Some(authority::date(value()?)?.into()),
                "--workers" => args.workers = Some(value()?.parse().map_err(|_| invalid("`--workers`: is no number; write 1 to 256"))?),
                "--junit" if command == "check" => once(&mut args.junit, flag, value()?.into())?,
                "--ci" => args.ci = true,
                "--base-policy" if command == "check" => args.base_policy = true,
                "--approvals" if command == "check" => once(&mut args.approvals, flag, value()?.into())?,
                "--for-stop" if command == "check" => args.for_stop = true,
                "--no-cache" => args.no_cache = true,
                "--json" if command == "check" => args.json = true,
                "--format" if command == "check" => {
                    asked.format = Some(match value()? {
                        "json" => Format::Json,
                        "text" => Format::Text,
                        "sarif" => Format::Sarif,
                        _ => return Err(invalid("`--format`: is not known; write json, sarif or text")),
                    });
                }
                "--jsonl" if command == "facts" => args.json = true,
                "--tree" if command == "facts" => *tree = Some(value()?.into()),
                "--check" if command == "facts" => *with_check = true,
                "--lease" if command == "check" => once(lease, flag, value()?.into())?,
                "--output" if command == "check" => {
                    // Before its value: without one it is a second file all the same.
                    asked.dup_output = asked.output.is_some();
                    once(&mut asked.output, flag, value()?.into())?;
                }
                "--langs" => {
                    return Err(invalid(format!("`--langs`: is no option of `{command}`; `languages` in .goodfence/config.toml names what is checked")));
                }
                _ => return Err(invalid(format!("unrecognized arguments: `{flag}`: `{command}` has no such option; see `goodfence --help`"))),
            }
        }
        Ok(())
    }

    /// Checks what the options say together.
    fn settle(&mut self, command: &str, asked: &Asked) -> FenceResult<()> {
        let Self { check: CheckOptions { args, format, .. }, with_check, .. } = self;
        *format = asked.format.unwrap_or(if args.json { Format::Json } else { Format::Text });
        if args.json && *format != Format::Json {
            return Err(invalid("`--json`: not allowed with argument `--format` of another format"));
        }
        args.json |= *format == Format::Json;
        let named = std::mem::take(&mut args.root);
        args.root = project(named.clone())?;
        // Nothing in a report says of which project it is, and a link can lead to another one tomorrow.
        if args.junit.is_some() && has_link(&named) {
            let real = safe_display_text(&args.root.to_string_lossy());
            return Err(invalid(format!("`--junit`: `--root` leads through a link; name the folder itself: {real}")));
        }
        if args.base_policy && args.ci {
            return Err(invalid("--base-policy is for a live check, `--ci` judges the policy too"));
        }
        if args.ci && asked.base {
            return Err(invalid("--base is for a live check; `--ci` takes the branch that you merge into as `--target`"));
        }
        if let Some(target) = args.target.as_deref().filter(|target| args.ci && is_other_name_of_head(target)) {
            return Err(invalid(format!("`--target {target}` is the change itself, so nothing would be compared; name the branch that you merge into")));
        }
        if args.approvals.is_some() && !args.ci {
            return Err(invalid("--approvals is for `--ci`; `goodfence accept` approves in a clone"));
        }
        if args.for_stop && args.ci {
            return Err(invalid("--for-stop is for a live check, no Stop hook asks for `--ci`"));
        }
        if command == "facts" && !*with_check && (args.target.is_some() || args.ci || args.as_of.is_some()) {
            return Err(invalid(
                "use facts --tree for a revision or --check for policy options",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(line: &str) -> (Format, String) {
        let argv: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let Err(usage) = parse(&argv) else { panic!("{line}") };
        assert!(usage.output.is_none(), "{line}");
        (usage.format, usage.error.message)
    }

    #[test]
    fn a_mistake_is_answered_in_the_format_that_stands_behind_it() {
        for (line, format, words) in [
            ("--as-of bad --json", Format::Json, ""),
            ("--as-of --format sarif --leas x", Format::Sarif, "`--as-of`: the value is missing"),
            ("--leas x --format json", Format::Json, "unrecognized arguments: `--leas`"),
            ("--json --format sarif", Format::Sarif, "not allowed with argument"),
            ("--format sarif --json", Format::Sarif, "not allowed with argument"),
            ("--junit a --junit b", Format::Text, "`--junit`: may be given only once"),
            ("--lease a --lease b", Format::Text, "`--lease`: may be given only once"),
            ("--ci --approvals a --approvals b", Format::Text, "`--approvals`: may be given only once"),
            ("--approvals a --ci --target main --approvals=b", Format::Text, "`--approvals`: may be given only once"),
            ("--format sarif --format json --leas x", Format::Json, "unrecognized arguments: `--leas`"),
            ("--output a --output b", Format::Text, "`--output`: may be given only once"),
            ("--output= --json", Format::Json, "`--output`: the value is missing"),
            ("--ci --base-policy --json", Format::Json, "--base-policy"),
            ("--base HEAD --ci", Format::Text, "--base is for a live check"),
            ("--ci --target main --base=HEAD", Format::Text, "--base is for a live check"),
            ("--ci --target HEAD~0~0", Format::Text, "is the change itself"),
            ("--ci --target @^0~00", Format::Text, "is the change itself"),
            ("--ci --target main --target HEAD~0", Format::Text, "is the change itself"),
        ] {
            let (answered, said) = usage(line);
            assert!(answered == format && said.contains(words), "{line}: {answered:?} {said}");
        }
        assert!(parse(&["--json".into(), "--format=json".into()]).is_ok_and(|check| check.args.json));
    }

    #[test]
    fn the_options_say_who_asks() {
        let channel = |argv: &[&str]| {
            let argv: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
            parse(&argv).map(|options| options.args.channel()).map_err(|usage| usage.error.message)
        };
        assert_eq!(channel(&[]), Ok(Channel::Check));
        assert_eq!(channel(&["--for-stop", "--base-policy"]), Ok(Channel::Stop));
        assert_eq!(channel(&["--ci", "--target", "main"]), Ok(Channel::Ci));
        assert!(channel(&["--ci", "--for-stop"]).is_err());
        assert_eq!(channel(&["--base", "main"]), Ok(Channel::Check));
        assert_eq!(channel(&["--ci", "--target", "HEAD^1~0"]), Ok(Channel::Ci));
        // Of two targets the last one counts, here too.
        assert_eq!(channel(&["--ci", "--target", "HEAD~0", "--target", "main"]), Ok(Channel::Ci));
    }
}
