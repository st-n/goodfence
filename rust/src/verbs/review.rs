//! `goodfence review pack`: a change as a folder for a reviewer. Nothing is sent.
use crate::git::admin::{Admin, Owner};
use crate::graph::invalid;
use crate::review::{folder, pack::Pack, screen::Screen, secrets, source::Source};
use crate::stop::{authority::discover_checkout, safe_display_text};
use crate::types::FenceResult;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
goodfence review pack [--root DIR] [--target REF] [--out DIR] [--dry-run]
                      [--include-context]
  Collect the committed changes of this branch for a reviewer: a person or a
  model that you start yourself. Nothing is sent, and a text with a secret in it
  is refused.
  --target REF       the branch to compare with (origin/HEAD if left out)
  --out DIR          write the pack to this new folder outside the repository
  --dry-run          collect and check everything, but write nothing
  --include-context  add unchanged files that use a changed name
  Exit code: 0 complete, 2 cannot decide, 3 refused.

  The search finds known kinds of keys that were left in by accident: as they
  are or in quotes, in JSON, in strings of programs, in YAML and .env, as key
  blocks, in base64, in hex, in web addresses with % signs, in diffs and quoted
  mail, in UTF-16 inside base64 or hex, in names of files, and these inside each
  other, up to 6 deep. A file that is no UTF-8 is not searched: it is refused, or
  only named under \"not shown\" like a picture. Look at those yourself.
  It does not find keys that were disguised or cut up in unusual ways, or unknown
  kinds. No finding does not prove that there is no key. If one got out, replace
  it at once. docs/REVIEW.md has the whole list.";

/// Options of earlier releases. A message may name them, because the name is not taken from the call.
const REMOVED: [&str; 6] = ["--with", "--arbitrate", "--allow-self-arbitration", "--timeout", "--providers", "--policy"];
/// A shorter part of a secret gives nothing away.
const MIN_PART: usize = 8;

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    root: Option<PathBuf>,
    target: Option<String>,
    out: Option<PathBuf>,
    dry_run: bool,
    context: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let count = args.len();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        // An argument may hold a secret, so a message has its number and never its text.
        let number = count - args.len();
        let (flag, joined) = arg.split_once('=').map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        match (flag, joined) {
            ("--dry-run", None) => options.dry_run = true,
            ("--include-context", None) => options.context = true,
            ("--root" | "--target" | "--base" | "--out", _) => {
                let next = || args.next().map(String::as_str).filter(|value| !value.starts_with('-'));
                let value = joined.or_else(next).ok_or_else(|| format!("{flag} needs a value"))?;
                match flag {
                    "--root" => options.root = Some(value.into()),
                    "--out" => crate::check::options::once(&mut options.out, flag, value.into()).map_err(|e| e.message)?,
                    _ => options.target = Some(value.into()),
                }
            }
            _ if REMOVED.contains(&flag) => return Err(format!("unknown argument {flag}")),
            _ => return Err(format!("unknown argument number {number}")),
        }
    }
    Ok(options)
}

impl Options {
    /// The message with the name of an option where its value was. Other parts of the program write some of the messages.
    fn unnamed(&self, message: &str) -> String {
        let text = |path: &Option<PathBuf>| path.as_ref().map(|path| path.to_string_lossy().into_owned());
        let given = [("--root", text(&self.root)), ("--target", self.target.clone()), ("--out", text(&self.out))];
        given.iter().filter_map(|(flag, value)| Some((flag, value.as_deref()?.trim_end_matches('/')))).fold(message.into(), |message, (flag, value)| {
            if value.len() < MIN_PART { message } else { message.replace(value, &format!("({flag})")) }
        })
    }
}

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return crate::check::render::help(USAGE);
    }
    let is_pack = args.first().is_some_and(|arg| arg == "pack");
    let options = match parse(&args[usize::from(is_pack)..]) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("goodfence review: {}; see goodfence review --help", safe_display_text(&message));
            return 2;
        }
    };
    if !is_pack && !options.dry_run {
        eprintln!("ERROR: `goodfence review` requires `review pack` (or `--dry-run` alias)");
        return 2;
    }
    let name = match (is_pack, options.dry_run) {
        (true, false) => "goodfence review pack",
        (true, true) => "goodfence review pack --dry-run",
        (false, _) => "goodfence review --dry-run",
    };
    review(&options, name).unwrap_or_else(|error| {
        let (word, code) = if error.code == secrets::REFUSED { ("REFUSED", 3) } else { ("ERROR", 2) };
        eprintln!("{word}: {}", safe_display_text(&options.unnamed(&error.message)));
        if code == 3 {
            eprintln!(
                "Nothing was written. Look at the file here first, and remove the key if it is one. \
                 E0002 is the second name in `git diff --name-only --no-renames TARGET...HEAD`."
            );
        }
        code
    })
}

fn review(options: &Options, name: &str) -> FenceResult<i32> {
    let screen = Screen::open()?;
    let root = crate::custody::acl::resolve_user_dir(options.root.as_deref().unwrap_or(Path::new(".")))?;
    let top = discover_checkout(&root, Owner::Trusted)?.ok_or_else(|| invalid("not a git repository"))?;
    let source = Source::open(Admin::open_of(&top, Owner::Trusted)?, options.target.as_deref())?;
    // Before the work, so that a wrong folder is known at once. A dry run does not mind an old pack in it.
    if let Some(out) = &options.out
        && let Some(folder) = folder::find(out, &source.admin.forbidden, false)?
        && !options.dry_run
    {
        folder::check_fresh(&folder)?;
    }
    let pack = Pack::build(&source, &screen, options.context)?;
    let digest = pack.digest();
    let inventory: String = pack.inventory().iter().map(|(path, status, side, size)| format!("  {path} {status} {side} {size} bytes\n")).collect();
    if !pack.omitted.is_empty() {
        let reasons: std::collections::BTreeSet<_> = pack.omitted.iter().map(|omitted| omitted.reason).collect();
        let reasons = reasons.into_iter().collect::<Vec<_>>().join(", ");
        // The refusal stands, whether somebody reads the list or not.
        let _ = crate::check::render::print(inventory.as_bytes());
        eprintln!("REFUSED: {} required pack body/bodies omitted ({reasons}) (pack={digest}); nothing written", pack.omitted.len());
        return Ok(3);
    }
    if pack.entries.is_empty() {
        crate::check::render::print(format!("goodfence review: nothing to review (0 required entries, 0 non-text) pack={digest}\n").as_bytes())?;
        return Ok(0);
    }
    let mut place = String::new();
    if let Some(out) = options.out.as_ref().filter(|_| !options.dry_run) {
        let folder = folder::find(out, &source.admin.forbidden, true)?.ok_or_else(|| invalid("cannot create the --out directory"))?;
        folder::write(&folder, &pack.members)?;
        place = format!("\n  out:         {}", safe_display_text(&out.to_string_lossy()));
    }
    let required = pack.entries.iter().filter(|entry| entry.required()).count();
    let non_text = pack.non_text().count();
    let hidden: String = pack.non_text().map(|entry| format!("\n  not shown:   {} ({})", entry.shown_path(), entry.kinds())).collect();
    let context = pack.entries.iter().filter(|entry| entry.is_context()).count();
    let patch = if pack.has_patch() { "included" } else { "absent" };
    let [bytes, max_bytes, files, max_files] = pack.used();
    let said = crate::check::render::print(
        format!(
            "{inventory}{name}: OK\n  pack_sha256: {digest}\n  base:        {}\n  head:        {}\n  \
             entries:     required={required}, context={context}, non_text={non_text}, omitted=0{hidden}\n  \
             patch:       {patch}\n  budget:      {bytes}/{max_bytes} bytes, {files}/{max_files} files{place}\n",
            pack.base, pack.head,
        )
        .as_bytes(),
    );
    Ok(crate::check::render::end("review", said, !place.is_empty(), 0))
}
