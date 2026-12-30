//! `goodfence report`: the state of a repository without a comparison.
use crate::{
    check::{
        options::project,
        render::{self, repository::Repository},
        split_options,
    },
    custody::state::holds_policy,
    graph::invalid,
    types::FenceResult,
};
use std::path::PathBuf;

pub const USAGE: &str = "\
goodfence report [--root DIR] [--json | --layer-baseline] [--no-cache]
  Show clones, import cycles, muted lint warnings, the largest files and what each
  [[layers.forbid]] rule sees. Compares with nothing.
  --json            print the same as JSON; notices go to standard error
  --layer-baseline  print the rows for .goodfence/baseline.toml that permit all
                    imports of today; only a policy of version 1 has that file
  Exit code: 0 shown, 1 a file that a layer rule needs has mistakes in it, 2 no report:
  the options or the policy are wrong, or a file cannot be read.";

#[derive(Default)]
struct Options {
    root: Option<PathBuf>,
    json: bool,
    layer_baseline: bool,
    no_cache: bool,
}

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return render::help(USAGE);
    }
    let mut options = Options::default();
    let done = options.read(args).and_then(|()| options.answer());
    done.unwrap_or_else(|refusal| render::refuse("report", &refusal, options.json))
}

impl Options {
    /// Reads all words, so that a mistake is answered in the format that stands behind it.
    fn read(&mut self, args: &[String]) -> FenceResult<()> {
        let mut words = split_options(args).peekable();
        let mut mistake = None;
        while let Some(flag) = words.next() {
            match flag {
                "--json" => self.json = true,
                "--layer-baseline" => self.layer_baseline = true,
                "--no-cache" => self.no_cache = true,
                "--root" => match words.next_if(|word| !word.is_empty() && !word.starts_with("--")) {
                    Some(root) => self.root = Some(root.into()),
                    None => mistake = mistake.or(Some("`--root`: the value is missing".into())),
                },
                "--langs" => {
                    let _ = words.next_if(|word| !word.starts_with("--"));
                    let instead = "`--langs`: is not supported; write the languages into `languages` of .goodfence/config.toml";
                    mistake = mistake.or(Some(instead.into()));
                }
                _ => mistake = mistake.or(Some(format!("unrecognized arguments: `{flag}` is no option of `report`"))),
            }
        }
        if self.json && self.layer_baseline {
            mistake = mistake.or(Some("`--layer-baseline`: not allowed with argument `--json`".into()));
        }
        mistake.map_or(Ok(()), |mistake| Err(invalid(mistake)))
    }

    fn answer(&self) -> FenceResult<i32> {
        let raw = self.root.as_deref().unwrap_or(std::path::Path::new("."));
        let folder = crate::custody::acl::resolve_user_dir(raw).unwrap_or_else(|_| raw.to_path_buf());
        // A report reads files and compares nothing, so a folder with a policy needs no repository.
        let root = if holds_policy(&folder) { folder } else { project(folder)? };
        let repository = Repository::read(&root, self.no_cache, self.layer_baseline)?;
        for notice in &repository.notices {
            render::note("report", notice);
        }
        let shown = match (self.layer_baseline, self.json) {
            (true, _) => match repository.layer_baseline() {
                Ok(rows) => rows,
                Err(unread) => {
                    eprintln!("goodfence report: these files cannot be read, so imports may be missing\n{}", unread.trim_end());
                    return Ok(1);
                }
            },
            (_, true) => repository.json()?,
            _ => repository.text(),
        };
        render::print(shown.as_bytes())?;
        Ok(repository.code())
    }
}
