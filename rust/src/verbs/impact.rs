//! `goodfence impact`: what the checks found and what became of it.
use crate::{
    custody::state::state_base,
    impact::{now, report::Summary},
    stop::safe_display_text,
    types::FenceResult,
};
use std::path::PathBuf;

struct Options {
    root: PathBuf,
    all: bool,
    json: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let (mut root, mut all, mut json) = (PathBuf::from("."), false, false);
    let mut args = crate::check::split_options(args);
    while let Some(arg) = args.next() {
        match arg {
            "--all" => all = true,
            "--json" => json = true,
            "--root" => {
                let value = args.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or("missing value for --root")?;
                root = value.into();
            }
            other => return Err(format!("unrecognized arguments: {other}")),
        }
    }
    Ok(Options { root, all, json })
}

fn summary(options: &Options) -> FenceResult<Summary> {
    Summary::read(&state_base(false)?, &crate::custody::acl::resolve_user_dir(&options.root)?, options.all, now())
}

pub fn run(args: &[String]) -> i32 {
    let done = parse(args).and_then(|options| {
        let summary = summary(&options).map_err(|e| e.message)?;
        let text = format!("{}\n", if options.json { summary.json() } else { summary.text() });
        crate::check::render::print(text.as_bytes()).map_err(|e| e.to_string())
    });
    if let Err(message) = &done {
        eprintln!("goodfence impact: {}", safe_display_text(message));
    }
    if done.is_ok() { 0 } else { 2 }
}
