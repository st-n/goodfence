//! `goodfence bug-report`: a file for a report about a wrong finding. Nothing is sent.
//!
//! Every field comes from a closed set, so that no path, source line, name or message of the project gets into it.
mod bundle;
pub(crate) mod crash;

use crate::{
    check::{render, split_options},
    git::{self, admin::anchor},
    graph::{invalid, sha256},
    review::secrets,
    stop::safe_display_text,
    types::FenceResult,
};
use bundle::{Bundle, SCHEMA};
use std::path::Path;

pub const USAGE: &str = "\
goodfence bug-report [--command NAME] [--exit-code N] [--rule NAME]... [--repro FILE]
goodfence bug-report --crash
  Print a report without names from your project, and a link that opens it as a GitHub issue.
  --rule NAME   a rule or error code that goodfence prints; may be given more than once
  --repro FILE  add the SHA-256 of FILE, never its content or its name
  --crash       show the report that the last crash left behind
  Nothing is opened or sent.";

const MAX_REPRO: u64 = 64 << 20;

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return render::help(USAGE);
    }
    let printed = answer(args).and_then(|text| render::print(text.as_bytes()));
    match printed {
        Ok(()) => 0,
        Err(err) => {
            let why = if err.code == secrets::REFUSED { "the report holds something that looks like a secret" } else { &err.message };
            eprintln!("goodfence bug-report: {}", safe_display_text(why));
            2
        }
    }
}

fn answer(args: &[String]) -> FenceResult<String> {
    let bundle = asked(args)?;
    let data = bundle.cleared()?;
    let digest = sha256(data.as_bytes());
    let url = bundle.issue(&data, &digest)?;
    Ok(format!(
        "{SCHEMA} bundle, exact bytes (sha256 {digest}):\n{data}\n\n\
         Pre-filled GitHub issue (goodfence did not open it and sent nothing):\n{url}\n\
         WARNING: opening this URL sends the content above to GitHub, and submitting the issue makes it public.\n"
    ))
}

fn asked(args: &[String]) -> FenceResult<Bundle> {
    let mut bundle = Bundle::new(None, 0);
    let mut words = split_options(args);
    while let Some(flag) = words.next() {
        if flag == "--crash" {
            if args.len() > 1 {
                return Err(invalid("`--crash`: not allowed with argument of another kind; it shows a report that is there already"));
            }
            return crash::saved();
        }
        let mut value = || words.next().filter(|s| !s.is_empty()).ok_or_else(|| invalid(format!("`{flag}`: the value is missing")));
        match flag {
            "--command" => bundle.command = bundle::command(value()?).into(),
            "--exit-code" => bundle.exit_code = value()?.parse().map_err(|_| invalid("`--exit-code`: write a number from 0 to 255"))?,
            "--rule" => bundle.name_rule(value()?)?,
            "--repro" => bundle.repro_sha256 = Some(digest_of(value()?)?),
            _ => return Err(invalid(format!("unrecognized arguments: `{flag}` is no option of `bug-report`"))),
        }
    }
    Ok(bundle)
}

fn digest_of(path: &str) -> FenceResult<String> {
    let given = Path::new(path);
    let name = given.file_name().and_then(|name| name.to_str()).ok_or_else(|| invalid("`--repro`: name a file"))?;
    let folder = given.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let raw = anchor(folder).and_then(|dir| git::read(&dir, name, None, MAX_REPRO));
    Ok(sha256(&raw.map_err(|_| invalid("`--repro`: is no regular file of at most 64 MiB that can be read"))?.0))
}
