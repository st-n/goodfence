//! `goodfence facts`: its options. [`crate::check::facts`] writes the lines.
pub mod compare;

use crate::{
    check::{self, options::once, publish::Destination, split_options},
    graph::invalid,
    stop::safe_display_text,
    types::FenceResult,
};
use std::path::{Path, PathBuf};

/// Where the lines go, and what they are compared with.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ends {
    output: Option<String>,
    compare: Option<PathBuf>,
    ignore_version: bool,
}

/// `argv` begins with `facts`.
pub fn run(argv: &[String], no_cache: bool) -> FenceResult<i32> {
    let (rest, ends) = split(argv)?;
    if ends == Ends::default() {
        return check::dispatch_with_cache_policy(&rest, no_cache);
    }
    let root = rest.iter().rposition(|word| word == "--root").and_then(|at| rest.get(at + 1)).map_or(".", String::as_str);
    let output = ends.output.as_deref().map(|path| Destination::new(path, Some(Path::new(root)))?.in_folder()).transpose()?;
    finish(&check::facts_stream(&rest, no_cache)?, output.as_ref(), &ends)
}

/// Take the options out that only say what happens with the lines.
fn split(argv: &[String]) -> FenceResult<(Vec<String>, Ends)> {
    let (mut rest, mut ends) = (Vec::new(), Ends::default());
    let mut it = split_options(argv);
    while let Some(word) = it.next() {
        let mut value = || it.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| invalid(format!("`{word}`: the value is missing; see `goodfence --help`")));
        match word {
            "--output" => once(&mut ends.output, word, value()?.into())?,
            "--compare" => ends.compare = Some(value()?.into()),
            "--ignore-python-version" => ends.ignore_version = true,
            "--detector" => match value()? {
                "goodfence/2" => {},
                other => return Err(invalid(format!("`--detector`: `{other}` is not known; this program counts with goodfence/2 only"))),
            },
            "--langs" => return Err(invalid("`--langs`: is no option here; set `languages` in .goodfence/config.toml")),
            _ => rest.push(word.to_owned()),
        }
    }
    if ends.ignore_version && ends.compare.is_none() {
        return Err(invalid("`--ignore-python-version`: is for `--compare`"));
    }
    Ok((rest, ends))
}

/// Exit code: 0 the same or nothing to compare, 1 another content, 2 another format.
fn finish(lines: &str, output: Option<&Destination>, ends: &Ends) -> FenceResult<i32> {
    if let Some(output) = output {
        output.write(lines.as_bytes())?;
    }
    let Some(file) = &ends.compare else { return Ok(0) };
    let before = std::fs::read(file).map_err(|e| invalid(format!("cannot read {}: {e}", file.display())))?;
    let before = str::from_utf8(&before).map_err(|_| invalid(format!("{} is not UTF-8", file.display())))?;
    let Some(difference) = compare::compare(before, lines, ends.ignore_version)? else { return Ok(0) };
    eprintln!("{}", safe_display_text(&difference.summary()));
    Ok(if difference.other_schema { 2 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn only_the_ends_are_taken_out() {
        let (rest, ends) = split(&args("facts --jsonl --root=x --compare old --detector goodfence/2 --output=new --ignore-python-version --tree HEAD")).unwrap();
        assert_eq!(rest, args("facts --jsonl --root x --tree HEAD"));
        assert_eq!(ends, Ends { output: Some("new".into()), compare: Some("old".into()), ignore_version: true });
    }

    #[test]
    fn refusals_name_the_way_out() {
        for (line, part) in [
            ("facts --jsonl --langs rust", "`languages`"),
            ("facts --jsonl --detector goodfence/1", "goodfence/2 only"),
            ("facts --jsonl --output --compare x", "value is missing"),
            ("facts --jsonl --output a --output b", "may be given only once"),
            ("facts --jsonl --ignore-python-version", "`--compare`"),
        ] {
            let e = split(&args(line)).unwrap_err();
            assert!(e.message.contains(part), "{line}: {}", e.message);
        }
    }
}
