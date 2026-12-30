//! What `goodfence check` prints.
mod json;
mod layers;
pub(crate) mod repository;
pub mod rules;
mod sarif;
mod text;

pub(crate) use sarif::percent;

use super::{publish::Destination, report::Report};
use crate::{
    stop::safe_display_text,
    types::{ErrorKind, FenceError, FenceResult},
};
use std::io::{BufRead, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Sarif,
}

/// Prints the report, or a refusal, and gives the exit code: 0 clean, 1 findings, 2 no verdict. A refusal is an answer
/// in the same format and place, and always a line on stderr too, for whoever does not see the file.
pub fn emit(report: &Report, format: Format, to: Option<&Destination>) -> i32 {
    let (rendered, code) = match &report.result {
        Ok(outcome) => {
            let rendered = match format {
                Format::Text => Ok(text::report(outcome)),
                Format::Json => json::report(report, outcome),
                Format::Sarif => sarif::report(report, outcome),
            };
            (rendered, i32::from(!outcome.ok))
        }
        Err(refusal) => {
            let line = say(refusal);
            let rendered = match format {
                Format::Text => Ok(if to.is_some() { line } else { String::new() }),
                Format::Json => json::refusal(refusal),
                Format::Sarif => sarif::refusal(refusal),
            };
            (rendered, 2)
        }
    };
    let written = rendered.and_then(|text| match to {
        Some(destination) => destination.write(text.as_bytes()),
        None => print(text.as_bytes()),
    });
    written.map_or_else(|err| { say(&err); 2 }, |()| code)
}

/// The answer of another command that reports in JSON or in text and cannot decide.
pub(crate) fn refuse(command: &str, refusal: &FenceError, as_json: bool) -> i32 {
    say_for(command, refusal);
    if as_json && let Err(err) = json::refusal(refusal).and_then(|text| print(text.as_bytes())) {
        say_for(command, &err);
    }
    2
}

fn say(err: &FenceError) -> String {
    say_for("check", err)
}

fn say_for(command: &str, err: &FenceError) -> String {
    note(command, &err.to_string())
}

/// Says something beside the answer. The exit code has to come out even if nobody reads stderr.
pub(crate) fn note(command: &str, text: &str) -> String {
    let line = format!("goodfence {command}: {}\n", safe_display_text(text));
    let _ = std::io::stderr().write_all(line.as_bytes());
    line
}

/// One line that is safe to show, for stderr. Like `note`, it waits for a slow reader and does without one.
pub(crate) fn tell(line: &str) {
    let _ = std::io::stderr().write_all(format!("{line}\n").as_bytes());
}

/// Prints the options of a command. If nobody can take them, that is a failure and no crash.
pub(crate) fn help(usage: &str) -> i32 {
    print_or("--help", format!("{usage}\n").as_bytes(), 0)
}

pub(crate) fn json(value: &impl serde::Serialize) -> FenceResult<String> {
    json::document(value)
}

pub(crate) fn print_or(command: &str, bytes: &[u8], ok: i32) -> i32 {
    end(command, print(bytes), false, ok)
}

/// The exit code of a command after its last words. Once the work is `done`, a summary that nobody takes makes no failure of
/// it: a script would stop, and a second try finds everything there. Without any work, the words are all there is.
pub(crate) fn end(command: &str, said: FenceResult<()>, done: bool, code: i32) -> i32 {
    match said {
        Err(err) if !done => { say_for(command, &err); 2 }
        _ => code,
    }
}

/// Asks a person at the terminal. A question that nobody could see has no yes.
pub(crate) fn asks(question: &str) -> bool {
    let mut line = String::new();
    print_beside(question).is_ok()
        && std::io::stdin().lock().read_line(&mut line).is_ok()
        && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// What belongs to the answer, but not to the text that a program reads from stdout.
pub(crate) fn print_beside(text: &str) -> FenceResult<()> {
    write_to(&mut std::io::stderr().lock(), text.as_bytes())
}

pub(crate) fn write_to(out: &mut impl Write, bytes: &[u8]) -> FenceResult<()> {
    out.write_all(bytes)
        .and_then(|()| out.flush())
        .map_err(|e| FenceError::new(ErrorKind::IoRefusal, "goodfence-output", e.to_string()))
}

pub(crate) fn print(bytes: &[u8]) -> FenceResult<()> {
    write_to(&mut std::io::stdout().lock(), bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_words_count_only_if_nothing_was_done() {
        let lost = || Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-output", "nobody reads"));
        for (done, code, expected) in [(true, 0, 0), (true, 1, 1), (true, 3, 3), (false, 0, 2), (false, 1, 2)] {
            assert_eq!(end("test", lost(), done, code), expected, "{done} {code}");
            assert_eq!(end("test", Ok(()), done, code), code, "{done} {code}");
        }
    }
}
