//! `goodfence allowlist-hash`: names a text that looks like a secret and is none.
use crate::review::secrets;
use std::io::Read;

pub const USAGE: &str = "\
goodfence allowlist-hash < FILE
  Print one line for each text in FILE that looks like a secret. Add a line to
  ~/.config/goodfence/review-allowlist.txt (mode 0600 or 0400) only if it is
  no real secret: `goodfence review pack` then lets this text pass.";
const MAX_BYTES: u64 = 1 << 20;

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return crate::check::render::help(USAGE);
    }
    match print_names(args) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("goodfence allowlist-hash: {}", crate::stop::safe_display_text(&message));
            2
        }
    }
}

fn print_names(args: &[String]) -> Result<(), String> {
    // The argument may be the secret itself, so the message does not repeat it.
    if !args.is_empty() {
        return Err("takes no argument; the text comes from standard input".into());
    }
    let mut data = Vec::new();
    std::io::stdin().lock().take(MAX_BYTES + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_BYTES {
        return Err("the text is longer than 1 MiB".into());
    }
    let lines: String = secrets::names(&data).map_err(|e| e.message)?.into_iter().map(|name| name + "\n").collect();
    crate::check::render::print(lines.as_bytes()).map_err(|e| e.to_string())
}
