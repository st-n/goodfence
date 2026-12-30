//! Command lines as programs of Windows read them, and the options of `cl` and `clang-cl`.
use super::folders::{Stop, accept, known};

/// Options of `cl` without an operand that leave the search alone, without their `/` or `-`.
const INERT: [&str; 59] = [
    "c", "nologo", "showIncludes", "FS", "FC", "bigobj", "utf-8", "permissive-", "w", "Wall", "WX", "WX-", "W0", "W1", "W2", "W3",
    "W4", "sdl", "sdl-", "external:W0", "external:W1", "external:W2", "external:W3", "external:W4", "experimental:external", "GR",
    "GR-", "GS", "GS-", "GF", "GL", "Gd", "Gm-", "Gy", "Gy-", "Gw", "EHsc", "EHa", "RTC1", "MD", "MDd", "MT", "MTd", "Zi", "ZI",
    "Z7", "Od", "O1", "O2", "Ox", "Ob0", "Ob1", "Ob2", "Ob3", "Oi", "Oi-", "Ot", "Os", "Oy-",
];
/// Inert ones with a text behind them.
const INERT_WITH_TEXT: [&str; 7] = ["Fo", "Fd", "Zc:", "fp:", "arch:", "diagnostics:", "errorReport:"];
const INERT_WITH_NUMBER: [&str; 5] = ["wd", "we", "wo", "w", "MP"];
const STANDARDS: [&str; 9] = ["c++14", "c++17", "c++20", "c++23", "c++23preview", "c++latest", "c11", "c17", "clatest"];

/// The name of a compiler as [`super::command`] knows it: `C:\bin\CL.exe` is `cl`.
pub fn program(path: &str) -> String {
    if path.contains('=') {
        return path.to_owned(); // It could set a variable for the program behind it.
    }
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_owned()
}

/// Splits a command line as the C runtime does. What `cmd` or a shell would read differently is refused.
pub fn split(line: &str) -> Result<Vec<String>, Stop> {
    let (mut words, mut word, mut quoted) = (Vec::new(), None::<String>, false);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if !quoted && matches!(c, ' ' | '\t') {
            words.extend(word.take());
            continue;
        }
        let word = word.get_or_insert_default();
        match c {
            // Backslashes stand for themselves, but not in front of `"`.
            '\\' => {
                let mut count = 1;
                while chars.next_if_eq(&'\\').is_some() {
                    count += 1;
                }
                let before_quote = chars.peek() == Some(&'"');
                word.extend(std::iter::repeat_n('\\', if before_quote { count / 2 } else { count }));
                if before_quote && count % 2 == 1 {
                    word.extend(chars.next());
                }
            }
            '"' => {
                // Old and new runtimes do not agree on `""` inside of quotes.
                accept(!(quoted && chars.peek() == Some(&'"')), "shell")?;
                quoted = !quoted;
            }
            _ => {
                accept(!matches!(c, '$' | '`' | '%' | '\r' | '\n') && (quoted || !"&|<>^'".contains(c)), "shell")?;
                word.push(c);
            }
        }
    }
    accept(!quoted, "shell")?;
    words.extend(word);
    Ok(words)
}

/// The words of `cl` behind the program, in the options of GCC. Without those that leave the search alone.
pub fn as_gcc(words: &[String]) -> Result<Vec<String>, Stop> {
    let (mut found, mut has_external) = (Vec::new(), false);
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if word == "--" && words.len() == 1 {
            continue; // Behind it stands the source file.
        }
        let Some(option) = word.strip_prefix(['/', '-']) else {
            found.push(word.clone());
            continue;
        };
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let has_number = || INERT_WITH_NUMBER.iter().any(|name| option.strip_prefix(name).is_some_and(is_number));
        let has_text = || INERT_WITH_TEXT.iter().any(|name| option.strip_prefix(name).is_some_and(|text| !text.is_empty()));
        let is_standard = || option.strip_prefix("std:").is_some_and(|name| STANDARDS.contains(&name));
        if INERT.contains(&option) || has_number() || has_text() || is_standard() {
            continue;
        }
        let pairs = [("external:I", "-isystem"), ("imsvc", "-isystem"), ("I", "-I"), ("D", "-D"), ("U", "-U")];
        let folder = pairs.iter().find_map(|(name, gcc)| Some((*gcc, option.strip_prefix(name)?)));
        match (folder, option) {
            (Some((gcc, attached)), _) => {
                // The next word is a value only if it does not look like an option.
                let mut next = || words.next().map(String::as_str).filter(|next| !next.starts_with('/'));
                let value = if attached.is_empty() { next().unwrap_or_default() } else { attached };
                known(!value.is_empty() && !value.starts_with('-'), word)?;
                // GCC searches the folders of the system last. `cl` does so only if they stand last.
                accept(gcc != "-I" || !has_external, "mixed-external")?;
                has_external |= gcc == "-isystem";
                found.push(format!("{gcc}{value}"));
            }
            (None, "TP") => found.extend(["-x".into(), "c++".into()]),
            (None, "TC") => found.extend(["-x".into(), "c".into()]),
            _ => known(false, word)?,
        }
    }
    Ok(found)
}
