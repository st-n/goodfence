#![forbid(unsafe_code)]
//! Which characters separate words. One table for every rule in this engine.
//!
//! | Text                                   | White space                                                      |
//! |----------------------------------------|------------------------------------------------------------------|
//! | Source, config and workflow text       | Python `str.isspace`: Unicode `White_Space` plus U+001C..=U+001F |
//! | Rust source, between tokens            | `Pattern_White_Space` (`cfamily::tokens::is_rust_extra_ws`)      |
//! | Makefile, justfile and shell words     | space, tab and carriage return (`shell::edges::split_ascii_ws`)  |
//!
//! `str::trim`, `split_whitespace` and `char::is_whitespace` leave out U+001C..=U+001F, which the
//! Python engine strips. Rule code uses the methods below instead.

pub(crate) fn is_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

pub(crate) trait PyText {
    fn py_trim(&self) -> &str;
    fn py_trim_start(&self) -> &str;
}

impl PyText for str {
    fn py_trim(&self) -> &str {
        self.trim_matches(is_space)
    }
    fn py_trim_start(&self) -> &str {
        self.trim_start_matches(is_space)
    }
}

/// Unicode category `Cf`: characters that nobody sees.
pub(crate) fn is_format(ch: char) -> bool {
    is_control_or_format(ch) && !ch.is_control()
}

pub(crate) fn is_control_or_format(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Partner of every bracket, `-1` without one. A closer matches the nearest open bracket of its own kind and
/// leaves open what stands in between, so a stray `(` in a dead `#if` branch cannot take the `}` of a test and
/// give it the assertions of the next one. `)` and `]` never reach over a `{`.
pub(crate) fn bracket_closes<'a>(raws: impl Iterator<Item = &'a str>) -> Vec<isize> {
    let mut closes = Vec::new();
    let mut open: Vec<(usize, &str)> = Vec::new();
    // How many `(` and `[` are open since each open `{`. A closer without a partner searches nothing.
    let mut waiting = vec![[0usize; 2]];
    for (i, raw) in raws.enumerate() {
        closes.push(-1);
        let opener = match raw {
            "(" | "[" | "{" => {
                open.push((i, raw));
                match raw {
                    "{" => waiting.push([0; 2]),
                    _ => waiting.last_mut().expect("the outermost level")[usize::from(raw == "[")] += 1,
                }
                continue;
            }
            ")" => "(",
            "]" => "[",
            "}" => "{",
            _ => continue,
        };
        let level = waiting.last_mut().expect("the outermost level");
        let has_partner = if opener == "{" { waiting.len() > 1 } else { level[usize::from(opener == "[")] > 0 };
        if !has_partner {
            continue;
        }
        while let Some((at, raw)) = open.pop() {
            match raw {
                "{" => drop(waiting.pop()),
                _ if opener == "{" => {}
                _ => waiting.last_mut().expect("the outermost level")[usize::from(raw == "[")] -= 1,
            }
            if raw == opener {
                closes[at] = i as isize;
                break;
            }
        }
    }
    closes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn white_space_is_that_of_python() {
        // `[c for c in map(chr, range(0x110000)) if c.isspace()]` in Python 3.11 to 3.14.
        let python = [
            0x09..=0x0d, 0x1c..=0x20, 0x85..=0x85, 0xa0..=0xa0, 0x1680..=0x1680, 0x2000..=0x200a,
            0x2028..=0x2029, 0x202f..=0x202f, 0x205f..=0x205f, 0x3000..=0x3000,
        ];
        for c in '\0'..=char::MAX {
            assert_eq!(is_space(c), python.iter().any(|r| r.contains(&(c as u32))), "{c:?}");
        }
        assert_eq!("\u{1f}\u{a0}a\u{1c}b\u{1e}".py_trim(), "a\u{1c}b");
        assert_eq!("\u{1f} a ".py_trim_start(), "a ");
    }

    #[test]
    fn a_stray_bracket_moves_no_other() {
        let closes = |s: &str| bracket_closes(s.split_inclusive(|_| true));
        assert_eq!(closes("([]{})"), [5, 2, -1, 4, -1, -1]);
        assert_eq!(closes("{(}{}"), [2, -1, -1, 4, -1]);
        assert_eq!(closes("{)()}"), [4, -1, 3, -1, -1]);
        assert_eq!(closes("({)}"), [-1, 3, -1, -1]);
        assert_eq!(closes("([)"), [2, -1, -1]);
    }

    #[test]
    fn a_closer_finds_the_partner_that_a_search_finds() {
        // Every text of up to seven brackets.
        for length in 0..8u32 {
            for number in 0..6usize.pow(length) {
                let text: Vec<&str> = (0..length).map(|at| ["(", ")", "[", "]", "{", "}"][number / 6usize.pow(at) % 6]).collect();
                let (mut expected, mut open) = (vec![-1; text.len()], Vec::<usize>::new());
                for (i, raw) in text.iter().enumerate() {
                    let opener = match *raw {
                        ")" => "(",
                        "]" => "[",
                        "}" => "{",
                        _ => {
                            open.push(i);
                            continue;
                        }
                    };
                    let nearest = open.iter().rposition(|&at| text[at] == opener || text[at] == "{");
                    if let Some(place) = nearest.filter(|&place| text[open[place]] == opener) {
                        expected[open[place]] = i as isize;
                        open.truncate(place);
                    }
                }
                assert_eq!(bracket_closes(text.iter().copied()), expected, "{text:?}");
            }
        }
    }
}
