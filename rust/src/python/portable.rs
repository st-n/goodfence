//! Only this reader decides which text is Python, so every machine finds the same imports, whichever Python it has.
//! It takes what Python 3.14 takes. What only a later version reads counts as unread, although the reader of the
//! structure knows it.
use super::extract::Reach;
use super::tokenize::{Fault, Lex};

/// Cause of the error of such a file.
pub(crate) const PYTHON_SYNTAX: &str = "python-syntax";

/// The line that Python names when it refuses the text. `lines` is the number of lines of the text.
pub(super) fn refused_line(lex: &Lex, reach: &Reach, lines: u32) -> Option<u32> {
    let line = match lex.fault {
        _ if reach.misplaced => reach.refused?,
        Some(Fault::At(line)) => line,
        Some(Fault::Unclosed(line)) => reach.refused.map_or(line, |refused| refused.min(line)),
        None => reach.refused?,
    };
    Some(line.min(lines.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts_types::{FileRole, LangDialect, PaddedSource};

    /// Zero stands for a text that Python reads. The lines are those of Python 3.14.
    #[test]
    fn a_refused_text_has_the_line_that_python_names() {
        for (text, expected) in [
            ("x = 1\n", 0),
            ("if:\n", 1),
            ("x = 1\ndef (\n", 2),
            ("x = (\n  1,\ny = 2\n", 1),
            ("x y\nz = (\n", 1),
            ("x y\nz = \"\n", 2),
            ("\"\"\"a\nb\n", 1),
            ("f\"\"\"a\n{b}\n", 1),
            ("x = (1]\n", 1),
            ("a\n  b\n", 2),
            ("if a:\nb\n", 2),
            ("try:\n  a\nb\n", 3),
            ("  a\nb = '\n", 1),
            ("a\n  b\nc = '\n", 2),
            ("a b\nc = \u{fffd}\n", 2),
            ("x = 0777\n", 1),
            ("x = \"\\xg\"\n", 1),
            ("y\nb\"é\"\n", 2),
            ("a = ?\n", 1),
            ("type X = int\n", 0),
            ("type X = (\n  int\n)\n", 0),
            ("type = 1\n", 0),
            ("def f[T](a): pass\n", 0),
            ("class C[\n  T\n]: pass\n", 0),
            ("def f[T](a): pass\nx y\n", 2),
            ("x\ntry: a\nexcept A, B:\n  b\n", 0),
            ("try: a\nexcept A, B:\n  b\nc\n", 0),
            ("try: a\nexcept (A, B): b\n", 0),
            ("try: a\nexcept* A: b\n", 0),
            ("try: a\nexcept A, B as e: b\n", 2),
            ("try: a\nexcept* A, B as e: b\n", 2),
            ("try: a\nexcept A, *B: b\n", 2),
            ("try: a\nexcept A: b\nexcept* B, C: c\n", 3),
            ("try: a\nexcept* A: b\nexcept* B, C: c\n", 0),
            ("print \"a\"\n", 1),
            ("type A = *b\n", 1),
            ("type A = b := c\n", 1),
            ("type A = (b := c)\n", 0),
            ("type A[T: yield] = b\n", 1),
            ("type A[*T: b] = c\n", 1),
            ("type A[**T = *b] = c\n", 1),
            ("type A[T: b = c, *U = *d, **V = [e]] = f\n", 0),
            ("t\"a\"\n", 0),
            ("lazy import a\n", 1),
            ("lazy = 1\n", 0),
            ("f\"{a[\"b\"]}\"\n", 0),
            ("f\"{a['b']}\"\n", 0),
            ("f\"{'\\n'}\"\n", 0),
            ("f'{a # b\n}'\n", 0),
            ("f'{\na}'\n", 0),
            ("f'''{\na}'''\n", 0),
            ("f'''{a # b\n}'''\n", 0),
            ("f\"{a:{b}}\"\n", 0),
            ("a = f\"\\N{BULLET} {b}\"\n", 0),
            ("a = f\"\\N{\"\nb\nc = \"}\"\n", 1),
            ("a = f'\\N{\nb\nc = '}'\n", 1),
            ("f\"{a:{b:{c}}}\"\n", 0),
            ("f'{f\"{a}\"}'\n", 0),
            ("f'{f'{a}'}'\n", 0),
            ("f'''{\na + \\\nb}'''\n", 0),
            ("a[*b]\nmatch a:\n  case 1: b\n", 0),
            ("with (a as b, c): d\n", 0),
            ("x = f\"{a!r:>{w}}\"\n", 0),
        ] {
            for role in [FileRole::Production, FileRole::Test] {
                let mut data = text.as_bytes().to_vec();
                let source = PaddedSource::from_vec("a.py", LangDialect::Python2, role, &mut data);
                let facts = super::super::extract_python_v2(&source).unwrap();
                let line = facts.errors.iter().find(|e| e.cause == PYTHON_SYNTAX).map_or(0, |e| e.line);
                assert_eq!(line, expected, "{text}");
            }
        }
    }
}
