#![forbid(unsafe_code)]
//! What the text of a JavaScript or TypeScript condition tells without running it.
use super::lex::{Tok, TokKind};
use super::lex_literals::js_identifier;
use super::tokens::js_literal;

pub(super) struct Reader<'a, 's> {
    pub code: &'a [Tok],
    pub ends: &'a [isize],
    pub src: &'s str,
}

impl<'s> Reader<'_, 's> {
    pub fn raw(&self, i: usize) -> &'s str {
        self.code.get(i).map_or("", |t| t.raw(self.src))
    }

    /// The index after the token or bracket at `i`.
    pub fn past(&self, i: usize) -> usize {
        self.ends.get(i).map_or(i, |&end| (i as isize).max(end) as usize) + 1
    }

    /// The parts between the commas of `lo..hi`.
    pub fn parts(&self, mut lo: usize, hi: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut i = lo;
        while i < hi {
            if self.raw(i) == "," {
                out.push((lo, i));
                lo = i + 1;
            }
            i = self.past(i);
        }
        out.push((lo, hi));
        out.retain(|(lo, hi)| lo < hi);
        out
    }

    pub fn without_parens(&self, (mut lo, mut hi): (usize, usize)) -> (usize, usize) {
        while hi - lo > 2 && self.raw(lo) == "(" && self.past(lo) == hi {
            (lo, hi) = (lo + 1, hi - 1);
        }
        (lo, hi)
    }

    /// Whether a value holds: a single literal, also behind signs. `None` for everything else, because only the running
    /// program knows it.
    pub fn truth(&self, value: (usize, usize)) -> Option<bool> {
        let ((mut lo, mut hi), mut turns) = (self.without_parens(value), false);
        // A loop, because a row of these signs can be longer than the stack is deep.
        while lo + 1 < hi && self.raw(lo) == "!" {
            (lo, hi) = self.without_parens((lo + 1, hi));
            turns = !turns;
        }
        if lo + 1 != hi {
            return None;
        }
        let holds = match self.raw(lo) {
            "true" => true,
            "false" | "undefined" | "null" | "NaN" => false,
            word if self.code[lo].kind == TokKind::Num && is_zero(word) => false,
            _ if self.code[lo].kind == TokKind::Str => !js_literal(self.code[lo], self.src)?.is_empty(),
            word => word.bytes().all(|b| b.is_ascii_digit()).then_some(true)?,
        };
        Some(holds != turns)
    }
}

/// `0`, `0.0`, `0n`, `0x0` and the like.
fn is_zero(word: &str) -> bool {
    let digits = ["0x", "0X", "0b", "0B", "0o", "0O"].iter().find_map(|start| word.strip_prefix(start));
    let digits = digits.unwrap_or_else(|| word.split(['e', 'E']).next().unwrap_or(word));
    let digits = digits.strip_suffix('n').unwrap_or(digits);
    digits.contains('0') && digits.chars().all(|c| matches!(c, '0' | '.' | '_'))
}

/// Whether a test call leaves out Windows or macOS alone. `head` stands between `it` and its last parentheses, `args` in
/// them. Only these spellings count, because whatever else stands there may leave out more. The file needs
/// [`has_real_process`] too.
pub(crate) fn leaves_one_system_out(head: &[Tok], args: &[&[Tok]], src: &str) -> bool {
    let words = |tokens: &[Tok]| tokens.iter().take(10).map(|t| t.raw(src)).collect::<Vec<_>>();
    let is_one = |arg: &[Tok], kind| matches!(arg, [one] if one.kind == kind);
    let (options, body) = match *args {
        [title, body] if is_one(title, TokKind::Str) => (&[][..], body),
        [title, body, timeout] if is_one(title, TokKind::Str) && is_one(timeout, TokKind::Num) => (&[][..], body),
        [title, options, body] if is_one(title, TokKind::Str) => (options, body),
        _ => return false,
    };
    let system = match (&words(head)[..], &words(options)[..], &words(body)[..]) {
        // A body that takes the context of its test could skip itself elsewhere too.
        ([".", "skipIf", "(", "process", ".", "platform", "===", system, ")"], [], ["(", ")", "=>", ..] | ["async", "(", ")", "=>", ..])
        | ([".", "runIf", "(", "process", ".", "platform", "!==", system, ")"], [], ["(", ")", "=>", ..] | ["async", "(", ")", "=>", ..])
        | ([], ["{", "skip", ":", "process", ".", "platform", "===", system, "}"], _) => *system,
        _ => return false,
    };
    // An old test may stand in a new one.
    let is_test = |k: usize| matches!(body[k].raw(src), "it" | "test" | "describe" | "suite") && (k == 0 || body[k - 1].raw(src) != ".");
    matches!(system, "'win32'" | "\"win32\"" | "'darwin'" | "\"darwin\"") && !(0..body.len()).any(is_test)
}

/// Whether nothing in the file can put another `process` in the place of the real one, or hide a skip behind an escape.
pub(crate) fn has_real_process(code: &[Tok], src: &str) -> bool {
    let raw = |i: usize| code.get(i).map_or("", |t| t.raw(src));
    (0..code.len()).all(|i| {
        let is_named = match code[i].kind {
            TokKind::Ident => js_identifier(raw(i)) == "process",
            TokKind::Str => js_literal(code[i], src).is_some_and(|text| text == "process"),
            _ => false,
        };
        if code[i].kind == TokKind::Ident && raw(i).contains('\\') {
            return false;
        }
        let before = i.checked_sub(1).map_or("", raw);
        let is_read = raw(i + 1) == "." && !(raw(i + 2) == "platform" && raw(i + 3) == "=");
        let is_import = before == "import" && raw(i + 1) == "from" && matches!(raw(i + 2).trim_matches(['\'', '"']), "process" | "node:process");
        !is_named || is_read || is_import || before == "from"
    })
}
