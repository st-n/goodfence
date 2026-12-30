#![forbid(unsafe_code)]
//! What the arguments of a JavaScript or TypeScript test call switch off or focus.
use super::callee::fold_key;
use super::jsts_condition::Reader;
use super::lex::{Tok, TokKind};
use super::statements::canon_ident;
use super::tokens::js_literal;
use crate::facts_types::LangDialect;

/// A spread of a spread is followed this far.
const MAX_SPREADS: u8 = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Switches {
    /// `skip` or `todo` has a value that may hold.
    pub off: bool,
    /// `skip` is literally true.
    pub surely_off: bool,
    pub only: bool,
}

/// What one object says under each key.
#[derive(Default)]
struct Keys {
    skip: Switches,
    todo: bool,
    only: bool,
}

impl Reader<'_, '_> {
    /// Of two values under one key the last one counts. What a spread brings may depend on more, as in `...{skip: false} && c`,
    /// so it can switch off and never on.
    fn object(&self, open: usize, spreads: u8, keys: &mut Keys) {
        let is_spread = spreads < MAX_SPREADS;
        for (lo, hi) in self.parts(open + 1, self.past(open) - 1) {
            if self.raw(lo) == "..." {
                // What a named object holds cannot be read here, so it is no switch.
                let (lo, _) = self.without_parens((lo + 1, hi));
                if self.raw(lo) == "{" && spreads > 0 {
                    self.object(lo, spreads - 1, keys);
                }
                continue;
            }
            let after = self.past(lo);
            let key = match self.code[lo].kind {
                TokKind::Ident => Some(canon_ident(self.raw(lo), LangDialect::JavaScript).into_owned()),
                TokKind::Str => js_literal(self.code[lo], self.src),
                _ if self.raw(lo) == "[" && after > lo + 2 => {
                    fold_key(self.code, self.ends, lo + 1, after - 1, self.src, 64).ok().flatten()
                }
                _ => None,
            };
            let value = if self.raw(after) == ":" && after + 1 < hi {
                self.truth((after + 1, hi))
            } else if after == hi {
                None // `{skip}`
            } else {
                continue;
            };
            let holds = value != Some(false);
            if is_spread && !holds {
                continue;
            }
            match key.as_deref() {
                Some("skip") => {
                    let surely_off = value == Some(true) && !matches!(self.code[hi - 1].kind, TokKind::Str);
                    keys.skip = Switches { off: holds, surely_off, only: false };
                }
                Some("todo") => keys.todo = holds,
                Some("only") => keys.only = holds,
                _ => {}
            }
        }
    }
}

/// What the option objects among the direct arguments of the call at `open` say, as in `it("a", {skip: true}, f)`.
pub(crate) fn call_switches(code: &[Tok], ends: &[isize], (open, close): (usize, usize), src: &str) -> Switches {
    let reader = Reader { code, ends, src };
    let mut out = Switches::default();
    for part in reader.parts(open + 1, close.min(code.len())) {
        let (lo, _) = reader.without_parens(part);
        if reader.raw(lo) == "{" && ends[lo] >= 0 {
            let mut keys = Keys::default();
            reader.object(lo, MAX_SPREADS, &mut keys);
            out.off |= keys.skip.off || keys.todo;
            out.surely_off |= keys.skip.surely_off;
            out.only |= keys.only;
        }
    }
    out
}
