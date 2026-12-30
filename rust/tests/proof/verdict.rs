//! What a proof found. Something that was not proven never counts as proven.

use std::collections::BTreeMap;

#[derive(Default)]
pub struct Verdict {
    pub good: usize,
    /// The program does something wrong.
    pub red: Vec<String>,
    /// The program does not have the feature yet, or the proof lacks something.
    pub open: Vec<String>,
}

/// So many lines of each kind are printed.
const SHOWN: usize = 12;

impl Verdict {
    pub fn good(&mut self) {
        self.good += 1;
    }

    pub fn red(&mut self, what: impl Into<String>) {
        self.red.push(what.into());
    }

    pub fn open(&mut self, what: impl Into<String>) {
        self.open.push(what.into());
    }

    pub fn is_proven(&self) -> bool {
        self.good > 0 && self.red.is_empty() && self.open.is_empty()
    }

    /// Fails unless everything was proven.
    pub fn settle(self, name: &str) {
        println!("proof {name}: {} good, {} RED, {} NOT READY", self.good, self.red.len(), self.open.len());
        let shown = if std::env::var_os("PROOF_SHOW").is_some() { usize::MAX } else { SHOWN };
        for (kind, lines) in [("RED", &self.red), ("NOT READY", &self.open)] {
            lines.iter().take(shown).for_each(|line| println!("  {kind}  {line}"));
            if lines.len() > shown {
                // The label of a recorded answer or an exit code stands behind the last colon.
                let last = |line: &str| {
                    let word = line.rsplit(": ").next().unwrap_or("");
                    if word.len() < 40 && !word.contains('"') { word.to_owned() } else { "other".to_owned() }
                };
                let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
                lines.iter().for_each(|line| *kinds.entry(last(line)).or_default() += 1);
                println!("  {kind}  {} in all, `PROOF_SHOW=1` prints them: {kinds:?}", lines.len());
            }
        }
        assert!(self.red.is_empty(), "{name}: RED, see above");
        assert!(self.is_proven(), "{name}: NOT READY, see above");
    }
}

/// The end of a run that wrote answers. It asked the reference and not the program, so it never passes.
pub fn only_recorded(what: &str) -> ! {
    panic!("NOT READY: {what} recorded, nothing was proven. Run it again without PROOF_REFERENCE.");
}

impl FromIterator<Verdict> for Verdict {
    fn from_iter<I: IntoIterator<Item = Verdict>>(parts: I) -> Self {
        parts.into_iter().fold(Verdict::default(), |mut all, part| {
            all.good += part.good;
            all.red.extend(part.red);
            all.open.extend(part.open);
            all
        })
    }
}
