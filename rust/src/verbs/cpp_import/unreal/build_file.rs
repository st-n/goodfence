//! What a `.Build.cs` says about the folders of its module. It is C# that the build runs. This runs nothing and knows
//! only a few statements, and those completely: a list gets texts that are written out. Every other line that touches
//! one of the lists, or gives them to code in another file, is named and counts as unread.
use crate::cfamily::{
    lang_rules::LexOpts,
    lex::lex_cfamily,
    tokens::{PaddedText, Tok, TokKind},
};
use std::collections::{BTreeSet, HashSet};

/// Where a folder of the build file starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Module,
    Plugin,
    /// Unreal looks from the folder `Source`.
    Source,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct List {
    pub modules: Vec<String>,
    pub folders: Vec<(Base, String)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct BuildFile {
    /// What a module gives on to those that depend on it.
    pub public: List,
    pub private: List,
    /// Lines that this reader cannot answer, with the list that they change.
    pub unread: BTreeSet<(u32, &'static str)>,
}

/// The lists that add folders to the search. The others name libraries, or modules that are loaded while the game runs.
const LISTS: [(&str, bool, bool); 8] = [
    ("PublicDependencyModuleNames", true, true),
    ("PublicIncludePathModuleNames", true, true),
    ("PrivateDependencyModuleNames", false, true),
    ("PrivateIncludePathModuleNames", false, true),
    ("PublicIncludePaths", true, false),
    ("PublicSystemIncludePaths", true, false),
    ("InternalIncludePaths", true, false),
    ("PrivateIncludePaths", false, false),
];

/// Adds modules of the engine as private ones: `(Target, "zlib")`.
const THIRD_PARTY: &str = "AddEngineThirdPartyPrivateStaticDependencies";

/// Methods of `ModuleRules` that change none of the lists, or only add a module that the engine has for every game.
const HARMLESS: [&str; 4] = ["GetModuleDirectory", "SetupGameplayDebuggerSupport", "SetupIrisSupport", "SetupModulePhysicsSupport"];

/// Words of C# that a bracket can follow.
const KEYWORDS: [&str; 18] = [
    "base", "case", "catch", "checked", "default", "for", "foreach", "if", "in", "lock", "nameof", "new", "return", "switch", "typeof", "using",
    "when", "while",
];

struct Code<'a> {
    src: &'a str,
    tokens: Vec<Tok>,
}

pub fn read(text: String) -> BuildFile {
    let text = PaddedText::from_string(text);
    let options = LexOpts { csharp_strings: true, preproc_lines: true, ..LexOpts::default_opts() };
    let (mut tokens, _) = lex_cfamily(&text, &options, false);
    // Each arm of an `#if` counts, as for the includes: some target of the build takes it.
    tokens.retain(|token| !matches!(token.kind, TokKind::Comment | TokKind::Preproc | TokKind::Eof));
    let code = Code { src: text.as_str(), tokens };
    let mut file = BuildFile::default();
    code.base_class(&mut file);
    let methods = code.methods();
    // A call beside the name of a list is judged with that list.
    let is_end = |token: &Tok| matches!(token.slice(code.src), ";" | "{" | "}");
    let is_list = |token: &Tok| LISTS.iter().any(|list| token.slice(code.src) == list.0);
    let beside: Vec<bool> = code.tokens.split_inclusive(is_end).flat_map(|part| vec![part.iter().any(is_list); part.len()]).collect();
    for (at, is_beside) in beside.into_iter().enumerate() {
        if let Some(what) = code.hides_a_list(at, &methods).filter(|what| *what != "call" || !is_beside) {
            file.unread.insert((code.tokens[at].line, what));
        }
        let word = code.word(at);
        let third_party = (THIRD_PARTY, false, true);
        let Some(&(name, is_public, has_modules)) = LISTS.iter().chain([&third_party]).find(|list| word.trim_matches('"') == list.0) else { continue };
        let list = if is_public { &mut file.public } else { &mut file.private };
        let Some(items) = code.change(at) else {
            file.unread.insert((code.tokens[at].line, name));
            continue;
        };
        for (from, to) in items {
            let known = if has_modules {
                code.literal(from, to).map(|module| list.modules.push(module))
            } else {
                code.folder(from, to).map(|folder| list.folders.push(folder))
            };
            if known.is_none() {
                file.unread.insert((code.tokens[from].line, name));
            }
        }
    }
    file
}

impl Code<'_> {
    fn word(&self, at: usize) -> &str {
        self.tokens.get(at).map_or("", |token| token.slice(self.src))
    }

    fn words(&self, at: usize, expected: &[&str]) -> bool {
        expected.iter().enumerate().all(|(i, word)| self.word(at + i) == *word)
    }

    /// The bracket that closes the one at `open`.
    fn close(&self, open: usize) -> Option<usize> {
        let mut expected = vec![];
        for at in open..self.tokens.len() {
            match self.word(at) {
                "(" => expected.push(")"),
                "[" => expected.push("]"),
                "{" => expected.push("}"),
                word @ (")" | "]" | "}") => {
                    if expected.pop() != Some(word) {
                        return None;
                    }
                    if expected.is_empty() {
                        return Some(at);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Another base class can fill the lists too, and it lies in another file.
    fn base_class(&self, file: &mut BuildFile) {
        let mut classes = (0..self.tokens.len()).filter(|&at| self.word(at) == "class").peekable();
        if classes.peek().is_none() {
            file.unread.insert((1, "class"));
        }
        for at in classes {
            let is_whole = at == 0 || self.word(at - 1) != "partial";
            let own = self.words(at + 2, &[":", "ModuleRules", "{"]) || self.words(at + 2, &[":", "UnrealBuildTool", ".", "ModuleRules", "{"]);
            if !own || !is_whole {
                file.unread.insert((self.tokens[at].line, "class"));
            }
        }
    }

    /// How a list can change at `at` without its name.
    fn hides_a_list(&self, at: usize, methods: &HashSet<&str>) -> Option<&'static str> {
        let (kind, word) = (self.tokens[at].kind, self.word(at));
        if matches!(kind, TokKind::Str | TokKind::Char) {
            return None;
        }
        // `@Name`, `\u004eame` and `Name` with an invisible letter are the same name.
        if word.starts_with('@') || word.contains('\\') || !word.chars().all(|c| c.is_ascii() || c.is_alphanumeric()) {
            return Some("name");
        }
        if word == "this" {
            return (self.word(at + 1) != ".").then_some("this");
        }
        let before = |n| at.checked_sub(n).map_or("", |at| self.word(at));
        let is_inherited = before(1) == "." && matches!(before(2), "this" | "base");
        let is_call = self.word(at + 1) == "(" && (is_inherited || !matches!(before(1), "." | "new")) || is_inherited && self.word(at + 1) == "<";
        let is_known = KEYWORDS.contains(&word) || HARMLESS.contains(&word) || word == THIRD_PARTY;
        (kind == TokKind::Ident && is_call && !is_known && !methods.contains(word)).then_some("call")
    }

    /// The methods whose text is in this file, so that all they do to a list is seen.
    fn methods(&self) -> HashSet<&str> {
        let is_method = |at: &usize| {
            let before = self.word(at - 1);
            let has_type = self.tokens[at - 1].kind == TokKind::Ident && !KEYWORDS.contains(&before) || matches!(before, ">" | "]");
            let body = || self.close(at + 1).map_or("", |close| self.word(close + 1));
            // A constructor calls the one of its base class first.
            self.word(at + 1) == "(" && has_type && (matches!(body(), "{" | "=>") || before == "public" && body() == ":")
        };
        (1..self.tokens.len()).filter(is_method).map(|at| self.word(at)).collect()
    }

    /// Whether a statement starts at `at`.
    fn is_start(&self, at: usize) -> bool {
        let Some(before) = at.checked_sub(1) else { return false };
        match self.word(before) {
            ";" | "{" | "}" | "else" => true,
            ")" => (0..before).rev().find(|&open| self.close(open) == Some(before)).is_some_and(|open| open > 0 && matches!(self.word(open - 1), "if" | "foreach")),
            _ => false,
        }
    }

    /// The items that the statement with the name of a list at `at` adds. `None`: it does something else with the list.
    fn change(&self, at: usize) -> Option<Vec<(usize, usize)>> {
        if self.words(at + 1, &[".", "Contains", "("]) {
            return Some(vec![]);
        }
        let is_own = at >= 2 && self.words(at - 2, &["this", "."]);
        if !self.is_start(if is_own { at - 2 } else { at }) {
            return None;
        }
        if self.word(at + 1) == "=" {
            let end = (at..self.tokens.len()).find(|&end| self.word(end) == ";")?;
            return self.collection(at + 2, end);
        }
        if self.word(at) == THIRD_PARTY {
            let end = self.close(at + 1).filter(|end| self.word(end + 1) == ";")?;
            return self.words(at + 1, &["(", "Target", ","]).then(|| self.split(at + 4, end));
        }
        let end = self.close(at + 3).filter(|end| self.word(end + 1) == ";")?;
        match [self.word(at + 1), self.word(at + 2), self.word(at + 3)] {
            [".", "Add" | "AddUnique", "("] => Some(vec![(at + 4, end)]),
            [".", "AddRange", "("] => self.collection(at + 4, end),
            _ => None,
        }
    }

    /// `new string[] { a, b }`, `new List<string> { a, b }` or `[a, b]`, and nothing around it.
    fn collection(&self, from: usize, end: usize) -> Option<Vec<(usize, usize)>> {
        let open = match self.word(from) {
            "[" => from,
            "new" => {
                // `new List<string>(Others) { a }` starts with a copy of a list that has its items elsewhere.
                let kinds: [&[&str]; 4] = [&["string", "[", "]"], &["[", "]"], &["List", "<", "string", ">"], &["List", "<", "string", ">", "(", ")"]];
                let kind = kinds.iter().find(|kind| self.words(from + 1, kind) && self.word(from + 1 + kind.len()) == "{")?;
                from + 1 + kind.len()
            }
            _ => return None,
        };
        let close = self.close(open).filter(|close| close + 1 == end)?;
        Some(self.split(open + 1, close))
    }

    /// The parts between the commas.
    fn split(&self, from: usize, end: usize) -> Vec<(usize, usize)> {
        let (mut parts, mut start, mut at) = (vec![], from, from);
        while at < end {
            match self.word(at) {
                "(" | "[" | "{" => at = self.close(at).unwrap_or(end),
                "," => {
                    parts.push((start, at));
                    start = at + 1;
                }
                _ => {}
            }
            at += 1;
        }
        parts.push((start, end));
        parts.retain(|(from, to)| from < to);
        parts
    }

    /// One text that says everything itself.
    fn literal(&self, from: usize, to: usize) -> Option<String> {
        if to != from + 1 || self.tokens.get(from)?.kind != TokKind::Str {
            return None;
        }
        let word = self.word(from);
        let (is_verbatim, word) = word.strip_prefix('@').map_or((false, word), |rest| (true, rest));
        let text = word.strip_prefix('"')?.strip_suffix('"')?;
        let text = if is_verbatim { text.to_owned() } else { text.replace("\\\\", "/") };
        (!text.is_empty() && !text.contains('"') && (is_verbatim || !text.contains('\\'))).then_some(text)
    }

    /// A folder from texts, `ModuleDirectory`, `PluginDirectory`, `Path.Combine`, `Path.GetFullPath` and `+`.
    fn folder(&self, from: usize, to: usize) -> Option<(Base, String)> {
        let mut found: Option<(Base, String)> = None;
        self.append(from, to, &mut found)?;
        found.map(|(base, path)| (base, path.replace('\\', "/")))
    }

    fn append(&self, mut from: usize, to: usize, found: &mut Option<(Base, String)>) -> Option<()> {
        while from < to {
            let end = if self.words(from, &["System", ".", "IO", "."]) {
                from += 4;
                continue;
            } else if self.words(from, &["Path", ".", "GetFullPath", "("]) {
                let close = self.close(from + 3).filter(|close| *close < to)?;
                self.append(from + 4, close, found)?;
                close + 1
            } else if self.words(from, &["Path", ".", "Combine", "("]) {
                let close = self.close(from + 3).filter(|close| *close < to)?;
                for (from, to) in self.split(from + 4, close) {
                    if let Some((_, path)) = found {
                        path.push('/');
                    }
                    self.append(from, to, found)?;
                }
                close + 1
            } else {
                let start = match self.word(from) {
                    "ModuleDirectory" => Some(Base::Module),
                    "PluginDirectory" => Some(Base::Plugin),
                    _ => None,
                };
                match (start, &mut *found) {
                    (Some(base), None) => *found = Some((base, String::new())),
                    (Some(_), Some(_)) => return None,
                    (None, None) => *found = Some((Base::Source, self.literal(from, from + 1)?)),
                    (None, Some((_, path))) => path.push_str(&self.literal(from, from + 1)?),
                }
                from + 1
            };
            if end < to && self.word(end) != "+" {
                return None;
            }
            from = end + 1;
        }
        Some(())
    }
}
