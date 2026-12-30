//! Reads the case files below `tests/golden/`. `tests/golden/README.md` describes the format.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// A path of a tree: file mode and content, or the commit ID of a submodule.
#[derive(Clone, PartialEq)]
pub struct Entry {
    pub mode: &'static str,
    pub data: Vec<u8>,
}
pub type Tree = BTreeMap<String, Entry>;

pub struct Commit {
    pub parents: Vec<usize>,
    pub refs: Vec<String>,
    pub tree: Tree,
}

/// What the label of an answer says.
#[derive(Clone, Copy, PartialEq)]
pub enum Mark {
    /// The program gives the recorded answer. The test holds it.
    Same,
    /// The program lets a change pass that has to be blocked.
    Hole,
    /// The program does not give the recorded answer yet.
    Todo,
    /// The feature does not come to the program.
    Dropped,
}

impl Mark {
    pub const ALL: [Mark; 4] = [Mark::Same, Mark::Hole, Mark::Todo, Mark::Dropped];

    pub fn letter(self) -> char {
        ['s', 'h', 't', 'd'][self as usize]
    }

    /// Every label but `same` says what is open.
    fn read(label: &str) -> Option<Mark> {
        match label.split_once(": ") {
            None => (label == "same").then_some(Mark::Same),
            Some((_, "")) => None,
            Some(("hole", _)) => Some(Mark::Hole),
            Some(("todo", _)) => Some(Mark::Todo),
            Some(("dropped", _)) => Some(Mark::Dropped),
            Some(_) => None,
        }
    }
}

/// One command with the recorded answer. `line` is the place of the label in the case file.
pub struct Run {
    pub args: Vec<String>,
    pub label: String,
    pub mark: Mark,
    /// The answer comes from a decision, because v0.18.0 was wrong.
    pub decided: bool,
    pub answer: Vec<String>,
    pub line: usize,
}

/// Where the Git folder of a case is.
#[derive(Clone, Copy, PartialEq)]
pub enum Place {
    Usual,
    /// `repo` is a linked worktree of the repository `main`.
    Linked,
    /// `repo/.git` is a file that names the folder `git`.
    Outside,
    /// There is no repository.
    Nowhere,
}

pub struct Case {
    pub file: String,
    pub title: String,
    pub sha256: bool,
    pub place: Place,
    pub commits: Vec<Commit>,
    pub head: String,
    pub symbolic: Vec<String>,
    pub index: Option<Tree>,
    pub worktree: Tree,
    pub config: Vec<String>,
    pub inside_git: Tree,
    pub outside: Tree,
    pub runs: Vec<Run>,
}

impl Case {
    /// The files that have to be stored on the system.
    pub fn trees(&self) -> Vec<&Tree> {
        vec![&self.worktree, &self.inside_git, &self.outside]
    }
}

/// A small repository without commits, and what `facts` reads from it.
pub struct Source {
    pub file: String,
    pub title: String,
    pub files: Tree,
    pub run: Run,
}

pub type Shared = BTreeMap<String, Vec<u8>>;

/// The lines of a file with a position, so that every refusal can name its line.
struct Lines<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    at: usize,
}

impl<'a> Lines<'a> {
    fn new(file: &'a str, text: &'a str) -> Self {
        let lines = text.lines().collect();
        Lines { file, lines, at: 0 }
    }
    /// The title of a case. It is the name of the case, so each file has it once.
    fn title(&mut self, seen: &mut BTreeSet<&'a str>) -> Option<&'a str> {
        let title = self.next_if(|l| l.starts_with("=="))?.strip_prefix("== ").unwrap_or("").trim();
        if title.is_empty() || !seen.insert(title) {
            self.bad("a title is empty or used twice");
        }
        Some(title)
    }
    fn next_if(&mut self, wanted: impl Fn(&str) -> bool) -> Option<&'a str> {
        let line = self.lines.get(self.at).copied().filter(|line| wanted(line))?;
        self.at += 1;
        Some(line)
    }
    fn bad(&self, why: &str) -> ! {
        panic!("{}:{}: {why}", self.file, self.at)
    }
    fn number(&self, text: &str) -> usize {
        text.parse().unwrap_or_else(|_| self.bad("expected a number"))
    }

    /// A plain name, or a JSON string where the name has unusual characters.
    fn name(&self, text: &str) -> String {
        if text.starts_with('"') {
            serde_json::from_str(text).unwrap_or_else(|e| self.bad(&e.to_string()))
        } else {
            text.to_owned()
        }
    }

    /// One line of a file. `~ [before, piece, times, after]` stands for a long line that repeats a piece.
    fn text(&self, line: &str) -> String {
        let Some(json) = line.strip_prefix("~ ") else {
            return line.strip_prefix("| ").unwrap_or(&line[1..]).to_owned();
        };
        let (before, piece, times, after): (String, String, usize, String) =
            serde_json::from_str(json).unwrap_or_else(|e| self.bad(&e.to_string()));
        before + &piece.repeat(times) + &after
    }

    fn content(&mut self, flags: &str) -> Vec<u8> {
        let has = |flag| flags.split(' ').any(|f| f == flag);
        let mut out = Vec::new();
        while let Some(line) = self.next_if(|l| l.starts_with(['|', '*', '~'])) {
            let (count, block) = match line.strip_prefix('*').map(|l| l.split_once(' ')) {
                None => (1, vec![line]),
                Some(None) => self.bad("expected `*times lines`"),
                Some(Some((times, height))) => {
                    let block = (0..self.number(height))
                        .map(|_| self.next_if(|l| l.starts_with(['|', '~'])).unwrap_or_else(|| self.bad("short block")))
                        .collect();
                    (self.number(times), block)
                }
            };
            for _ in 0..count {
                for line in &block {
                    let text = self.text(line);
                    if has("hex") {
                        let digits: Vec<char> = text.chars().collect();
                        out.extend(digits.chunks(2).map(|pair| {
                            u8::from_str_radix(&pair.iter().collect::<String>(), 16)
                                .unwrap_or_else(|_| self.bad("expected hex digits"))
                        }));
                    } else if has("escaped") {
                        let text: String = serde_json::from_str(&format!("\"{text}\""))
                            .unwrap_or_else(|e| self.bad(&e.to_string()));
                        out.extend_from_slice(text.as_bytes());
                        out.push(b'\n');
                    } else {
                        out.extend_from_slice(text.as_bytes());
                        out.push(b'\n');
                    }
                }
            }
        }
        if has("no-newline") && !has("hex") {
            out.pop();
        }
        out
    }

    /// Applies the `+ path` and `- path` lines to `tree`.
    fn changes(&mut self, tree: &mut Tree, shared: &Shared) {
        let before = tree.clone();
        while let Some(line) = self.next_if(|l| l.starts_with("+ ") || l.starts_with("- ")) {
            if let Some(path) = line.strip_prefix("- ") {
                if tree.remove(&self.name(path)).is_none() {
                    self.bad("removes an unknown path");
                }
                continue;
            }
            let rest = &line[2..];
            let (path, flags) = match rest.strip_suffix(']').and_then(|r| r.rsplit_once(" [")) {
                Some((path, flags)) => (path, flags),
                None => (rest, ""),
            };
            let entry = if let Some(source) = flags.strip_prefix("copy of ") {
                before.get(&self.name(source)).cloned().unwrap_or_else(|| self.bad("copies an unknown path"))
            } else if let Some(commit) = flags.strip_prefix("submodule ") {
                Entry { mode: "160000", data: commit.into() }
            } else {
                let mut data = Vec::new();
                if let Some(name) = flags.strip_prefix("shared ") {
                    data.extend_from_slice(shared.get(name).unwrap_or_else(|| self.bad("unknown shared text")));
                }
                data.extend(self.content(flags));
                let mode = match flags.split(' ').next() {
                    Some("exec") => "100755",
                    Some("link") => {
                        data.pop();
                        data = self.name(&String::from_utf8(data).expect("UTF-8")).into_bytes();
                        "120000"
                    }
                    _ => "100644",
                };
                Entry { mode, data }
            };
            tree.insert(self.name(path), entry);
        }
    }

    fn commit(&mut self, header: &str, done: &[Commit], shared: &Shared) -> Commit {
        let (place, refs) = header.split_once(": ").unwrap_or((header, ""));
        let (number, parents) = match place.split_once(" after ") {
            Some((number, "nothing")) => (number, Vec::new()),
            Some((number, parents)) => (number, parents.split(" and ").map(|p| self.number(p)).collect()),
            None => (place, (!done.is_empty()).then_some(done.len()).into_iter().collect()),
        };
        if self.number(number) != done.len() + 1 {
            self.bad("commits are numbered from 1");
        }
        let mut tree = parents.first().map(|&p| done[p - 1].tree.clone()).unwrap_or_default();
        self.changes(&mut tree, shared);
        let refs = refs.split(", ").filter(|r| !r.is_empty()).map(str::to_owned).collect();
        Commit { parents, refs, tree }
    }

    fn run(&mut self, command: &str) -> Run {
        let args = split(command).iter().map(|word| self.name(word)).collect();
        self.recorded(args)
    }

    /// The label and the lines of the recorded answer.
    fn recorded(&mut self, args: Vec<String>) -> Run {
        let label = self.next_if(|l| l.starts_with("label ")).unwrap_or_else(|| self.bad("expected a label"));
        let line = self.at;
        let label = &label["label ".len()..];
        let mark = Mark::read(label).unwrap_or_else(|| self.bad("unknown label"));
        let decided = self.next_if(|l| l.strip_prefix("decided: ").is_some_and(|why| !why.trim().is_empty())).is_some();
        let mut answer = Vec::new();
        while let Some(line) = self.next_if(|l| !l.is_empty() && !l.starts_with("-- ") && !l.starts_with("== ")) {
            if !line.starts_with("# ") {
                answer.push(line.to_owned());
            }
        }
        if !answer.first().is_some_and(|l| l.starts_with("exit ")) {
            self.bad("expected `exit <code>` after the label");
        }
        if answer[0].starts_with("exit 2") && (!answer[0].contains(" (") || answer[0].contains(crate::repo::UNKNOWN)) {
            self.bad("`exit 2` needs its cause");
        }
        Run { args, label: label.to_owned(), mark, decided, answer, line }
    }

    fn case(&mut self, title: &str, shared: &Shared) -> Case {
        let mut case = Case {
            file: self.file.to_owned(),
            title: title.to_owned(),
            sha256: false,
            place: Place::Usual,
            commits: Vec::new(),
            head: String::new(),
            symbolic: Vec::new(),
            index: None,
            worktree: Tree::new(),
            config: Vec::new(),
            inside_git: Tree::new(),
            outside: Tree::new(),
            runs: Vec::new(),
        };
        while let Some(line) = self.next_if(|l| !l.starts_with("== ")) {
            let Some(header) = line.strip_prefix("-- ") else {
                if line.is_empty() || line.starts_with("# ") || line.starts_with("source: ") {
                    continue;
                }
                self.bad("unexpected line");
            };
            let (kind, rest) = header.split_once(' ').unwrap_or((header, ""));
            match (kind, rest) {
                ("commit", rest) => {
                    let commit = self.commit(rest, &case.commits, shared);
                    case.commits.push(commit);
                }
                ("HEAD", rest) => {
                    let commit = match rest.strip_prefix("commit ") {
                        Some(number) => self.number(number),
                        None => 1 + case.commits.iter().position(|c| c.refs.iter().any(|r| r == rest))
                            .unwrap_or_else(|| self.bad("unknown branch")),
                    };
                    case.head = rest.to_owned();
                    case.worktree = case.commits[commit - 1].tree.clone();
                    case.index = None;
                }
                ("object", "format sha256") => case.sha256 = true,
                ("linked", "worktree of main") => case.place = Place::Linked,
                ("Git", "folder outside") => case.place = Place::Outside,
                ("no", "repository") => {
                    case.place = Place::Nowhere;
                    self.changes(&mut case.worktree, shared);
                }
                ("ref", rest) => case.symbolic.push(rest.to_owned()),
                ("index", "") => {
                    let mut tree = case.worktree.clone();
                    self.changes(&mut tree, shared);
                    case.index = Some(tree);
                }
                ("worktree", "") => self.changes(&mut case.worktree, shared),
                ("worktree,", "all staged") => {
                    self.changes(&mut case.worktree, shared);
                    case.index = Some(case.worktree.clone());
                }
                ("git", "config") => {
                    while let Some(line) = self.next_if(|l| l.starts_with("| ")) {
                        case.config.push(line[2..].to_owned());
                    }
                }
                ("inside", ".git") => self.changes(&mut case.inside_git, shared),
                ("outside", "") => self.changes(&mut case.outside, shared),
                ("run", command) => {
                    let run = self.run(command);
                    case.runs.push(run);
                }
                _ => self.bad("unknown section"),
            }
        }
        if case.head.is_empty() && case.place != Place::Nowhere || case.runs.is_empty() {
            self.bad("a case needs a HEAD and a run");
        }
        case
    }
}

/// Splits a command at spaces, except inside JSON strings.
fn split(command: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let (mut quoted, mut escaped) = (false, false);
    for c in command.chars() {
        if c == ' ' && !quoted {
            words.push(String::new());
            continue;
        }
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        words.last_mut().expect("never empty").push(c);
    }
    words.retain(|word| !word.is_empty());
    words
}

pub fn read_shared(path: &Path) -> Shared {
    let text = std::fs::read_to_string(path).expect("shared texts");
    let mut lines = Lines::new("shared.txt", &text);
    while lines.next_if(|l| l.is_empty() || l.starts_with("# ")).is_some() {}
    let mut tree = Tree::new();
    lines.changes(&mut tree, &Shared::new());
    if lines.at != lines.lines.len() {
        lines.bad("unexpected line");
    }
    tree.into_iter().map(|(name, entry)| (name, entry.data)).collect()
}

pub fn read_cases(file: &str, text: &str, shared: &Shared) -> Vec<Case> {
    let mut lines = Lines::new(file, text);
    while lines.next_if(|l| l.is_empty() || l.starts_with("# ")).is_some() {}
    let mut cases = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(title) = lines.title(&mut seen) {
        cases.push(lines.case(title, shared));
    }
    if lines.at != lines.lines.len() || cases.is_empty() {
        lines.bad("expected `== title`");
    }
    cases
}

/// A source file begins with the policy that all its sources use.
pub fn read_sources(file: &str, text: &str) -> Vec<Source> {
    let mut lines = Lines::new(file, text);
    let mut policy = Tree::new();
    while lines.next_if(|l| l.is_empty() || l.starts_with("# ")).is_some() {}
    lines.changes(&mut policy, &Shared::new());
    let mut sources = Vec::new();
    let mut seen = BTreeSet::new();
    while lines.next_if(str::is_empty).is_some() {}
    while let Some(title) = lines.title(&mut seen) {
        let mut files = policy.clone();
        lines.changes(&mut files, &Shared::new());
        if files == policy {
            lines.bad("a source needs a file");
        }
        let run = lines.recorded(vec!["facts".into(), "--jsonl".into()]);
        sources.push(Source { file: file.to_owned(), title: title.to_owned(), files, run });
        while lines.next_if(str::is_empty).is_some() {}
    }
    if lines.at != lines.lines.len() || sources.is_empty() {
        lines.bad("expected `== title`");
    }
    sources
}
