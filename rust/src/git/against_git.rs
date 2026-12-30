#![forbid(unsafe_code)]
//! Generated ignore files, attributes, settings, indexes and histories, read by this program and by the real Git. Both must agree.
use super::{admin, merge, pack, status, user, *};
use crate::supervisor::{ChildSpec, foreign::find_git, run_child_with_stdin_and_deadline};
use crate::types::Closed;
use std::time::{Duration, Instant};

/// SplitMix64: the same cases on every machine.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
    /// `words` in a random order and number, with a stray byte now and then.
    fn text(&mut self, words: &[&[u8]], most: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..=self.below(most) {
            if self.below(40) == 0 { out.push(self.next() as u8) } else { out.extend(self.pick(words)) }
        }
        out
    }
}

struct Checkout(PathBuf);

impl Checkout {
    fn new(name: &str) -> Self {
        let root = custody::paths::plain(std::env::temp_dir().canonicalize().unwrap()).join(format!("gf-{name}-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let checkout = Self(root);
        checkout.git(&["init", "-q", "-b", "main"], b"");
        // On macOS and Windows, `init` turns this on, and the questions here are about exact names.
        checkout.git(&["config", "core.ignorecase", "false"], b"");
        checkout
    }

    fn ask(&self, args: &[&str], input: &[u8]) -> (i32, Vec<u8>) {
        let none = self.0.join("none");
        let env = [
            ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_ATTR_NOSYSTEM", "1"),
            ("HOME", self.0.to_str().unwrap()), ("XDG_CONFIG_HOME", none.to_str().unwrap()),
        ];
        let spec = ChildSpec {
            exe: find_git(&Closed::new(Some(Vec::new()))).unwrap().file,
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            cwd: self.0.clone(),
            env_overrides: env.map(|(k, v)| (k.into(), v.into())).into(),
            stdout_limit: 8 << 20,
            stderr_limit: 1 << 20,
        };
        let out = run_child_with_stdin_and_deadline(&spec, Some(input), Instant::now() + Duration::from_secs(60)).unwrap();
        (out.exit_code.unwrap(), out.stdout)
    }

    fn git(&self, args: &[&str], input: &[u8]) -> Vec<u8> {
        let (code, out) = self.ask(args, input);
        // `check-ignore` answers 1 if no path is ignored.
        assert!(code < 2, "git {args:?}: {code}");
        out
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// `A` would be the folder `a` on a disk that ignores case.
const NAMES: [&str; 8] = ["a", "b", "ab", "a.txt", "b c", "!a", "#b", "B"];

#[test]
fn ignores_what_git_ignores() {
    let words: Vec<&[u8]> = vec![
        b"a", b"b", b"a", b"b", b".txt", b"*", b"*", b"**", b"/", b"/", b"\n", b"\n", b"\n", b"\r\n", b"!", b"#", b"\\", b" ",
        b"\t", b"?", b"[ab]", b"[!a]", b"c", b"\xef\xbb\xbf", b"\0", b"\r",
    ];
    let marks: [&[u8]; 6] = [b"", b"", b"", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"];
    let git = Checkout::new("ignores");
    let mut random = Random(1);
    let (mut asked, mut ours) = (Vec::new(), BTreeSet::new());
    for case in 0..1500 {
        let outer = [random.pick(&marks), &random.text(&words, 12)].concat();
        let inner = random.text(&words, 6);
        git.write(&format!("{case}/.gitignore"), &outer);
        git.write(&format!("{case}/a/.gitignore"), &inner);
        for _ in 0..12 {
            let depth = random.below(3);
            let names: Vec<_> = (0..=depth).map(|_| random.pick(&NAMES)).collect();
            // `a` exists as a folder, and the question here is for files.
            let path = format!("{case}/{}", if names == ["a"] { "ab".into() } else { names.join("/") });
            let files = [(format!("{case}/.gitignore"), &outer[..]), (format!("{case}/a/.gitignore"), &inner)];
            if status::ignored_file(&files, &path) {
                ours.insert(path.clone());
            }
            asked.push(path);
        }
    }
    let answer = git.git(&["check-ignore", "-z", "--stdin", "--no-index"], (asked.join("\0") + "\0").as_bytes());
    let theirs: BTreeSet<_> = str::from_utf8(&answer).unwrap().split_terminator('\0').map(str::to_owned).collect();
    let wrong: Vec<_> = ours.symmetric_difference(&theirs).take(12).map(|path| {
        let file = std::fs::read(git.0.join(path.split('/').next().unwrap()).join(".gitignore")).unwrap();
        let inner = std::fs::read(git.0.join(path.split('/').next().unwrap()).join("a/.gitignore")).unwrap();
        format!("{path}: Git {}: {} / {}", theirs.contains(path), file.escape_ascii(), inner.escape_ascii())
    }).collect();
    assert!(wrong.is_empty(), "{} of {}: {wrong:#?}", ours.symmetric_difference(&theirs).count(), asked.len());
    assert!(theirs.len() > 1000 && theirs.len() < asked.len() - 1000, "{} of {}", theirs.len(), asked.len());
}

/// Accents, several of them, Hangul, scripts whose joined letters are not in use, and letters with a second code.
#[test]
#[cfg(target_os = "macos")]
fn names_a_file_as_git_does() {
    let git = Checkout::new("names");
    let words = [
        "e\u{301}", "\u{e9}", "a\u{302}\u{323}", "a\u{323}\u{302}", "\u{e9}\u{323}", "o\u{308}\u{304}", "u\u{31b}\u{301}",
        "\u{1112}\u{1161}\u{11ab}", "\u{1100}\u{1161}", "\u{ac00}\u{11a8}", "\u{304b}\u{3099}", "\u{915}\u{93c}", "\u{958}",
        "\u{5e9}\u{5c1}", "\u{212b}", "\u{2126}", "\u{f900}", "\u{fb2a}", "\u{1f71}", "\u{3b1}\u{301}", "\u{306}", "x\u{306}", "\u{338}",
        "=\u{338}", "\u{1f468}\u{200d}\u{1f469}", "\u{1f44d}\u{1f3fd}", "\u{2f800}", "\u{fb01}", "\u{9c7}\u{9be}",
    ];
    for (i, word) in words.iter().enumerate() {
        git.write(&format!("{i}-{word}.py"), b"");
    }
    git.git(&["add", "-A"], b"");
    let answer = git.git(&["ls-files", "-z"], b"");
    let theirs: BTreeSet<_> = str::from_utf8(&answer).unwrap().split_terminator('\0').map(str::to_owned).collect();
    let ours: BTreeSet<_> = words.iter().enumerate().map(|(i, word)| status::precomposed(&format!("{i}-{word}.py"))).collect();
    let show = |a: &BTreeSet<String>, b: &BTreeSet<String>| a.difference(b).map(|n| n.escape_unicode().to_string()).collect::<Vec<_>>();
    assert_eq!(show(&ours, &theirs), show(&theirs, &ours));
    assert_eq!(theirs.len(), words.len());
}

#[test]
fn stores_the_bytes_that_git_stores() {
    let rules: Vec<&[u8]> = vec![
        b" text", b" -text", b" !text", b" text=auto", b" text=input", b" text=x", b" crlf", b" -crlf", b" !crlf", b" crlf=input",
        b" crlf=auto", b" eol=lf", b" eol=crlf", b" -eol", b" eol", b" ident", b" -ident", b" !ident", b" binary", b" -binary",
        b" mine", b"\tdiff", b" b\xffd", b" -", b" =", b" text=", b" ident=x", b" builtin_x",
    ];
    let patterns: Vec<&[u8]> = vec![
        b"*", b"*", b"*.txt", b"a.txt", b"/a.txt", b"!a.txt", b"\"a.txt\"", b"\"a\\.txt", b"[attr]mine", b"a", b"a/**", b"#", b"b/",
        b" *", b"**/a.txt", b"\\*", b"[ab].txt",
    ];
    let parts: Vec<&[u8]> = vec![
        b"\r\n", b"\r\n", b"\n", b"text", b"$Id$", b"$Id: x $", b"$Id: \n $", b"\x01", b"\x08\x0c\x1b", b"\x7f", b"\x80\xff",
        b"0123456789012345678901234567890123456789012345678901234567890123456789",
    ];
    let odd: [&[u8]; 8] = [b"", b"", b"", b"", b"", b"\r", b"\0", b"\x1a"];
    let marks: [&[u8]; 5] = [b"", b"", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"];
    let git = Checkout::new("attributes");
    let mut random = Random(2);
    let lines = |random: &mut Random| {
        let mut file = random.pick(&marks).to_vec();
        for _ in 0..=random.below(4) {
            file.extend(random.pick(&patterns));
            file.extend(random.text(&rules, 3));
            file.extend(random.pick(&[&b"\n"[..], b"\r\n", b"\0\n"]));
        }
        file
    };
    let mut cases = Vec::new();
    for case in 0..1500 {
        // The checkout says `binary` or `text` only for its own folder, so the cases cannot disturb each other.
        let (attributes, inner) = (lines(&mut random), lines(&mut random));
        let content = [random.text(&parts, 14), random.pick(&odd).to_vec()].concat();
        git.write(&format!("{case}/.gitattributes"), &attributes);
        git.write(&format!("{case}/a/.gitattributes"), &inner);
        let path = format!("{case}/{}", random.pick(&["a.txt", "b.txt", "a/a.txt", "a/b.txt"]));
        git.write(&path, &content);
        let files = [(format!("{case}/.gitattributes"), attributes), (format!("{case}/a/.gitattributes"), inner)];
        cases.push((path, files.into_iter().collect::<BTreeMap<_, _>>(), content));
    }
    for autocrlf in [false, true] {
        let asked = cases.iter().map(|c| c.0.clone() + "\n").collect::<String>();
        let setting = format!("core.autocrlf={autocrlf}");
        let answer = git.git(&["-c", &setting, "hash-object", "--stdin-paths"], asked.as_bytes());
        let mut changed = 0;
        let mut wrong = Vec::new();
        for ((path, files, content), theirs) in cases.iter().zip(str::from_utf8(&answer).unwrap().lines()) {
            let stored = status::stored(files, path, autocrlf, content).unwrap();
            changed += usize::from(&stored != content);
            let ours = gix_object::compute_hash(Hash::Sha1, Kind::Blob, &stored).unwrap().to_string();
            if ours != theirs {
                let files: Vec<_> = files.values().map(|f| f.escape_ascii().to_string()).collect();
                wrong.push(format!("{path}: {files:?} {}", content.escape_ascii()));
            }
        }
        assert!(wrong.is_empty(), "autocrlf={autocrlf}, {}: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
        assert!((150..1400).contains(&changed), "{changed}");
    }
}

#[test]
fn reads_settings_as_git_does() {
    let git = Checkout::new("settings");
    let root = git.0.to_str().unwrap().to_owned();
    git.git(&["checkout", "-q", "-b", "topic/one"], b"");
    git.write("on", b"[core]\nautocrlf=true\nexcludesFile=/included\n");
    git.write("sub/off", b"[core]\nautocrlf=off\n[include]\npath=../on\n");
    let sections = [
        "[core]", "[core]", "[CORE]", "[core \"x\"]", "[core \"\"]", "[core.x]", "[include]", "[include \"x\"]", "[includeIf]",
        "[includeIf \"onbranch:topic/\"]", "[includeIf \"onbranch:topic/*\"]", "[includeIf \"onbranch:topic\"]",
        "[includeIf \"onbranch:Topic/**\"]", "[includeIf \"gitdir:~/\"]", "[includeIf \"gitdir:~/.git\"]", "[includeIf \"gitdir:.git\"]",
        "[includeIf \"gitdir:.GIT\"]", "[includeIf \"gitdir/i:.GIT\"]", "[includeIf \"gitdir:./\"]", "[includeIf \"gitdir:ROOT\"]",
        "[includeIf \"gitdir:/nowhere/\"]", "[includeIf \"gitdir/i:/**/GF-*/\"]", "[other]",
    ].map(|s| s.replace("ROOT", &root));
    let values = [
        "autocrlf = true", "autocrlf = false", "autocrlf", "autocrlf =", "autocrlf = 1", "autocrlf = 0x0", "autocrlf = 2k",
        "autocrlf = 010", "autocrlf = -1", "AutoCRLF = YES", "autocrlf = \"on\" ; x", "autocrlf = input", "autocrlf = maybe",
        "autocrlf = 1 2", "path = on", "path = sub/off", "path = ~/on", "path = missing", "path", "path =", "excludesFile = ~/x", "excludesFile = x y",
        "excludesFile", "excludesFile =", "excludesFile = \"a\\\"b\\\\c\" d", "excludesFile = a#b", "excludesFile = :(optional)x",
    ];
    let mut random = Random(3);
    let (mut set, mut refused, mut wrong) = (0, 0, Vec::new());
    for case in 0..260 {
        let mut text = random.pick(&["", "", "\u{feff}"]).to_owned();
        for _ in 0..=random.below(3) {
            let section = &sections[random.below(sections.len())];
            // A path belongs to an include most of the time.
            let value = if section.contains("nclude") { random.pick(&values[14..20]) } else { random.pick(&values) };
            text += &format!("{section}\n\t{value}\n");
        }
        let name = format!("c{case}");
        git.write(&name, text.as_bytes());
        // `git status` would stop at a value that Git cannot read. `git config` does the same for the asked key.
        let ask = |args: &[&str]| {
            let args = [&["config", "--file", &name, "--includes"], args].concat();
            let (code, out) = git.ask(&args, b"");
            (code, String::from_utf8(out).unwrap().trim_end_matches('\n').to_owned())
        };
        let crlf = match ask(&["--get", "core.autocrlf"]) {
            (0, value) if value.eq_ignore_ascii_case("input") => Ok(Some(true)),
            (1, _) => Ok(None),
            (0, _) => match ask(&["--type=bool", "--get", "core.autocrlf"]) {
                (0, value) => Ok(Some(value == "true")),
                _ => Err(()),
            },
            _ => Err(()),
        };
        let excludes = match ask(&["--type=path", "--get", "core.excludesFile"]) {
            (0, value) => Ok(Some(PathBuf::from(value))),
            (1, _) => Ok(None),
            _ => Err(()),
        };
        let ours = user::read_for_test(&git.0.join(&name), &git.0, &git.0.join(".git"), Some("topic/one"));
        let theirs = crlf.and_then(|crlf| excludes.map(|excludes| (excludes, crlf)));
        set += usize::from(theirs.as_ref().is_ok_and(|t| t.0.is_some() || t.1.is_some()));
        refused += usize::from(theirs.is_err());
        // Git reads the values one after another and stops at the first that is wrong. `git config` looks at the last.
        if ours != theirs && !(ours.is_err() && ["excludesFile\n", "maybe", "1 2"].iter().any(|bad| text.contains(bad))) {
            wrong.push(format!("{text:?}: {ours:?}, Git {theirs:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}: {:#?}", wrong.len(), &wrong[..wrong.len().min(12)]);
    assert!(set > 60 && refused > 10, "{set} {refused}");
}

/// Text files by path. A generated history changes some lines, and deletes, adds, moves or copies files.
type Files = BTreeMap<String, Vec<u32>>;

fn change(files: &Files, random: &mut Random, most: usize) -> Files {
    let mut files = files.clone();
    let names = ["x/a", "x/b", "y/a", "y/c", "z", "x/n", "w/a", "w/b"];
    for _ in 0..random.below(most + 1) {
        let Some(name) = files.keys().nth(random.below(files.len().max(1))).cloned() else { break };
        let new = random.pick(&names).to_owned();
        match random.below(10) {
            0..5 => {
                let lines = files.get_mut(&name).unwrap();
                let at = random.below(lines.len());
                match random.below(4) {
                    0 => lines.insert(at, random.below(5) as u32),
                    1 if lines.len() > 3 => drop(lines.remove(at)),
                    _ => lines[at] = 100 + random.below(4) as u32,
                }
            }
            5 => drop(files.remove(&name)),
            6 => drop(files.insert(new, (0..9).map(|_| random.below(60) as u32).collect())),
            7..9 => {
                let lines = files.remove(&name).unwrap();
                files.insert(new, lines);
            }
            _ => {
                // A whole folder moves.
                let moved: Vec<_> = files.keys().filter(|k| k.starts_with("x/")).cloned().collect();
                for old in moved {
                    let lines = files.remove(&old).unwrap();
                    files.insert(old.replacen('x', "w", 1), lines);
                }
            }
        }
    }
    // A file cannot be a folder at the same time, and no commit here is empty.
    files.entry("keep".into()).or_insert_with(|| vec![1]);
    files
}

#[test]
fn merges_as_git_does_or_leaves_it_open() {
    let git = Checkout::new("merges");
    let mut random = Random(4);
    let mut stream = String::new();
    let mut mark = 0;
    let mut commit = |files: &Files, parents: &[usize], random: &mut Random| {
        mark += 1;
        // Wrong clocks: the dates say nothing about the order.
        stream += &format!("commit refs/heads/m{mark}\nmark :{mark}\ncommitter t <t> {} +0000\ndata 0\n", 1_000 + random.below(3));
        for (i, parent) in parents.iter().enumerate() {
            stream += &format!("{} :{parent}\n", if i == 0 { "from" } else { "merge" });
        }
        stream += "deleteall\n";
        for (path, lines) in files {
            let text: String = lines.iter().map(|n| format!("line {n}\n")).collect();
            stream += &format!("M 644 inline {path}\ndata {}\n{text}\n", text.len());
        }
        mark
    };
    let mut pairs = Vec::new();
    for case in 0..1200 {
        let root: Files = ["x/a", "x/b", "y/a", "z"].iter().enumerate()
            .map(|(i, name)| ((*name).to_owned(), (0..12).map(|n| (i * 12 + n) as u32).collect())).collect();
        let start = commit(&root, &[], &mut random);
        let (a, b) = (change(&root, &mut random, 3), change(&root, &mut random, 3));
        let (one, two) = (commit(&a, &[start], &mut random), commit(&b, &[start], &mut random));
        if case % 3 != 0 {
            pairs.push((one, two));
            continue;
        }
        // Both sides merged the other one before: two merge bases.
        let (c, d) = (change(&a, &mut random, 2), change(&b, &mut random, 2));
        pairs.push((commit(&c, &[one, two], &mut random), commit(&d, &[two, one], &mut random)));
    }
    git.git(&["fast-import", "--quiet", "--export-marks=marks"], stream.as_bytes());
    let marks = std::fs::read_to_string(git.0.join("marks")).unwrap();
    let ids: BTreeMap<usize, Id> = marks.lines().map(|row| {
        let (mark, id) = row[1..].split_once(' ').unwrap();
        (mark.parse().unwrap(), Id::from_hex(id.as_bytes()).unwrap())
    }).collect();
    let asked: String = pairs.iter().map(|(a, b)| format!("{} {}\n", ids[a], ids[b])).collect();
    let args = ["merge-tree", "--write-tree", "--stdin", "--name-only", "--no-messages", "-z"];
    let answer = git.git(&args, asked.as_bytes());
    let mut fields = answer.split(|&b| b == 0);
    let db = pack::Database::load(&admin::anchor(&git.0.join(".git")).unwrap(), Hash::Sha1).unwrap();
    let (mut same, mut several, mut wrong) = (0, 0, Vec::new());
    for &(a, b) in &pairs {
        // The status, the tree, the conflicting paths and an empty field.
        let clean = fields.next().unwrap() == b"1";
        let theirs = Id::from_hex(fields.next().unwrap()).unwrap();
        while fields.next().is_some_and(|f| !f.is_empty()) {}
        let bases = admin::merge_bases(&db, ids[&a], ids[&b]).unwrap();
        let sides = [a, b].map(|side| status::tree(&db, ids[&side]).unwrap());
        let (ours, open) = merge::without_git(&db, &bases, &sides[0], &sides[1]).unwrap();
        if !open.conflicts.is_empty() || !open.renames.is_empty() {
            continue;
        }
        if !clean || ours != status::tree_at(&mut db.batch(), theirs).unwrap() {
            wrong.push(format!("m{a} m{b}: Git clean: {clean}, {bases:?}"));
        }
        same += 1;
        several += usize::from(bases.len() > 1);
    }
    assert!(wrong.is_empty(), "{} of {same}: {:#?}", wrong.len(), &wrong[..wrong.len().min(8)]);
    assert!(same > 300 && several > 50, "{same} {several}");
}

/// Random edits of a split index. After each one, every row has to be the one that Git lists.
#[test]
fn joins_a_split_index_like_git() {
    let git = Checkout::new("split");
    let mut random = Random(9);
    git.git(&["config", "splitIndex.maxPercentChange", "100"], b"");
    for i in 0..30 {
        git.write(&format!("d{}/f{i}", i % 4), format!("{i}\n").as_bytes());
    }
    git.git(&["add", "-A"], b"");
    git.git(&["update-index", "--split-index"], b"");
    let mut split = 0;
    for step in 0..60 {
        let path = format!("d{}/f{}", random.below(5), random.below(40));
        if random.below(3) == 0 && git.0.join(&path).exists() {
            std::fs::remove_file(git.0.join(&path)).unwrap();
        } else {
            git.write(&path, format!("{step}\n").as_bytes());
        }
        git.git(&["add", "-A"], b"");
        if random.below(20) == 0 {
            git.git(&["update-index", "--split-index"], b"");
        }
        let listed = String::from_utf8(git.git(&["ls-files", "-s"], b"")).unwrap();
        let theirs: Vec<_> = listed.lines().map(str::to_owned).collect();
        let index = index::Index::load(&admin::anchor(&git.0.join(".git")).unwrap(), Hash::Sha1, true).unwrap();
        let ours: Vec<_> = index.files.iter().map(|(path, leaf)| format!("{:06o} {} 0\t{path}", leaf.mode, leaf.oid)).collect();
        assert_eq!(ours, theirs, "step {step}");
        let own = std::fs::read(git.0.join(".git/index")).unwrap();
        split += usize::from(own.windows(4).any(|w| w == b"link"));
    }
    assert!(split > 50, "{split}");
}

/// In a shallow clone, two commits have the merge bases that Git finds in it. Where Git finds none, the missing commit
/// is named. A clone that got more history later also has commits before the ones where it ends.
#[test]
fn a_shallow_history_gives_the_merge_bases_of_git_or_none() {
    let git = Checkout::new("shallow");
    let mut random = Random(5);
    let mut stream = String::new();
    let count = 60;
    for mark in 1..=count {
        // Some dates are equal and some are wrong, as they are in real histories.
        let date = 1_700_000_000 + mark / 4 * 60 - if random.below(8) == 0 { 3000 } else { 0 };
        stream += &format!("commit refs/heads/b{}\nmark :{mark}\ncommitter t <t@e> {date} +0000\ndata 0\n", mark % 5);
        for (at, word) in ["from", "merge"].iter().enumerate() {
            let near = |random: &mut Random| mark - 1 - random.below(mark.min(7) - 1);
            if mark > 1 && (at == 0 || random.below(3) == 0) {
                stream += &format!("{word} :{}\n", near(&mut random).max(1));
            }
        }
        stream += "\n";
    }
    git.git(&["fast-import", "--quiet", "--force"], stream.as_bytes());
    let from = format!("file://{}", git.0.display());
    let (mut same, mut cut, mut beyond) = (0, 0, 0);
    for depth in 1..9 {
        let name = format!("clone-{depth}");
        git.git(&["clone", "-q", "--bare", "--no-single-branch", &format!("--depth={depth}"), &from, &name], b"");
        let folder = format!("--git-dir={name}");
        // One branch only: the others still end where they did.
        git.git(&[&folder, "fetch", "-q", &format!("--depth={}", depth + 3), &from, "b1"], b"");
        let listed = String::from_utf8(git.git(&[&folder, "rev-list", "--all"], b"")).unwrap();
        let ids: Vec<_> = listed.lines().map(|id| Id::from_hex(id.as_bytes()).unwrap()).collect();
        let db = pack::Database::load(&admin::anchor(&git.0.join(&name)).unwrap(), Hash::Sha1).unwrap();
        for id in &db.shallow {
            let raw = git.git(&[&folder, "cat-file", "commit", &id.to_string()], b"");
            let parents = raw.split(|&b| b == b'\n').filter_map(|line| line.strip_prefix(b"parent "));
            beyond += parents.filter(|p| git.ask(&[&folder, "cat-file", "-e", str::from_utf8(p).unwrap()], b"").0 == 0).count();
        }
        for _ in 0..60 {
            let (a, b) = (random.pick(&ids), random.pick(&ids));
            let (_, bases) = git.ask(&[&folder, "merge-base", "--all", &a.to_string(), &b.to_string()], b"");
            let bases: BTreeSet<_> = str::from_utf8(&bases).unwrap().lines().map(str::to_owned).collect();
            for found in [admin::merge_bases(&db, a, b), admin::Ancestry::new(&db, a).bases(b)] {
                match found {
                    Ok(found) => {
                        assert_eq!(found.iter().map(Id::to_string).collect::<BTreeSet<_>>(), bases, "{depth} {a} {b}");
                        same += 1;
                    }
                    Err(e) => {
                        assert!(bases.is_empty(), "{depth} {a} {b}: {e}");
                        assert!(e.code == OBJECT_MISSING && e.message.contains("git fetch --unshallow"), "{e}");
                        cut += 1;
                    }
                }
            }
        }
    }
    assert!(same > 300 && cut > 50 && beyond > 5, "{same} {cut} {beyond}");
}

/// The settings of a person that count, over random files and variables. An empty variable is not a missing one.
#[test]
fn the_same_settings_count_as_for_git() {
    if let Some(repo) = std::env::var_os("GF_SETTINGS_OF") {
        let a = admin::Admin::open(Path::new(&repo)).unwrap();
        let user = user::settings(&a).unwrap();
        let ignored = String::from_utf8(user.ignored.clone()).unwrap();
        let text = format!("{} {} {} {ignored}", a.cfg.filemode, a.cfg.case_fold, user.autocrlf(a.cfg.autocrlf));
        std::fs::write(std::env::var_os("GF_ANSWER").unwrap(), text).unwrap();
        return;
    }
    let git = Checkout::new("whose-settings");
    // In a file of settings, a backslash begins an escape.
    let at = |path: &str| git.0.join(path).to_str().unwrap().replace('\\', "/");
    let mut random = Random(7);
    let name = std::thread::current().name().unwrap().to_owned();
    let keys = ["filemode", "ignorecase", "autocrlf"];
    // Beside the files that the settings name, because a repository must not hold those.
    git.git(&["init", "-q", "repo"], b"");
    let plain = b"[core]\nrepositoryformatversion = 0\nbare = false\n";
    git.write("home/.config/git/ignore", b"home-default");
    git.write("xdg/git/ignore", b"xdg-default");
    let mut origins = BTreeSet::new();
    for case in 0..80 {
        for (file, name) in ["system", "home/.config/git/config", "xdg/git/config", "home/.gitconfig", "global", "repo/.git/config"]
            .into_iter().zip(["s", "c", "x", "h", "g", "r"])
        {
            let mut text = if name == "r" { plain.to_vec() } else { Vec::new() };
            text.extend(b"[core]\n");
            for key in keys {
                if random.below(3) == 0 {
                    text.extend(format!("{key} = {}\n", random.pick(&["true", "false"])).bytes());
                }
            }
            if random.below(3) == 0 {
                text.extend(format!("excludesFile = {}\n", at(&format!("rules-{name}"))).bytes());
                git.write(&format!("rules-{name}"), name.as_bytes());
            }
            git.write(file, &text);
        }
        let mut env = vec![format!("HOME={}", at("home"))];
        // Without the second one, no program starts on Windows.
        env.extend(["PATH", "SYSTEMROOT"].into_iter().filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?))));
        for (name, values) in [
            ("GIT_CONFIG_SYSTEM", vec![String::new(), at("system"), at("system")]),
            ("GIT_CONFIG_NOSYSTEM", ["", "0", "1", "false", "no", "2"].map(str::to_owned).to_vec()),
            ("GIT_CONFIG_GLOBAL", vec![String::new(), at("global")]),
            ("XDG_CONFIG_HOME", vec![String::new(), at("xdg")]),
        ] {
            if name == "GIT_CONFIG_SYSTEM" || random.below(2) == 0 {
                env.push(format!("{name}={}", values[random.below(values.len())]));
            }
        }
        if random.below(8) == 0 {
            env.push("HOME=".into());
        }
        if random.below(3) == 0 {
            let value = random.pick(&["true", "false"]);
            env.extend(["GIT_CONFIG_COUNT=1".into(), format!("GIT_CONFIG_KEY_0=core.{}", random.pick(&keys)), format!("GIT_CONFIG_VALUE_0={value}")]);
        }
        let run = |exe: PathBuf, args: &[&str], more: &[(&str, String)]| {
            let own = env.iter().filter_map(|text| text.split_once('='));
            let mut child = crate::supervisor::process::command(exe);
            child.env_clear().envs(own).envs(more.iter().map(|(name, value)| (name, value)));
            let out = child.args(args).current_dir(git.0.join("repo")).stdin(std::process::Stdio::null()).output().unwrap();
            (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
        };
        let mut shown = Vec::new();
        let mut asked = |kind: &str, key: &str| {
            let (code, text) = run(find_git(&Closed::new(Some(Vec::new()))).unwrap().file, &["config", "--show-origin", kind, "--get", &format!("core.{key}")], &[]);
            assert!(code < 2, "{code}");
            shown.push(text.clone());
            let (origin, value) = text.trim_end().split_once('\t')?;
            origins.insert(origin.to_owned());
            Some(value.to_owned())
        };
        let [filemode, fold, crlf] = keys.map(|key| asked("--type=bool", key));
        let rules = match asked("--type=path", "excludesFile") {
            Some(file) => std::fs::read_to_string(file).unwrap(),
            // Git has no command that names the usual file. It lies beside the settings below `XDG_CONFIG_HOME`.
            None if env.iter().any(|v| v.strip_prefix("XDG_CONFIG_HOME=").is_some_and(|folder| !folder.is_empty())) => "xdg-default".into(),
            None if env.iter().any(|v| v == "HOME=") => String::new(),
            None => "home-default".into(),
        };
        let or = |value: Option<String>, usual: &str| value.unwrap_or(usual.into());
        let expected = format!("{} {} {} {rules}", or(filemode, "true"), or(fold, "false"), or(crlf, "false"));
        let own = [("GF_SETTINGS_OF", at("repo")), ("GF_ANSWER", at("answer"))];
        let program = std::env::current_exe().unwrap();
        let (code, text) = run(program, &["--exact", &name], &own);
        assert!(code == 0 && text.contains("1 passed"), "{case}: {env:?} {text}");
        assert_eq!(std::fs::read_to_string(git.0.join("answer")).unwrap(), expected, "{case}: {env:?} {shown:#?}");
    }
    assert!(origins.len() >= 7, "{origins:?}");
}

/// A lease proves that nothing else changed, so it takes no setting that names another file or hides an edit.
#[test]
fn a_lease_refuses_what_a_check_can_judge() {
    let git = Checkout::new("lease-settings");
    let refused = || admin::Admin::open(&git.0).unwrap().vet_lease().map_err(|e| e.message);
    assert_eq!(refused(), Ok(()));
    for (key, value) in [
        ("include.path", "missing"), ("includeIf.onbranch:no.path", "missing"), ("core.excludesFile", "/none"),
        ("core.attributesFile", "/none"), ("core.splitIndex", "true"), ("core.sparseCheckout", "true"),
        ("extensions.preciousObjects", "true"),
    ] {
        git.git(&["config", key, value], b"");
        assert!(refused().is_err_and(|e| e.contains("unsupported setting")), "{key}");
        git.git(&["config", "--unset", key], b"");
    }
}

/// A change is tried once more, and a fault is not.
#[test]
fn a_listed_file_that_is_gone_is_a_change() {
    let folder = std::env::temp_dir().join(format!("gf-gone-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("a.py"), "x = 1\n").unwrap();
    let dir = admin::anchor(&std::fs::canonicalize(&folder).unwrap()).unwrap();
    let listed = entry(&dir, "a.py").unwrap().unwrap().identity;
    assert_eq!(read(&dir, "a.py", Some(&listed), 100).unwrap().0, b"x = 1\n");
    std::fs::remove_file(folder.join("a.py")).unwrap();
    assert_eq!(read(&dir, "a.py", Some(&listed), 100).unwrap_err().kind, ErrorKind::ConcurrentChurn);
    assert_eq!(read(&dir, "a.py", None, 100).unwrap_err().kind, ErrorKind::IoRefusal);
    std::fs::remove_dir(folder).unwrap();
}
