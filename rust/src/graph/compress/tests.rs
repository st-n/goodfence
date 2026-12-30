use super::*;

const LANGS: [(&str, &str); 9] = [
    ("python", "a.py"),
    ("rust", "a.rs"),
    ("cpp", "a.c"),
    ("cpp", "a.cpp"),
    ("jsts", "a.ts"),
    ("jsts", "a.jsx"),
    ("wgsl", "a.wgsl"),
    ("hlsl", "a.hlsl"),
    ("gdshader", "a.gdshader"),
];

/// Numbers that look random and are the same in every run.
struct Dice(u64);
impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn change<'a>(lang: &'a str, path: &'a str, old: Option<&str>, new: Option<&str>) -> Change<'a> {
    let raw = |text: &str| Cow::Owned(text.as_bytes().to_vec());
    Change { lang, path, old: old.map(raw), new: new.map(raw) }
}

fn measured(lang: &str, path: &str, text: &str) -> Metrics {
    let dialect = change(lang, path, None, None).dialect().unwrap();
    measure(dialect, path, text.as_bytes()).unwrap_or_else(|e| panic!("{path}: {e}\n{text}"))
}

/// One statement. Its texts, brackets and comments have semicolons that end nothing.
fn statement(lang: &str, dice: &mut Dice) -> String {
    let (n, m) = (dice.below(90), dice.below(2000));
    let own = match lang {
        "python" => ["x = f'{n}; {m!r:>{w}}'", "x = [n, m][0]  if n else (m)", "x = '''a; b'''", "x = n.m(m, k=1.5e-3) ** m"],
        "rust" => ["let x = r#\"a; \"b\"#", "let x = [n; 4]", "let x = \"a; \\\"b\"", "x = n.m::<T>(b'x', m) /* a; b */"],
        "jsts" => ["x = `a; ${n(m)} b`", "x = [n, m][0]", "x = 'a; b'", "x = n /* a; b */ / m"],
        "cpp" => ["x = n->m(\"a; b\", ';')", "x = y[m]", "x = n /* a; b */ % m", "x = (n, m)"],
        _ => ["x = n(m, 1.5)", "x = y[m]", "x = n /* a; b */ * m", "x = (n + m) * .5"],
    };
    own[dice.below(4)].replace('n', &format!("n{n}")).replace('m', &format!("m{m}"))
}

/// Puts some statements on the line of the one before, as a person does who needs the lines.
fn packed(statements: &[String], one_in: usize, dice: &mut Dice) -> String {
    let mut out = String::new();
    for statement in statements {
        out += statement;
        out += if dice.below(one_in) == 0 { ";\n" } else { "; " };
    }
    out.trim_end().to_owned() + "\n"
}

/// Puts each statement on a line of its own again. It knows quotes, brackets and comments, and nothing of the measure.
fn unfolded(text: &str) -> String {
    let mut out = String::new();
    let (mut quote, mut depth) = ("", 0);
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at..];
        let mut step = c.len_utf8();
        if !quote.is_empty() {
            if rest.starts_with('\\') {
                step = 2;
            } else if rest.starts_with(quote) {
                step = quote.len();
                quote = "";
            }
        } else if let Some((open, close)) =
            [("/*", "*/"), ("r#\"", "\"#"), ("'''", "'''"), ("\"", "\""), ("b'x'", ""), ("'", "'"), ("`", "`")]
                .into_iter()
                .find(|(open, _)| rest.starts_with(open))
        {
            (step, quote) = (open.len(), close);
        } else if "([{".contains(c) {
            depth += 1;
        } else if ")]}".contains(c) {
            depth -= 1;
        }
        out += &rest[..step];
        at += step;
        if c == ';' && depth == 0 && quote.is_empty() && text[at..].starts_with(' ') {
            out.push('\n');
            at += 1;
        }
    }
    out
}

/// Packing hides nothing: every token of the loose file is counted in the packed one, each join is seen, and the file
/// that is unfolded again is the loose one with the same measure.
#[test]
fn a_packed_file_loses_nothing() {
    let mut dice = Dice(0x5eed);
    for (lang, path) in LANGS {
        for _ in 0..150 {
            let count = 2 + dice.below(60);
            let statements: Vec<String> = (0..count).map(|_| statement(lang, &mut dice)).collect();
            let loose = statements.join(";\n") + ";\n";
            let one_in = 1 + dice.below(6);
            let short = packed(&statements, one_in, &mut dice);
            assert_eq!(unfolded(&short), loose);

            let (long, short) = (measured(lang, path, &loose), measured(lang, path, &short));
            assert_eq!((long.lines, long.joins), (count as i64, 0), "{loose}");
            assert_eq!(short.tokens, long.tokens, "{path}: {loose}");
            assert_eq!(short.lines + short.joins, long.lines, "{path}: {loose}");
        }
    }
}

/// Statements that would break the limit cannot come in by packing, however they are spread over the lines.
#[test]
fn a_file_cannot_grow_past_its_limit_by_packing() {
    let mut dice = Dice(0xfeed);
    let limits = [90, 100];
    for (lang, path) in LANGS {
        for _ in 0..40 {
            let statements: Vec<String> = (0..220).map(|_| statement(lang, &mut dice)).collect();
            let old = statements[..80 + dice.below(20)].join(";\n") + ";\n";
            let new = packed(&statements, 4, &mut dice);
            assert!(count_lines(new.as_bytes()) <= 100);
            let found = findings(&[change(lang, path, Some(&old), Some(&new))], limits, false, false).unwrap();
            assert_eq!(found.len(), 1, "{path}: {new}");
            assert_eq!((found[0].rule.as_str(), found[0].blocks), ("goodfence-file-compression", false));

            // A file that grows line by line up to its limit has none.
            let line = "x = y + 1;\n";
            let (old, new) = (line.repeat(80 + dice.below(20)), line.repeat(100));
            let found = findings(&[change(lang, path, Some(&old), Some(&new))], limits, false, false).unwrap();
            assert!(found.is_empty(), "{path}: {:?}", found[0].actual);
        }
    }
}

/// The numbers are those that Python 0.18.0 gives for the same texts.
#[test]
fn the_measure_is_that_of_version_0_18() {
    for (lang, path, text, wanted) in [
        ("python", "a.py", "x = f\"{(a, b)!r} {(c)} {d:>{w}} {e=}\"; y = 1.5e-3; z = a ** b // c\n", "L=1 T=24 Q=3 E=2 P=2 C=0"),
        ("python", "a.py", "x = (\n    1, 2,\n    3); y(); z()\n", "L=3 T=17 Q=5 E=2 P=2 C=0"),
        ("python", "a.py", "f(a), g(b), h(c)\n", "L=1 T=14 Q=1 E=0 P=0 C=2"),
        ("python", "a.py", "x = f\"\"\"\n{a} {f(b, c)}\n\"\"\"; y = ...\n", "L=3 T=14 Q=3 E=0 P=1 C=0"),
        ("rust", "a.rs", "fn f() { a(); b(); c() }\nlet s = r#\"; ; \"#; let t = b\"x\";\n", "L=2 T=27 Q=4 E=2 P=3 C=0"),
        ("jsts", "a.ts", "a(); b(`x ${c(1); d} y`); for (;;) { e(), f(), g() }\n", "L=1 T=33 Q=4 E=3 P=3 C=2"),
        ("jsts", "a.tsx", "const x = <Path dir=\"C:\\tmp\\\" />;\na(); b(); c();\n", "L=2 T=23 Q=4 E=2 P=2 C=0"),
        ("cpp", "a.cpp", "#define STEP a(); \\\n  b(); c()\nauto s = R\"x(; \\\n)x\"; int y;\n", "L=4 T=22 Q=4 E=0 P=2 C=0"),
        ("cpp", "a.c", "%: define X a(); /* gap\n */ b();\nint x; int y;\n", "L=3 T=17 Q=3 E=0 P=1 C=0"),
        ("hlsl", "a.hlsl", "/* lead */ # /* before */ de\\\nfine X a();\\\nb();c()\n", "L=3 T=14 Q=3 E=0 P=1 C=0"),
        ("gdshader", "a.gdshader", "#define X .5f + 0x1.fp-2h\n.5f\n", "L=2 T=7 Q=2 E=0 P=0 C=0"),
        ("wgsl", "a.wgsl", "/* outer /* inner */ */ .5f; let y = 1;\n", "L=1 T=7 Q=1 E=0 P=1 C=0"),
    ] {
        assert_eq!(measured(lang, path, text).to_string(), wanted, "{text}");
    }
}

#[test]
fn what_cannot_be_counted_is_said_and_blocks_where_packing_blocks() {
    for (lang, path, text) in [
        ("python", "a.py", "x = (\n"),
        ("rust", "a.rs", "let s = \"open;\n"),
        ("cpp", "a.cpp", "int a; /* never closed\nint b;\n"),
        ("wgsl", "a.wgsl", "/* outer /* inner */"),
        ("jsts", "a.js", &"(".repeat(129)),
    ] {
        for blocks in [false, true] {
            let found = findings(&[change(lang, path, None, Some(text))], [90, 100], blocks, false).unwrap();
            assert_eq!(found.len(), 1, "{path}");
            assert_eq!((found[0].rule.as_str(), found[0].blocks), ("goodfence-compression-unavailable", blocks));
        }
    }
    // Another rule speaks about a file over the limit, and no rule measures C#.
    let long = "a(); b(); c();\n".repeat(101);
    assert!(findings(&[change("jsts", "a.js", None, Some(&long))], [90, 100], true, false).unwrap().is_empty());
    let dense = "a(); b(); c();\n".repeat(99);
    assert!(findings(&[change("csharp", "a.cs", None, Some(&dense))], [90, 100], true, false).unwrap().is_empty());
    assert!(findings(&[change("jsts", "a.js", Some(&dense), None)], [90, 100], true, false).unwrap().is_empty());
}

/// Where a file may stay above the limit, it could be packed up there first and then lose the last lines.
#[test]
fn a_long_file_is_measured_where_nobody_else_stops_it() {
    let line = "a();\n";
    let (old, packed) = (line.repeat(200), "a(); a();\n".repeat(99) + &line.repeat(2));
    let found = |new: &str, long: bool| findings(&[change("jsts", "a.js", Some(&old), Some(new))], [90, 100], true, long).unwrap();
    assert!(found(&packed, false).is_empty());
    let [problem] = &found(&packed, true)[..] else { panic!("one finding") };
    assert_eq!((problem.actual.as_str(), problem.blocks), ("fail_lines reasons=semi", true));
    // More lines, or fewer with less in them, are no packing.
    assert!(found(&line.repeat(300), true).is_empty() && found(&line.repeat(150), true).is_empty());
    // More in each statement, in fewer, as many or a few more lines: nothing is joined, and the content is a longer file.
    let dense = "a(b, c, d);\n";
    for lines in [101, 200, 210] {
        assert!(found(&dense.repeat(lines), false).is_empty());
        assert_eq!(found(&dense.repeat(lines), true)[0].actual, "fail_lines reasons=proj", "{lines}");
    }
    // Empty lines make no room.
    assert!(!found(&("a(); a(); a(); a(); a(); a();\n".repeat(50) + &"\n".repeat(150)), true).is_empty());
}

/// A few statements below many comments say nothing about how dense the file will be. Packed, it still tells.
#[test]
fn a_small_file_may_become_a_long_one() {
    let clean = |n: usize| "v = load(rows, 1)\n".repeat(n);
    for old in ["#\n".repeat(8) + "\nx = 1\n", "# A note.\n".repeat(30) + &clean(10)] {
        let found = |new: &str| findings(&[change("python", "a.py", Some(&old), Some(new))], [900, 1000], true, true).unwrap();
        assert!(found(&clean(970)).is_empty());
        assert!(!found(&"v = load(rows, 1); v = load(rows, 1)\n".repeat(970)).is_empty());
    }
}

/// Lines that somebody packed are counted, however little text there was before.
#[test]
fn a_small_file_hides_no_packed_lines() {
    let notes = "#\n".repeat(1150) + &"x = 1\n".repeat(50);
    for (old, new) in [
        (&notes, "a = 1\n".repeat(950) + &"x = 1; y = 2\n".repeat(50) + &"\n".repeat(150)),
        (&"x = 1\n".repeat(10), "x = 1\n".repeat(800) + &"x = 1; y = 2\n".repeat(20)),
    ] {
        let found = findings(&[change("python", "a.py", Some(old), Some(&new))], [900, 1000], true, true).unwrap();
        assert!(found.iter().any(|problem| problem.actual.contains("semi") && !problem.actual.contains("proj")), "{found:?}");
    }
}

#[test]
fn a_moved_file_keeps_its_past_only_if_nothing_else_could_be_it() {
    let dense = "a(); b(); c();\n".repeat(60);
    let other = "d(); e(); f();\n".repeat(60);
    let rules = |changes: &[Change<'_>]| -> Vec<String> {
        findings(changes, [90, 100], false, false).unwrap().into_iter().map(|problem| problem.file).collect()
    };
    let gone = || change("jsts", "old.js", Some(&dense), None);
    assert_eq!(rules(&[change("jsts", "new.js", None, Some(&dense))]), ["new.js"]);
    assert!(rules(&[change("jsts", "new.jsx", None, Some(&dense)), gone()]).is_empty());
    // Two files could be the old one, the content is another, or the language is.
    assert_eq!(rules(&[change("jsts", "a.js", None, Some(&dense)), change("jsts", "b.js", None, Some(&dense)), gone()]).len(), 2);
    assert_eq!(rules(&[change("jsts", "new.js", None, Some(&other)), gone()]), ["new.js"]);
    assert_eq!(rules(&[change("jsts", "new.ts", None, Some(&dense)), gone()]), ["new.ts"]);
}

/// A folder with more files than Git compares with each other still moves as a whole.
#[test]
fn a_large_folder_keeps_its_past() {
    let names: Vec<[String; 2]> = (0..=MOVED_FILES).map(|i| [format!("old/{i}.js"), format!("new/{i}.js")]).collect();
    let dense = |i: usize| format!("a{i}(); b(); c();\n").repeat(60);
    let mut changes: Vec<_> = names.iter().enumerate().map(|(i, [old, _])| change("jsts", old, Some(&dense(i)), None)).collect();
    changes.extend(names.iter().enumerate().map(|(i, [_, new])| change("jsts", new, None, Some(&dense(i)))));
    assert!(findings(&changes, [90, 100], true, false).unwrap().is_empty());
}

/// Many new files beside it do not make a moved file a new one: Git limits the pairs, not the files.
#[test]
fn an_edited_file_keeps_its_past_among_many_new_ones() {
    let dense = "a(); b(); c();\n".repeat(60);
    let edited = format!("{dense}d();\n");
    let names: Vec<String> = (0..=MOVED_FILES).map(|i| format!("new/{i}.js")).collect();
    let mut changes: Vec<_> = names.iter().map(|new| change("jsts", new, None, Some("x = 1;\n"))).collect();
    changes.push(change("jsts", "moved.js", None, Some(&edited)));
    changes.push(change("jsts", "old.js", Some(&dense), None));
    assert!(findings(&changes, [90, 100], true, false).unwrap().is_empty());
}

/// Equal files are paired one to one: whichever of them moved where, the content was there before.
#[test]
fn equal_files_that_move_together_keep_their_past() {
    let dense = "a(); b(); c();\n".repeat(60);
    for count in [2, MOVED_FILES + 500] {
        let names: Vec<[String; 2]> = (0..count).map(|i| [format!("old/{i}.js"), format!("new/{i}.js")]).collect();
        let mut changes: Vec<_> = names.iter().map(|[old, _]| change("jsts", old, Some(&dense), None)).collect();
        changes.extend(names.iter().map(|[_, new]| change("jsts", new, None, Some(&dense))));
        assert_eq!(moved(&changes).len(), count);
        // One more than there were: nobody knows which of them is the new one.
        changes.push(change("jsts", "more.js", None, Some(&dense)));
        assert!(moved(&changes).is_empty());
    }
}

/// Where the density of a shader begins, on both sides of each border.
#[test]
fn borders_of_a_dense_shader() {
    for (tokens, code, excess, joins, dense) in [
        (255, 1, 10, 40, false),
        (256, 64, 0, 32, true),
        (256, 65, 0, 32, false),
        (256, 4, 8, 0, false),
        (257, 4, 8, 0, true),
        (257, 4, 7, 0, false),
        (256, 128, 8, 8, true),
        (256, 129, 8, 8, false),
        (256, 129, 8, 9, true),
    ] {
        let m = Metrics { lines: code, tokens, units: code + excess, excess, joins, ..Metrics::default() };
        assert_eq!(is_dense_shader(&m, 1200), dense, "{m}");
    }
}

/// Every sign at once, and which of them a new file can have.
#[test]
fn each_sign_has_a_name() {
    let old = Metrics { lines: 200, tokens: 300, units: 200, ..Metrics::default() };
    let new = Metrics { lines: 200, tokens: 3000, units: 240, excess: 40, joins: 120, calls: 10, ..Metrics::default() };
    let all = ["abs", "comma", "dense", "pack", "proj", "q", "refill", "semi"];
    assert_eq!(signs(LangDialect::Wgsl, Some(&old), &new, 200), all);
    let without: Vec<_> = all.into_iter().filter(|sign| *sign != "dense").collect();
    assert_eq!(signs(LangDialect::Python2, Some(&old), &new, 200), without);
    assert_eq!(signs(LangDialect::Python2, None, &new, 200), ["abs", "q"]);
    assert!(signs(LangDialect::Python2, Some(&new), &new, 200).is_empty());
}
