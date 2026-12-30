#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Git changes line ends on the way to the disk and back. For a policy only what Git would store counts.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{BASELINE, CONFIG, Repo, text};

/// Who asks Git for the line ends of Windows.
const BY: [&str; 3] = ["the repository", "the user", "an attribute"];
const POLICY: [&str; 2] = [".goodfence/config.toml", ".goodfence/baseline.toml"];

/// A clone that wrote its files with the line ends of Windows, with one commit of work on `topic`.
fn windows(by: &str) -> Repo {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.write(POLICY[0], CONFIG);
    repo.write(POLICY[1], BASELINE);
    if by == BY[2] {
        repo.write(".gitattributes", "* text eol=crlf\n");
    }
    repo.publish("start");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write("b.py", "y = 1\n");
    repo.commit("work");
    if by == BY[0] {
        repo.git(&["config", "core.autocrlf", "true"]);
    } else if by == BY[1] {
        repo.git(&["config", "--unset", "core.autocrlf"]);
        repo.git(&["config", "--global", "core.autocrlf", "true"]);
    }
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    repo.git(&["checkout", "--", "."]);
    for path in POLICY {
        assert!(on_disk(&repo, path).contains("\r\n"), "{path}");
    }
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    repo
}

fn on_disk(repo: &Repo, path: &str) -> String {
    fs::read_to_string(repo.root.join(path)).unwrap()
}

/// The answer of Stop.
fn stop(repo: &Repo) -> (Option<i32>, String) {
    let out = repo.stop();
    (out.status.code(), text(&out.stdout) + &text(&out.stderr))
}

#[test]
fn a_checkout_with_other_line_ends_has_the_same_policy() {
    for by in BY {
        let repo = windows(by);
        let out = repo.goodfence(&["check"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
        // No word at all: a Stop that could not check anything says so, and ends with 0 too.
        assert_eq!(stop(&repo), (Some(0), String::new()), "by {by}");
        repo.push(&["topic"], 0);
        // One file with the line ends of the other system is no change either.
        repo.write(POLICY[0], CONFIG);
        assert_eq!(stop(&repo), (Some(0), String::new()), "by {by}");
    }
}

/// Git stores each of these as something else than the policy of the target.
#[test]
fn a_change_behind_line_ends_is_a_change() {
    for by in BY {
        let lines = CONFIG.replace('\n', "\r\n");
        for (what, body) in [
            ("a value", lines.replace("'auto'", "['python']")),
            ("a line more", format!("{lines}\r\n")),
            ("a carriage return alone", lines.replacen("\r\n", "\r\r\n", 1)),
            ("a carriage return in a comment", format!("{lines}# a\rlanguages=[]\r\n")),
            ("a carriage return at the end", format!("{lines}\r")),
        ] {
            let repo = windows(by);
            repo.write(POLICY[0], &body);
            assert_ne!(repo.git(&["status", "--porcelain"]), "", "{what}: Git sees it too");
            let (_, said) = stop(&repo);
            assert!(said.contains("[goodfence-policy-drift] .goodfence/config.toml"), "{what}, by {by}: {said}");
        }
    }
    // Without a setting Git keeps every byte.
    let repo = windows(BY[0]);
    repo.git(&["config", "core.autocrlf", "false"]);
    let (_, said) = stop(&repo);
    assert!(said.contains("[goodfence-policy-drift] .goodfence/config.toml"), "{said}");
}

/// No attribute talks Stop out of a change: Git would run a filter, and goodfence starts none.
#[test]
fn a_filter_hides_no_change_of_the_policy() {
    for attribute in ["filter=x", "working-tree-encoding=UTF-16", "ident"] {
        let repo = windows(BY[0]);
        repo.write(".gitattributes", &format!(".goodfence/* {attribute}\n"));
        repo.write(POLICY[0], &CONFIG.replace("'auto'", "['python']"));
        let (_, said) = stop(&repo);
        assert!(said.contains("[goodfence-policy-drift] .goodfence/config.toml"), "{attribute}: {said}");
    }
}

/// Under version 2 as well, a file that changes only its line ends or its byte order mark keeps its old skips. A new one
/// that comes with them is found.
#[test]
fn an_old_skip_is_not_new_behind_other_line_ends() {
    const SKIPS: [(&str, &str); 3] = [
        ("tests/test_a.py", "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n"),
        ("tests/a.test.js", "test.skip('a', () => { expect(1 + 1).toBe(2); });\n"),
        ("src/lib.rs", "#[test]\n#[ignore]\nfn a() { assert_eq!(1 + 1, 2); }\n"),
    ];
    let windows = |text: &str| text.replace('\n', "\r\n");
    let marked = |text: &str| format!("\u{feff}{text}");
    type Form<'a> = &'a dyn Fn(&str) -> String;
    let forms: [(&str, Form<'_>, Form<'_>); 4] = [
        ("CRLF to LF", &windows, &str::to_owned),
        ("LF to CRLF", &str::to_owned, &windows),
        ("no mark any more", &marked, &str::to_owned),
        ("both", &|text| marked(&windows(text)), &str::to_owned),
    ];
    for (what, before, after) in forms {
        let repo = Repo::new();
        repo.write(POLICY[0], "schema = 2\ntarget = \"origin/main\"\n");
        repo.write("Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
        // Python needs the mark to know the encoding, so it stays a part of the first line there.
        SKIPS.iter().for_each(|(path, text)| repo.write(path, &before(text)));
        repo.publish("old skips");
        SKIPS.iter().for_each(|(path, text)| repo.write(path, &after(text)));
        repo.check(0);
        for (path, text) in SKIPS {
            repo.write(path, &after(&(text.to_owned() + &text.replace("test_a", "test_b").replace("'a'", "'b'").replace("fn a", "fn b"))));
            assert!(repo.check(1).contains(&format!("goodfence-test-skip-added {path}")), "{what}: {path}");
            repo.write(path, &after(text));
        }
    }
}

/// Every language that has a reader for its ignores.
const ALL: &str = "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"cpp\", \"csharp\", \"hlsl\", \"jsts\", \"kotlin\", \"powershell\", \"python\", \"rust\", \"shell\", \"swift\", \"wgsl\"]\n";

/// What silences a tool up to a comment that ends it: file, begin, end and a line of code.
const PAIRS: [(&str, &str, &str, &str); 22] = [
    ("warning.cs", "#pragma warning disable CS1, CS2", "#pragma warning restore CS1, CS2", "class A { }"),
    ("warnings.cs", "#pragma warning disable", "#pragma warning restore", "class A { }"),
    ("nullable.cs", "#nullable disable", "#nullable restore", "class A { }"),
    ("resharper.cs", "// ReSharper disable A, B", "// ReSharper restore A, B", "class A { }"),
    ("tidy.cpp", "// NOLINTBEGIN(a, b)", "// NOLINTEND(a, b)", "int a = 1;"),
    ("tidy_all.cpp", "// NOLINTBEGIN", "// NOLINTEND", "int a = 1;"),
    ("cppcheck.cpp", "// cppcheck-suppress-begin a", "// cppcheck-suppress-end a", "int a = 1;"),
    ("gcc.cpp", "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wa\"", "#pragma GCC diagnostic pop", "int a = 1;"),
    ("gcc_on.cpp", "#pragma GCC diagnostic ignored \"-Wa\"", "#pragma GCC diagnostic warning \"-Wa\"", "int a = 1;"),
    ("msvc.cpp", "#pragma warning(push)\n#pragma warning(disable: 1 2)", "#pragma warning(pop)", "int a = 1;"),
    ("shader.hlsl", "#pragma warning(disable: 1)", "#pragma warning(default: 1)", "static int a = 1;"),
    ("operator.cpp", "_Pragma(\"GCC diagnostic push\") _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\")", "_Pragma(\"GCC diagnostic pop\")", "int a = 1;"),
    ("eslint.js", "/* eslint-disable a,\n b */", "/* eslint-enable a, b */", "export const a = 1;"),
    ("eslint_all.js", "/* eslint-disable */", "/* eslint-enable */", "export const a = 1;"),
    ("oxlint.js", "/* oxlint-disable a */", "/* oxlint-enable a */", "export const a = 1;"),
    ("tslint.ts", "/* tslint:disable a */", "/* tslint:enable a */", "export const a = 1;"),
    ("biome.ts", "// biome-ignore-start lint/a: why", "// biome-ignore-end lint/a: why", "export const a = 1;"),
    ("lint.swift", "// swiftlint:disable a b", "// swiftlint:enable a b", "let a = 1"),
    ("lint.kt", "/* ktlint-disable a */", "/* ktlint-enable a */", "val a = 1"),
    ("lint.py", "# pylint: disable=a,b", "# pylint: enable=a,b", "a = 1"),
    ("ruff.py", "# ruff: disable[E501]", "# ruff: enable[E501]", "a = 1"),
    ("format.py", "# fmt: off", "# fmt: on", "a = 1"),
];

/// Those for one place or for the whole file.
const SINGLE: [(&str, &str); 24] = [
    ("once.cs", "// ReSharper disable once A\nclass A { }"),
    ("attribute.cs", "[SuppressMessage(\"c\", \"CA1\")]\nclass A { }\n[assembly: SuppressMessage(\"c\", \"CA2\")]"),
    ("next.cpp", "// NOLINTNEXTLINE(a)\nint a = 1; // NOLINT(b)\n// cppcheck-suppress c\nint b = 1;"),
    ("suppress.cpp", "#pragma warning(suppress: 1)\n[[gsl::suppress(\"x\")]] int a = 1;"),
    ("format.cpp", "// clang-format off\nint a = 1;\n// clang-format on"),
    ("next.js", "// eslint-disable-next-line a\nexport const a = 1; // eslint-disable-line b"),
    ("config.js", "/* eslint a: \"off\" */\nexport const a = 1;"),
    ("check.ts", "// @ts-ignore\nexport const a = 1;\n// @ts-expect-error\nexport const b = 1;"),
    ("nocheck.ts", "// @ts-nocheck\nexport const a = 1;"),
    ("biome1.ts", "// biome-ignore lint/a: why\nexport const a = 1;\n// deno-lint-ignore b\nexport const b = 1;"),
    ("next.swift", "// swiftlint:disable:next a\nlet a = 1 // swiftlint:disable:this b"),
    ("suppress.kt", "@file:Suppress(\"A\")\n// noinspection B\nval a = 1\n@Suppress(\"C\")\nval b = 1"),
    ("allow.rs", "#![allow(dead_code)]\n#[allow(unused)]\nfn a() {}"),
    ("off.wgsl", "diagnostic(off, a.b);\nconst a = 1;"),
    ("line.py", "import a  # noqa: F401\nb = 1  # type: ignore[c]\nd = 1  # nosec B101"),
    ("file.py", "# ruff: noqa: E501\n# mypy: ignore-errors\n# pyright: reportA=false\na = 1"),
    ("line.sh", "# shellcheck disable=SC2086\necho $1"),
    ("attribute.ps1", "[Diagnostics.CodeAnalysis.SuppressMessageAttribute('A', '')]\n$a = 1"),
    ("last.cs", "class A { }\n#pragma warning disable CS1"),
    ("last.cpp", "int a = 1;\n// NOLINTNEXTLINE(a)"),
    ("last.js", "export const a = 1;\n// eslint-disable-next-line a"),
    ("last.swift", "let a = 1\n// swiftlint:disable a"),
    ("last.kt", "val a = 1\n// noinspection A"),
    ("last.py", "a = 1\n# pylint: disable=a"),
];

fn comment(path: &str) -> &'static str {
    if path.ends_with(".py") { "# words" } else { "// words" }
}

/// All facts of the files on the disk, without their digests.
fn facts(repo: &Repo) -> String {
    let out = repo.goodfence(&["facts", "--jsonl"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let digest = |line: &str| line.split_once("\"content_sha256\":\"").map(|(before, rest)| format!("{before}{}", &rest[64..]));
    text(&out.stdout).lines().map(|line| digest(line).unwrap_or_else(|| line.to_owned())).collect::<Vec<_>>().join("\n")
}

#[test]
fn an_ignore_is_the_same_behind_other_line_ends() {
    let mut files = Vec::new();
    for (path, on, off, code) in PAIRS {
        let word = comment(path);
        for (folder, lines) in [
            ("around_words", [on, word, off, code].join("\n")),
            ("below_code", [code, on, word, off].join("\n")),
            ("around_nothing", [on, off, code].join("\n")),
            ("around_code", [on, code, off].join("\n")),
            ("without_end", [on, word, code].join("\n")),
        ] {
            files.push((format!("{folder}/{path}"), lines));
        }
    }
    files.extend(SINGLE.map(|(path, lines)| (path.to_owned(), lines.to_owned())));
    let unix = |text: &str| format!("{text}\n");
    let windows = |text: &str| unix(text).replace('\n', "\r\n");
    let mixed = |text: &str| text.lines().enumerate().map(|(i, line)| format!("{line}{}", if i % 2 == 0 { "\n" } else { "\r\n" })).collect::<String>();
    let open = |text: &str| text.replace('\n', "\r\n");
    type Form<'a> = &'a dyn Fn(&str) -> String;
    let forms: [(&str, Form<'_>, Form<'_>); 6] = [
        ("LF to CRLF", &unix, &windows),
        ("CRLF to LF", &windows, &unix),
        ("LF to both", &unix, &mixed),
        ("both to CRLF", &mixed, &windows),
        ("LF to CRLF, the last line stays open", &str::to_owned, &open),
        ("CRLF to LF, the last line stays open", &open, &str::to_owned),
    ];
    for (what, before, after) in forms {
        let repo = Repo::new();
        repo.write(POLICY[0], ALL);
        files.iter().for_each(|(path, text)| repo.write(path, &before(text)));
        repo.publish("old ignores");
        let old = facts(&repo);
        files.iter().for_each(|(path, text)| repo.write(path, &after(text)));
        assert_eq!(facts(&repo), old, "{what}");
        let said = repo.check(0);
        assert!(!said.contains("goodfence-suppression-grown"), "{what}: {said}");
    }
    // Git writes other line ends than it stores, and nobody changed a file.
    let repo = Repo::new();
    repo.write(POLICY[0], ALL);
    repo.write(".gitattributes", "* text eol=crlf\n");
    files.iter().for_each(|(path, text)| repo.write(path, &unix(text)));
    repo.publish("old ignores");
    for (path, _) in &files {
        fs::remove_file(repo.root.join(path)).unwrap();
    }
    repo.git(&["checkout", "--", "."]);
    assert!(on_disk(&repo, &files[0].0).contains("\r\n"));
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    repo.check(0);
}

/// Other line ends make no room for a new ignore, and none for one without its end.
#[test]
fn a_new_ignore_is_new_behind_any_line_ends() {
    for (path, on, off, code) in PAIRS.into_iter().filter(|pair| pair.0 != "format.py") {
        let word = comment(path);
        let repo = Repo::new();
        repo.write(POLICY[0], ALL);
        repo.write(path, &format!("{on}\n{word}\n{off}\n{code}\n"));
        repo.publish("a pair around a comment");
        for (what, lines) in [("around the code", [on, word, code, off].join("\n")), ("without its end", [on, word, code].join("\n"))] {
            for end in ["\n", "\r\n"] {
                repo.write(path, &(lines.replace('\n', end) + end));
                assert!(repo.check(1).contains("goodfence-suppression-grown"), "{path}, {what}, {end:?}");
            }
        }
    }
}
