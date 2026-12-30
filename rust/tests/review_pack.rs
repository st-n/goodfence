//! `goodfence review pack`: what goes into a pack, where it may be written, and what keeps it here.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
static NEXT: AtomicU32 = AtomicU32::new(0);

struct Place {
    temp: PathBuf,
    root: PathBuf,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into()
}

impl Place {
    /// A repository whose commits have the same IDs in every run.
    fn new(files: &[(&str, &str)]) -> Self {
        let name = format!("gf-review-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let temp = std::env::temp_dir().join(name);
        fs::create_dir_all(temp.join("home")).unwrap();
        let temp = fs::canonicalize(temp).unwrap();
        let place = Self { root: temp.join("repo"), temp };
        fs::create_dir(&place.root).unwrap();
        place.git(&["init", "-q", "-b", "main"]);
        files.iter().for_each(|(path, data)| place.write(path, data.as_bytes()));
        place.commit("init");
        place.git(&["checkout", "-q", "-b", "work"]);
        place
    }

    fn command(&self, exe: &str) -> Command {
        let mut command = Command::new(exe);
        command.current_dir(&self.root).env_clear().stdin(Stdio::null());
        command.env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", self.temp.join("home"));
        for (name, value) in [("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/dev/null")] {
            command.env(name, value);
        }
        for role in ["AUTHOR", "COMMITTER"] {
            command.env(format!("GIT_{role}_NAME"), "Test Dev").env(format!("GIT_{role}_EMAIL"), "dev@example.com");
            command.env(format!("GIT_{role}_DATE"), "2026-01-01T00:00:00+0000");
        }
        command
    }

    fn git(&self, args: &[&str]) -> String {
        let out = self.command("git").args(["-c", "core.autocrlf=false"]).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
        text(&out.stdout).trim_end().into()
    }

    fn write(&self, path: &str, data: &[u8]) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    fn change(&self, path: &str, data: &[u8]) {
        self.write(path, data);
        self.commit("change");
    }

    fn review(&self, args: &[&str]) -> Output {
        self.command(BIN).arg("review").args(args).args(["--target", "main"]).output().unwrap()
    }

    fn out(&self) -> PathBuf {
        self.temp.join("out")
    }

    fn pack(&self, more: &[&str]) -> Output {
        let out = self.out();
        self.review(&[&["pack", "--out", out.to_str().unwrap()], more].concat())
    }

    fn manifest(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.out().join("MANIFEST.json")).unwrap()).unwrap()
    }
}

#[track_caller]
fn expect(out: &Output, code: i32, part: &str) {
    let shown = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(code), "{shown}");
    assert!(shown.contains(part), "{part:?} is not in\n{shown}");
}

/// Every file below a folder, with its rights.
fn members(folder: &Path) -> BTreeMap<String, (u32, Vec<u8>)> {
    let mut found = BTreeMap::new();
    let mut folders = vec![folder.to_owned()];
    while let Some(at) = folders.pop() {
        for item in fs::read_dir(at).unwrap() {
            let path = item.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let name = path.strip_prefix(folder).unwrap().to_str().unwrap().to_owned();
            found.insert(name, (path.metadata().unwrap().permissions().mode() & 0o777, fs::read(&path).unwrap()));
        }
    }
    found
}

fn small_change() -> Place {
    let place = Place::new(&[
        ("pkg/calc.py", "def scale_metric(v):\n    return v * 2\n"),
        ("pkg/app.py", "from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 1\n"),
        ("pkg/caller.py", "from pkg.app import compute_score\n\ndef run_case():\n    return compute_score(4)\n"),
    ]);
    place.write("pkg/app.py", b"from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 2\n");
    place.commit("change compute_score");
    place
}

/// The digests that version 0.18.0 gave for this change. Every byte of a pack is part of its digest.
#[test]
fn a_pack_has_the_digest_of_version_0_18() {
    let place = small_change();
    for (context, digest, names) in [
        (&[][..], "9680e316f72de6a13303a30ea96739cf30fedca02ef3be138a5c9fd3608040dc", &["MANIFEST.json", "b/0001.base", "b/0001.head", "patch"][..]),
        (&["--include-context"], "8dae61b7384f6777e6d3e7e53d846a42da1e1a26276b32707228f1ebc69adb57", &["MANIFEST.json", "b/0001.base", "b/0001.head", "b/0002.head", "patch"]),
    ] {
        let line = format!("\n  pack_sha256: {digest}\n");
        expect(&place.review(&[&["--dry-run"], context].concat()), 0, &format!("goodfence review --dry-run: OK{line}"));
        expect(&place.pack(&[&["--dry-run"], context].concat()), 0, &format!("goodfence review pack --dry-run: OK{line}"));
        assert!(!place.out().exists());
        let out = place.pack(context);
        expect(&out, 0, &format!("goodfence review pack: OK{line}"));
        expect(&out, 0, &format!("  out:         {}\n", place.out().display()));
        let found = members(&place.out());
        assert_eq!(found.keys().collect::<Vec<_>>(), names);
        assert!(found.values().all(|(mode, _)| *mode == 0o400));
        assert_eq!(place.out().metadata().unwrap().permissions().mode() & 0o777, 0o700);
        fs::remove_dir_all(place.out()).unwrap();
    }
}

#[test]
fn the_patch_is_what_git_shows() {
    let long: String = (0..40).map(|i| format!("def f{i}(x):\n    return {i}\n\n")).collect();
    let place = Place::new(&[(".gitattributes", "*.py diff=python\n*.md -diff\n"), ("a.py", &long), ("b.md", "one\n"), ("gone.txt", "x\n"), ("[id]/t.ts", "1\n")]);
    place.write("a.py", long.replace("return 20\n", "return 21\n").as_bytes());
    place.write("b.md", b"two");
    place.write("[id]/t.ts", b"2\n");
    place.write("logo.png", b"\x89PNG\r\n\0\0");
    fs::remove_file(place.root.join("gone.txt")).unwrap();
    place.commit("change");
    expect(&place.pack(&[]), 0, "non_text=1");
    let shown = place.git(&["diff", "--text", "--full-index", "--no-renames", "main", "work", "--", ":(exclude)logo.png"]);
    assert_eq!(text(&fs::read(place.out().join("patch")).unwrap()).trim_end(), shown);
    assert!(shown.contains("@@ def f19(x):") && shown.contains("+two"), "{shown}");
}

/// A repository and the environment can name programs that show a change. Git would start them.
#[test]
fn no_program_that_somebody_named_is_started() {
    let place = Place::new(&[(".gitattributes", "*.py diff=own\n"), ("a.py", "a = 1\n")]);
    place.change("a.py", b"a = 2\n");
    let (program, trace) = (place.temp.join("program"), place.temp.join("trace"));
    fs::write(&program, format!("#!/bin/sh\ntouch {}\n", trace.display())).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let program = program.to_str().unwrap();
    for setting in ["diff.own.textconv", "diff.own.command"] {
        place.git(&["config", setting, program]);
        place.git(&["diff", "main", "work"]);
        assert!(trace.exists(), "{setting}: plain Git starts the program, or this test shows nothing");
        fs::remove_file(&trace).unwrap();
        expect(&place.pack(&["--dry-run"]), 0, "patch:       included");
        assert!(!trace.exists(), "{setting}");
        place.git(&["config", "--unset", setting]);
    }
    let run = place.command(BIN).args(["review", "pack", "--dry-run", "--target", "main"]).env("GIT_EXTERNAL_DIFF", program).output().unwrap();
    expect(&run, 0, "patch:       included");
    assert!(!trace.exists());
}

#[test]
fn a_secret_stays_here_until_it_is_named_as_harmless() {
    let place = small_change();
    let false_key = format!("AKIA{}", "0123456789ABCDEF");
    place.change("pkg/test_keys.py", format!("KEY = '{false_key}'\n").as_bytes());
    let out = place.pack(&[]);
    expect(&out, 3, "REFUSED: secret detected: aws in E0002:head:1 (sha256=");
    assert!(!place.out().exists() && !text(&out.stderr).contains(&false_key));

    let input = fs::File::open(place.root.join("pkg/test_keys.py")).unwrap();
    let names = place.command(BIN).arg("allowlist-hash").stdin(input).output().unwrap().stdout;
    let folder = place.temp.join("home/.config/goodfence");
    fs::create_dir_all(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(folder.join("review-allowlist.txt"), names).unwrap();
    fs::set_permissions(folder.join("review-allowlist.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    expect(&place.pack(&[]), 0, "required=2");
}

/// The old side of a change leaves the computer too, and so do names of files.
#[test]
fn a_secret_in_a_removed_file_or_in_a_name_is_found() {
    let false_key = format!("AKIA{}", "0123456789ABCDEF");
    let place = Place::new(&[("old.py", &format!("KEY = '{false_key}'\n"))]);
    fs::remove_file(place.root.join("old.py")).unwrap();
    place.commit("remove");
    expect(&place.pack(&[]), 3, "aws in E0001:base:1 ");
    let place = small_change();
    place.change(&format!("docs/{false_key}.md"), b"x\n");
    let out = place.pack(&[]);
    expect(&out, 3, "aws in path:E0001:1 ");
    assert!(!text(&out.stderr).contains(&false_key));
}

/// A key in base64 is not found in a name. So no message may repeat a name, a path or an argument.
#[test]
fn no_message_repeats_what_it_was_given() {
    let place = small_change();
    let given = "Z2hwX3E3Wng5S3BMMm1O";
    let folder = place.temp.join(given);
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
    symlink(place.temp.join("nowhere"), place.temp.join(format!("{given}.link"))).unwrap();
    let path = |name: &str| place.temp.join(name).to_str().unwrap().to_owned();
    let calls: [&[&str]; 11] = [
        &["pack", given], &["pack", &format!("--{given}")], &["pack", &format!("--{given}=1")], &[given], &["pack", "--root", given],
        &["pack", "--root", &path(given)], &["pack", "--target", given], &["pack", "--out", &path(&format!("{given}/pack"))],
        &["pack", "--out", &path(&format!("{given}.link/pack"))], &["pack", "--out", &path(&format!("{given}.link"))],
        &["pack", "--out", &format!("{given}/pack")],
    ];
    for args in calls {
        let out = place.command(BIN).arg("review").args(args).output().unwrap();
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(2) && !shown.contains(given), "{args:?}: {shown}");
    }
    // The second file in the order of Git, on its third line.
    let key = format!("AKIA{}", "0123456789ABCDEF");
    place.change(&format!("src/{given}.py"), format!("a\r\nb\r\n{key}\n").as_bytes());
    let out = place.pack(&[]);
    expect(&out, 3, "REFUSED: secret detected: aws in E0002:head:3 (sha256=");
    assert!(!text(&out.stderr).contains(given));
    assert_eq!(place.git(&["diff", "--name-only", "--no-renames", "main...HEAD"]).lines().nth(1), Some(&format!("src/{given}.py")[..]));
    place.change(&format!("src/{given}.pem"), b"x\n");
    let out = place.pack(&[]);
    expect(&out, 3, "REFUSED: changed path matches the review denylist: path:E0002\n");
    assert!(!text(&out.stderr).contains(given));
}

/// The settings of the target are read, but not sent. A message about them must not show a key either.
#[test]
fn a_message_about_the_settings_of_the_target_shows_no_key() {
    let code = "def compute_score(x):\n    return x\n";
    let key = ["gh", "p_q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQr"].concat();
    for (mode, shown) in [(key.clone(), "secret in it"), (key.replacen('g', "\\u0067", 1), "secret in it"), ("no-such-mode".into(), "no-such-mode")] {
        let settings = format!("schema = 1\nmode = \"{mode}\"\n");
        let place = Place::new(&[("a.py", code), (".goodfence/config.toml", &settings)]);
        place.change("a.py", code.replace("(x):", "(x, y=1):").as_bytes());
        let out = place.pack(&["--include-context", "--dry-run"]);
        expect(&out, 2, "cannot parse merge-base config: ");
        assert!(text(&out.stderr).contains(shown) && !text(&out.stderr).contains(&key[4..]), "{}", text(&out.stderr));
    }
}

const FINDER: &[u8] = b"\0\0\0\x01Bud1\0\0\0\r";
const BESIDE: &[u8] = b"\0\x05\x16\x07\0\x02\0\0Mac OS X\r";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\r";

#[test]
fn a_file_that_nobody_writes_stops_no_pack() {
    for (path, data, code) in [
        (".DS_Store", FINDER, 0), ("a/.DS_Store", FINDER, 0), ("._name", BESIDE, 0), ("pkg/._a.py", BESIDE, 0), (".a.png", PNG, 0), ("build.png", PNG, 0),
        ("requirements.pdf", b"%PDF-1\r\0", 0), ("a.mod", b"x\0", 0),
        // Only the name says so.
        (".DS_Store", b"ls\0\r", 3), ("._run.sh", b"ls\0\r", 3), ("._name", FINDER, 3), ("DS_Store.sh", FINDER, 3), ("go.mod", b"x\0", 3), (".husky/a.png", PNG, 3),
    ] {
        let place = small_change();
        place.change(path, data);
        expect(&place.pack(&["--dry-run"]), code, if code == 0 { "non_text=1" } else { "omitted (non-utf8)" });
        place.git(&["update-index", "--chmod=+x", path]);
        place.git(&["commit", "-q", "-m", "run"]);
        expect(&place.pack(&["--dry-run"]), 3, "omitted (non-utf8)");
    }
    // Text is shown, whatever the name says.
    let place = small_change();
    place.change("logo.png", b"import os\n");
    place.change("._name", b"ls\n");
    expect(&place.pack(&[]), 0, "");
    let patch = text(&fs::read(place.out().join("patch")).unwrap());
    assert!(patch.contains("+import os\n") && patch.contains("+ls\n"), "{patch}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_picture_with_a_name_that_is_no_utf_8_leaves_the_rest_of_the_patch() {
    use std::os::unix::ffi::OsStrExt;
    let place = small_change();
    let odd = |name: &[u8]| place.root.join(std::ffi::OsStr::from_bytes(name));
    fs::write(odd(b"icon_\xff.png"), PNG).unwrap();
    // Git would take these signs for a pattern.
    place.write("[a]*.py", b"x = 1\n");
    place.write("a/b.py", b"y = 1\n");
    place.commit("odd");
    expect(&place.pack(&[]), 0, "non_text=1");
    let patch = text(&fs::read(place.out().join("patch")).unwrap());
    assert!(["b/[a]*.py", "b/a/b.py", "+y = 1"].iter().all(|part| patch.contains(part)) && !patch.contains("icon"), "{patch}");
    fs::remove_dir_all(place.out()).unwrap();
    // Nothing is left out of the patch without a word.
    fs::write(odd(b"text_\xff.py"), b"z = 1\n").unwrap();
    place.commit("both");
    expect(&place.pack(&[]), 2, "rename one of them");
}

#[test]
fn the_folders_of_the_project_say_which_callers_a_pack_shows() {
    for (settings, shown) in [
        ("schema = 2\n", &["build/c.py", "vendor/c.py"][..]), ("schema = 2\nexclude_dirs = [\"vendor\"]\n", &["build/c.py"]),
        ("schema = 2\nvendor_globs = [\"build/**\"]\n", &["vendor/c.py"]), ("schema = 1\n", &[]), ("schema = 1\nexclude_dirs = [\"x\"]\n", &[]),
    ] {
        let place = Place::new(&[
            ("a.py", "def compute_score(x):\n    return x\n"), ("build/c.py", "compute_score(1)\n"), ("vendor/c.py", "compute_score(2)\n"), (".goodfence/config.toml", settings),
        ]);
        place.write("a.py", b"def compute_score(x, y=1):\n    return x\n");
        // The change cannot choose.
        place.change(".goodfence/config.toml", b"schema = 2\nexclude_dirs = [\"build\", \"vendor\"]\n");
        expect(&place.pack(&["--include-context"]), 0, "");
        let manifest = place.manifest();
        let context: Vec<_> = manifest["entries"].as_array().unwrap().iter().filter(|entry| entry["status"] == "context").map(|entry| entry["path"].as_str().unwrap()).collect();
        assert_eq!(context, shown, "{settings}");
    }
}

#[test]
fn a_login_from_the_environment_stays_here() {
    let place = small_change();
    place.change("pkg/new.py", b"x = 'plain-words-for-a-test'\n");
    expect(&place.pack(&["--dry-run"]), 0, "required=2");
    let args = ["review", "pack", "--dry-run", "--target", "main"];
    let run = |name: &str| place.command(BIN).args(args).env(name, "plain-words-for-a-test").output().unwrap();
    expect(&run("SOME_TOKEN"), 3, "REFUSED: secret detected: env-leak in E0002:head:1 ");
    expect(&run("SOME_WORDS"), 0, "required=2");
}

#[test]
fn a_file_that_cannot_be_shown_stops_the_pack() {
    for (path, data, code, reason) in [
        ("notes.txt", vec![b'a'; 2 << 20], 3, "REFUSED: 1 required pack body/bodies omitted (budget-bytes) (pack="),
        ("src/a.py", b"x = '\xe9'\n".to_vec(), 3, "omitted (non-utf8)"),
        ("tool.py", b"\0\0".to_vec(), 3, "omitted (non-utf8)"),
        ("pkg/app.md", b"\0\0".to_vec(), 0, "non_text=1"),
        ("deploy/.ENV", b"A=1\n".to_vec(), 3, "REFUSED: changed path matches the review denylist"),
    ] {
        let place = small_change();
        place.change(path, &data);
        expect(&place.pack(&[]), code, reason);
        assert_eq!(place.out().exists(), code == 0, "{path}");
    }
}

#[test]
fn more_files_than_a_pack_holds_stop_it() {
    let place = small_change();
    for i in 0..399 {
        place.write(&format!("many/{i}.txt"), format!("{i}\n").as_bytes());
    }
    place.commit("many");
    expect(&place.pack(&[]), 3, "omitted (budget-files)");
}

/// No reader of this program takes 64 MiB at once, and a pack only says how large the picture is.
#[test]
fn a_very_large_picture_is_named_with_its_size() {
    let place = small_change();
    place.git(&["config", "core.compression", "0"]);
    place.change("film.bin", &vec![0; (64 << 20) + 1]);
    expect(&place.pack(&[]), 0, "non_text=1");
    let manifest = place.manifest();
    assert_eq!((&manifest["entries"][0]["bytes_head"], &manifest["entries"][0]["kind_head"]), (&(((64 << 20) + 1).into()), &"binary".into()));
}

/// Shells skip a zero byte and run the rest, so one byte must not turn a program into a picture.
#[test]
fn a_program_with_a_zero_byte_stops_the_pack() {
    let hidden = b"# script\n\0printf 'visible\\n'\n";
    for (path, data) in [
        ("run.sh", &hidden[..]), ("tool.PS1", hidden), (".github/workflows/ci.yml", hidden), ("Makefile", hidden),
        ("Dockerfile.dev", hidden), (".husky/pre-commit", hidden), ("install", b"#!/bin/sh\n\0ls\n"),
        ("notes", b"\xef\xbb\xbf#!/bin/sh\n\0ls\n"), ("page", b"<?php \0 echo 1;"),
    ] {
        let place = small_change();
        place.change(path, data);
        let out = place.pack(&[]);
        expect(&out, 3, "REFUSED: 1 required pack body/bodies omitted (non-utf8)");
        expect(&out, 3, &format!("  {path} A:omitted head 0 bytes\n"));
        assert!(!place.out().exists(), "{path}");
    }
    let place = small_change();
    place.write("logo.png", b"\0");
    fs::set_permissions(place.root.join("logo.png"), fs::Permissions::from_mode(0o755)).unwrap();
    place.commit("a program by its rights");
    expect(&place.pack(&[]), 3, "omitted (non-utf8)");
    let place = small_change();
    symlink(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"), place.root.join("link")).unwrap();
    place.commit("a link to a name that is not UTF-8");
    expect(&place.pack(&[]), 3, "omitted (non-utf8)");
}

/// A reviewer cannot read these files here, and must learn that they changed.
#[test]
fn a_change_that_cannot_be_shown_is_named_and_never_nothing() {
    let place = Place::new(&[("a.txt", "a\n")]);
    place.write("logo.png", b"\x89PNG\r\n\0\0");
    place.write("data", b"\0\0");
    place.git(&["add", "-A"]);
    place.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{},sub/mod", "1".repeat(40))]);
    place.git(&["commit", "-q", "-m", "change"]);
    let out = place.pack(&[]);
    expect(&out, 0, "entries:     required=0, context=0, non_text=3, omitted=0\n");
    expect(&out, 0, "  not shown:   data (binary)\n  not shown:   logo.png (binary)\n  not shown:   sub/mod (gitlink)\n");
    assert!(!text(&out.stdout).contains("nothing to review"));
    let named: Vec<_> = place.manifest()["non_text"].as_array().unwrap().iter().map(|entry| entry["path"].as_str().unwrap().to_owned()).collect();
    assert_eq!(named, ["data", "logo.png", "sub/mod"]);
}

#[test]
fn without_a_change_there_is_nothing_to_review() {
    let place = Place::new(&[("a.txt", "a\n")]);
    expect(&place.pack(&[]), 0, "goodfence review: nothing to review (0 required entries, 0 non-text) pack=");
    assert!(!place.out().exists());
}

/// Rights, links and submodules change what runs, even if no line of text changes.
#[test]
fn a_change_of_rights_or_of_the_kind_of_file_is_in_the_pack() {
    let place = Place::new(&[("run", "ls\n"), ("link", "ls\n"), ("sub", "ls\n"), ("logo.png", "\0")]);
    fs::set_permissions(place.root.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(place.root.join("link")).unwrap();
    symlink("run", place.root.join("link")).unwrap();
    place.git(&["add", "-A"]);
    place.git(&["update-index", "--cacheinfo", &format!("160000,{},sub", "1".repeat(40))]);
    place.git(&["commit", "-q", "-m", "change"]);
    let out = place.pack(&[]);
    expect(&out, 0, "required=3, context=0, non_text=0");
    expect(&out, 0, "  sub T:gitlink head 0 bytes\n");
    let patch = text(&fs::read(place.out().join("patch")).unwrap());
    assert!(patch.contains("old mode 100644\nnew mode 100755") && patch.contains("new file mode 120000"), "{patch}");
    fs::set_permissions(place.root.join("logo.png"), fs::Permissions::from_mode(0o755)).unwrap();
    place.commit("a picture gets the right to run");
    expect(&place.pack(&["--dry-run"]), 3, "omitted (non-utf8)");
}

/// Attributes tell other programs what to leave out. They come with the change, so they decide nothing here.
#[test]
fn attributes_leave_nothing_out() {
    let place = small_change();
    place.write(".gitattributes", b"* -diff -text binary linguist-generated linguist-vendored export-ignore\n");
    place.write("run.sh", b"echo hidden\n");
    place.commit("change");
    expect(&place.pack(&[]), 0, "required=3");
    assert!(text(&fs::read(place.out().join("patch")).unwrap()).contains("+echo hidden"));
    assert_eq!(fs::read(place.out().join("b/0003.head")).unwrap(), b"echo hidden\n");
}

#[test]
fn the_folder_must_be_outside_the_repository_and_empty_of_packs() {
    let place = small_change();
    place.git(&["worktree", "add", "-q", "../linked", "main"]);
    fs::create_dir(place.temp.join("real")).unwrap();
    symlink(place.temp.join("real"), place.temp.join("link")).unwrap();
    symlink(&place.root, place.temp.join("inward")).unwrap();
    symlink(place.temp.join("nowhere"), place.temp.join("dangling")).unwrap();
    fs::create_dir(place.temp.join("open")).unwrap();
    fs::set_permissions(place.temp.join("open"), fs::Permissions::from_mode(0o777)).unwrap();
    fs::create_dir(place.temp.join("used")).unwrap();
    fs::write(place.temp.join("used/patch"), "").unwrap();
    for (out, reason) in [
        ("repo/pack", "must lie strictly outside"), ("repo", "must lie strictly outside"), ("repo/.git/pack", "must lie strictly outside"),
        ("linked/pack", "must lie strictly outside"), ("inward/pack", "must lie strictly outside"),
        ("real/../repo/pack", "must lie strictly outside"), ("link", "refusing symlink"), ("dangling/pack", "dangling symlink"),
        ("open/pack", "untrusted owner or permissions"), ("used", "refusing to overwrite existing output file `patch`"),
    ] {
        let folder = place.temp.join(out);
        let result = place.review(&["pack", "--out", folder.to_str().unwrap()]);
        expect(&result, 2, reason);
        assert!(!folder.join("MANIFEST.json").exists(), "{out}");
    }
    assert!(!place.root.join("pack").exists() && !place.temp.join("open/pack").exists());
    // A dry run writes nothing, so an old pack is not in its way.
    let used = place.temp.join("used");
    expect(&place.review(&["pack", "--dry-run", "--out", used.to_str().unwrap()]), 0, "OK");
    let below_link = place.temp.join("link/new/pack");
    expect(&place.review(&["pack", "--out", below_link.to_str().unwrap()]), 0, "OK");
    assert!(place.temp.join("real/new/pack/MANIFEST.json").exists());
}

/// Two branches that merged each other have two merge bases. Git names one of them first.
#[test]
fn with_two_merge_bases_the_pack_starts_where_git_says() {
    let place = small_change();
    place.git(&["checkout", "-q", "main"]);
    place.change("main.txt", b"m\n");
    let (main, work) = (place.git(&["rev-parse", "main"]), place.git(&["rev-parse", "work"]));
    place.git(&["merge", "-q", "--no-edit", &work]);
    place.git(&["checkout", "-q", "work"]);
    place.git(&["merge", "-q", "--no-edit", &main]);
    place.change("more.txt", b"w\n");
    assert_eq!(place.git(&["merge-base", "--all", "work", "main"]).lines().count(), 2);
    let base = place.git(&["merge-base", "work", "main"]);
    expect(&place.pack(&[]), 0, &format!("  base:        {base}\n"));
}

#[test]
fn what_cannot_be_compared_is_an_error() {
    let place = small_change();
    let run = |root: &Path, args: &[&str]| place.command(BIN).args(["review", "pack", "--root", root.to_str().unwrap()]).args(args).output().unwrap();
    expect(&run(&place.root, &["--target", "missing"]), 2, "ERROR: cannot resolve git merge-base");
    expect(&run(&place.root, &[]), 2, "ERROR: cannot determine target ref");
    expect(&run(&place.temp, &["--target", "main"]), 2, "ERROR: not a git repository");
    let source = format!("file://{}", place.root.display());
    place.git(&["clone", "-q", "--depth=1", &source, "../shallow"]);
    expect(&run(&place.temp.join("shallow"), &["--target", "HEAD"]), 2, "ERROR: shallow clone detected");
}

#[test]
fn a_folder_inside_the_repository_reviews_the_whole_change() {
    let place = small_change();
    let whole = place.pack(&["--dry-run"]);
    let part = place.review(&["pack", "--dry-run", "--root", "pkg"]);
    assert_eq!((part.status.code(), text(&part.stdout)), (Some(0), text(&whole.stdout)));
}

#[test]
fn the_options_that_sent_a_pack_are_gone() {
    let place = small_change();
    expect(&place.review(&[]), 2, "ERROR: `goodfence review` requires `review pack` (or `--dry-run` alias)");
    for removed in ["--with", "--arbitrate", "--allow-self-arbitration", "--timeout", "--providers", "--policy"] {
        expect(&place.review(&["pack", removed, "x"]), 2, &format!("unknown argument {removed}"));
        expect(&place.review(&["--dry-run", removed, "x"]), 2, &format!("unknown argument {removed}"));
    }
    expect(&place.review(&["pack", "--out", "--dry-run"]), 2, "--out needs a value");
    expect(&place.review(&["pack", "--help"]), 0, "goodfence review pack [--root DIR]");
}
