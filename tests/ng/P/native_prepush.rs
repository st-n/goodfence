use super::refs::{self, Change};
use gix_hash::Kind;
use std::time::Instant;

#[test]
fn protocols_and_inert_updates() {
    for kind in [Kind::Sha1, Kind::Sha256] {
        let width = kind.len_in_hex();
        let zero = "0".repeat(width);
        let a = "a".repeat(width);
        let b = "b".repeat(width);
        let deletion = format!("(delete) {zero} refs/heads/gone {zero}\n");
        let same = format!("HEAD {a} refs/heads/same {a}\n");
        let new = format!("HEAD@{{1 day ago}} {a} refs/heads/new {zero}\r\n");
        let update = format!("HEAD {a} refs/tags/v1 {b}\n");
        let input = format!("{deletion}{same}{new}{update}");
        let rows = refs::parse(input.as_bytes(), kind).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].change, Change::Delete);
        let rows = &rows[1..];
        assert_eq!(rows[0].change, Change::Create);
        assert_eq!(rows[1].change, Change::Update);
        assert_eq!(rows[1].old.unwrap().to_string(), b);
        assert!(refs::parse(b"", kind).unwrap().is_empty());
        let mut raw = update.as_bytes().to_vec();
        raw[width + 16] = 0xff;
        assert!(refs::parse(&raw, kind).is_ok());
        for malformed in [
            update.trim_end().into(),
            update.repeat(2),
            "\n".into(),
            update.replace("refs/tags/v1", "refs/b..c"),
            update.replace("refs/", ""),
            update.replace("HEAD", "(delete)"),
            update.replace(&a, &zero),
            update.replace(&a, &a.to_uppercase()),
            update.replace(&a, "abcd"),
            update.replace("HEAD", "x\0"),
            update.replace("HEAD", &"x".repeat(8193)),
        ] {
            assert!(refs::parse(malformed.as_bytes(), kind).is_err());
        }
    }
}

#[test]
fn bounds_and_exact_orphan_policy() {
    assert!(refs::parse(&vec![0; refs::MAX_BYTES + 1], Kind::Sha1).is_err());
    let policy = b"[hooks]\nallow_orphan_refs = ['refs/heads/docs*']";
    assert!(super::plan::settings(policy).is_err());
    assert!(!refs::valid_ref(b"refs/heads/feature?"));
    assert!(refs::valid_ref(b"refs/heads/feature"));
}

#[test]
fn actionable_ref_boundaries() {
    use std::fmt::Write;
    let (a, zero) = ("a".repeat(40), "0".repeat(40));
    let mut input = format!("HEAD {a} refs/notes/meta {zero}\nHEAD {a} refs/heads/same {a}\n");
    for n in 1..=65_536 {
        writeln!(input, "HEAD {a} refs/heads/h{n} {zero}").unwrap();
        if matches!(n, 1_025 | 5_000 | 65_535 | 65_536) {
            // The parser retains the validated note for the caller to filter.
            assert_eq!(refs::parse(input.as_bytes(), Kind::Sha1).unwrap().len(), n + 1);
        }
    }
    writeln!(input, "HEAD {a} refs/tags/more {zero}").unwrap();
    assert_eq!(refs::parse(input.as_bytes(), Kind::Sha1).unwrap_err().code, "too-many");
}

#[test]
fn expired_deadline_fails_closed_before_stdin() {
    let expired = Instant::now();
    assert!(super::prepare(&[], &mut None, expired).is_err());
    assert_eq!(crate::cli::dispatch_pre_push(&[], expired), 2);
}

#[test]
fn a_repack_starts_the_push_again_and_nothing_else_does() {
    use crate::git::{churn, invalid};
    let tries = |results: &[fn() -> crate::types::FenceError]| {
        let mut left = results.iter();
        let mut seen = 0;
        let last = super::once_settled(|| {
            seen += 1;
            left.next().map_or(Ok(()), |error| Err(error()))
        });
        (seen, last.map_err(|error| error.message))
    };
    assert_eq!(tries(&[]), (1, Ok(())));
    // The new pack is there, and then the old one is gone.
    assert_eq!(tries(&[churn, churn]), (3, Ok(())));
    assert_eq!(tries(&[churn, churn, churn]), (3, Err(churn().message)));
    assert_eq!(tries(&[invalid]), (1, Err(invalid().message)));
}

#[test]
fn merge3_seeded_git_oracle() {
    use crate::git::merge::merge3;
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    use rayon::prelude::*;
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    let root = std::env::temp_dir().join(format!("gf-merge3-4k-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();

    // Generate 4,000 seeded highly-repetitive 3-way merge cases deterministically.
    let mut seed = 0x1302_c029_u64;
    let mut random = |n: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 32) as usize % n
    };
    let vocab = [
        "}\n",
        "    let x = 1;\n",
        "    return x;\n",
        "pub fn f() {\n",
        "\n",
        "    if a {\n",
        "        b();\n",
    ];
    let cases: Vec<(usize, String, String, String)> = (0..4000)
        .map(|case| {
            let len = 10 + random(24);
            let lines: Vec<String> = if case % 2 == 0 {
                (0..len).map(|_| vocab[random(vocab.len())].to_owned()).collect()
            } else {
                (0..len).map(|i| format!("line {} {}\n", i % 6, random(4))).collect()
            };
            let mut change = |label: &str| {
                let mut side = lines.clone();
                for i in 0..=random(3) {
                    if side.is_empty() {
                        side.push(format!("{label} {i}\n"));
                        continue;
                    }
                    let pos = random(side.len());
                    let text = if random(2) == 0 {
                        vocab[random(vocab.len())].to_owned()
                    } else {
                        format!("{label} {i}\n")
                    };
                    match random(3) {
                        0 => side.insert(pos, text),
                        1 => {
                            side.remove(pos);
                        }
                        _ => side[pos] = text,
                    }
                }
                side.concat()
            };
            (case, lines.concat(), change("tip"), change("head"))
        })
        .collect();

    let clean = AtomicUsize::new(0);
    let conflict = AtomicUsize::new(0);
    let conservative = AtomicUsize::new(0);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build().unwrap();
    pool.install(|| {
        cases.par_iter().for_each(|(case, base, tip, head)| {
            let dir = root.join(format!("c{case}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("base"), base).unwrap();
            fs::write(dir.join("tip"), tip).unwrap();
            fs::write(dir.join("head"), head).unwrap();
            let spec = ChildSpec {
                exe: "git".into(),
                cwd: dir.clone(),
                args: ["merge-file", "-p", "tip", "base", "head"].map(String::from).to_vec(),
                env_overrides: vec![
                    ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                    ("GIT_CONFIG_GLOBAL".into(), dir.join("no-config").display().to_string()),
                ],
                stdout_limit: 65536,
                stderr_limit: 65536,
            };
            let git = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(10)).unwrap();
            let result = merge3(base.as_bytes(), tip.as_bytes(), head.as_bytes());
            let _ = fs::remove_dir_all(&dir);
            assert!(matches!(git.exit_code, Some(0..=127)));
            if let Some(bytes) = result {
                assert_eq!(git.exit_code, Some(0), "unsafe clean result on case {case}");
                assert_eq!(bytes, git.stdout, "wrong clean merge on case {case}");
                clean.fetch_add(1, Ordering::Relaxed);
            } else if git.exit_code != Some(0) {
                conflict.fetch_add(1, Ordering::Relaxed);
            } else {
                conservative.fetch_add(1, Ordering::Relaxed);
            }
        });
    });
    fs::remove_dir_all(&root).unwrap();
    assert!(clean.load(Ordering::Relaxed) > 1000 && conflict.load(Ordering::Relaxed) > 500);

    // Carbon F3 exact 2-function Rust file with repeated `}\n`
    let f3_base = b"pub fn a() -> i32 {\n    let x = 1;\n    x\n}\n\npub fn b() -> i32 {\n    2\n}\n";
    let f3_tip = b"#[allow(dead_code)]\npub fn a() -> i32 {\n    let x = 1;\n    x\n}\n";
    let f3_head = b"pub fn a() -> i32 {\n    let x = 1;\n    #[allow(unused_parens)] (x + 1)\n}\n\npub fn b() -> i32 {\n    2\n}\n";
    let f3_want = b"#[allow(dead_code)]\npub fn a() -> i32 {\n    let x = 1;\n    #[allow(unused_parens)] (x + 1)\n}\n";
    assert_eq!(merge3(f3_base, f3_tip, f3_head).as_deref(), Some(f3_want.as_slice()));

    assert_eq!(merge3(b"a\nb\nc", b"A\nb\nc", b"a\nb\nC"), Some(b"A\nb\nC".to_vec()));
    assert!(merge3(b"a\nb\n", b"A\nb\n", b"a\nB\n").is_none());
    assert!(merge3(b"a\0b", b"t", b"h").is_none());
}

#[test]
fn remote_identity_canonical_keys_and_forks() {
    use super::remote;
    let dir = std::env::temp_dir().join(format!("gf-remote-id-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("repo");
    let bare = dir.join("origin.git");
    let fork = dir.join("fork.git");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&fork).unwrap();
    #[cfg(unix)]
    let link = {
        let l = dir.join("link.git");
        std::os::unix::fs::symlink(&bare, &l).unwrap();
        l
    };

    let gh = remote::parse("https://github.com/Org/Repo.git", &repo);
    for same in [
        "git@github.com:org/repo",
        "https://user:pass@GitHub.COM:443/org/repo/",
        "ssh://git@ssh.github.com:443/org//repo/.git",
        "https://github.com/org/%72epo.git/.",
    ] {
        assert!(gh.matches(&remote::parse(same, &repo)), "{same}");
    }
    assert!(!gh.matches(&remote::parse("https://github.com/fork/repo.git", &repo)));
    assert!(!gh.matches(&remote::parse("https://github.com:8443/org/repo.git", &repo)));

    let local = remote::parse(&bare.display().to_string(), &repo);
    let bare_uri_path = {
        let s = bare.display().to_string().replace('\\', "/");
        if s.starts_with('/') { s } else { format!("/{s}") }
    };
    for same in [
        format!("{}/", bare.display()),
        format!("{}/.", bare.display()),
        format!("file://{bare_uri_path}"),
        format!("file://localhost{bare_uri_path}/"),
        "../origin.git".into(),
        dir.join("origin").display().to_string(),
    ] {
        assert!(local.matches(&remote::parse(&same, &repo)), "{same}");
    }
    #[cfg(unix)]
    assert!(local.matches(&remote::parse(&link.display().to_string(), &repo)));
    assert!(!local.matches(&remote::parse(&fork.display().to_string(), &repo)));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn remote_identity_applies_insteadof_and_pushinsteadof() {
    use super::remote;
    let dir = std::env::temp_dir().join(format!("gf-insteadof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("repo");
    let bare = dir.join("remote.git");
    let fork = dir.join("fork.git");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&fork).unwrap();
    let base_prefix = format!("{}/", dir.display().to_string().replace('\\', "/"));

    // Longest-prefix insteadOf and pushInsteadOf precedence
    let instead = vec![
        ("https://wrong.example/".into(), vec!["alias:".into()]),
        (base_prefix.clone(), vec!["alias:sub/".into()]),
    ];
    let push_instead = vec![(base_prefix.clone(), vec!["alias:".into()])];
    assert_eq!(
        remote::rewrite_push("alias:sub/remote.git", &instead, &[]),
        format!("{base_prefix}remote.git")
    );
    // pushInsteadOf takes precedence over insteadOf even if insteadOf has a longer prefix
    assert_eq!(
        remote::rewrite_push("alias:sub/remote.git", &instead, &push_instead),
        format!("{base_prefix}sub/remote.git")
    );

    // Effective remote URLs parsed from real .git/config match bare path and reject genuine forks
    std::fs::create_dir_all(repo.join(".git/objects")).unwrap();
    std::fs::create_dir_all(repo.join(".git/refs")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        repo.join(".git/config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = alias:remote.git\n[url \"{base_prefix}\"]\n\tinsteadOf = alias:\n"
        ),
    )
    .unwrap();
    let admin = crate::git::admin::Admin::objects(&repo).unwrap();
    let bare_key = remote::parse(&bare.display().to_string(), &repo);
    let fork_key = remote::parse(&fork.display().to_string(), &repo);
    let eff = remote::effective_remote_urls(&admin.cfg, "origin");
    assert_eq!(eff.len(), 1, "no duplicate fetch URL when pushurl absent: {eff:?}");
    assert!(eff.iter().any(|u| bare_key.matches(&remote::parse(u, &repo))));
    assert!(!eff.iter().any(|u| fork_key.matches(&remote::parse(u, &repo))));

    // pushInsteadOf alone also matches push URL
    std::fs::write(
        repo.join(".git/config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = alias:remote.git\n[url \"{base_prefix}\"]\n\tpushInsteadOf = alias:\n"
        ),
    )
    .unwrap();
    let admin_push = crate::git::admin::Admin::objects(&repo).unwrap();
    let eff_push = remote::effective_remote_urls(&admin_push.cfg, "origin");
    assert!(eff_push.iter().any(|u| bare_key.matches(&remote::parse(u, &repo))));
    assert!(!eff_push.iter().any(|u| fork_key.matches(&remote::parse(u, &repo))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn remote_identity_insteadof_tiebreak_matches_git_semantics() {
    use super::remote;
    let dir = std::env::temp_dir().join(format!("gf-insteadof-r3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("repo");
    let t_dir = dir.join("t");
    let f_dir = dir.join("f");
    let t_bare = t_dir.join("remote.git");
    let f_bare = f_dir.join("remote.git");
    for d in [&repo, &t_bare, &f_bare] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::create_dir_all(repo.join(".git/objects")).unwrap();
    std::fs::create_dir_all(repo.join(".git/refs")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let t_pfx = format!("{}/", t_dir.display().to_string().replace('\\', "/"));
    let f_pfx = format!("{}/", f_dir.display().to_string().replace('\\', "/"));
    let t_url = t_bare.display().to_string().replace('\\', "/");
    let f_url = f_bare.display().to_string().replace('\\', "/");
    let t_key = remote::parse(&t_url, &repo);
    let f_key = remote::parse(&f_url, &repo);

    // X4 / X4b / cross-section / X1..X3, X5, X7, X8 exact URL resolution & dedup
    let cases: Vec<(&str, String, Vec<String>, bool, bool)> = vec![
        (
            "X4_interleaved_insteadof",
            format!(
                "[url \"{t_pfx}\"]\n\tinsteadOf = zz:\n[url \"{f_pfx}\"]\n\tinsteadOf = al:\n[url \"{t_pfx}\"]\n\tinsteadOf = al:\n[remote \"origin\"]\n\turl = al:remote.git\n"
            ),
            vec![t_url.clone()],
            true,
            false,
        ),
        (
            "cross_push_then_insteadof",
            format!(
                "[url \"{t_pfx}\"]\n\tpushInsteadOf = zz:\n[url \"{f_pfx}\"]\n\tinsteadOf = al:\n[url \"{t_pfx}\"]\n\tinsteadOf = al:\n[remote \"origin\"]\n\turl = al:remote.git\n"
            ),
            vec![f_url.clone()],
            false,
            true,
        ),
        (
            "X1_pushinsteadof_beats_insteadof",
            format!(
                "[url \"{f_pfx}\"]\n\tinsteadOf = alias:\n[url \"{t_pfx}\"]\n\tpushInsteadOf = alias:\n[remote \"origin\"]\n\turl = alias:remote.git\n"
            ),
            vec![f_url.clone(), t_url.clone()],
            true,
            true,
        ),
        (
            "X2_pushurl_uses_insteadof_not_pushinsteadof",
            format!(
                "[url \"{t_pfx}\"]\n\tinsteadOf = al:\n[url \"{f_pfx}\"]\n\tpushInsteadOf = al:\n[remote \"origin\"]\n\turl = al:remote.git\n\tpushurl = al:remote.git\n"
            ),
            vec![t_url.clone()],
            true,
            false,
        ),
        (
            "X3_longest_prefix_short_first",
            format!(
                "[url \"{f_pfx}x/\"]\n\tinsteadOf = al:\n[url \"{t_pfx}\"]\n\tinsteadOf = al:x/\n[remote \"origin\"]\n\turl = al:x/remote.git\n"
            ),
            vec![t_url.clone()],
            true,
            false,
        ),
        (
            "X5_empty_url_base",
            format!(
                "[url \"\"]\n\tinsteadOf = al:\n[remote \"origin\"]\n\turl = al:{t_pfx}remote.git\n"
            ),
            vec![t_url.clone()],
            true,
            false,
        ),
        (
            "X7_exact_bare_path_alias",
            format!(
                "[url \"{t_url}\"]\n\tinsteadOf = myalias\n[remote \"origin\"]\n\turl = myalias\n"
            ),
            vec![t_url.clone()],
            true,
            false,
        ),
        (
            "X8_file_scheme_insteadof",
            format!(
                "[url \"file://{t_pfx}\"]\n\tinsteadOf = fl:\n[remote \"origin\"]\n\turl = fl:remote.git\n"
            ),
            vec![format!("file://{t_url}")],
            true,
            false,
        ),
    ];

    for (name, extra, expect_eff, expect_t, expect_f) in cases {
        std::fs::write(
            repo.join(".git/config"),
            format!("[core]\n\trepositoryformatversion = 0\n{extra}"),
        )
        .unwrap();
        let admin = crate::git::admin::Admin::objects(&repo).unwrap();
        let eff = remote::effective_remote_urls(&admin.cfg, "origin");
        assert_eq!(eff, expect_eff, "{name}: effective_remote_urls mismatch");
        assert_eq!(
            eff.iter().any(|u| t_key.matches(&remote::parse(u, &repo))),
            expect_t,
            "{name}: target match mismatch; eff={eff:?}"
        );
        assert_eq!(
            eff.iter().any(|u| f_key.matches(&remote::parse(u, &repo))),
            expect_f,
            "{name}: fork match mismatch; eff={eff:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
