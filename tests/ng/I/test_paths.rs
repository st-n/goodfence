#![forbid(unsafe_code)]

use crate::custody::paths::{
    matches_posix_glob, matches_security_glob, reject_hostile_os_path, validate_os_path_component, validate_repo_path_component, validate_tree_paths,
};
use crate::sys::SafeDirHandle;
use crate::types::ErrorKind;
use std::path::Path;

#[test]
fn bad_name_matrix_rejected_and_clean_twin_accepted() {
    let bad_components = [
        "", ".", "..", ".git", ".GIT", ".Git",
        "CON", "con", "CON.rs", "CON.txt", "NUL", "NUL.rs", "NUL.txt", "NUL .txt",
        "PRN", "AUX", "aux.src", "CONIN$", "CONOUT$", "CLOCK$",
        "COM1", "COM9.rs", "com¹.py", "LPT1", "LPT9.log",
        "foo ", "bar.", "leaf.", "dir ",
        "a:stream", "a.py:Zone.Identifier", "x\u{FF1A}data",
        "PROGRA~1", "RUNNER~1.py", "GIT~1", "file~12.txt",
        "bidi\u{202E}rs",
        "a/b", r"a\b", "nul\0byte",
    ];
    for comp in bad_components {
        let err = validate_repo_path_component(comp)
            .err()
            .unwrap_or_else(|| panic!("expected rejection for {comp:?}"));
        assert_eq!(err.kind, ErrorKind::UnsafePathName, "unexpected kind for {comp:?}: {err}");
    }

    let good_components = [
        "src", "lib.rs", "README.md", "Cargo.toml", "Cargo.lock",
        ".gitignore", ".gitattributes", ".goodfence", "backup~", "foo~bar.rs",
        "console.rs", "nullify.py", "com10.rs", "lpt10.log", "auxiliary.c",
        // Git stores these like any other name. Only the calls to Windows refuse them, see `validate_os_path_component`.
        "bad\x07bell", "bad\x1fctrl", "bad\x7fdel", "tab\there.py", "line\nbreak.py",
    ];
    for comp in good_components {
        validate_repo_path_component(comp).unwrap_or_else(|e| panic!("clean twin {comp:?} rejected: {e}"));
        let control = comp.contains(char::is_control);
        assert_eq!(validate_os_path_component(comp).is_err(), control, "{comp:?}");
    }
}

#[test]
fn tree_paths_detect_case_nfkc_and_file_dir_collisions() {
    let colliding_pairs: &[(&str, &str)] = &[
        ("App/x.rs", "app/y.rs"),
        ("src/Foo.rs", "src/foo.rs"),
        ("\u{212A}.txt", "K.txt"),       // Kelvin sign NFKC -> K
        ("é/a.py", "e\u{0301}/b.py"),    // NFC vs NFD
        ("ß.rs", "ss.rs"),               // Unicode casefold
        ("\u{FF33}\u{FF32}\u{FF23}/a.rs", "src/b.rs"), // Fullwidth SRC
        ("dir", "dir/child.rs"),         // file/dir collision
    ];
    for &(left, right) in colliding_pairs {
        let err = validate_tree_paths(&[left.to_owned(), right.to_owned()])
            .err()
            .unwrap_or_else(|| panic!("expected collision for ({left:?}, {right:?})"));
        assert_eq!(err.kind, ErrorKind::UnsafePathName);
    }

    validate_tree_paths(&[
        "src/lib.rs".into(),
        "src/custody/paths.rs".into(),
        ".goodfence/config.toml".into(),
        "Cargo.lock".into(),
    ])
    .expect("clean tree should pass");
}

#[test]
fn security_globs_fold_universally_while_posix_globs_preserve_case() {
    let guard_globs = vec![
        "src/*.py".to_owned(),
        ".goodfence/**".to_owned(),
        "**/Cargo.lock".to_owned(),
    ];
    // Fullwidth + mixed case path: security matcher folds, ordinary POSIX matcher does not.
    let folded_path = "\u{FF33}\u{FF32}\u{FF23}/Guard.PY";
    assert!(matches_security_glob(folded_path, &guard_globs));
    assert!(!matches_posix_glob(folded_path, &guard_globs));

    assert!(matches_security_glob(".GOODFENCE/Config.TOML", &guard_globs));
    assert!(!matches_posix_glob(".GOODFENCE/Config.TOML", &guard_globs));

    assert!(matches_security_glob("crates/core/CARGO.LOCK", &guard_globs));
    assert!(!matches_posix_glob("crates/core/CARGO.LOCK", &guard_globs));

    // Exact-case POSIX match still works when case matches.
    assert!(matches_posix_glob("src/guard.py", &guard_globs));
    assert!(matches_posix_glob("crates/core/Cargo.lock", &guard_globs));
    // `dir/**` does NOT match `dir` itself.
    assert!(!matches_security_glob(".goodfence", &[".goodfence/**".to_owned()]));
}

#[test]
fn hostile_unc_and_device_paths_refused_with_zero_opens() {
    let hostile = [
        r"\\host\share",
        r"\\host\share\repo",
        r"\\.\pipe\goodfence-trap",
        r"\\.\PhysicalDrive0",
        r"\\?\UNC\server\share\repo",
        r"\\?\pipe\trap",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        "//host/share/repo",
        "//./pipe/trap",
        r"/\host/share", r"\/host/share", r"/\.\pipe\trap", r"\/.\pipe\trap",
        r"\??\C:\Windows", "/??/C:/Windows", r"\\?\C:\dir\file:ads", r"\\?\C:\CON",
        r"\\?\Volume{not-a-guid}\repo", r"\\?\C:\..\repo", r"\\?\C:\a.\repo",
        r"\\?\Volume{11111111-2222-3333-4444-555555555555}\repo:ads",
        r"C:\dir\file:ads", r"C:\CON", r"C:\dir\a.\repo",
    ];
    for raw in hostile {
        let p = Path::new(raw);
        let e1 = reject_hostile_os_path(p)
            .err()
            .unwrap_or_else(|| panic!("expected hostile path refusal for {raw}"));
        assert_eq!(e1.kind, ErrorKind::ForbiddenAlias, "wrong kind for {raw}: {e1}");
        let e2 = SafeDirHandle::open_root(p)
            .err()
            .unwrap_or_else(|| panic!("open_root must refuse {raw}"));
        assert_eq!(e2.kind, ErrorKind::ForbiddenAlias, "open_root did not refuse before syscall for {raw}: {e2}");
    }
}

#[test]
fn python_nfkc_casefold_scalars() {
    use crate::custody::paths::fold_key;
    use sha2::{Digest, Sha256};
    assert_eq!(fold_key("ßẞςſİﬀᏸꭰᾀᾈᲀ"), "ssssσsi\u{307}ffᏰᎠἀιἀιв");
    assert_eq!(fold_key("A\u{30a}\u{1acf}\u{301}"), "å\u{1acf}\u{301}");
    let mut digest = Sha256::new();
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let folded = fold_key(c.encode_utf8(&mut [0; 4]));
        digest.update([u8::try_from(folded.len()).unwrap()]);
        digest.update(folded);
    }
    assert_eq!(blake3::Hash::from(<[u8; 32]>::from(digest.finalize())).to_hex().as_str(), include_str!("../B/fold_key.sha256").trim());
}
