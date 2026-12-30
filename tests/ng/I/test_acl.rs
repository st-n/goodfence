#![forbid(unsafe_code)]

use crate::custody::acl::{
    assert_confined, canonicalize_windows_path_key, evaluate_windows_acl,
};
use crate::types::ErrorKind;
#[cfg(unix)]
use crate::{
    custody::{acl::{check_host_acls, is_sticky_temp_mode}, ng_i_tests::TempDirGuard},
    sys::SafeDirHandle,
    types::CanonicalRootKey,
};

#[test]
fn sec03_windows_volume_guid_alias_rejection_and_sibling_allow() {
    let vol_a = r"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
    let vol_b = r"\\?\Volume{99999999-8888-7777-6666-555555555555}\";

    for unresolved in [None, Some(r"\\?\drive:c\"), Some(r"\\?\Volume{bad}\")] {
        let e = canonicalize_windows_path_key(r"C:\Dev\Repo", unresolved).unwrap_err();
        assert_eq!((e.kind, e.code), (ErrorKind::ForbiddenAlias, "goodfence-sec03-volume-guid"));
    }
    let forb_repo = canonicalize_windows_path_key(r"C:\Dev\Repo", Some(vol_a)).expect("canonicalize C:");
    let subst_x_alias = canonicalize_windows_path_key(r"X:\dev\repo", Some(vol_a)).expect("canonicalize X:");
    let subst_x_nested = canonicalize_windows_path_key(r"\\?\X:\DEV\REPO\state", Some(vol_a)).expect("canonicalize \\?\\X:");
    let guid_alias = canonicalize_windows_path_key(
        r"\\?\Volume{11111111-2222-3333-4444-555555555555}\dev\repo\sub",
        None,
    )
    .expect("canonicalize Volume GUID");

    assert_eq!(forb_repo, subst_x_alias);
    assert_eq!(assert_confined(&subst_x_alias, std::slice::from_ref(&forb_repo)).unwrap_err().kind, ErrorKind::ForbiddenAlias);
    assert_eq!(assert_confined(&subst_x_nested, std::slice::from_ref(&forb_repo)).unwrap_err().kind, ErrorKind::ForbiddenAlias);
    assert_eq!(assert_confined(&guid_alias, std::slice::from_ref(&forb_repo)).unwrap_err().kind, ErrorKind::ForbiddenAlias);

    // UNC canonicalization & alias detection.
    let forb_unc = canonicalize_windows_path_key(r"\\?\UNC\FileSrv\Work\Repo", None).expect("unc1");
    let alias_unc = canonicalize_windows_path_key(r"\\filesrv\work\repo\nested", None).expect("unc2");
    assert_eq!(assert_confined(&alias_unc, &[forb_unc]).unwrap_err().kind, ErrorKind::ForbiddenAlias);

    // Sibling on the SAME volume MUST be allowed (including prefix-trap `repo-other`).
    let sibling_state = canonicalize_windows_path_key(r"X:\dev\state", Some(vol_a)).expect("sibling state");
    let sibling_prefix = canonicalize_windows_path_key(r"C:\dev\repo-other", Some(vol_a)).expect("sibling prefix");
    assert_confined(&sibling_state, std::slice::from_ref(&forb_repo)).expect("sibling state allowed");
    assert_confined(&sibling_prefix, std::slice::from_ref(&forb_repo)).expect("prefix-trap sibling allowed");

    // Different volume GUID with identical path components is distinct and allowed.
    let other_vol = canonicalize_windows_path_key(r"D:\dev\repo", Some(vol_b)).expect("vol B");
    assert_confined(&other_vol, &[forb_repo]).expect("different volume allowed");
}

#[test]
fn windows_acl_ladder_s1511_warning_and_strict_host_denial() {
    // Only a volume root may carry this grant outside strict mode.
    assert_eq!(evaluate_windows_acl(r"C:\dev", true, true, false, false, false).unwrap_err().kind, ErrorKind::UnsafeAcl);
    let warn = evaluate_windows_acl(r"C:\", true, true, false, false, false)
        .expect("default mode allows inherited S-1-5-11 Modify with warning")
        .expect("warning must be emitted");
    assert!(warn.contains(r#"icacls "C:\""#));
    assert!(warn.contains("/inheritancelevel:d"));
    assert!(warn.contains("/remove:g *S-1-5-11"));

    // --strict-host denies inherited S-1-5-11 Modify.
    let err_strict = evaluate_windows_acl(r"C:\", true, true, false, false, true).unwrap_err();
    assert_eq!(err_strict.kind, ErrorKind::UnsafeAcl);

    // Sensitive leaf denies inherited S-1-5-11 Modify even without --strict-host.
    let err_leaf = evaluate_windows_acl(r"C:\dev\.goodfence\config.toml", true, true, false, true, false).unwrap_err();
    assert_eq!(err_leaf.kind, ErrorKind::UnsafeAcl);

    // Broad write or untrusted owner always denied.
    assert_eq!(evaluate_windows_acl(r"C:\dev", false, false, false, false, false).unwrap_err().kind, ErrorKind::UnsafeAcl);
    assert_eq!(evaluate_windows_acl(r"C:\dev", true, false, true, false, false).unwrap_err().kind, ErrorKind::UnsafeAcl);

    // Clean owner-only DACL passes with zero warnings.
    assert_eq!(evaluate_windows_acl(r"C:\dev", true, false, false, false, true).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn sticky_temp_ceiling_broken_inner_git_and_sec02_bits() {
    use std::os::unix::fs::PermissionsExt;

    assert!(is_sticky_temp_mode(0o041_777));
    assert!(is_sticky_temp_mode(0o1_777));
    assert!(!is_sticky_temp_mode(0o040_777)); // world-writable without sticky bit
    assert!(!is_sticky_temp_mode(0o041_755)); // sticky without world-writable bit

    let tmp = TempDirGuard::new("acl_sec02");
    let shared = tmp.path.join("shared_sticky");
    let inner = shared.join("inner");
    let repo = inner.join("repo");
    let policy_leaf = repo.join("config.toml");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(&policy_leaf, "schema = 1\n").unwrap();

    // Configure generalized sticky temp ceiling (0o1777) with a broken .git marker directly in it.
    std::fs::write(shared.join(".git"), "broken-ceiling-marker").unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&policy_leaf, std::fs::Permissions::from_mode(0o644)).unwrap();

    // Positive control: ascent stops at sticky `shared`, skips `shared/.git`, passes strict host!
    let root_h = SafeDirHandle::open_root(&repo).expect("open clean repo");
    let rep = check_host_acls(&root_h, &[policy_leaf.as_path()], true).expect("clean repo + sticky ceiling passes");
    assert!(rep.warnings.is_empty());

    // Broken inner `.git` file inside non-sticky `inner` MUST be rejected!
    let inner_git = inner.join(".git");
    std::fs::write(&inner_git, "not-a-valid-gitdir").unwrap();
    std::fs::set_permissions(&inner_git, std::fs::Permissions::from_mode(0o644)).unwrap();
    let broken_err = check_host_acls(&root_h, &[], false).unwrap_err();
    assert_eq!(broken_err.kind, ErrorKind::CustodyEscape);
    assert_eq!(broken_err.code, "goodfence-broken-git-marker");
    std::fs::remove_file(&inner_git).unwrap();
    check_host_acls(&root_h, &[], false).expect("recovers after removing broken inner .git");

    // The private-group exception never covers sensitive leaves or lease directories.
    for dir in [&repo, &inner] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(crate::custody::acl::check_lease_parent(&root_h, false).unwrap_err().kind, ErrorKind::UnsafeAcl);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::fs::set_permissions(&policy_leaf, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(check_host_acls(&root_h, &[policy_leaf.as_path()], true).unwrap_err().code, "goodfence-sec02-group-writable");
    std::fs::set_permissions(&policy_leaf, std::fs::Permissions::from_mode(0o644)).unwrap();

    // SEC-02: reject 0o002 (world-writable) separately on repo, ancestor, and sensitive leaf.
    std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o757)).unwrap();
    let w_err = check_host_acls(&root_h, &[], false).unwrap_err();
    assert_eq!(w_err.kind, ErrorKind::UnsafeAcl);
    assert_eq!(w_err.code, "goodfence-sec02-world-writable");
    std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert_eq!(check_host_acls(&root_h, &[], false).unwrap_err().code, "goodfence-sec02-world-writable");
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::set_permissions(&policy_leaf, std::fs::Permissions::from_mode(0o646)).unwrap();
    assert_eq!(check_host_acls(&root_h, &[policy_leaf.as_path()], true).unwrap_err().code, "goodfence-sec02-world-writable");
    std::fs::set_permissions(&policy_leaf, std::fs::Permissions::from_mode(0o644)).unwrap();

    // Full recovery after restoring permissions.
    check_host_acls(&root_h, &[policy_leaf.as_path()], true).expect("full ACL ladder recovery");

    // Real Unix CanonicalRootKey confinement test (self/child denied, sibling allowed).
    let sibling = inner.join("sibling_state");
    std::fs::create_dir_all(&sibling).unwrap();
    let sib_h = SafeDirHandle::open_root(&sibling).unwrap();
    let repo_key: CanonicalRootKey = root_h.canonical_root_key().unwrap();
    let sib_key: CanonicalRootKey = sib_h.canonical_root_key().unwrap();
    assert_confined(&sib_key, std::slice::from_ref(&repo_key)).expect("Unix sibling allowed");
    assert_eq!(assert_confined(&repo_key, std::slice::from_ref(&repo_key)).unwrap_err().kind, ErrorKind::ForbiddenAlias);
}

#[cfg(target_os = "linux")]
mod private_group {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, chown};

    #[test]
    fn matching_unassigned_ids_do_not_establish_membership() {
        // Linux reserves (uid_t)-1 and (gid_t)-1. Exercise the NSS entry
        // point, including any fallback outside the injected lookup logic.
        assert!(!crate::sys::is_upg_group(u32::MAX, u32::MAX));
    }

    fn check_walk(gid: u32, accepted: bool) {
        let tmp = TempDirGuard::new("repo_upg");
        let root = tmp.path.join("root");
        let marker = root.join(".git");
        let head = marker.join("HEAD");
        fs::create_dir_all(&marker).unwrap();
        fs::write(&head, "ref: refs/heads/main\n").unwrap();
        fs::set_permissions(&head, fs::Permissions::from_mode(0o644)).unwrap();
        let repo = SafeDirHandle::open_root(&root).unwrap();
        let dirs = [&root, &tmp.path, &marker];
        for dir in dirs {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for dir in dirs {
            chown(dir, None, Some(gid)).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o775)).unwrap();
            for strict in [false, true] {
                // Strict mode encounters .git as both a leaf and HEAD's parent.
                let result = check_host_acls(&repo, &[&marker, &head], strict);
                if accepted {
                    result.unwrap();
                } else {
                    let e = result.unwrap_err();
                    assert_eq!(e.code, "goodfence-sec02-group-writable");
                    assert!(e.message.ends_with(dir.to_str().unwrap()), "{e}");
                }
            }
            assert!(crate::custody::acl::check_lease_parent(&repo, false).is_err());
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn primary_gid() -> u32 {
        let uid = crate::sys::current_euid().to_string();
        fs::read_to_string("/etc/passwd").unwrap().lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.nth(2)? != uid { return None; }
            fields.next()?.parse().ok()
        }).expect("test account must have a local passwd entry")
    }

    #[test]
    fn verified_group_accepts_root_ancestor_and_git_dir() {
        check_walk(primary_gid(), true);
    }

    #[test]
    fn private_group_relief_stops_at_the_repository_git_directory() {
        let tmp = TempDirGuard::new("upg_scope");
        let root = tmp.path.join("repo");
        let marker = root.join(".git");
        let head = marker.join("HEAD");
        let ancestor_marker = tmp.path.join(".git");
        let gid = primary_gid();
        fs::create_dir_all(&marker).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o755)).unwrap();
        let repo = SafeDirHandle::open_root(&root).unwrap();
        let refuse = |path: &std::path::Path, mode, strict| {
            chown(path, None, Some(gid)).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            let e = check_host_acls(&repo, &[path], strict).unwrap_err();
            assert_eq!(e.code, "goodfence-sec02-group-writable");
            assert!(e.message.ends_with(path.to_str().unwrap()), "{e}");
        };
        fs::create_dir(&ancestor_marker).unwrap();
        refuse(&ancestor_marker, 0o775, false);
        fs::remove_dir(ancestor_marker).unwrap();
        fs::write(&head, "ref: refs/heads/main\n").unwrap();
        refuse(&head, 0o664, true);
        fs::remove_file(head).unwrap();
        fs::remove_dir(&marker).unwrap();
        fs::write(&marker, "gitdir: ../admin\n").unwrap();
        refuse(&marker, 0o664, false);
    }

    #[test]
    fn supplementary_group_refuses_root_ancestor_and_git_dir() {
        let primary = primary_gid();
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let groups = status.lines().find_map(|line| line.strip_prefix("Groups:")).unwrap();
        let Some(gid) = groups.split_whitespace().map(|s| s.parse::<u32>().unwrap()).find(|&g| g != primary) else {
            eprintln!("reproducer: rerun with a supplementary group such as users to test non-private group writes");
            return;
        };
        check_walk(gid, false);
    }
}

#[test]
fn windows_foreign_write_uses_allow_aces_and_volume_root_only() {
    use crate::custody::metadata::windows_acl::{DIR_MASK, WRITE_MASK, WinAclInfo};
    let (owner, user) = ("S-1-5-18", "S-1-5-21-1234");
    let (au, custom) = ("S-1-5-11", "S-1-5-21-5678");
    let clean = WinAclInfo::new(owner, user, true);
    let acl = |kind, flags, access, sid| {
        let mut info = clean;
        info.observe(kind, flags, DIR_MASK, Some((access, sid)), owner, user);
        info
    };
    let root = |info: WinAclInfo| info.evaluate(r"D:\", false, false);
    let repo = |info: WinAclInfo| info.evaluate(r"D:\code", false, false);
    assert!(root(WinAclInfo::new(owner, user, false)).is_err());
    for flags in [0, 0x10] {
        let foreign = acl(0, flags, 2, custom);
        assert!(root(foreign).is_err());
        assert!(repo(foreign).is_err());
        let mut auth = acl(0, flags, 2, au);
        assert!(root(auth.bind_volume(|| true)).unwrap().unwrap().contains("S-1-5-11"));
        assert!(root(auth.bind_volume(|| false)).is_err());
        assert!(auth.evaluate(r"\\?\C:\", false, false).unwrap().is_some());
        assert!(repo(auth).is_err());
        assert!(auth.evaluate(r"D:\", false, true).is_err());
        assert!(auth.evaluate(r"D:\", true, false).is_err());
        assert!(auth.evaluate(r"\\server\share\", false, false).is_err());
        auth.observe(0, 0, DIR_MASK, Some((2, custom)), owner, user);
        auth.observe(0, 0, DIR_MASK, Some((2, au)), owner, user);
        assert!(root(auth).is_err(), "AU must not hide another grant");
    }
    for kind in [1, 6, 10, 12] {
        let mut deny = acl(kind, 0, 2, custom);
        assert_eq!(repo(deny).unwrap(), None);
        deny.verify(false).unwrap();
        assert!(deny.verify_private(false).is_err());
        deny.observe(0, 0x10, DIR_MASK, Some((2, custom)), owner, user);
        assert!(repo(deny).is_err(), "a deny does not cancel an allow");

        let mut allow = acl(0, 0, 2, custom);
        allow.observe(kind, 0x10, DIR_MASK, Some((2, custom)), owner, user);
        assert!(repo(allow).is_err(), "an inherited deny must not cancel an earlier explicit allow");
    }
    for kind in [5, 9, 11, 255] {
        assert!(repo(acl(kind, 0, 0, custom)).is_err());
        assert_eq!(repo(acl(kind, 8, 2, custom)).unwrap(), None);
    }
    for sid in [owner, user, "S-1-3-4", "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"] {
        let allowed = acl(0, 0, WRITE_MASK, sid);
        assert_eq!(repo(allowed).unwrap(), None);
        allowed.verify_private(true).unwrap();
    }
    let mut info = acl(0, 0, 4, custom);
    info.verify(false).unwrap();
    assert!(info.verify_private(true).is_err());
    info.observe(0, 0, WRITE_MASK, Some((4, custom)), owner, user);
    assert!(info.verify_private(false).is_err());
}

#[cfg(unix)]
#[test]
fn repository_rejects_another_users_directory_even_with_matching_group_id() {
    let foreign = if crate::sys::current_euid() == 7 { 8 } else { 7 };
    let stat = crate::sys::PosixStatInfo { uid: foreign, gid: foreign, mode: 0o040775, dev: 1, ino: 2, has_list: false };
    let dir = std::path::Path::new("/home/other");
    let error = crate::custody::acl::check_posix_bits(dir, &stat, Some(dir)).unwrap_err();
    assert_eq!(error.code, "goodfence-acl-owner");
}

#[test]
fn legacy_session_acl_relief_only_covers_inherited_read_grants() {
    use crate::custody::metadata::windows_acl::{WRITE_MASK, WinAclInfo};
    let (user, other) = ("S-1-5-21-1234", "S-1-5-21-5678");
    let grant = |owner, flags, rights| {
        let mut acl = WinAclInfo::new(owner, user, true);
        acl.observe(0, flags, WRITE_MASK, Some((rights, other)), owner, user);
        acl
    };
    let inherited = grant(user, 0x10, 0x120089);
    inherited.verify_session_lock().unwrap();
    assert!(inherited.verify_private(true).is_err());
    for acl in [grant(user, 0, 1), grant(user, 0x10, 2), grant(other, 0x10, 1), WinAclInfo::new(user, user, false)] {
        assert!(acl.verify_session_lock().is_err());
    }
}

#[cfg(unix)]
#[test]
fn user_dir_resolves_links_without_refusing_shared_or_foreign_folders() {
    use crate::custody::acl::resolve_user_dir;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::Path;

    let tmp = TempDirGuard::new("user_dir");
    let base = tmp.path.canonicalize().unwrap();
    let mk = |p: &Path, mode| {
        std::fs::DirBuilder::new().mode(mode).recursive(true).create(p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let real = base.join("data/alice");
    mk(&real, 0o700);
    mk(&base.join("home"), 0o755);
    symlink(&real, base.join("home/alice")).unwrap();
    assert_eq!(resolve_user_dir(&base.join("home/alice")).unwrap(), real);

    // Parent is a link (like /home -> /var/home).
    symlink(base.join("data"), base.join("sym_home")).unwrap();
    assert_eq!(resolve_user_dir(&base.join("sym_home/alice")).unwrap(), real);

    // Shared folders (0777 parent, 0777 leaf, 2775 group-writable) resolve cleanly with and without links.
    for (dir, mode) in [("open/proj", 0o777), ("openself/proj", 0o777), ("grp/proj", 0o2775)] {
        let p = base.join(dir);
        let parent = p.parent().unwrap();
        mk(&p, if dir.starts_with("openself") { mode } else { 0o755 });
        if !dir.starts_with("openself") {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        assert_eq!(resolve_user_dir(&p).unwrap(), p);
        let link = base.join(format!("link_{}", dir.split('/').next().unwrap()));
        symlink(parent, &link).unwrap();
        assert_eq!(resolve_user_dir(&link.join("proj")).unwrap(), p);
    }

    // Missing path and symlink loop are refused cleanly.
    assert_eq!(resolve_user_dir(&base.join("missing")).unwrap_err().code, "goodfence-user-dir");
    symlink(base.join("loop_b"), base.join("loop_a")).unwrap();
    symlink(base.join("loop_a"), base.join("loop_b")).unwrap();
    assert_eq!(resolve_user_dir(&base.join("loop_a")).unwrap_err().code, "goodfence-user-dir");
}
