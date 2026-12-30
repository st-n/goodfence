#![forbid(unsafe_code)]

//! Witness cache, frozen snapshot verification, and lease policy engine (owned by Lane L).

pub(crate) mod cli;
pub(crate) mod engine;
mod output;
pub mod snapshot;
pub mod verdict;
pub(crate) mod witness;
use crate::types::FenceResult;
pub use engine::{LeaseCheckArgs, LeaseCheckOutput};

pub fn run_lease_check(args: &LeaseCheckArgs) -> FenceResult<LeaseCheckOutput> {
    match (&args.snapshot_handle, &args.snapshot_manifest) {
        (None, None) => engine::live(args),
        (Some(handle), Some(path)) => snapshot::check_inherited(args, handle, path),
        _ => Err(snapshot::mismatch()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    use crate::types::ErrorKind;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime};

    fn run(cwd: &Path, exe: &str, args: &[&str]) -> String {
        let spec = ChildSpec {
            exe: exe.into(),
            cwd: cwd.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env_overrides: vec![
                ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ],
            stdout_limit: 8192,
            stderr_limit: 8192,
        };
        let result = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(10)).unwrap();
        assert_eq!(
            result.exit_code,
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn fixture() -> (Fixture, LeaseCheckArgs) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let name = format!("lease-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
        let tmp = std::env::temp_dir().canonicalize().unwrap().join(name);
        fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
        let dir = Fixture(tmp);
        let root = dir.0.join("repo");
        fs::create_dir(&root).unwrap();
        run(&root, "git", &["init", "-q", "-b", "main"]);
        let data = root.join("tracked");
        fs::write(&data, b"text").unwrap();
        fs::File::open(data)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(30))
            .unwrap();
        run(&root, "git", &["add", "tracked"]);
        run(
            &root,
            "git",
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "base",
            ],
        );
        let key = dir.0.join(".gf-snapshot-key");
        fs::write(&key, [42; 32]).unwrap();
        chmod(&key, 0o600);
        let lease_file = dir.0.join("external.toml");
        // Keep identical authenticated bytes across the mid-read swap.
        let policy = "schema=1\nbase='HEAD'\nallow_globs=['**']\n";
        fs::write(&lease_file, format!("{policy}{}", " ".repeat(9000))).unwrap();
        chmod(&lease_file, 0o644);
        let args = args_in(&dir.0);
        (dir, args)
    }

    fn args_in(dir: &Path) -> LeaseCheckArgs {
        LeaseCheckArgs {
            root: dir.join("repo"),
            lease_file: dir.join("external.toml"),
            json: true,
            verify_hash: false,
            strict_host: false,
            no_cache: false,
            snapshot_handle: None,
            snapshot_manifest: None,
        }
    }

    fn both_readers(change: impl Fn(&LeaseCheckArgs)) {
        // Sealing also hits the Git oracle's process-wide lease_recheck hook.
        #[cfg(feature = "failpoints")]
        let _serial = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, args) = fixture();
        let (image, tag) = snapshot::seal(&args, [7; 32]).unwrap();
        change(&args);
        let live = run_lease_check(&args);
        let frozen = image.check(&args, &tag);
        #[cfg(feature = "failpoints")]
        crate::failpoints::clear_all();
        for (reader, result) in [("live", live), ("snapshot", frozen)] {
            assert!(
                matches!(&result, Err(e) if e.kind == ErrorKind::UnsafeAcl && e.code == "goodfence-lease-acl"),
                "{reader}: {result:?}"
            );
        }
    }

    #[test]
    fn lease_rejects_group_writable_leaf() {
        both_readers(|a| chmod(&a.lease_file, 0o664));
    }

    #[test]
    fn lease_rejects_multiple_links() {
        both_readers(|a| fs::hard_link(&a.lease_file, a.lease_file.with_extension("link")).unwrap());
    }

    #[test]
    fn lease_rejects_sticky_parent() {
        both_readers(|a| chmod(a.lease_file.parent().unwrap(), 0o1777));
    }

    #[cfg(feature = "failpoints")]
    fn first_chunk(path: &Path, hook: crate::failpoints::HookFn) {
        use std::os::unix::fs::MetadataExt;
        let st = fs::metadata(path).unwrap();
        crate::failpoints::install(format!("first_chunk:{}:{}", st.dev(), st.ino()), hook);
    }

    #[cfg(feature = "failpoints")]
    #[test]
    fn lease_swap_during_read_checks_unlinked_handle() {
        both_readers(|a| {
            let path = &a.lease_file;
            let second = path.with_extension("second");
            let third = path.with_extension("third");
            // Each reader loses its held link while the path continues to
            // name a valid, single-link lease.
            fs::copy(path, &second).unwrap();
            fs::copy(path, &third).unwrap();
            for (source, replacement) in [(path, second.clone()), (&second, third)] {
                let target = path.clone();
                first_chunk(source, Box::new(move |_| fs::rename(&replacement, &target).unwrap()));
            }
        });
    }

    #[cfg(feature = "failpoints")]
    #[test]
    fn lease_refuses_unsafe_leaf_before_reading() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        let read = Arc::new(AtomicBool::new(false));
        both_readers(|a| {
            chmod(&a.lease_file, 0o646);
            let flag = read.clone();
            first_chunk(&a.lease_file, Box::new(move |_| flag.store(true, Ordering::SeqCst)));
        });
        assert!(!read.load(Ordering::SeqCst), "read an unsafe lease before rejecting it");
    }

    #[test]
    fn lease_cache_environment_veto() {
        if let Ok(opens) = std::env::var("GF_TEST_WITNESS_OPENS") {
            let args = args_in(&std::env::current_dir().unwrap());
            assert_eq!(
                run_lease_check(&args).unwrap().opens_count,
                opens.parse::<u64>().unwrap()
            );
            return;
        }
        let (dir, _args) = fixture();
        let exe = std::env::current_exe().unwrap();
        let thread = std::thread::current();
        let check = |env: &str, opens| {
            let output = run(
                &dir.0,
                "/usr/bin/env",
                &[
                    "-u",
                    "CI",
                    "-u",
                    "GOODFENCE_NO_CACHE",
                    env,
                    &format!("GF_TEST_WITNESS_OPENS={opens}"),
                    exe.to_str().unwrap(),
                    "--exact",
                    thread.name().unwrap(),
                    "--nocapture",
                ],
            );
            assert!(output.contains("1 passed"), "{env}: {output}");
        };
        let cached = || {
            fs::read_dir(&dir.0)
                .unwrap()
                .any(|e| e.unwrap().file_name().as_encoded_bytes().starts_with(b".gf-witness-"))
        };
        let vetoes = ["CI=1", "CI=false", "GOODFENCE_NO_CACHE=1"];
        for env in vetoes {
            check(env, 1);
            assert!(!cached(), "unexpected witness with {env}");
        }
        check("CI=", 1);
        assert!(cached());
        check("GOODFENCE_NO_CACHE=0", 0);
        // A populated witness must also be ignored on every veto path.
        for env in vetoes {
            check(env, 1);
        }
    }
}
