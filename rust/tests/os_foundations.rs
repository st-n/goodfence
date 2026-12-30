#![forbid(unsafe_code)]
//! Exercise real inherited handles in fresh processes without changing the test runner's stdin.
#[path = "../src/supervisor/process.rs"]
mod process;

use goodfence_native::sys::stdin_is_interactive_tty;
use std::{
    env,
    fs::File,
    process::{Command, Stdio},
};

fn reenter() -> Command {
    let mut cmd = process::command(env::current_exe().unwrap());
    cmd.args([
        "--exact",
        std::thread::current().name().unwrap(),
        "--nocapture",
    ]);
    cmd
}

#[test]
fn stdin_rejects_pipes_and_redirected_files() {
    const PROBE: &str = "GOODFENCE_TEST_STDIN";
    if env::var_os(PROBE).is_some() {
        assert!(!stdin_is_interactive_tty());
        println!("observed redirected input");
        return;
    }
    let file = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    for stdin in [Stdio::piped(), Stdio::from(file), Stdio::null()] {
        let output = reenter()
            .env(PROBE, "1")
            .env("MSYSTEM", "MINGW64")
            .stdin(stdin)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("observed redirected input"));
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use goodfence_native::sys::proc::{kill_registered_trees, spawn_isolated};
    use std::{
        fs,
        os::windows::{fs::OpenOptionsExt, process::CommandExt},
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
        thread,
        time::{Duration, Instant},
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            loop {
                let seq = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = env::temp_dir().join(format!("gf-{label}-{}-{seq}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create {}: {e}", path.display()),
                }
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn eventually(mut test: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !test() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for descendant"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn registered_job_terminates_a_live_grandchild() {
        const ROLE: &str = "GOODFENCE_TEST_JOB_ROLE";
        match env::var(ROLE).as_deref() {
            Ok("child") => {
                // Ordinary spawn, without creating a second kill-on-close job.
                let status = reenter().env(ROLE, "grandchild").status().unwrap();
                panic!("grandchild exited before job termination: {status}");
            }
            Ok("grandchild") => {
                let _held = File::options()
                    .write(true)
                    .create_new(true)
                    .share_mode(0)
                    .open("held")
                    .unwrap();
                fs::write("ready", b"live").unwrap();
                thread::sleep(Duration::from_secs(45));
                return;
            }
            _ => {}
        }
        let dir = Scratch::new("job");
        // It is ended before its summary. In the log of the real run that would look like a program that broke off.
        let mut child = spawn_isolated(reenter().env(ROLE, "child").current_dir(&dir.0).stdout(Stdio::null())).unwrap();
        eventually(|| dir.0.join("ready").is_file());
        let held = dir.0.join("held");
        // A real sharing violation proves the descendant is running. Its
        // exclusive handle must be released long before the watchdog expires.
        assert_eq!(File::open(&held).unwrap_err().raw_os_error(), Some(32));
        kill_registered_trees();
        eventually(|| File::open(&held).is_ok());
        child.kill_tree();
    }

    /// Something from outside ends a program between the start of its child and the job of that child. The child cannot
    /// run yet, but the exclusive handle that it was born with shows whether it is there.
    #[cfg(feature = "failpoints")]
    #[test]
    fn a_program_that_is_ended_while_its_child_starts_takes_it_with_it() {
        const ROLE: &str = "GOODFENCE_TEST_STARTING_ROLE";
        if env::var(ROLE).is_ok() {
            let held = File::options().write(true).create_new(true).share_mode(0).open("held").unwrap();
            let _child = spawn_isolated(reenter().env(ROLE, "child").stdout(held));
            return;
        }
        let dir = Scratch::new("starting");
        let mut starter = reenter()
            .env(ROLE, "starter")
            .env("GOODFENCE_FAILPOINT_SPEC", "child_started=trace,child_started=sleep:5000")
            .current_dir(&dir.0)
            .stdout(Stdio::null())
            .stderr(File::create(dir.0.join("log")).unwrap())
            .spawn()
            .unwrap();
        eventually(|| fs::read_to_string(dir.0.join("log")).is_ok_and(|log| log.contains("reached: child_started")));
        let held = dir.0.join("held");
        assert_eq!(File::open(&held).unwrap_err().raw_os_error(), Some(32));
        starter.kill().unwrap();
        starter.wait().unwrap();
        eventually(|| File::open(&held).is_ok());
    }

    #[test]
    fn emitted_unicode_stop_commands_run_in_windows_launchers() {
        let dir = Scratch::new("shell");
        let exe = dir.0.join("José café O'Neil & [team] + @#~.exe");
        fs::copy(env!("CARGO_BIN_EXE_goodfence"), &exe).unwrap();
        for shell in ["cmd", "powershell", "pwsh", "git-bash"] {
            let config = process::command(&exe)
                .args([
                    "hook",
                    "stop-config",
                    "--host",
                    "antigravity",
                    "--shell",
                    shell,
                ])
                .output()
                .unwrap();
            assert!(config.status.success(), "{shell}: {config:?}");
            let doc: serde_json::Value = serde_json::from_slice(&config.stdout).unwrap();
            let hook = doc["goodfence-stop"]["Stop"][0]["command"]
                .as_str()
                .unwrap();
            let launch = || match shell {
                "cmd" => {
                    let mut cmd = process::command("cmd.exe");
                    cmd.args(["/d", "/s", "/c"]).raw_arg(format!("\"{hook}\""));
                    cmd
                }
                "git-bash" => {
                    let git = PathBuf::from(env::var_os("ProgramFiles").unwrap())
                        .join("Git/bin/bash.exe");
                    let mut bash = process::command(git);
                    bash.args(["--noprofile", "--norc", "-c", hook]);
                    bash
                }
                _ => {
                    let mut ps = process::command(format!("{shell}.exe"));
                    ps.args(["-NoProfile", "-NonInteractive", "-Command", hook]);
                    ps
                }
            };
            let stop = || {
                let output = launch()
                    .current_dir(&dir.0)
                    .env("GOODFENCE_STATE_DIR", dir.0.join(shell))
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{shell}: {output:?}");
                let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                (answer, output)
            };
            // No message came in, so nothing was checked. The agent reads only the answer and hears it there once.
            let (first, output) = stop();
            assert!(first["reason"].as_str().is_some_and(|told| told.contains("this work was NOT checked")), "{shell}: {output:?}");
            let (second, output) = stop();
            assert_eq!(second, serde_json::json!({}), "{shell}: {output:?}");
        }
    }
}
