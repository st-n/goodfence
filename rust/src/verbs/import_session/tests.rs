//! The repository on the disk that the tests of the import commands share.
#![allow(clippy::disallowed_methods)] // Git makes the repositories.
use crate::authority::{FILES, local::{FileState, LocalPin, PIN_FILE}};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

pub struct Project {
    /// For files beside the repository.
    pub dir: PathBuf,
    pub root: PathBuf,
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub fn write(path: &Path, text: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

impl Project {
    /// A folder with these files, and no Git.
    pub fn with(files: &[(&str, &str)]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("gf-import-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = crate::custody::paths::plain(std::env::temp_dir().canonicalize().unwrap()).join(name);
        let project = Self { root: dir.join("repo"), dir };
        files.iter().for_each(|(path, text)| project.put(path, text));
        project
    }

    /// Makes it a repository with one commit.
    pub fn init(&self) {
        self.git(&["init", "-q", "-b", "main"]);
        for (key, value) in [("user.name", "Fixture"), ("user.email", "fixture@example.invalid"), ("core.autocrlf", "false"), ("commit.gpgsign", "false")] {
            self.git(&["config", key, value]);
        }
        self.commit();
    }

    pub fn git(&self, args: &[&str]) {
        let done = Command::new("git").args(args).current_dir(&self.root).env("GIT_CONFIG_GLOBAL", self.dir.join("none")).env("GIT_CONFIG_NOSYSTEM", "1").output();
        assert!(done.unwrap().status.success(), "git {args:?}");
    }

    pub fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "x"]);
    }

    pub fn put(&self, path: &str, text: impl AsRef<[u8]>) {
        write(&self.root.join(path), text);
    }

    pub fn policy(&self) -> String {
        fs::read_to_string(self.root.join(FILES[0])).unwrap()
    }

    /// Writes down the policy files as those that a person accepted.
    pub fn accept(&self) {
        let files: Vec<_> = FILES.iter().map(|path| fs::read(self.root.join(path)).ok()).collect();
        let states = std::array::from_fn(|i| match &files[i] {
            Some(bytes) => FileState::Regular { bytes, executable: false },
            None => FileState::VerifiedAbsent,
        });
        write(&self.root.join(".git").join(PIN_FILE), LocalPin::snapshot(states).encode().unwrap());
    }
}
