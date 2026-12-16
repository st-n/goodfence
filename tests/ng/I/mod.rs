#![forbid(unsafe_code)]

//! Wave 1 Lane I integration tests (`R/sys`, `R/custody`, `T2`, `QF2`, `QA-M3-1`, `QA-M3-3`, `QA-M4-4`, `QA-M5-1`).

mod test_acl;
mod test_paths;
mod test_walk_and_sys;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gf_ng_i_{tag}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        }
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
