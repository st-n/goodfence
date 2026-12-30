use std::sync::atomic::{AtomicU64, Ordering};
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) fn next_temp_name() -> String {
    format!(".gf-tmp-{}-{}", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// Whether a run that has ended gave a file this name. On Windows only the name counts: there nobody can delete a file
/// that a run still writes.
pub(crate) fn is_left_behind(name: &str) -> bool {
    let Some((run, count)) = name.strip_prefix(".gf-tmp-").and_then(|rest| rest.split_once('-')) else { return false };
    let (Ok(run), Ok(count)) = (run.parse::<i32>(), count.parse::<u64>()) else { return false };
    // Signal 0 only asks. For a process of somebody else the error is another one.
    #[cfg(unix)]
    let has_ended = unsafe { libc::kill(run, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    #[cfg(windows)]
    let has_ended = true;
    has_ended && name == format!(".gf-tmp-{run}-{count}")
}
