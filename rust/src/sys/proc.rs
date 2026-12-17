//! OS process groups and Windows kill-on-close jobs shared with the Stop deadline.

use crate::types::{ErrorKind, FenceError, FenceResult};
use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};

fn io_err(code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, code, msg)
}

struct Tree {
    pid: u32,
    #[cfg(windows)]
    job: OwnedHandle,
}

impl Tree {
    fn terminate(&self) {
        #[cfg(unix)]
        if let Ok(pgid) = libc::pid_t::try_from(self.pid)
            && pgid > 1
        {
            // A negative pid addresses just the isolated process group.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        #[cfg(windows)]
        unsafe {
            TerminateJobObject(self.job.as_raw_handle(), 1);
        }
    }
}

static BLOCKED: AtomicBool = AtomicBool::new(false);
static TREES: Mutex<Vec<Tree>> = Mutex::new(Vec::new());

fn registry() -> MutexGuard<'static, Vec<Tree>> {
    TREES.lock().unwrap_or_else(|e| e.into_inner())
}

/// One-way latch for the lifetime of the Stop process.
pub fn block_new_spawns() {
    BLOCKED.store(true, Ordering::SeqCst);
}

/// Signal every registered group without waiting on the worker or its children.
/// Call block_new_spawns first at the process deadline.
pub fn kill_registered_trees() {
    for tree in registry().iter() {
        tree.terminate();
    }
}

/// The guard unregisters its tree before reaping, so a reused pid cannot
/// remain a deadline target. Never hold the registry lock over spawn or wait.
pub struct ChildGuard {
    child: Child,
    registered: bool,
}

impl ChildGuard {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub(crate) fn has_exited(&mut self) -> io::Result<bool> {
        #[cfg(unix)]
        {
            // WNOWAIT pins the group leader until the last pipe drain and kill.
            let mut status = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            let rc = unsafe { libc::waitid(libc::P_PID, self.pid(), &mut status, flags) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { status.si_pid() } != 0)
        }
        #[cfg(windows)]
        {
            Ok(self.child.try_wait()?.is_some())
        }
    }

    pub(crate) fn finish(&mut self) -> io::Result<ExitStatus> {
        if self.registered {
            let mut active = registry();
            if let Some(index) = active.iter().position(|t| t.pid == self.pid()) {
                active.swap_remove(index).terminate();
            }
            self.registered = false;
        }
        let _ = self.child.kill();
        self.child.wait()
    }

    pub fn kill_tree(&mut self) {
        let _ = self.finish();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.registered {
            self.kill_tree();
        }
    }
}

#[cfg(windows)]
fn create_job() -> FenceResult<OwnedHandle> {
    let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if handle.is_null() {
        return Err(io_err("goodfence-job-create", "CreateJobObjectW failed"));
    }
    // The new job has exactly one owner, including on early returns.
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        )
    };
    if ok == 0 {
        return Err(io_err("goodfence-job-limit", "SetInformationJobObject failed"));
    }
    Ok(job)
}

/// Spawn in a new process group or job. The second latch check, under the
/// registration lock, covers a deadline that fired while spawn was in flight.
pub fn spawn_isolated(cmd: &mut Command) -> FenceResult<ChildGuard> {
    let blocked = || io_err("goodfence-spawn-blocked", "Stop deadline prevents new children");
    if BLOCKED.load(Ordering::SeqCst) {
        return Err(blocked());
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    let job = create_job()?;
    let mut child = cmd.spawn().map_err(|e| io_err("goodfence-spawn", e.to_string()))?;
    #[cfg(windows)]
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io_err("goodfence-job-assign", "AssignProcessToJobObject failed"));
    }
    let tree = Tree {
        pid: child.id(),
        #[cfg(windows)]
        job,
    };
    let mut active = registry();
    if BLOCKED.load(Ordering::SeqCst) {
        drop(active);
        tree.terminate();
        let _ = child.kill();
        let _ = child.wait();
        return Err(blocked());
    }
    active.push(tree);
    Ok(ChildGuard {
        child,
        registered: true,
    })
}
