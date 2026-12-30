//! OS process groups and Windows kill-on-close jobs shared with the Stop deadline.

use crate::types::{ErrorKind, FenceError, FenceResult};
use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::{
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::CommandExt,
};
use std::process::{Child, Command, ExitStatus};
#[cfg(unix)]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{CREATE_SUSPENDED, ResumeThread};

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

/// What a process and its children agree on. On Unix a child still shares this memory before it runs its program: it
/// writes down its group and then looks at `ended`. A parent that ends sets `ended` and then reads the groups. So
/// whichever is second sees the other, and no child starts unseen.
pub(super) struct Family {
    ended: AtomicBool,
    #[cfg(unix)]
    parent: u32,
    /// The groups of the running children once more, for a signal handler that cannot take the lock of `TREES`.
    #[cfg(unix)]
    groups: [AtomicI32; 8],
}

/// The place of a child that did not write down its group yet.
#[cfg(unix)]
const STARTING: i32 = 1;

static FAMILY: OnceLock<&Family> = OnceLock::new();

/// Call this before a signal handler that needs it is installed.
#[cfg(unix)]
pub(super) fn family() -> &'static Family {
    FAMILY.get_or_init(|| {
        let new = Family { ended: AtomicBool::new(false), parent: std::process::id(), groups: [const { AtomicI32::new(0) }; 8] };
        let (access, kind) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANON);
        let shared = unsafe { libc::mmap(std::ptr::null_mut(), size_of::<Family>(), access, kind, -1, 0) };
        if shared == libc::MAP_FAILED {
            return Box::leak(Box::new(new)); // Then only the parent writes down the group.
        }
        // SAFETY: the new pages are aligned, large enough and never unmapped.
        unsafe {
            shared.cast::<Family>().write(new);
            &*shared.cast::<Family>()
        }
    })
}

/// This process joins a job that ends with its last handle, so every child is born into it and ends with this process,
/// however that ends. A system that refuses leaves the job of each child.
#[cfg(windows)]
fn family() -> &'static Family {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    FAMILY.get_or_init(|| {
        if let Ok(job) = create_job()
            && unsafe { AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) } != 0
        {
            let _open_until_the_end = job.into_raw_handle();
        }
        Box::leak(Box::new(Family { ended: AtomicBool::new(false) }))
    })
}

/// For a process that ends at once. Windows ends the children with the last handle of their job.
pub(super) fn kill_groups() {
    #[cfg(unix)]
    if let Some(family) = FAMILY.get() {
        if std::process::id() != family.parent {
            // A child that did not run its program yet has the handlers of its parent, but not its task.
            unsafe { libc::_exit(2) };
        }
        family.ended.store(true, Ordering::SeqCst);
        for group in &family.groups {
            let group = group.load(Ordering::SeqCst);
            if group > STARTING {
                unsafe { libc::kill(-group, libc::SIGKILL) };
            }
        }
    }
}

/// For a command that owes nobody an answer: a signal that ends it ends its children first. It still dies of the signal.
pub(crate) fn end_children_too() {
    #[cfg(unix)]
    {
        extern "C" fn end(signal: libc::c_int) {
            kill_groups();
            unsafe {
                libc::signal(signal, libc::SIG_DFL);
                libc::raise(signal);
            }
        }
        family();
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            unsafe {
                let mut old = std::mem::zeroed::<libc::sigaction>();
                // What was ignored at the start stays ignored.
                if libc::sigaction(signal, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_DFL {
                    libc::signal(signal, end as extern "C" fn(libc::c_int) as libc::sighandler_t);
                }
            }
        }
    }
}

/// A host that ignores `SIGCHLD` passes that on. The kernel then reaps every child itself, so its exit code is lost and
/// its number can belong to another process. Call this before the first child and the first thread.
pub fn keep_exit_codes() {
    #[cfg(unix)]
    unsafe {
        let mut action = std::mem::zeroed::<libc::sigaction>();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) == 0
            && (action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0)
        {
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        }
    }
}

static TREES: Mutex<Vec<Tree>> = Mutex::new(Vec::new());

fn registry() -> MutexGuard<'static, Vec<Tree>> {
    TREES.lock().unwrap_or_else(|e| e.into_inner())
}

/// One-way latch for the lifetime of the Stop process.
pub fn block_new_spawns() {
    family().ended.store(true, Ordering::SeqCst);
}

/// Signal every registered group without waiting on the worker or its children.
/// Call block_new_spawns first at the process deadline.
pub fn kill_registered_trees() {
    for tree in registry().iter() {
        tree.terminate();
    }
    kill_groups();
}

/// The guard unregisters its tree before reaping, so a reused pid cannot
/// remain a deadline target. Never hold the registry lock over spawn or wait.
pub struct ChildGuard {
    child: Child,
    registered: bool,
    #[cfg(unix)]
    lost: bool,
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
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    // Another reaper was here. The number may name a stranger now, so nothing may signal it.
                    self.unregister();
                    self.lost = true;
                }
                return Err(error);
            }
            Ok(unsafe { status.si_pid() } != 0)
        }
        #[cfg(windows)]
        {
            Ok(self.child.try_wait()?.is_some())
        }
    }

    fn unregister(&mut self) -> Option<Tree> {
        if !std::mem::take(&mut self.registered) {
            return None;
        }
        #[cfg(unix)]
        if let Ok(pid) = i32::try_from(self.pid()) {
            let _ = family().groups.iter().find(|g| g.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok());
        }
        let mut active = registry();
        let index = active.iter().position(|t| t.pid == self.pid())?;
        Some(active.swap_remove(index))
    }

    pub(crate) fn finish(&mut self) -> io::Result<ExitStatus> {
        if let Some(tree) = self.unregister() {
            tree.terminate();
        }
        #[cfg(unix)]
        if self.lost {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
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
        return Err(io_err(
            "goodfence-job-limit",
            "SetInformationJobObject failed",
        ));
    }
    Ok(job)
}

/// Stable std::process::Child exposes the process handle but not the
/// primary thread handle. Require exactly one thread in the suspended child
/// and check ownership again after opening it, before allowing any resume.
#[cfg(windows)]
fn suspended_thread(pid: u32) -> FenceResult<OwnedHandle> {
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
        System::{Diagnostics::ToolHelp::*, Threading::*},
    };
    let failed = || {
        io_err(
            "goodfence-job-thread",
            "cannot identify suspended child thread",
        )
    };
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(failed());
    }
    // Snapshot and thread handles are exclusively owned, including on error.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut next = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
    let mut tid = None;
    while next != 0 {
        if entry.th32OwnerProcessID == pid && tid.replace(entry.th32ThreadID).is_some() {
            return Err(failed());
        }
        next = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
    }
    if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
        return Err(failed());
    }
    let rights = THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME;
    let raw = unsafe { OpenThread(rights, 0, tid.ok_or_else(failed)?) };
    if raw.is_null() {
        return Err(failed());
    }
    let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
    if unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != pid {
        return Err(failed());
    }
    Ok(thread)
}

#[cfg(windows)]
fn assign_suspended(job: &OwnedHandle, child: &Child) -> FenceResult<OwnedHandle> {
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(io_err(
            "goodfence-job-assign",
            "AssignProcessToJobObject failed",
        ));
    }
    suspended_thread(child.id())
}

/// Spawn in a new process group or job. The second latch check, under the
/// registration lock, covers a deadline that fired while spawn was in flight.
pub fn spawn_isolated(cmd: &mut Command) -> FenceResult<ChildGuard> {
    let blocked = || {
        io_err(
            "goodfence-spawn-blocked",
            "Stop deadline prevents new children",
        )
    };
    let family = family();
    if family.ended.load(Ordering::SeqCst) {
        return Err(blocked());
    }
    #[cfg(unix)]
    let place = {
        let free = |g: &&AtomicI32| g.compare_exchange(0, STARTING, Ordering::SeqCst, Ordering::SeqCst).is_ok();
        let place = family.groups.iter().find(free);
        let stop_here = crate::failpoints::after_fork("child_forked");
        // SAFETY: the child only uses atomics and makes one system call. It has its own group by then.
        unsafe {
            cmd.process_group(0).pre_exec(move || {
                stop_here();
                if let Some(place) = place {
                    place.store(libc::getpid(), Ordering::SeqCst);
                }
                let ended = family.ended.load(Ordering::SeqCst);
                if ended { Err(io::Error::from_raw_os_error(libc::ECANCELED)) } else { Ok(()) }
            });
        }
        place
    };
    #[cfg(windows)]
    let job = {
        let job = create_job()?;
        // CommandExt replaces all caller flags and has no getter. Callers
        // must supply a flag-free Command. Combine any future flags here
        // with CREATE_SUSPENDED so assignment always precedes execution.
        cmd.creation_flags(CREATE_SUSPENDED);
        job
    };
    let started = cmd.spawn();
    #[cfg(unix)]
    if let Some(place) = place {
        let group = started.as_ref().ok().and_then(|child| i32::try_from(child.id()).ok());
        place.store(group.unwrap_or(0), Ordering::SeqCst);
    }
    let mut child = started.map_err(|e| io_err("goodfence-spawn", e.to_string()))?;
    crate::failpoints::hit_by_env("child_started");
    #[cfg(windows)]
    let thread = match assign_suspended(&job, &child) {
        Ok(thread) => thread,
        Err(error) => {
            // Assignment can fail before the job owns the process.
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    let tree = Tree {
        pid: child.id(),
        #[cfg(windows)]
        job,
    };
    let mut active = registry();
    if family.ended.load(Ordering::SeqCst) {
        drop(active);
        tree.terminate();
        let _ = child.kill();
        let _ = child.wait();
        return Err(blocked());
    }
    active.push(tree);
    let guard = ChildGuard {
        child,
        registered: true,
        #[cfg(unix)]
        lost: false,
    };
    drop(active);
    // Register before releasing the primary thread. An intervening deadline
    // can now terminate the whole job. Guard drop also reaps on resume failure.
    #[cfg(windows)]
    if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
        return Err(io_err(
            "goodfence-job-resume",
            "unexpected primary thread suspend count",
        ));
    }
    Ok(guard)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Only the process of its own ends with this code, so a run without the test is not taken for a good one.
    const ALL_HELD: i32 = 77;

    /// A process has few places for groups, and here every test shares them. So this one runs in a process of its own.
    #[test]
    fn a_child_that_somebody_else_reaped_is_never_signalled() {
        const ALONE: &str = "GOODFENCE_TEST_REAPED_CHILD";
        if std::env::var_os(ALONE).is_some() {
            reap_a_child_behind_its_guard();
            std::process::exit(ALL_HELD);
        }
        let name = "sys::proc::tests::a_child_that_somebody_else_reaped_is_never_signalled";
        let mut run = crate::supervisor::spawn_isolated_exec(
            &std::env::current_exe().unwrap(), &["--exact".into(), name.into(), "--nocapture".into()],
            std::path::Path::new("/"), &[(ALONE.into(), "1".into())],
            std::process::Stdio::null(), std::process::Stdio::null(), std::process::Stdio::inherit(),
        ).unwrap();
        while !run.has_exited().unwrap() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(run.finish().unwrap().code(), Some(ALL_HELD));
    }

    fn reap_a_child_behind_its_guard() {
        let mut guard = crate::supervisor::spawn_isolated_exec(
            std::path::Path::new("true"), &[], std::path::Path::new("/"), &[],
            std::process::Stdio::null(), std::process::Stdio::null(), std::process::Stdio::null(),
        ).unwrap();
        let pid = guard.pid();
        let known = || {
            let group = i32::try_from(pid).unwrap();
            (registry().iter().any(|t| t.pid == pid), family().groups.iter().any(|g| g.load(Ordering::SeqCst) == group))
        };
        assert_eq!(known(), (true, true));
        let mut status = 0;
        assert!(unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) } > 0);
        assert_eq!(guard.has_exited().unwrap_err().raw_os_error(), Some(libc::ECHILD));
        assert_eq!(known(), (false, false));
        assert_eq!(guard.finish().unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }
}
