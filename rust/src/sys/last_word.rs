//! The answer of a Stop hook that dies or hangs. It is prepared while the program is well, and sent from the panic hook
//! or a signal handler without a lock, an allocation or a buffered stream.
//!
//! `SIGKILL`, a damaged heap that overwrites the prepared answer, and a host that kills the hook first stay silent.

use std::io::Write;
use std::panic::Location;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};
use std::time::Duration;

/// A file that proves the answer. It is written after it.
#[derive(Debug)]
pub(crate) struct Note {
    path: os::Name,
    /// The folders above it that do not exist yet, the outermost first.
    folders: Vec<os::Name>,
    text: String,
}

impl Note {
    pub(crate) fn new(path: &Path, text: String) -> Option<Self> {
        let mut folders = Vec::new();
        // The two folders of the notes may be deleted until then.
        for (_, folder) in path.ancestors().skip(1).enumerate().take_while(|(i, folder)| *i < 2 || !folder.exists()) {
            folders.push(os::name(folder)?);
        }
        folders.reverse();
        Some(Self { path: os::name(path)?, folders, text })
    }
}

#[derive(Debug)]
pub(crate) struct Answer {
    pub note: Option<Note>,
    /// For stdout. At most one pipe buffer, so that a write that may start does not block.
    pub record: Vec<u8>,
    /// One line without its end for stderr, after stdout.
    pub log: Vec<u8>,
    /// The exit code once stdout has the whole answer. It is 2 otherwise.
    pub code: i32,
}

/// The answers for a program that failed, and for one that is late.
#[derive(Debug)]
pub(crate) struct LastWord {
    pub failed: Answer,
    pub late: Answer,
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
static SPEAKING: AtomicBool = AtomicBool::new(false);
static WORD: AtomicPtr<LastWord> = AtomicPtr::new(null_mut());
static CODE: AtomicI32 = AtomicI32::new(2);

/// Whether this process is a Stop hook that installed its last word. The library never does that to its caller.
pub(crate) fn installed() -> bool {
    INSTALLED.load(Ordering::SeqCst)
}

/// Whether work on the main thread ends in time without another thread that watches it.
pub(crate) fn ends_a_hang() -> bool {
    cfg!(unix) && installed()
}

/// Replaces the prepared answer. The old one stays in memory, because a handler may be reading it.
pub(crate) fn prepare(word: LastWord) {
    if installed() {
        WORD.store(Box::into_raw(Box::new(word)), Ordering::SeqCst);
    }
}

/// Writes the regular answer, all of it or nothing. Until the reader has room the prepared one stays. Then no signal
/// gets between the claim and the write, and once the answer is out a late fault must not change its meaning.
pub(crate) fn answer(record: &[u8], code: i32, patience: Duration) -> bool {
    if !os::has_room(1, patience) {
        return false;
    }
    os::undisturbed(|| {
        if SPEAKING.swap(true, Ordering::SeqCst) {
            finish();
        }
        let written = os::put(1, record);
        crate::failpoints::hit_by_env("answer_written");
        if written {
            CODE.store(code, Ordering::SeqCst);
        }
        written
    })
}

/// One write of the whole text once the reader has room for it, or none. That needs no thread that waits for the pipe.
pub(crate) fn write(fd: i32, bytes: &[u8], patience: Duration) -> bool {
    os::has_room(fd, patience) && os::put(fd, bytes)
}

/// Somebody else has the word. This may be the thread that has it, hit by a second fault.
fn finish() -> ! {
    os::wait();
    os::exit(CODE.load(Ordering::SeqCst))
}

/// Only the first caller speaks. Any other thread waits for the end of the process.
fn speak(late: bool, place: Option<&Location>) -> ! {
    if SPEAKING.swap(true, Ordering::SeqCst) {
        finish();
    }
    super::proc::kill_groups();
    crate::failpoints::hit_by_env("last_word");
    os::limit_speech();
    // SAFETY: `prepare` leaks every word, so a pointer that was stored stays valid and is never written again.
    let Some(word) = (unsafe { WORD.swap(null_mut(), Ordering::SeqCst).as_ref() }) else {
        os::exit(CODE.load(Ordering::SeqCst));
    };
    let answer = if late { &word.late } else { &word.failed };
    // The host reads stdout, so nothing goes before it: a note proves the answer, and stderr may be full.
    let written = write(1, &answer.record, Duration::from_millis(200));
    if let Some(note) = answer.note.as_ref().filter(|_| written) {
        os::create(&note.folders, &note.path, &note.text);
    }
    let mut line = [0u8; 1024];
    let mut free = &mut line[..1023];
    let _ = free.write_all(&answer.log);
    // The place in the program is no text from the repository. What does not fit is cut.
    let _ = place.map(|p| write!(free, " ({}:{})", p.file(), p.line()));
    let used = 1023 - free.len();
    line[used] = b'\n';
    write(2, &line[..=used], Duration::from_millis(100));
    os::exit(if written { answer.code } else { 2 });
}

#[cfg(unix)]
mod os {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;

    pub(super) type Name = CString;

    pub(super) fn name(path: &Path) -> Option<Name> {
        CString::new(path.as_os_str().as_bytes()).ok()
    }

    const FAULTS: [libc::c_int; 7] = [
        libc::SIGABRT, libc::SIGBUS, libc::SIGFPE, libc::SIGILL, libc::SIGSEGV, libc::SIGSYS, libc::SIGTRAP,
    ];
    const LIMITS: [libc::c_int; 2] = [libc::SIGALRM, libc::SIGXCPU];
    /// These do not end a process. Every other signal does.
    const HARMLESS: &[libc::c_int] = &[
        libc::SIGCHLD, libc::SIGCONT, libc::SIGSTOP, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU, libc::SIGURG, libc::SIGWINCH,
        #[cfg(target_vendor = "apple")]
        libc::SIGINFO,
    ];
    #[cfg(target_os = "linux")]
    const LAST_SIGNAL: libc::c_int = 64;
    #[cfg(not(target_os = "linux"))]
    const LAST_SIGNAL: libc::c_int = 31;

    /// The speaker needs less than this.
    pub(super) fn wait() {
        unsafe { libc::poll(std::ptr::null_mut(), 0, 1_000) };
    }

    pub(super) fn exit(code: i32) -> ! {
        unsafe { libc::_exit(code) }
    }

    fn alarm(after: Duration) {
        let mut timer = unsafe { std::mem::zeroed::<libc::itimerval>() };
        timer.it_value.tv_sec = after.as_secs() as libc::time_t;
        timer.it_value.tv_usec = after.subsec_micros() as libc::suseconds_t;
        unsafe { libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()) };
    }

    /// Holds back every signal to this thread. Returns what was held back before.
    fn hold_signals() -> libc::sigset_t {
        unsafe {
            let (mut set, mut old) = (std::mem::zeroed::<libc::sigset_t>(), std::mem::zeroed::<libc::sigset_t>());
            libc::sigfillset(&mut set);
            libc::pthread_sigmask(libc::SIG_SETMASK, &set, &mut old);
            old
        }
    }

    pub(super) fn undisturbed<T>(work: impl FnOnce() -> T) -> T {
        let old = hold_signals();
        let done = work();
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()) };
        done
    }

    /// A dead file system or a full pipe can block the last word too. Then the default action of the alarm ends it.
    pub(super) fn limit_speech() {
        // A second signal on this thread would cut the answer off.
        hold_signals();
        // An alarm that is already waiting would end the process without its answer. To ignore it drops it.
        alarm(Duration::ZERO);
        unsafe {
            libc::signal(libc::SIGALRM, libc::SIG_IGN);
            libc::signal(libc::SIGALRM, libc::SIG_DFL);
            let mut only = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut only);
            libc::sigaddset(&mut only, libc::SIGALRM);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &only, std::ptr::null_mut());
        }
        alarm(Duration::from_millis(600));
    }

    pub(super) fn create(folders: &[Name], path: &Name, text: &str) -> bool {
        for folder in folders {
            unsafe { libc::mkdir(folder.as_ptr(), 0o700) };
        }
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(path.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return false;
        }
        unsafe { libc::write(fd, text.as_ptr().cast(), text.len()) == text.len() as isize }
    }

    pub(super) fn has_room(fd: libc::c_int, patience: Duration) -> bool {
        let mut ready = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        unsafe { libc::poll(&mut ready, 1, patience.as_millis() as libc::c_int) == 1 && ready.revents & libc::POLLOUT != 0 }
    }

    pub(super) fn put(fd: libc::c_int, bytes: &[u8]) -> bool {
        unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) == bytes.len() as isize }
    }

    pub(super) fn means_late(signal: i32) -> bool {
        !FAULTS.contains(&signal)
    }

    /// `within` is the time after which the hook counts as hung, whatever its threads do.
    pub(super) fn install(within: Duration, on_signal: extern "C" fn(i32)) {
        unsafe {
            let mut action = std::mem::zeroed::<libc::sigaction>();
            action.sa_sigaction = on_signal as libc::sighandler_t;
            // The runtime gives each thread a stack of its own for signals, so an overflow can still be reported.
            action.sa_flags = libc::SA_ONSTACK;
            libc::sigfillset(&mut action.sa_mask);
            let mut fatal = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut fatal);
            for signal in (1..=LAST_SIGNAL).filter(|signal| !HARMLESS.contains(signal)) {
                let mut old = std::mem::zeroed::<libc::sigaction>();
                // Some numbers are not in use.
                let known = libc::sigaction(signal, std::ptr::null(), &mut old) == 0;
                let ours = FAULTS.contains(&signal) || LIMITS.contains(&signal);
                if !known || old.sa_sigaction == libc::SIG_IGN && !ours {
                    continue; // The host outlives this signal, for example with its terminal, and so does its hook.
                }
                libc::sigaction(signal, &action, std::ptr::null_mut());
                libc::sigaddset(&mut fatal, signal);
            }
            // The host may have blocked them, and a blocked alarm never comes.
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &fatal, std::ptr::null_mut());
            // A write over the file size limit is then an error like any other.
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        alarm(within);
    }
}

#[cfg(windows)]
mod os {
    use std::io::Write;
    use std::path::Path;
    use std::time::Duration;

    pub(super) type Name = std::path::PathBuf;

    pub(super) fn name(path: &Path) -> Option<Name> {
        Some(path.to_path_buf())
    }

    pub(super) fn wait() {
        std::thread::sleep(Duration::from_secs(1));
    }

    pub(super) fn exit(code: i32) -> ! {
        std::process::exit(code)
    }

    pub(super) fn limit_speech() {}

    pub(super) fn undisturbed<T>(work: impl FnOnce() -> T) -> T {
        work()
    }

    /// A pipe cannot be asked here, so the caller takes the risk of a write that blocks.
    pub(super) fn has_room(_fd: i32, _patience: Duration) -> bool {
        true
    }

    pub(super) fn create(folders: &[Name], path: &Name, text: &str) -> bool {
        for folder in folders {
            let _ = std::fs::create_dir(folder);
        }
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(path);
        file.and_then(|mut file| file.write_all(text.as_bytes())).is_ok()
    }

    /// The handle without the stream of the library, whose lock the dying thread may hold.
    pub(super) fn put(fd: i32, bytes: &[u8]) -> bool {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
        let handle = unsafe { GetStdHandle(if fd == 1 { STD_OUTPUT_HANDLE } else { STD_ERROR_HANDLE }) };
        // The process still owns the handle, so it must not be closed here.
        let mut file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(handle) });
        file.write_all(bytes).is_ok()
    }

    pub(super) fn means_late(_signal: i32) -> bool {
        false
    }

    /// There are no signals of this kind, so only the panic hook and the wait of the main thread are left.
    pub(super) fn install(_within: Duration, _on_signal: extern "C" fn(i32)) {}
}

extern "C" fn on_signal(signal: i32) {
    speak(os::means_late(signal), None);
}

/// For the command `hook stop` only: from here on a panic, a fatal signal and an engine that hangs for longer than
/// `within` give the prepared answer, at first this one.
pub(crate) fn install(within: Duration, first: LastWord) {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    prepare(first);
    #[cfg(unix)]
    super::proc::family();
    std::panic::set_hook(Box::new(|panic| speak(false, panic.location())));
    os::install(within, on_signal);
}
