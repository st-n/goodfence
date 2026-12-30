//! Every use of the home folder and of the folder for temporary files, against every state of that folder.
//!
//! A cell holds what goodfence 0.18.0 does there, measured through the finished program: the exit codes, what the use
//! shows, and every file that changed below the fixture, with its mode. `accepted` is a difference that the design asks
//! for, or that stands beside this subject, with its reason.
//!
//! A preloaded library stands in for the account (`getpwuid_r`), so that no cell can reach the real home folder; for
//! owners (the answers of `stat`) and for a drive without locks; and it lists every folder that the program asks for.
//!
//! The home folder and that of the account hold different content, so that a cell shows which one was read. A stop
//! answers `B` (held), `.` (a record that lets the agent go), `O` (handed to the owner) or `_` (nothing written).
#![cfg(target_os = "linux")] // The stand-in for the account is a preload.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Normal,
    OwnLink,
    ParentLink,
    LinkInOpen,
    BelowOpen,
    Unset,
    Empty,
    Gone,
    ReadOnly,
    /// `/home` as a link that the system made.
    SystemLink,
    /// A state folder of its own, safe, with the home folder below an open one.
    XdgOpen,
    /// The same without `HOME`.
    XdgUnset,
    /// `HOME` is empty and the account has no entry.
    NoAccount,
    /// The home folder lies on a drive that grants no lock.
    NoLocks,
    /// The folder through a link of the user, in a folder that a group with other members can write.
    LinkInGroup,
    /// The folder itself, below one that such a group can write.
    BelowGroup,
    /// The folder is the user's own, and everybody can add names to it.
    Shared,
}

use State::{BelowGroup, BelowOpen, Empty, Gone, LinkInGroup, LinkInOpen, NoAccount, NoLocks, Normal, OwnLink, ParentLink, ReadOnly};
use State::{Shared, SystemLink, Unset, XdgOpen, XdgUnset};

/// The order of the cells of the rows about the nine plain states.
const STATES: [State; 9] = [Normal, OwnLink, ParentLink, LinkInOpen, BelowOpen, Unset, Empty, Gone, ReadOnly];

/// Further states of the home folder, in the order of the cells of their rows.
const MORE: [State; 5] = [SystemLink, XdgOpen, XdgUnset, NoAccount, NoLocks];

struct Cell {
    published: &'static str,
    accepted: Option<(&'static str, &'static str)>,
}

const fn same(published: &'static str) -> Cell {
    Cell { published, accepted: None }
}

const fn accept(published: &'static str, ours: &'static str, why: &'static str) -> Cell {
    Cell { published, accepted: Some((ours, why)) }
}

const PROGRAM: &str = env!("CARGO_BIN_EXE_goodfence");

const ACCOUNT_STUB: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#define REAL(name, type) static type; if (!real) real = dlsym(RTLD_NEXT, name)
/* `GF_FOREIGN` names folders of another user, `GF_SYSTEM` folders and links of the system, `GF_GROUP` folders of a group
   that this user shares with others, all as `device:inode` words. */
static int listed(const char *name, dev_t dev, ino_t ino) {
    char *s = getenv(name), word[64];
    snprintf(word, sizeof word, " %llu:%llu ", (unsigned long long)dev, (unsigned long long)ino);
    return s && strstr(s, word);
}
static void own(dev_t dev, ino_t ino, uid_t *uid, gid_t *gid) {
    if (listed("GF_FOREIGN", dev, ino)) *uid = 4242;
    if (listed("GF_SYSTEM", dev, ino)) *uid = 0;
    if (listed("GF_GROUP", dev, ino)) *gid = 4242;
}
#define OWNER(name, params, args, buf) \
    int name params { \
        REAL(#name, int (*real) params); \
        int rc = real args; \
        if (rc == 0) own(buf->st_dev, buf->st_ino, &buf->st_uid, &buf->st_gid); \
        return rc; \
    }
OWNER(stat, (const char *p, struct stat *b), (p, b), b)
OWNER(stat64, (const char *p, struct stat64 *b), (p, b), b)
OWNER(lstat, (const char *p, struct stat *b), (p, b), b)
OWNER(lstat64, (const char *p, struct stat64 *b), (p, b), b)
OWNER(fstat, (int f, struct stat *b), (f, b), b)
OWNER(fstat64, (int f, struct stat64 *b), (f, b), b)
OWNER(fstatat, (int f, const char *p, struct stat *b, int g), (f, p, b, g), b)
OWNER(fstatat64, (int f, const char *p, struct stat64 *b, int g), (f, p, b, g), b)
/* A program built for an older glibc asks by these names. */
OWNER(__xstat, (int v, const char *p, struct stat *b), (v, p, b), b)
OWNER(__xstat64, (int v, const char *p, struct stat64 *b), (v, p, b), b)
OWNER(__lxstat, (int v, const char *p, struct stat *b), (v, p, b), b)
OWNER(__lxstat64, (int v, const char *p, struct stat64 *b), (v, p, b), b)
OWNER(__fxstat, (int v, int f, struct stat *b), (v, f, b), b)
OWNER(__fxstat64, (int v, int f, struct stat64 *b), (v, f, b), b)
OWNER(__fxstatat, (int v, int f, const char *p, struct stat *b, int g), (v, f, p, b, g), b)
OWNER(__fxstatat64, (int v, int f, const char *p, struct stat64 *b, int g), (v, f, p, b, g), b)
int statx(int f, const char *p, int g, unsigned int mask, struct statx *b) {
    REAL("statx", int (*real)(int, const char *, int, unsigned int, struct statx *));
    int rc = real(f, p, g, mask, b);
    if (rc == 0) {
        uid_t uid = b->stx_uid;
        gid_t gid = b->stx_gid;
        own(makedev(b->stx_dev_major, b->stx_dev_minor), b->stx_ino, &uid, &gid);
        b->stx_uid = uid;
        b->stx_gid = gid;
    }
    return rc;
}
/* Another user is faster: whoever opens the folder `GF_SWAP` gets `GF_SWAP_FOR`, and asked by name it is the old one again. */
static const char *swapped(int dir, const char *p, int flags) {
    char *from = getenv("GF_SWAP"), link[64], at[8300];
    if (!from || !(flags & O_DIRECTORY)) return NULL;
    if (p[0] == '/') {
        snprintf(at, sizeof at, "%s", p);
    } else {
        snprintf(link, sizeof link, "/proc/self/fd/%d", dir);
        ssize_t n = readlink(link, at, 4096);
        if (n < 0) return NULL;
        snprintf(at + n, sizeof at - n, "/%s", p);
    }
    return strcmp(at, from) ? NULL : getenv("GF_SWAP_FOR");
}
#define OPENAT(name) \
    int name(int dir, const char *p, int flags, ...) { \
        REAL(#name, int (*real)(int, const char *, int, ...)); \
        va_list ap; \
        va_start(ap, flags); \
        mode_t mode = flags & (O_CREAT | O_TMPFILE) ? va_arg(ap, mode_t) : 0; \
        va_end(ap); \
        const char *other = swapped(dir, p, flags); \
        return real(dir, other ? other : p, flags, mode); \
    }
OPENAT(openat)
OPENAT(openat64)
/* Every folder that the program asks for, made or not. */
static void asked(int dir, const char *p) {
    char *log = getenv("GF_MKDIR_LOG"), base[4096] = "", link[64], line[8300];
    int saved = errno;
    if (!log) return;
    if (p[0] != '/') {
        if (dir == AT_FDCWD) {
            if (!getcwd(base, sizeof base - 2)) base[0] = 0;
        } else {
            snprintf(link, sizeof link, "/proc/self/fd/%d", dir);
            ssize_t n = readlink(link, base, sizeof base - 2);
            base[n < 0 ? 0 : n] = 0;
        }
        strcat(base, "/");
    }
    int size = snprintf(line, sizeof line, "%s%s\n", base, p);
    int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        if (write(fd, line, size) != size) {}
        close(fd);
    }
    errno = saved;
}
int mkdir(const char *p, mode_t m) {
    REAL("mkdir", int (*real)(const char *, mode_t));
    asked(AT_FDCWD, p);
    int rc = real(p, m);
    /* Below `GF_STEAL` another user puts a link to `GF_STEAL_FOR` in the place of each new folder at once. */
    char *below = getenv("GF_STEAL"), old[4200];
    if (rc == 0 && below && !strncmp(p, below, strlen(below)) && strrchr(p, '/') == p + strlen(below)) {
        snprintf(old, sizeof old, "%s.old", p);
        if (rename(p, old) || symlink(getenv("GF_STEAL_FOR"), p)) abort();
    }
    return rc;
}
int mkdirat(int d, const char *p, mode_t m) {
    REAL("mkdirat", int (*real)(int, const char *, mode_t));
    asked(d, p);
    return real(d, p, m);
}
/* A network drive below `GF_NOLOCK` grants no lock. */
static int unlockable(int fd) {
    char *at = getenv("GF_NOLOCK"), link[64], path[4096];
    if (!at) return 0;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    return n > 0 && (path[n] = 0, strncmp(path, at, strlen(at)) == 0);
}
int flock(int fd, int op) {
    REAL("flock", int (*real)(int, int));
    if (!(op & LOCK_UN) && unlockable(fd)) return errno = ENOLCK, -1;
    return real(fd, op);
}
#define FCNTL(name) \
    int name(int fd, int cmd, ...) { \
        REAL(#name, int (*real)(int, int, ...)); \
        va_list ap; \
        va_start(ap, cmd); \
        void *arg = va_arg(ap, void *); \
        va_end(ap); \
        if ((cmd == F_SETLK || cmd == F_SETLKW || cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW) \
            && ((struct flock *)arg)->l_type != F_UNLCK && unlockable(fd)) return errno = ENOLCK, -1; \
        return real(fd, cmd, arg); \
    }
FCNTL(fcntl)
FCNTL(fcntl64)
/* `GF_ACCOUNT_HOME` is the home folder of the account; `-` says that the account has no entry. */
int getpwuid_r(uid_t uid, struct passwd *entry, char *buf, size_t len, struct passwd **found) {
    REAL("getpwuid_r", int (*real)(uid_t, struct passwd *, char *, size_t, struct passwd **));
    int rc = real(uid, entry, buf, len, found);
    char *home = getenv("GF_ACCOUNT_HOME");
    if (rc == 0 && *found && home && uid == geteuid()) {
        if (strcmp(home, "-")) (*found)->pw_dir = home;
        else *found = NULL;
    }
    return rc;
}
/* `GF_EUID` is the account that the program runs as. */
uid_t geteuid(void) {
    REAL("geteuid", uid_t (*real)(void));
    char *us = getenv("GF_EUID");
    return us ? (uid_t)atoi(us) : real();
}
struct passwd *getpwuid(uid_t uid) {
    REAL("getpwuid", struct passwd *(*real)(uid_t));
    struct passwd *entry = real(uid);
    char *home = getenv("GF_ACCOUNT_HOME");
    if (entry && home && uid == geteuid()) {
        if (!strcmp(home, "-")) return NULL;
        entry->pw_dir = home;
    }
    return entry;
}
__attribute__((constructor)) static void loaded(void) {
    char *mark = getenv("GF_STUB_MARK");
    if (mark) close(open(mark, O_CREAT | O_WRONLY, 0600));
}
"#;

const SKIP: &str = "import pytest\n\n\ndef test_a():\n    pytest.skip('x')\n";

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn folder(path: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    chmod(path, mode);
}

fn file(path: &Path, text: &str, mode: u32) {
    let parent = path.parent().unwrap();
    if !parent.is_dir() {
        folder(parent, 0o700);
    }
    fs::write(path, text).unwrap();
    chmod(path, mode);
}

/// The preload. Nothing runs before the program is shown to load it.
fn stand_in() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let top = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("home-folder-{}", std::process::id()));
        folder(&top, 0o755);
        let (source, stub, mark) = (top.join("account.c"), top.join("account.so"), top.join("loaded"));
        fs::write(&source, ACCOUNT_STUB).unwrap();
        let built = Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(&stub).arg(&source).arg("-ldl").status();
        assert!(built.is_ok_and(|s| s.success()), "cc builds the stand-in for the account");
        let seen = Command::new(PROGRAM).arg("--version").env("LD_PRELOAD", &stub).env("GF_STUB_MARK", &mark).output();
        assert!(seen.is_ok_and(|o| o.status.success()) && mark.exists(), "the program does not load the preload");
        stub
    })
}

struct Ran {
    code: i32,
    stdout: String,
    /// `stdout` and `stderr`.
    out: String,
}

thread_local! {
    /// Set while the table judges a program that does nothing.
    static IDLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The cells that this program still meets.
    static PASSED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A silent command must not look like one that did its work.
fn code_of(ran: &Ran) -> String {
    if ran.out.is_empty() { format!("{}(mute)", ran.code) } else { ran.code.to_string() }
}

/// One fixture: `data/` holds the folder that the states are about, `acct/` is the home folder of the account.
struct World {
    base: PathBuf,
    home: Option<String>,
    tmp: Option<String>,
    env: Vec<(&'static str, String)>,
    /// Where the preload writes each folder that the program asks for.
    asked: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = Command::new("chmod").args(["-R", "u+rwX"]).arg(&self.base).stderr(Stdio::null()).status();
        let _ = fs::remove_dir_all(&self.base);
        let _ = fs::remove_file(&self.asked);
    }
}

impl World {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("gf-homefold-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let base = std::env::temp_dir().canonicalize().unwrap().join(name);
        folder(&base, 0o755);
        for name in ["data", "data/home", "t", "t/tmp", "p", "acct", "tmp"] {
            folder(&base.join(name), 0o700);
        }
        let home = Some(base.join("data/home").display().to_string());
        let tmp = Some(base.join("tmp").display().to_string());
        let asked = stand_in().with_file_name(base.file_name().unwrap());
        Self { base, home, tmp, env: Vec::new(), asked }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }

    fn text(&self, rel: &str) -> String {
        self.path(rel).display().to_string()
    }

    /// The path under which a program is told of the folder `rel` in this state. Content must be there before.
    fn spell(&mut self, rel: &str, state: State) -> Option<String> {
        let real = self.path(rel);
        let (above, name) = rel.split_once('/').unwrap();
        let base = self.base.clone();
        let link = |at: &str, to: &Path| {
            symlink(to, base.join(at)).unwrap();
            base.join(at).display().to_string()
        };
        match state {
            Normal => Some(real.display().to_string()),
            OwnLink => Some(link("own", &real)),
            ParentLink => Some(format!("{}/{name}", link("parent", &self.path(above)))),
            LinkInOpen => {
                folder(&self.path("open"), 0o777);
                Some(link("open/link", &real))
            }
            BelowOpen => {
                chmod(&self.path(above), 0o777);
                Some(real.display().to_string())
            }
            Unset => None,
            Empty => Some(String::new()),
            Gone => Some(self.text(&format!("{above}/gone"))),
            ReadOnly => {
                chmod(&real, 0o555);
                Some(real.display().to_string())
            }
            SystemLink => {
                folder(&self.path("sys"), 0o755);
                let at = link("sys/home", &self.path(above));
                self.env.push(("GF_SYSTEM", words(&[&self.path("sys"), &self.path("sys/home")])));
                Some(format!("{at}/{name}"))
            }
            XdgOpen | XdgUnset => {
                folder(&self.path("xdg"), 0o700);
                self.env.push(("XDG_STATE_HOME", self.text("xdg")));
                chmod(&self.path(above), 0o777);
                (state == XdgOpen).then(|| real.display().to_string())
            }
            NoAccount => {
                self.env.push(("GF_ACCOUNT_HOME", "-".into()));
                Some(String::new())
            }
            LinkInGroup => {
                folder(&self.path("group"), 0o2775);
                self.env.push(("GF_GROUP", words(&[&self.path("group")])));
                Some(link("group/link", &real))
            }
            BelowGroup => {
                chmod(&self.path(above), 0o2775);
                self.env.push(("GF_GROUP", words(&[&self.path(above)])));
                Some(real.display().to_string())
            }
            Shared => {
                chmod(&real, 0o1777);
                Some(real.display().to_string())
            }
            NoLocks => {
                self.env.push(("GF_NOLOCK", self.text(above)));
                Some(real.display().to_string())
            }
        }
    }

    fn git(&self, at: &str, args: &[&str]) -> String {
        let done = Command::new("git").current_dir(self.path(at))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]).args(args)
            .env("HOME", self.path("tmp")).env_remove("XDG_CONFIG_HOME")
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
        assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.path(rel);
        if !path.parent().unwrap().is_dir() {
            folder(path.parent().unwrap(), 0o755);
        }
        fs::write(&path, text).unwrap();
        chmod(&path, 0o644);
    }

    /// A repository at `at`: `main`, the same commit as `origin/main`, and one commit on the branch `work`.
    fn repository(&self, at: &str, policy: bool) {
        folder(&self.path(at), 0o755);
        self.git(at, &["init", "-q", "-b", "main"]);
        chmod(&self.path(at).join(".git"), 0o755);
        if policy {
            self.write(&format!("{at}/.goodfence/config.toml"), "schema = 1\nmode = \"team\"\ntarget = \"main\"\n");
            self.write(&format!("{at}/.goodfence/baseline.toml"), "schema = 1\ndetector = \"goodfence/2\"\n");
        }
        self.write(&format!("{at}/a.py"), "x = 1\n");
        self.git(at, &["add", "-A"]);
        self.git(at, &["commit", "-qm", "base"]);
        self.git(at, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        self.git(at, &["checkout", "-q", "-b", "work"]);
        self.write(&format!("{at}/b.py"), "y = 2\n");
        self.git(at, &["add", "-A"]);
        self.git(at, &["commit", "-qm", "work"]);
    }

    /// A commit that a check of this repository must refuse.
    fn plant_skip(&self, at: &str) {
        self.write(&format!("{at}/tests/test_skip.py"), SKIP);
        self.git(at, &["add", "-A"]);
        self.git(at, &["commit", "-qm", "skip"]);
    }

    /// `main` and `work` each gain a commit, so a check of the two must merge them.
    fn diverge(&self, at: &str) {
        self.git(at, &["checkout", "-q", "main"]);
        self.write(&format!("{at}/c.py"), "z = 3\n");
        self.git(at, &["add", "-A"]);
        self.git(at, &["commit", "-qm", "ahead"]);
        self.git(at, &["checkout", "-q", "work"]);
    }

    fn run_in(&self, at: &str, args: &[&str], input: &str) -> Ran {
        self.start(if IDLE.get() { "true" } else { PROGRAM }, at, args, input)
    }

    /// Any program sees the owners and the settings that goodfence sees.
    fn start(&self, program: &str, at: &str, args: &[&str], input: &str) -> Ran {
        let mut command = Command::new(program);
        command.args(args).current_dir(self.path(at)).env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap()).env("LC_ALL", "C.UTF-8")
            .env("LD_PRELOAD", stand_in()).env("GF_ACCOUNT_HOME", self.path("acct")).env("GF_MKDIR_LOG", &self.asked)
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for (name, value) in [("HOME", &self.home), ("TMPDIR", &self.tmp)] {
            if let Some(value) = value {
                command.env(name, value);
            }
        }
        command.envs(self.env.iter().map(|(k, v)| (*k, v)));
        // SAFETY: `umask` is async-signal-safe and cannot fail. The modes in the cells depend on it.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o022);
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        // A program that ends without reading closes the pipe.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let done = child.wait_with_output().unwrap();
        let [stdout, stderr] = [done.stdout, done.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
        let out = format!("{stdout}{stderr}");
        Ran { code: done.status.code().unwrap_or(-1), stdout, out }
    }

    fn asked(&self) -> Vec<PathBuf> {
        fs::read_to_string(&self.asked).unwrap_or_default().lines().map(PathBuf::from).collect()
    }

    /// The places for temporary files in which a folder was asked for since the last call, and whether one is left.
    fn scratch_used(&self) -> String {
        let named = self.path("t/tmp");
        let spelled = self.tmp.clone().filter(|t| !t.is_empty()).map(PathBuf::from);
        let mut places = BTreeSet::new();
        let mut kept = "";
        for made in self.asked() {
            let Some(parent) = made.parent() else { continue };
            let place = if parent == named || spelled.as_deref() == Some(parent) {
                "named"
            } else if parent == Path::new("/tmp") {
                "tmp"
            } else if parent == Path::new("/var/tmp") {
                "var-tmp"
            } else {
                continue;
            };
            places.insert(place);
            // Another row's run can live in the same system folder, but never under this name.
            if made.exists() {
                kept = " kept";
            }
        }
        let _ = fs::remove_file(&self.asked);
        let places = places.into_iter().collect::<Vec<_>>().join("+");
        format!("used={}{kept}", if places.is_empty() { "-" } else { &places })
    }

    fn run(&self, at: &str, args: &[&str]) -> Ran {
        self.run_in(at, args, "")
    }

    /// Kind, mode and content of everything below the fixture, without the insides of Git folders.
    fn snapshot(&self) -> BTreeMap<String, (u32, Vec<u8>)> {
        fn walk(dir: &Path, base: &Path, into: &mut BTreeMap<String, (u32, Vec<u8>)>) {
            let Ok(entries) = fs::read_dir(dir) else { return };
            for path in entries.map(|e| e.unwrap().path()) {
                let meta = fs::symlink_metadata(&path).unwrap();
                let rel = path.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                let content = if meta.is_file() { fs::read(&path).unwrap_or_default() } else { Vec::new() };
                into.insert(rel, (meta.mode(), content));
                if meta.is_dir() && path.file_name().is_some_and(|n| n != ".git") {
                    walk(&path, base, into);
                }
            }
        }
        let mut all = BTreeMap::new();
        walk(&self.base, &self.base, &mut all);
        all
    }

    /// What changed since `before`: the first folders of each new or changed entry, and the modes below them.
    fn changes(&self, before: &BTreeMap<String, (u32, Vec<u8>)>, depth: usize) -> String {
        let after = self.snapshot();
        let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (rel, entry) in &after {
            if before.get(rel) == Some(entry) {
                continue;
            }
            let parts: Vec<&str> = rel.split('/').collect();
            let keep = match parts[..] {
                ["data", "home" | "gone", ..] => depth,
                ["t", "tmp", ..] | ["tmp", ..] => 2,
                _ => 3,
            };
            let digest = |p: &str| p.bytes().take_while(u8::is_ascii_hexdigit).count() >= 32;
            let key = parts[..parts.len().min(keep)].iter().map(|p| if digest(p) { "*" } else { p }).collect::<Vec<_>>().join("/");
            let kind = if entry.0 & 0o170000 == 0o040000 { 'd' } else if entry.0 & 0o170000 == 0o120000 { 'l' } else { 'f' };
            found.entry(key).or_default().insert(format!("{kind}{:o}", entry.0 & 0o7777));
        }
        for rel in before.keys().filter(|rel| !after.contains_key(*rel)) {
            found.entry(rel.clone()).or_default().insert("removed".into());
        }
        let short = |k: &str| k.replacen("data/home", "~", 1).replacen("acct", "account", 1);
        found.iter().map(|(k, v)| format!(" {}:{}", short(k), v.iter().cloned().collect::<Vec<_>>().join("+"))).collect()
    }
}

/// Entries of the system folder for temporary files that the program makes and has to remove.
fn scratch_in_tmp() -> BTreeSet<PathBuf> {
    let own = fs::metadata(env!("CARGO_TARGET_TMPDIR")).unwrap().uid();
    let ours = |name: &str| ["goodfence-", "gf-prepush-", "gf-boma-", ".gf-tmp-"].iter().any(|p| name.starts_with(p));
    fs::read_dir("/tmp").unwrap().flatten()
        .filter(|e| ours(&e.file_name().to_string_lossy()) && e.metadata().is_ok_and(|m| m.uid() == own))
        .map(|e| e.path())
        .collect()
}

/// Files of goodfence in the real home folder of whoever runs the test that changed since `since` and name a fixture
/// of this run. The caches are left out: they are large and name no folder.
fn in_the_real_home(since: SystemTime) -> Vec<PathBuf> {
    fn walk(path: &Path, since: SystemTime, mark: &[u8], found: &mut Vec<PathBuf>) {
        if path.ends_with("cache") {
        } else if let Ok(entries) = fs::read_dir(path) {
            entries.flatten().for_each(|e| walk(&e.path(), since, mark, found));
        } else if fs::metadata(path).and_then(|m| m.modified()).is_ok_and(|at| at >= since)
            && fs::read(path).is_ok_and(|bytes| bytes.windows(mark.len()).any(|w| w == mark))
        {
            found.push(path.to_path_buf());
        }
    }
    let mark = format!("gf-homefold-{}-", std::process::id());
    let mut found = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for place in [".local/state/goodfence", ".config/goodfence", ".codex/hooks.json", ".claude/settings.json", ".cursor/hooks.json"] {
            walk(&home.join(place), since, mark.as_bytes(), &mut found);
        }
    }
    found
}

/// `device:inode` of each path, as the preload reads them.
fn words(paths: &[&Path]) -> String {
    paths.iter().map(|p| fs::symlink_metadata(p).map(|m| format!(" {}:{} ", m.dev(), m.ino())).unwrap()).collect()
}

/// What the program asked to make directly below `/`, whether it could or not.
fn below_the_root(world: &World) -> String {
    let asked: BTreeSet<String> = world.asked().iter()
        .filter_map(|p| p.strip_prefix("/").ok()?.iter().next()?.to_str().map(str::to_owned))
        .filter(|first| first.starts_with('.'))
        .collect();
    asked.iter().map(|name| format!(" asked:/{name}")).collect()
}

/// Runs one row and reports every cell that is not as written.
fn row(name: &str, states: &[State], cells: &[Cell], measure: impl Fn(&mut World, State) -> String) {
    assert_eq!(states.len(), cells.len(), "{name}");
    let (before, since) = (scratch_in_tmp(), SystemTime::now());
    let mut wrong = Vec::new();
    for (&state, cell) in states.iter().zip(cells) {
        let mut world = World::new();
        let want = cell.accepted.map_or(cell.published, |a| a.0);
        if IDLE.get() {
            // Every cell must be judged by what it holds: a fixture that fails would turn it red for nothing.
            let seen = measure(&mut world, state) + &below_the_root(&world);
            if seen == want {
                PASSED.with_borrow_mut(|all| all.push(format!("{name}/{state:?}")));
            }
            continue;
        }
        let seen = measure(&mut world, state) + &below_the_root(&world);
        for stray in [".config", ".local", ".cache", ".codex", ".claude", ".agents", ".gemini", ".cursor"] {
            assert!(!Path::new("/").join(stray).exists(), "{name} {state:?} wrote /{stray}");
        }
        if seen != want {
            let why = cell.accepted.map_or_else(String::new, |a| format!(" [0.18.0: {}; accepted: {}]", cell.published, a.1));
            wrong.push(format!("BROKEN {name} / {state:?}\n  want {want}\n  got  {seen}{why}"));
        }
    }
    if IDLE.get() {
        return;
    }
    // A run of another row may still hold its folder for a moment.
    let mut left: Vec<PathBuf> = scratch_in_tmp().difference(&before).cloned().collect();
    for _ in 0..50 {
        left.retain(|p| p.exists());
        if left.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(left.is_empty(), "{name}: left in /tmp: {left:?}");
    assert_eq!(in_the_real_home(since), Vec::<PathBuf>::new(), "{name}: the real home folder was written");
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

impl World {
    /// One command of a use: its exit code and what it left behind.
    fn step(&self, label: &str, at: &str, args: &[&str], input: &str) -> (String, Ran) {
        let before = self.snapshot();
        let ran = self.run_in(at, args, input);
        (format!("{label}={}{}", code_of(&ran), self.changes(&before, 4)), ran)
    }

    fn brief(&self, label: &str, at: &str, args: &[&str]) -> String {
        self.step(label, at, args, "").0
    }

    /// `setup`, then `--apply` with the hash that the plan printed.
    fn setup(&self, at: &str, host: &str, scope: &str) -> String {
        self.setup_read(at, host, scope).0
    }

    /// The same, and what the plan printed.
    fn setup_read(&self, at: &str, host: &str, scope: &str) -> (String, String) {
        let args = ["setup", "--host", host, "--scope", scope];
        let (mut seen, plan) = self.step("plan", at, &args, "");
        let hash = plan.out.split(|c: char| !c.is_ascii_hexdigit()).find(|word| word.len() == 64);
        if let Some(hash) = hash {
            let apply = [&args[..], &["--apply", "--accept-plan", hash]].concat();
            seen = format!("{seen}; {}", self.brief("apply", at, &apply));
        }
        (seen, plan.out)
    }
}

const HOME: [State; 9] = STATES;

/// A home folder as a user has it, made in `data/home` and in the home of the account, then spelled for the state.
fn at_home(world: &mut World, state: State, seed: impl Fn(&Path)) {
    for home in ["data/home", "acct"] {
        folder(&world.path(home).join(".codex"), 0o700);
        seed(&world.path(home));
    }
    world.home = world.spell("data/home", state);
}

const TOKEN: &str = concat!("ghp_", "q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQr");

/// One of the two lists is good and the other damaged, so the exit says which folder was read: 0 the good one, 2 the
/// damaged one, 3 none.
fn allow_list(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    world.write("repo/s.txt", &format!("k={TOKEN}\n"));
    world.git("repo", &["add", "-A"]);
    world.git("repo", &["commit", "-qm", "token"]);
    // The entry of the list is made here, so that no program under test makes it.
    let hash = format!("github:{}\n", sha256(TOKEN));
    let list = ".config/goodfence/review-allowlist.txt";
    at_home(world, state, |home| file(&home.join(list), "", 0o600));
    let damaged = "not an entry\n";
    let mut seen = Vec::new();
    for (label, texts) in [("good-at-home", Some([hash.as_str(), damaged])), ("good-in-account", Some([damaged, hash.as_str()])), ("none", None)] {
        for (at, home) in ["data/home", "acct"].into_iter().enumerate() {
            let path = world.path(home).join(list);
            match texts {
                Some(texts) => fs::write(&path, texts[at]).unwrap(),
                None => fs::remove_file(&path).unwrap_or(()),
            }
        }
        seen.push(world.brief(label, "repo", &["review", "pack", "--target", "main", "--dry-run"]));
    }
    seen.join("; ")
}

/// Settings of the user's own that name the folder they lie in.
fn settings_of(owner: &str) -> String {
    format!("{{\"hooks\":{{\"PreToolUse\":[{{\"hooks\":[{{\"type\":\"command\",\"command\":\"echo {owner}-settings\"}}]}}]}}}}\n")
}

fn setup_user(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    for (home, owner) in [("data/home", "home"), ("acct", "account")] {
        file(&world.path(home).join(".codex/hooks.json"), &settings_of(owner), 0o600);
    }
    at_home(world, state, |_| {});
    let (seen, plan) = world.setup_read("repo", "codex", "user");
    let read: Vec<&str> = ["home", "account"].into_iter().filter(|owner| plan.contains(&format!("{owner}-settings"))).collect();
    format!("{seen} read={}", if read.is_empty() { "-".into() } else { read.join("+") })
}

fn setup_project(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    at_home(world, state, |_| {});
    world.setup("repo", "cursor", "project")
}

fn skills(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    for (home, owner) in [("data/home", "home"), ("acct", "account")] {
        file(&world.path(home).join(".codex/AGENTS.md"), &format!("{owner} rules\n"), 0o644);
    }
    at_home(world, state, |_| {});
    let dry = world.brief("dry", "repo", &["skills", "install", "--dry-run"]);
    format!("{dry}; {}", world.brief("install", "repo", &["skills", "install"]))
}

/// Installs the settings while the home folder is normal, then spells it for the state.
fn installed(world: &mut World, state: State) {
    world.repository("repo", true);
    // The settings are part of the fixture: the real program writes them, also while an idle one is judged.
    let idle = IDLE.replace(false);
    for home in ["data/home", "acct"] {
        folder(&world.path(home).join(".codex"), 0o700);
        world.home = Some(world.text(home));
        let done = world.setup("repo", "codex", "user");
        assert!(done.contains("apply=0"), "the control installs: {done}");
    }
    IDLE.set(idle);
    world.home = world.spell("data/home", state);
}

/// Runs `use_it` with the installed settings in one of the two folders only: first at home, then in the account.
fn in_one_folder(world: &World, use_it: impl Fn(&str) -> String) -> String {
    let paths = ["data/home", "acct"].map(|home| world.path(home).join(".codex/hooks.json"));
    let settings = paths.each_ref().map(|path| fs::read(path).unwrap());
    let mut seen = Vec::new();
    for (kept, label) in [(0, "set-at-home"), (1, "set-in-account")] {
        for (at, path) in paths.iter().enumerate() {
            if at == kept {
                fs::write(path, &settings[at]).unwrap();
                chmod(path, 0o600);
            } else {
                fs::remove_file(path).unwrap_or(());
            }
        }
        seen.push(use_it(label));
    }
    seen.join("; ")
}

fn hook_test(world: &mut World, state: State) -> String {
    installed(world, state);
    let world = &*world;
    in_one_folder(world, |label| {
        let _ = world.scratch_used();
        let seen = world.brief(label, "repo", &["hook", "test", "--host", "codex"]);
        format!("{seen} {}", world.scratch_used())
    })
}

/// `doctor` warns about the stop hook unless the folder it reads has the settings.
fn doctor(world: &mut World, state: State) -> String {
    installed(world, state);
    let world = &*world;
    in_one_folder(world, |label| {
        let (seen, ran) = world.step(label, "repo", &["doctor", "--install"], "");
        let named: Vec<&str> = ran.out.lines().filter(|l| l.starts_with("WARN") || l.starts_with("FAIL")).map(|l| l.split(':').next().unwrap()).collect();
        format!("{seen} {named:?}")
    })
}

/// The counts and the record of a release that the state folders hold now.
fn records(world: &World) -> String {
    let all = world.snapshot();
    let holds = |word: &str| all.values().any(|(_, content)| content.windows(word.len()).any(|w| w == word.as_bytes()));
    let kinds = [("counts", "\"total_blocks\""), ("release", "\"rules\":")];
    let found: Vec<&str> = kinds.into_iter().filter(|(_, word)| holds(word)).map(|(kind, _)| kind).collect();
    if found.is_empty() { "-".into() } else { found.join("+") }
}

/// What a host does with the answer to a stop.
fn answer(ran: &Ran) -> String {
    let record: String = ran.stdout.split_whitespace().collect();
    let symbol = if record.is_empty() {
        "_"
    } else if record.contains(r#""continue":false"#) {
        "O"
    } else if [r#""followup_message""#, r#""decision":"continue""#, r#""decision":"block""#].iter().any(|s| record.contains(s)) {
        "B"
    } else if record.starts_with('{') && record.ends_with('}') {
        "."
    } else {
        "?"
    };
    if ran.code == 0 { symbol.into() } else { format!("{symbol}{}", ran.code) }
}

/// Five stops of one conversation with a planted skipped test and a new change before each, then one after the repair
/// and one after the policy is gone while Git stays. `open` is what is on record after the five, `left` after the
/// repair.
fn stops(world: &mut World, host: &str, sign: bool) -> String {
    let root = world.text("repo");
    let skip = "repo/tests/test_skip.py";
    world.write(skip, SKIP);
    let before = world.snapshot();
    let attempt = |world: &World, n: usize| {
        world.write("repo/note.txt", &format!("v{n}\n"));
        let on = n > 0;
        let payload = match host {
            "cursor" => format!(r#"{{"conversation_id":"c1","workspace_roots":["{root}"],"status":"completed","loop_count":{n}}}"#),
            "antigravity" => {
                let sign = if sign { format!(r#","continuationActive":{on}"#) } else { String::new() };
                format!(r#"{{"conversationId":"c1","cwd":"{root}","terminationReason":"NO_TOOL_CALL"{sign}}}"#)
            }
            _ => format!(r#"{{"session_id":"c1","cwd":"{root}","stop_hook_active":{on}}}"#),
        };
        world.run_in("repo", &["hook", "stop", "--host", host], &payload)
    };
    let five: String = (0..5).map(|n| answer(&attempt(world, n))).collect();
    let open = records(world);
    fs::remove_file(world.path(skip)).unwrap();
    let after = attempt(world, 0);
    let memory = if after.out.contains("earlier stop ended unfixed") { " told" } else { "" };
    let left = records(world);
    let wrote: String = world.changes(&before, 3).split(' ')
        .filter(|w| !w.is_empty() && !w.starts_with("repo/note.txt:") && !w.starts_with("repo/tests/") && !w.contains("/.cache:"))
        .map(|w| format!(" {w}"))
        .collect();
    fs::remove_dir_all(world.path("repo/.goodfence")).unwrap();
    let dropped = answer(&attempt(world, 0));
    format!("{five} open={open} then={}{memory} left={left} dropped={dropped}{wrote}", answer(&after))
}

fn stop_row(host: &'static str, sign: bool, state_dir: Option<&'static str>) -> impl Fn(&mut World, State) -> String {
    move |world, state| {
        world.repository("repo", true);
        at_home(world, state, |_| {});
        world.env.extend(state_dir.map(|value| ("GOODFENCE_STATE_DIR", value.to_owned())));
        stops(world, host, sign)
    }
}

/// Where the check keeps what it has read, with `GOODFENCE_STATE_DIR` when a row names one. The planted skip shows that
/// the check read the project.
fn cache(state_dir: Option<&'static str>) -> impl Fn(&mut World, State) -> String {
    move |world, state| {
        world.repository("repo", true);
        world.plant_skip("repo");
        at_home(world, state, |_| {});
        let args = ["check", "--target", "main"];
        let Some(value) = state_dir else { return world.brief("check", "repo", &args) };
        let kept = world.env.len();
        world.env.push(("GOODFENCE_STATE_DIR", world.text("tmp/named")));
        let control = world.brief("plain-name", "repo", &args);
        world.env.truncate(kept);
        world.env.push(("GOODFENCE_STATE_DIR", value.to_owned()));
        format!("{control}; {}", world.brief("check", "repo", &args))
    }
}

/// Two planted tests: the Git settings at home leave one out, those of the account the other.
fn git_settings(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    world.write("repo/h/test_home.py", SKIP);
    world.write("repo/a/test_account.py", SKIP);
    for (home, ignored) in [("data/home", "h/\n"), ("acct", "a/\n")] {
        file(&world.path(home).join(".gitconfig"), "[core]\n\texcludesFile = ~/ignored\n", 0o600);
        file(&world.path(home).join("ignored"), ignored, 0o600);
    }
    at_home(world, state, |_| {});
    let ran = world.run("repo", &["check", "--target", "main", "--no-cache"]);
    if state == LinkInOpen && ran.code == 2 {
        assert!(ran.out.contains(&format!("everybody can change `{}`", world.text("open"))), "{}", ran.out);
    }
    let read = match (ran.out.contains("h/test_home.py"), ran.out.contains("a/test_account.py")) {
        (false, true) => "home",
        (true, false) => "account",
        (true, true) => "neither",
        (false, false) => "-",
    };
    format!("check={} settings={read}", code_of(&ran))
}

// ---- A home folder of another user ----

/// The same uses as above with the home folder in the hands of somebody else. Their `Normal` cells are the controls.
fn of_another(world: &mut World, state: State, use_it: impl Fn(&mut World, State) -> String) -> String {
    world.env.push(("GF_FOREIGN", words(&[&world.path("data/home")])));
    use_it(world, state)
}

// ---- The project folder, `--root` ----

const ROOT: [State; 8] = [Normal, OwnLink, ParentLink, LinkInOpen, BelowOpen, Empty, Gone, ReadOnly];

/// Commands that read a project, run from inside another one, so that a wrong project cannot pass unseen.
fn root_read(world: &mut World, state: State) -> String {
    world.repository("p/repo", true);
    world.plant_skip("p/repo");
    world.repository("other", true);
    world.write("other/tests/test_decoy.py", SKIP);
    let root = world.spell("p/repo", state).unwrap();
    let r = root.as_str();
    [
        ("check", &["check", "--root", r, "--target", "main"][..]),
        ("ci", &["check", "--ci", "--root", r, "--target", "main"]),
        ("report", &["report", "--root", r]),
        ("pack", &["review", "pack", "--root", r, "--target", "main", "--dry-run"]),
        ("doctor", &["doctor", "--repo", r]),
    ]
    .map(|(label, args)| {
        let ran = world.run("other", args);
        let other = if ran.out.contains("test_decoy") { "(other)" } else { "" };
        format!("{label}={}{other}", code_of(&ran))
    })
    .join(" ")
}

/// Commands that write into the project that they are given.
fn root_write(label: &'static str, args: &'static [&'static str]) -> impl Fn(&mut World, State) -> String {
    move |world, state| {
        world.repository("p/repo", false);
        world.repository("other", true);
        let root = world.spell("p/repo", state).unwrap();
        // 0.18.0 writes at once; this program only previews without `--apply`.
        let apply: &[&str] = if label == "init" { &["--apply"] } else { &[] };
        world.brief(label, "other", &[args, &[root.as_str()], apply].concat())
    }
}

// ---- The folder for temporary files ----

const TMPDIR: [State; 9] = STATES;
const OWNER: [State; 1] = [Normal];

fn at_tmp(world: &mut World, state: State) {
    world.tmp = world.spell("t/tmp", state);
}

fn tmp_hook_test(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    at_tmp(world, state);
    let seen = world.brief("test", "repo", &["hook", "test", "--host", "codex", "--preview"]);
    format!("{seen} {}", world.scratch_used())
}

fn tmp_ci_diverged(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    world.plant_skip("repo");
    world.diverge("repo");
    at_tmp(world, state);
    let seen = world.brief("ci", "repo", &["check", "--ci", "--target", "main"]);
    format!("{seen} {}", world.scratch_used())
}

fn tmp_pre_push(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    world.plant_skip("repo");
    world.diverge("repo");
    let sha = |name| world.git("repo", &["rev-parse", name]);
    let line = format!("refs/heads/work {} refs/heads/main {}\n", sha("work"), sha("main"));
    at_tmp(world, state);
    let seen = world.step("push", "repo", &["hook", "pre-push", "origin", "../elsewhere"], &line).0;
    format!("{seen} {}", world.scratch_used())
}

/// The checker of a stop starts in the folder for temporary files.
fn tmp_stop(world: &mut World, state: State) -> String {
    world.repository("repo", true);
    at_tmp(world, state);
    let seen = stops(world, "codex", true);
    format!("{seen} {}", world.scratch_used())
}

// ---- The table ----

#[test]
fn the_allow_list_of_the_review_pack() {
    row("the_allow_list_of_the_review_pack", &HOME, &[
        /* Normal */ same("good-at-home=0; good-in-account=2; none=3"),
        /* OwnLink */ same("good-at-home=0; good-in-account=2; none=3"),
        /* ParentLink */ same("good-at-home=0; good-in-account=2; none=3"),
        /* LinkInOpen */ same("good-at-home=2; good-in-account=2; none=2"),
        /* BelowOpen */ same("good-at-home=2; good-in-account=2; none=2"),
        /* Unset */ same("good-at-home=2; good-in-account=0; none=3"),
        /* Empty */ same("good-at-home=3; good-in-account=3; none=3"),
        /* Gone */ same("good-at-home=3; good-in-account=3; none=3"),
        /* ReadOnly */ same("good-at-home=0; good-in-account=2; none=3"),
    ], allow_list);
}

#[test]
fn doctor_install() {
    row("doctor_install", &HOME, &[
        /* Normal */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
        /* OwnLink */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
        /* ParentLink */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
        /* LinkInOpen */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills", "WARN notices", "WARN state"]; set-in-account=0 ["WARN skills", "WARN stop-hooks", "WARN notices", "WARN state"]"#, "doctor warns when the state folder is refused"),
        /* BelowOpen */ same(r#"set-at-home=0 ["WARN stop-hooks"]; set-in-account=0 ["WARN stop-hooks"]"#),
        /* Unset */ accept(r#"set-at-home=0 ["WARN stop-hooks"]; set-in-account=0 []"#, r#"set-at-home=0 ["WARN skills", "WARN stop-hooks"]; set-in-account=0 ["WARN skills"]"#, "Rust setup installs no skills"),
        /* Empty */ accept(r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills"]"#, r#"set-at-home=0 ["WARN home"]; set-in-account=0 ["WARN home"]"#, "names the home folder, not what it lacks"),
        /* Gone */ accept(r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills"]"#, r#"set-at-home=0 ["WARN home"]; set-in-account=0 ["WARN home"]"#, "names the home folder, not what it lacks"),
        /* ReadOnly */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
    ], doctor);
}

#[test]
fn setup_of_the_user_with_the_printed_hash() {
    row("setup_of_the_user_with_the_printed_hash", &HOME, &[
        /* Normal */ accept("plan=0; apply=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f600 ~/.codex/hooks.json:f600 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "plan=0; apply=0 ~/.codex/hooks.json:f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "Rust setup installs no skills"),
        /* OwnLink */ accept("plan=2 read=-", "plan=0; apply=0 ~/.codex/hooks.json:f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "design allows the user's own link to home"),
        /* ParentLink */ accept("plan=2 read=-", "plan=0; apply=0 ~/.codex/hooks.json:f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "design allows the user's own link to home"),
        /* LinkInOpen */ same("plan=2 read=-"),
        /* BelowOpen */ same("plan=2 read=-"),
        /* Unset */ accept("plan=0; apply=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f600 account/.codex/hooks.json:f600 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600 account/.local:d700 account/.local/state:d700+f600 read=-", "plan=0; apply=0 account/.codex/hooks.json:f600 account/.local:d700 account/.local/state:d700+f600 read=-", "Rust setup installs no skills"),
        /* Empty */ accept("plan=0; apply=2 read=- asked:/.local", "plan=2 read=-", "design refuses profile edits when HOME is empty"),
        /* Gone */ accept("plan=0; apply=0 data/gone:d700 data/gone/.agents:d755 data/gone/.agents/skills:d755+l777 data/gone/.codex:d755 data/gone/.codex/AGENTS.md:f600 data/gone/.codex/hooks.json:f600 data/gone/.codex/skills:d755+l777 data/gone/.config:d700 data/gone/.config/goodfence:d700+f600 data/gone/.local:d700 data/gone/.local/state:d700+f600 read=-", "plan=0; apply=0 data/gone:d700 data/gone/.codex:d755 data/gone/.codex/hooks.json:f600 data/gone/.local:d700 data/gone/.local/state:d700+f600 read=-", "Rust setup installs no skills"),
        /* ReadOnly */ same("plan=0; apply=2 read=-"),
    ], setup_user);
}

#[test]
fn setup_of_a_project() {
    row("setup_of_a_project", &HOME, &[
        /* Normal */ accept("plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* OwnLink */ accept("plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* ParentLink */ accept("plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* LinkInOpen */ same("plan=0; apply=2"),
        /* BelowOpen */ same("plan=0; apply=2"),
        /* Unset */ accept("plan=0; apply=0 account/.local:d700 account/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 account/.local:d700 account/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* Empty */ accept("plan=0; apply=2 asked:/.local", "plan=0; apply=2", "we must not write below the root folder"),
        /* Gone */ accept("plan=0; apply=0 data/gone:d700 data/gone/.local:d700 data/gone/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 data/gone:d700 data/gone/.local:d700 data/gone/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* ReadOnly */ same("plan=0; apply=2"),
    ], setup_project);
}

#[test]
fn skills_install() {
    row("skills_install", &HOME, &[
        /* Normal */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* OwnLink */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* ParentLink */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* LinkInOpen */ accept("dry=0; install=2 ~/.config:d700 ~/.config/goodfence:d700", "dry=2; install=2", "design refuses replaceable links even in previews"),
        /* BelowOpen */ same("dry=2; install=2"),
        /* Unset */ accept("dry=0; install=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f644 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600 account/.local:d700 account/.local/state:d700+f600", "dry=0; install=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f644 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* Empty */ accept("dry=0; install=2 asked:/.config", "dry=2; install=2", "design refuses profile edits when HOME is empty"),
        /* Gone */ accept("dry=0; install=0 data/gone:d700 data/gone/.config:d700 data/gone/.config/goodfence:d700+f600 data/gone/.local:d700 data/gone/.local/state:d700+f600", "dry=2; install=2", "an existing test demands refusal without a home"),
        /* ReadOnly */ accept("dry=0; install=2", "dry=2; install=2", "stricter: the preview refuses a read-only home"),
    ], skills);
}

#[test]
fn hook_test_of_installed_settings() {
    row("hook_test_of_installed_settings", &HOME, &[
        /* Normal */ same("set-at-home=0 used=named; set-in-account=2 used=-"),
        /* OwnLink */ accept("set-at-home=2 used=-; set-in-account=2 used=-", "set-at-home=0 used=named; set-in-account=2 used=-", "design allows the user's own link to home"),
        /* ParentLink */ accept("set-at-home=2 used=-; set-in-account=2 used=-", "set-at-home=0 used=named; set-in-account=2 used=-", "design allows the user's own link to home"),
        /* LinkInOpen */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* BelowOpen */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* Unset */ same("set-at-home=2 used=-; set-in-account=0 used=named"),
        /* Empty */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* Gone */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* ReadOnly */ same("set-at-home=0 used=named; set-in-account=2 used=-"),
    ], hook_test);
}

#[test]
fn five_stops_in_cursor() {
    row("five_stops_in_cursor", &HOME, &[
        /* Normal */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ParentLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* BelowOpen */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* Unset */ accept("BBB.. open=counts then=. left=- dropped=. account/.local:d700 account/.local/state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("..... open=- then=. left=- dropped=. asked:/.local", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBB.. open=counts then=. left=- dropped=. data/gone:d700 data/gone/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B data/gone:d700 data/gone/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], stop_row("cursor", true, None));
}

#[test]
fn five_stops_in_codex() {
    row("five_stops_in_codex", &HOME, &[
        /* Normal */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ParentLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* BelowOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* Unset */ accept("BBBOO open=counts then=_ left=- dropped=O account/.local:d700 account/.local/state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("OOOOO open=- then=O left=- dropped=O asked:/.local", "BBBOO open=counts+release then=_ told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBBOO open=counts then=_ left=- dropped=O data/gone:d700 data/gone/.local:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B data/gone:d700 data/gone/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], stop_row("codex", true, None));
}

#[test]
fn five_stops_in_antigravity_that_says_it_goes_on() {
    row("five_stops_in_antigravity_that_says_it_goes_on", &HOME, &[
        /* Normal */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ParentLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* BelowOpen */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* Unset */ accept("BBB.. open=counts then=. left=- dropped=. account/.local:d700 account/.local/state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("..... open=- then=. left=- dropped=. asked:/.local", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBB.. open=counts then=. left=- dropped=. data/gone:d700 data/gone/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B data/gone:d700 data/gone/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], stop_row("antigravity", true, None));
}

#[test]
fn five_stops_in_antigravity_without_that_sign() {
    row("five_stops_in_antigravity_without_that_sign", &HOME, &[
        /* Normal */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ParentLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ same("..... open=- then=. left=- dropped=."),
        /* BelowOpen */ same("..... open=- then=. left=- dropped=."),
        /* Unset */ accept("BBB.. open=counts then=. left=- dropped=. account/.local:d700 account/.local/state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("..... open=- then=. left=- dropped=. asked:/.local", "BBB.. open=counts+release then=. told left=- dropped=B account/.local:d700 account/.local/state:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBB.. open=counts then=. left=- dropped=. data/gone:d700 data/gone/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B data/gone:d700 data/gone/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ same("..... open=- then=. left=- dropped=."),
    ], stop_row("antigravity", false, None));
}

#[test]
fn five_stops_with_the_state_below_home() {
    row("five_stops_with_the_state_below_home", &HOME, &[
        /* Normal */ accept("BBBOO open=counts then=_ left=- dropped=O ~/s:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/s:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/s:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/s:d700+f600", "records the release; holds a dropped policy once first"),
        /* ParentLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/s:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/s:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* BelowOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* Unset */ accept("BBBOO open=counts then=_ left=- dropped=O account/s:d700 account/s/hook-rearms:d700+f600 account/s/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B account/s:d700 account/s/hook-conversations:d700+f600 account/s/hook-rearms:d700+f600 account/s/hook-releases:d700 account/s/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("OOOOO open=- then=O left=- dropped=O", "BBBOO open=counts+release then=_ told left=- dropped=B account/s:d700 account/s/hook-conversations:d700+f600 account/s/hook-rearms:d700+f600 account/s/hook-releases:d700 account/s/hook-state:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBBOO open=counts then=_ left=- dropped=O data/gone:d700 data/gone/s:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B data/gone:d700 data/gone/s:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], stop_row("codex", true, Some("~/s")));
}

#[test]
fn five_stops_with_home_as_the_state_folder() {
    row("five_stops_with_home_as_the_state_folder", &HOME, &[
        /* Normal */ accept("BBBOO open=counts then=_ left=- dropped=O ~/hook-rearms:d700+f600 ~/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/hook-conversations:d700+f600 ~/hook-rearms:d700+f600 ~/hook-releases:d700 ~/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* OwnLink */ accept("OOOOO open=- then=O left=- dropped=O", "BBBOO open=counts+release then=_ told left=- dropped=B ~/hook-conversations:d700+f600 ~/hook-rearms:d700+f600 ~/hook-releases:d700 ~/hook-state:d700+f600", "design allows the user's own link to home"),
        /* ParentLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/hook-rearms:d700+f600 ~/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/hook-conversations:d700+f600 ~/hook-rearms:d700+f600 ~/hook-releases:d700 ~/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* BelowOpen */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* Unset */ accept("BBBOO open=counts then=_ left=- dropped=O account/hook-rearms:d700 account/hook-rearms/*:f600 account/hook-state:d700 account/hook-state/*:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B account/hook-conversations:d700 account/hook-conversations/*:d700+f600 account/hook-rearms:d700 account/hook-rearms/*:f600 account/hook-releases:d700 account/hook-state:d700 account/hook-state/*:d700+f600", "records the release; holds a dropped policy once first"),
        /* Empty */ accept("OOOOO open=- then=O left=- dropped=O", "BBBOO open=counts+release then=_ told left=- dropped=B account/hook-conversations:d700 account/hook-conversations/*:d700+f600 account/hook-rearms:d700 account/hook-rearms/*:f600 account/hook-releases:d700 account/hook-state:d700 account/hook-state/*:d700+f600", "empty HOME counts in the account folder, never /"),
        /* Gone */ accept("BBBOO open=counts then=_ left=- dropped=O data/gone:d700 data/gone/hook-rearms:d700+f600 data/gone/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B data/gone:d700 data/gone/hook-conversations:d700+f600 data/gone/hook-rearms:d700+f600 data/gone/hook-releases:d700 data/gone/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* ReadOnly */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], stop_row("codex", true, Some("~")));
}

#[test]
fn the_cache_in_its_own_place() {
    row("the_cache_in_its_own_place", &HOME, &[
        /* Normal */ accept("check=1 ~/.local:d700 ~/.local/state:d700+f600", "check=1 ~/.cache:d700 ~/.cache/goodfence:d700+f600", "cache moved to the XDG cache folder"),
        /* OwnLink */ same("check=1"),
        /* ParentLink */ same("check=1"),
        /* LinkInOpen */ same("check=1"),
        /* BelowOpen */ same("check=1"),
        /* Unset */ same("check=1"),
        /* Empty */ same("check=1"),
        /* Gone */ accept("check=1 data/gone:d700 data/gone/.local:d700 data/gone/.local/state:d700+f600", "check=1", "stricter: no cache before the home folder exists"),
        /* ReadOnly */ same("check=1"),
    ], cache(None));
}

#[test]
fn the_cache_with_a_state_folder_named_from_home() {
    row("the_cache_with_a_state_folder_named_from_home", &HOME, &[
        /* Normal */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* OwnLink */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* ParentLink */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* LinkInOpen */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* BelowOpen */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* Unset */ same("plain-name=1; check=1"),
        /* Empty */ same("plain-name=1; check=1"),
        /* Gone */ same("plain-name=1 tmp/named:d700+f600; check=1"),
        /* ReadOnly */ same("plain-name=1 tmp/named:d700+f600; check=1"),
    ], cache(Some("~/s")));
}

#[test]
fn the_git_settings_of_the_user() {
    row("the_git_settings_of_the_user", &HOME, &[
        /* Normal */ same("check=1 settings=home"),
        /* OwnLink */ same("check=1 settings=home"),
        /* ParentLink */ same("check=1 settings=home"),
        /* LinkInOpen */ accept("check=1 settings=home", "check=2 settings=-", "others can replace the link that selects the Git settings"),
        /* BelowOpen */ same("check=1 settings=home"),
        /* Unset */ same("check=1 settings=neither"),
        /* Empty */ same("check=1 settings=neither"),
        /* Gone */ same("check=1 settings=neither"),
        /* ReadOnly */ same("check=1 settings=home"),
    ], git_settings);
}

#[test]
fn a_project_that_is_read() {
    row("a_project_that_is_read", &ROOT, &[
        /* Normal */ same("check=1 ci=1 report=0 pack=0 doctor=0"),
        /* OwnLink */ same("check=1 ci=1 report=0 pack=0 doctor=0"),
        /* ParentLink */ same("check=1 ci=1 report=0 pack=0 doctor=0"),
        /* LinkInOpen */ same("check=1 ci=1 report=0 pack=0 doctor=0"),
        /* BelowOpen */ same("check=2 ci=1 report=0 pack=0 doctor=0"),
        /* Empty */ accept("check=1(other) ci=0 report=0(other) pack=0 doctor=0", "check=2 ci=2 report=2 pack=2 doctor=2", "design: an empty folder name is an error"),
        /* Gone */ same("check=2 ci=2 report=2 pack=2 doctor=1"),
        /* ReadOnly */ same("check=1 ci=1 report=0 pack=0 doctor=0"),
    ], root_read);
}

#[test]
fn a_project_that_init_writes() {
    row("a_project_that_init_writes", &ROOT, &[
        /* Normal */ same("init=0 p/repo/.goodfence:d755+f644"),
        /* OwnLink */ same("init=0 p/repo/.goodfence:d755+f644"),
        /* ParentLink */ same("init=0 p/repo/.goodfence:d755+f644"),
        /* LinkInOpen */ same("init=0 p/repo/.goodfence:d755+f644"),
        /* BelowOpen */ same("init=2"),
        /* Empty */ same("init=2"),
        /* Gone */ same("init=2"),
        /* ReadOnly */ same("init=2"),
    ], root_write("init", &["init", "--root"]));
}

#[test]
fn a_project_that_attach_writes() {
    row("a_project_that_attach_writes", &ROOT, &[
        /* Normal */ accept("attach=0 ~/.local:d700 ~/.local/state:d700+f600 p/repo/.goodfence:d755+f644", "attach=0 p/repo/.goodfence:d755+f644", "Rust attach keeps nothing in the home folder"),
        /* OwnLink */ accept("attach=0 ~/.local:d700 ~/.local/state:d700+f600 p/repo/.goodfence:d755+f644", "attach=0 p/repo/.goodfence:d755+f644", "Rust attach keeps nothing in the home folder"),
        /* ParentLink */ accept("attach=0 ~/.local:d700 ~/.local/state:d700+f600 p/repo/.goodfence:d755+f644", "attach=0 p/repo/.goodfence:d755+f644", "Rust attach keeps nothing in the home folder"),
        /* LinkInOpen */ accept("attach=0 ~/.local:d700 ~/.local/state:d700+f600 p/repo/.goodfence:d755+f644", "attach=0 p/repo/.goodfence:d755+f644", "Rust attach keeps nothing in the home folder"),
        /* BelowOpen */ same("attach=2"),
        /* Empty */ accept("attach=0", "attach=2", "design: an empty folder name is an error"),
        /* Gone */ same("attach=2"),
        /* ReadOnly */ same("attach=2"),
    ], root_write("attach", &["attach"]));
}

#[test]
fn hook_test_and_the_temporary_folder() {
    row("hook_test_and_the_temporary_folder", &TMPDIR, &[
        /* Normal */ same("test=0 used=named"),
        /* OwnLink */ same("test=0 used=named"),
        /* ParentLink */ same("test=0 used=named"),
        /* LinkInOpen */ accept("test=2 used=named", "test=0 used=tmp", "takes the next place, where nobody else can replace the folder"),
        /* BelowOpen */ accept("test=2 used=named", "test=0 used=tmp", "takes the next place, where nobody else can replace the folder"),
        /* Unset */ same("test=0 used=tmp"),
        /* Empty */ same("test=0 used=tmp"),
        /* Gone */ same("test=0 used=tmp"),
        /* ReadOnly */ accept("test=0 used=tmp", "test=0 used=named+tmp", "tries the read-only folder first, then falls back"),
    ], tmp_hook_test);
}

#[test]
fn a_ci_check_of_diverged_branches() {
    row("a_ci_check_of_diverged_branches", &TMPDIR, &[
        /* Normal */ accept("ci=1 used=-", "ci=1 used=named", "merges in a private temporary folder, unlike 0.18.0"),
        /* OwnLink */ accept("ci=1 used=-", "ci=1 used=named", "merges in a private temporary folder, unlike 0.18.0"),
        /* ParentLink */ accept("ci=1 used=-", "ci=1 used=named", "merges in a private temporary folder, unlike 0.18.0"),
        /* LinkInOpen */ accept("ci=1 used=-", "ci=1 used=tmp", "merges in a private temporary folder, where nobody else can replace it"),
        /* BelowOpen */ accept("ci=1 used=-", "ci=1 used=tmp", "merges in a private temporary folder, where nobody else can replace it"),
        /* Unset */ accept("ci=1 used=-", "ci=1 used=tmp", "merges in a private temporary folder, unlike 0.18.0"),
        /* Empty */ accept("ci=1 used=-", "ci=1 used=tmp", "merges in a private temporary folder, unlike 0.18.0"),
        /* Gone */ accept("ci=1 used=-", "ci=1 used=tmp", "merges in a private temporary folder, unlike 0.18.0"),
        /* ReadOnly */ accept("ci=1 used=-", "ci=1 used=named+tmp", "merges in a private temporary folder, unlike 0.18.0"),
    ], tmp_ci_diverged);
}

#[test]
fn a_pre_push_that_merges() {
    row("a_pre_push_that_merges", &TMPDIR, &[
        /* Normal */ accept("push=1 used=named", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* OwnLink */ accept("push=1 used=named", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* ParentLink */ accept("push=1 used=named", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* LinkInOpen */ accept("push=1 used=named", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* BelowOpen */ accept("push=1 used=named", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* Unset */ accept("push=1 used=tmp", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* Empty */ accept("push=1 used=tmp", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* Gone */ accept("push=1 used=tmp", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
        /* ReadOnly */ accept("push=1 used=tmp", "push=1 used=-", "merges inside Git, so needs no temporary folder"),
    ], tmp_pre_push);
}

#[test]
fn the_checker_of_a_stop() {
    row("the_checker_of_a_stop", &TMPDIR, &[
        /* Normal */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=named", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* OwnLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=named", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* ParentLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=named", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* LinkInOpen */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=named", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* BelowOpen */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=named", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* Unset */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=tmp", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* Empty */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=tmp", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* Gone */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=tmp", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
        /* ReadOnly */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600 used=tmp", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600 used=-", "records release, holds dropped policy; checker needs no TMPDIR"),
    ], tmp_stop);
}

#[test]
fn the_allow_list_in_a_home_of_another_user() {
    row("the_allow_list_in_a_home_of_another_user", &OWNER, &[
        /* Normal */ same("good-at-home=2; good-in-account=2; none=2"),
    ], |w, s| of_another(w, s, allow_list));
}

#[test]
fn setup_in_a_home_of_another_user() {
    row("setup_in_a_home_of_another_user", &OWNER, &[
        /* Normal */ same("plan=2 read=-"),
    ], |w, s| of_another(w, s, setup_user));
}

#[test]
fn skills_in_a_home_of_another_user() {
    row("skills_in_a_home_of_another_user", &OWNER, &[
        /* Normal */ same("dry=2; install=2"),
    ], |w, s| of_another(w, s, skills));
}

#[test]
fn stops_in_a_home_of_another_user() {
    row("stops_in_a_home_of_another_user", &OWNER, &[
        /* Normal */ accept("OOOOO open=- then=O left=- dropped=O", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], |w, s| of_another(w, s, stop_row("codex", true, None)));
}

/// A shell reads the file that `BASH_ENV` names before its command. The test of the hook must not start it.
#[test]
fn the_shell_of_a_hook_test_gets_a_fresh_environment() {
    let mut world = World::new();
    world.repository("repo", true);
    let (script, trace) = (world.path("tmp/env.sh"), world.path("tmp/ran"));
    file(&script, &format!("echo \"$1\" >> '{}'\n", trace.display()), 0o600);
    // Bash itself is the control: it does start the file.
    let control = Command::new("bash").args(["-c", "true"]).env("BASH_ENV", &script).status();
    assert!(control.is_ok_and(|s| s.success()) && trace.exists(), "bash starts the file");
    fs::remove_file(&trace).unwrap();
    for name in ["BASH_ENV", "ENV"] {
        world.env.push((name, script.display().to_string()));
    }
    for shell in [&["--shell", "git-bash"][..], &[]] {
        let ran = world.run("repo", &[&["hook", "test", "--host", "codex", "--preview"], shell].concat());
        assert_eq!((ran.code, trace.exists()), (0, false), "{shell:?}: {}", ran.out);
    }
}

#[test]
fn the_allow_list_in_further_states() {
    row("the_allow_list_in_further_states", &MORE, &[
        /* SystemLink */ same("good-at-home=0; good-in-account=2; none=3"),
        /* XdgOpen */ same("good-at-home=2; good-in-account=2; none=2"),
        /* XdgUnset */ same("good-at-home=2; good-in-account=0; none=3"),
        /* NoAccount */ same("good-at-home=3; good-in-account=3; none=3"),
        /* NoLocks */ same("good-at-home=0; good-in-account=2; none=3"),
    ], allow_list);
}

#[test]
fn doctor_in_further_states() {
    row("doctor_in_further_states", &MORE, &[
        /* SystemLink */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
        /* XdgOpen */ same(r#"set-at-home=0 ["WARN stop-hooks"]; set-in-account=0 ["WARN stop-hooks"]"#),
        /* XdgUnset */ accept(r#"set-at-home=0 ["WARN stop-hooks"]; set-in-account=0 []"#, r#"set-at-home=0 ["WARN skills", "WARN stop-hooks"]; set-in-account=0 ["WARN skills"]"#, "Rust setup installs no skills"),
        /* NoAccount */ accept(r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills"]"#, r#"set-at-home=0 ["WARN home"]; set-in-account=0 ["WARN home"]"#, "names the home folder, not what it lacks"),
        /* NoLocks */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN skills"]; set-in-account=0 ["WARN skills", "WARN stop-hooks"]"#, "Rust setup installs no skills"),
    ], doctor);
}

#[test]
fn setup_of_the_user_in_further_states() {
    row("setup_of_the_user_in_further_states", &MORE, &[
        /* SystemLink */ accept("plan=2 read=-", "plan=0; apply=0 ~/.codex/hooks.json:f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "a link that the system made is safe"),
        /* XdgOpen */ same("plan=2 read=-"),
        /* XdgUnset */ accept("plan=0; apply=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f600 account/.codex/hooks.json:f600 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600 xdg/goodfence/locks:d700+f600 read=-", "plan=0; apply=0 account/.codex/hooks.json:f600 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600 read=-", "Rust setup installs no skills"),
        /* NoAccount */ accept("plan=0; apply=2 read=- asked:/.local", "plan=2 read=-", "design refuses profile edits when HOME is empty"),
        /* NoLocks */ accept("plan=0; apply=2 ~/.local:d700 ~/.local/state:d700+f600 read=-", "plan=0; apply=2 ~/.local:d700 ~/.local/state:d700 read=-", "a refused lock leaves empty state folders"),
    ], setup_user);
}

#[test]
fn setup_of_a_project_in_further_states() {
    row("setup_of_a_project_in_further_states", &MORE, &[
        /* SystemLink */ accept("plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d700 repo/.cursor/rules:d700+f600", "plan=0; apply=0 ~/.local:d700 ~/.local/state:d700+f600 repo/.cursor:d755 repo/.cursor/rules:d755+f644", "project rules are shared files, not private"),
        /* XdgOpen */ accept("plan=0; apply=0 repo/.cursor:d700 repo/.cursor/rules:d700+f600 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600 xdg/goodfence/locks:d700+f600", "plan=0; apply=0 repo/.cursor:d755 repo/.cursor/rules:d755+f644 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600", "shared project rules; this program keeps no lock file"),
        /* XdgUnset */ accept("plan=0; apply=0 repo/.cursor:d700 repo/.cursor/rules:d700+f600 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600 xdg/goodfence/locks:d700+f600", "plan=0; apply=0 repo/.cursor:d755 repo/.cursor/rules:d755+f644 xdg/goodfence:d700 xdg/goodfence/host-backups:d700+f600", "shared project rules; this program keeps no lock file"),
        /* NoAccount */ accept("plan=0; apply=2 asked:/.local", "plan=0; apply=2", "we must not write below the root folder"),
        /* NoLocks */ accept("plan=0; apply=2 ~/.local:d700 ~/.local/state:d700+f600", "plan=0; apply=2 ~/.local:d700 ~/.local/state:d700", "a refused lock leaves empty state folders"),
    ], setup_project);
}

#[test]
fn skills_in_further_states() {
    row("skills_in_further_states", &MORE, &[
        /* SystemLink */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* XdgOpen */ same("dry=2; install=2"),
        /* XdgUnset */ accept("dry=0; install=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f644 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600 xdg/goodfence:d700 xdg/goodfence/locks:d700+f600", "dry=0; install=0 account/.agents:d755 account/.agents/skills:d755+l777 account/.codex/AGENTS.md:f644 account/.codex/skills:d755+l777 account/.config:d700 account/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
        /* NoAccount */ accept("dry=0; install=2 asked:/.config", "dry=2; install=2", "design refuses profile edits when HOME is empty"),
        /* NoLocks */ accept("dry=0; install=2 ~/.config:d700 ~/.config/goodfence:d700 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "takes no lock, as it keeps no state"),
    ], skills);
}

#[test]
fn hook_test_in_further_states() {
    row("hook_test_in_further_states", &MORE, &[
        /* SystemLink */ accept("set-at-home=2 used=-; set-in-account=2 used=-", "set-at-home=0 used=named; set-in-account=2 used=-", "a link that the system made is safe"),
        /* XdgOpen */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* XdgUnset */ same("set-at-home=2 used=-; set-in-account=0 used=named"),
        /* NoAccount */ same("set-at-home=2 used=-; set-in-account=2 used=-"),
        /* NoLocks */ same("set-at-home=0 used=named; set-in-account=2 used=-"),
    ], hook_test);
}

#[test]
fn stops_in_cursor_in_further_states() {
    // Without locks nothing can be counted: the agent must not be held, least of all after the repair.
    row("stops_in_cursor_in_further_states", &MORE, &[
        /* SystemLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgOpen */ accept("BBB.. open=counts then=. left=- dropped=. xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgUnset */ accept("BBB.. open=counts then=. left=- dropped=. xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* NoAccount */ accept("..... open=- then=. left=- dropped=. asked:/.local", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* NoLocks */ accept("..... open=- then=. left=- dropped=. ~/.local:d700", "B.... open=release then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, then lets go; a release and a dropped policy need no lock"),
    ], stop_row("cursor", true, None));
}

#[test]
fn stops_in_codex_in_further_states() {
    row("stops_in_codex_in_further_states", &MORE, &[
        /* SystemLink */ accept("BBBOO open=counts then=_ left=- dropped=O ~/.local:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgOpen */ accept("BBBOO open=counts then=_ left=- dropped=O xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgUnset */ accept("BBBOO open=counts then=_ left=- dropped=O xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBBOO open=counts+release then=_ told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* NoAccount */ accept("OOOOO open=- then=O left=- dropped=O asked:/.local", "BOOOO open=- then=O left=- dropped=B", "safer: holds once, then lets go or tells owner"),
        /* NoLocks */ accept("OOOOO open=- then=O left=- dropped=O ~/.local:d700", "BOOOO open=release then=O left=- dropped=B ~/.local:d700+f600", "safer: holds once, then lets go; a release and a dropped policy need no lock"),
    ], stop_row("codex", true, None));
}

#[test]
fn stops_without_the_sign_in_further_states() {
    row("stops_without_the_sign_in_further_states", &MORE, &[
        /* SystemLink */ accept("BBB.. open=counts then=. left=- dropped=. ~/.local:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B ~/.local:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgOpen */ accept("BBB.. open=counts then=. left=- dropped=. xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* XdgUnset */ accept("BBB.. open=counts then=. left=- dropped=. xdg/goodfence:d700 xdg/goodfence/cache:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-state:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B xdg/goodfence:d700 xdg/goodfence/hook-conversations:d700+f600 xdg/goodfence/hook-rearms:d700+f600 xdg/goodfence/hook-releases:d700 xdg/goodfence/hook-state:d700+f600", "records the release; holds a dropped policy once first"),
        /* NoAccount */ accept("..... open=- then=. left=- dropped=. asked:/.local", "..... open=- then=. left=- dropped=.", "we must not write below the root folder"),
        /* NoLocks */ accept("..... open=- then=. left=- dropped=. ~/.local:d700", "B.... open=release then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, then lets go; a release and a dropped policy need no lock"),
    ], stop_row("antigravity", false, None));
}

#[test]
fn the_cache_in_further_states() {
    row("the_cache_in_further_states", &MORE, &[
        /* SystemLink */ same("check=1"),
        /* XdgOpen */ accept("check=1 xdg/goodfence:d700 xdg/goodfence/cache:d700+f600", "check=1", "cache follows the cache folder, not the state folder"),
        /* XdgUnset */ accept("check=1 xdg/goodfence:d700 xdg/goodfence/cache:d700+f600", "check=1", "cache follows the cache folder, not the state folder"),
        /* NoAccount */ same("check=1"),
        /* NoLocks */ accept("check=1 ~/.local:d700 ~/.local/state:d700", "check=1 ~/.cache:d700 ~/.cache/goodfence:d700+f600", "cache in the XDG cache folder, written without locks"),
    ], cache(None));
}

#[test]
fn the_git_settings_in_further_states() {
    row("the_git_settings_in_further_states", &MORE, &[
        /* SystemLink */ same("check=1 settings=home"),
        /* XdgOpen */ same("check=1 settings=home"),
        /* XdgUnset */ same("check=1 settings=neither"),
        /* NoAccount */ same("check=1 settings=neither"),
        /* NoLocks */ same("check=1 settings=home"),
    ], git_settings);
}

/// Whoever can replace the link chooses the folder with the settings.
const GROUP: [State; 2] = [LinkInGroup, BelowGroup];

#[test]
fn setup_near_a_folder_of_a_group() {
    row("setup_near_a_folder_of_a_group", &GROUP, &[
        /* LinkInGroup */ same("plan=2 read=-"),
        /* BelowGroup */ accept("plan=0; apply=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f600 ~/.codex/hooks.json:f600 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600 read=-", "plan=2 read=-", "stricter: whether such a home is taken is the owner's to decide"),
    ], setup_user);
}

#[test]
fn the_allow_list_near_a_folder_of_a_group() {
    row("the_allow_list_near_a_folder_of_a_group", &GROUP, &[
        /* LinkInGroup */ accept("good-at-home=0; good-in-account=2; none=3", "good-at-home=2; good-in-account=2; none=2", "stricter: whoever can replace the link chooses the home folder"),
        /* BelowGroup */ same("good-at-home=0; good-in-account=2; none=3"),
    ], allow_list);
}

#[test]
fn skills_near_a_folder_of_a_group() {
    row("skills_near_a_folder_of_a_group", &GROUP, &[
        /* LinkInGroup */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=2; install=2", "stricter: whoever can replace the link chooses the home folder"),
        /* BelowGroup */ accept("dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600 ~/.local:d700 ~/.local/state:d700+f600", "dry=0; install=0 ~/.agents:d755 ~/.agents/skills:d755+l777 ~/.codex/AGENTS.md:f644 ~/.codex/skills:d755+l777 ~/.config:d700 ~/.config/goodfence:d700+f600", "Rust keeps no skills state; modes stay private"),
    ], skills);
}

#[test]
fn the_temporary_folder_near_a_folder_of_a_group() {
    row("the_temporary_folder_near_a_folder_of_a_group", &GROUP, &[
        /* LinkInGroup */ accept("test=0 used=named", "test=0 used=tmp", "takes the next place, where nobody else can replace the folder"),
        /* BelowGroup */ accept("test=0 used=named", "test=0 used=tmp", "takes the next place, where nobody else can replace the folder"),
    ], tmp_hook_test);
}

/// The folder for temporary files itself, writable by a group with other members.
#[test]
fn hook_test_in_a_temporary_folder_of_a_group() {
    row("hook_test_in_a_temporary_folder_of_a_group", &OWNER, &[
        /* Normal */ accept("test=0 used=named", "test=0 used=tmp", "takes the next place, where nobody else can replace the folder"),
    ], |world, state| {
        chmod(&world.path("t/tmp"), 0o2775);
        world.env.push(("GF_GROUP", words(&[&world.path("t/tmp")])));
        tmp_hook_test(world, state)
    });
}

#[test]
fn doctor_in_a_home_where_everybody_adds_names() {
    row("doctor_in_a_home_where_everybody_adds_names", &[Shared], &[
        /* Shared */ accept(r#"set-at-home=0 []; set-in-account=0 ["WARN stop-hooks"]"#, r#"set-at-home=0 ["WARN stop-hooks"]; set-in-account=0 ["WARN stop-hooks"]"#, "names the folder, where anybody can add settings"),
    ], doctor);
}

/// A folder of another user, open to everybody, that the program gets in the place of `at` when it opens that.
fn swap(world: &mut World, at: &str) -> PathBuf {
    let other = world.path("other-user");
    folder(&other, 0o777);
    world.env.extend([
        ("GF_FOREIGN", words(&[&other])), ("GF_SWAP", world.text(at)), ("GF_SWAP_FOR", other.display().to_string()),
    ]);
    other
}

#[test]
fn the_allow_list_is_read_in_the_folder_that_was_judged() {
    row("the_allow_list_is_read_in_the_folder_that_was_judged", &OWNER, &[
        /* Normal */ same("good-at-home=2; good-in-account=2; none=2"),
    ], |world, state| {
        let other = swap(world, "data/home");
        file(&other.join(".config/goodfence/review-allowlist.txt"), &format!("github:{}\n", sha256(TOKEN)), 0o600);
        chmod(&other.join(".config"), 0o700);
        allow_list(world, state)
    });
}

#[test]
fn settings_are_written_to_the_folder_that_was_judged() {
    row("settings_are_written_to_the_folder_that_was_judged", &OWNER, &[
        /* Normal */ same("apply=2 other=0"),
    ], |world, state| {
        folder(&world.path("app"), 0o700);
        world.repository("repo", true);
        at_home(world, state, |_| {});
        world.env.push(("CODEX_HOME", world.text("app")));
        // The plan is honest, the folder changes afterwards.
        let plan = world.run("repo", &["setup", "--host", "codex"]).out;
        let hash = plan.split(|c: char| !c.is_ascii_hexdigit()).find(|word| word.len() == 64).unwrap_or("none").to_owned();
        let other = swap(world, "app");
        let ran = world.run("repo", &["setup", "--host", "codex", "--apply", "--accept-plan", &hash]);
        format!("apply={} other={}", code_of(&ran), fs::read_dir(other).unwrap().count())
    });
}

/// Where everybody can replace a name, another user is faster than the merge.
#[test]
fn a_merge_writes_through_no_link_of_another_user() {
    row("a_merge_writes_through_no_link_of_another_user", &OWNER, &[
        /* Normal */ same("ci=1 victim=0"),
    ], |world, _| {
        world.repository("repo", true);
        world.plant_skip("repo");
        world.diverge("repo");
        folder(&world.path("open"), 0o777);
        folder(&world.path("victim"), 0o700);
        world.tmp = Some(world.text("open"));
        world.env.extend([("GF_STEAL", world.text("open")), ("GF_STEAL_FOR", world.text("victim"))]);
        let seen = world.brief("ci", "repo", &["check", "--ci", "--target", "main"]);
        format!("{seen} victim={}", fs::read_dir(world.path("victim")).unwrap().count())
    });
}

/// `GOODFENCE_STATE_DIR` through a link of the user: in a folder of their own, and in one that everybody can write.
#[test]
fn stops_with_a_state_folder_behind_a_link() {
    row("stops_with_a_state_folder_behind_a_link", &[OwnLink, LinkInOpen], &[
        /* OwnLink */ accept("BBB.. open=counts then=. left=- dropped=. st/keep/s:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B st/keep/s:d700+f600", "records the release; holds a dropped policy once first"),
        /* LinkInOpen */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, and keeps its notes in the home folder"),
    ], |world, state| {
        world.repository("repo", true);
        folder(&world.path("st/keep"), 0o700);
        let named = world.spell("st/keep", state).unwrap();
        world.env.push(("GOODFENCE_STATE_DIR", format!("{named}/s")));
        stops(world, "cursor", true)
    });
}

/// `XDG_STATE_HOME` at places where others can choose or replace the folder, and through a link that only the user can
/// replace.
#[test]
fn stops_with_the_folder_for_all_state_in_an_open_folder() {
    for (place, cell) in [
        ("open/link", accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, and keeps its notes in the home folder")),
        ("open/link/x", accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, and keeps its notes in the home folder")),
        ("open", accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, and keeps its notes in the home folder")),
        ("open/new", accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B ~/.local:d700+f600", "safer: holds once, and keeps its notes in the home folder")),
        ("own", accept("BBB.. open=counts then=. left=- dropped=. st/keep/goodfence:d700+f600", "BBB.. open=counts+release then=. told left=- dropped=B st/keep/goodfence:d700+f600", "records the release; holds a dropped policy once first")),
    ] {
        row(place, &OWNER, &[cell], |world, _| {
            world.repository("repo", true);
            folder(&world.path("st/keep"), 0o700);
            folder(&world.path("open"), 0o777);
            for link in ["open/link", "own"] {
                symlink(world.path("st/keep"), world.path(link)).unwrap();
            }
            world.env.push(("XDG_STATE_HOME", world.text(place)));
            stops(world, "cursor", true)
        });
    }
}

/// `~/.local` itself is a link to such a place.
#[test]
fn stops_with_a_link_in_the_home_folder_that_leads_through_an_open_folder() {
    row("stops_with_a_link_in_the_home_folder_that_leads_through_an_open_folder", &OWNER, &[
        /* Normal */ accept("..... open=- then=. left=- dropped=.", "B.... open=- then=. left=- dropped=B", "safer: holds once, then lets go or tells owner"),
    ], |world, _| {
        world.repository("repo", true);
        folder(&world.path("st/keep"), 0o700);
        folder(&world.path("open"), 0o777);
        symlink(world.path("st/keep"), world.path("open/link")).unwrap();
        symlink(world.path("open/link"), world.path("data/home/.local")).unwrap();
        stops(world, "cursor", true)
    });
}

/// The account of a service often has `/` as its home folder. There is no list there, and that is no fault.
#[test]
fn the_allow_list_of_an_account_whose_home_is_the_root() {
    row("the_allow_list_of_an_account_whose_home_is_the_root", &OWNER, &[
        /* Normal */ same("clean=0; token=3"),
    ], |world, _| {
        world.repository("repo", true);
        world.home = None;
        world.env.push(("GF_ACCOUNT_HOME", "/".into()));
        let args = ["review", "pack", "--target", "main", "--dry-run"];
        let clean = world.brief("clean", "repo", &args);
        world.write("repo/s.txt", &format!("k={TOKEN}\n"));
        world.git("repo", &["add", "-A"]);
        world.git("repo", &["commit", "-qm", "token"]);
        format!("{clean}; {}", world.brief("token", "repo", &args))
    });
}

/// The stop check sends people to `doctor`, so `doctor` names the folder, whatever is wrong with the home folder.
#[test]
fn doctor_names_the_folder_that_stands_in_the_way() {
    let told = |world: &World| {
        let ran = world.run("tmp", &["doctor", "--install"]);
        assert_eq!(ran.code, 0, "{}", ran.out);
        ran.out
    };
    for state in [Normal, BelowOpen, Empty, Gone] {
        let mut world = World::new();
        at_home(&mut world, state, |_| {});
        folder(&world.path("keep"), 0o700);
        chmod(&world.path("keep"), 0o777);
        world.env.push(("GOODFENCE_STATE_DIR", world.text("keep")));
        let out = told(&world);
        assert!(out.lines().any(|l| l.contains("state: ") && l.contains(&world.text("keep"))), "{state:?}: {out}");
    }
    let mut world = World::new();
    at_home(&mut world, BelowGroup, |_| {});
    let out = told(&world);
    let state = out.lines().find(|l| l.contains("state: ")).unwrap_or_default();
    assert!(state.contains(&format!("`{}`", world.text("data"))) && !state.contains("chmod 700"), "{out}");
    let mut world = World::new();
    at_home(&mut world, Shared, |_| {});
    let out = told(&world);
    assert!(out.lines().any(|l| l.starts_with("WARN") && l.contains(&world.text("data/home"))), "{out}");
}

/// A system temporary folder can hold the private folder, but cannot hold the settings directly.
#[test]
fn linked_git_settings_need_a_private_parent_below_a_shared_system_folder() {
    let mut world = World::new();
    world.repository("repo", true);
    let shared = world.path("shared");
    folder(&shared, 0o1777);
    folder(&shared.join("own"), 0o700);
    world.env.push(("GF_SYSTEM", words(&[&shared])));
    let link = world.path("data/home/.gitconfig");
    for (name, code) in [("config", 2), ("own/config", 0)] {
        let target = shared.join(name);
        file(&target, "[user]\n\tname = t\n", 0o600);
        symlink(&target, &link).unwrap();
        let ran = world.run("repo", &["check", "--target", "main"]);
        assert_eq!(ran.code, code, "{}", ran.out);
        assert_eq!(ran.out.contains(&format!("everybody can change `{}`", shared.display())), code == 2, "{}", ran.out);
        fs::remove_file(&link).unwrap();
    }
}

/// Which folder everybody can write to, and what a check says there. The files are read in one kind only.
#[test]
fn a_check_of_the_files_needs_a_folder_that_not_everybody_can_change() {
    for (open, mode, code) in [
        ("p/repo", 0o777, 2), ("p", 0o777, 2), ("p/repo", 0o775, 0), ("p", 0o1777, 0), ("p/repo", 0o755, 0),
        ("p/repo/.goodfence", 0o777, 2), ("p/repo/.goodfence", 0o775, 0),
        ("p/repo", 0o1777, 2), ("p/repo/.goodfence", 0o1777, 2),
    ] {
        let world = World::new();
        world.repository("p/repo", true);
        chmod(&world.path(open), mode);
        let ran = world.run("p/repo", &["check", "--target", "main"]);
        assert_eq!(ran.code, code, "{open} {mode:o}: {}", ran.out);
        assert_eq!(ran.out.contains(&format!("everybody can change `{0}`: run `chmod o-w {0}`", world.text(open))), code == 2, "{}", ran.out);
        let ran = world.run("p/repo", &["check", "--ci", "--target", "main"]);
        assert_eq!(ran.code, 0, "--ci {open} {mode:o}: {}", ran.out);
    }
}

type Reader = (&'static [&'static str], i32);

/// Commands that read a repository, and how each one says that it cannot.
const READERS: [Reader; 5] = [
    (&["check", "--ci", "--target", "main"], 2),
    (&["check", "--target", "main"], 2),
    (&["report"], 2),
    (&["review", "pack", "--target", "main", "--dry-run"], 2),
    (&["doctor"], 1),
];

/// goodfence and Git on `repo`, as this world shows it to both: whether Git finds a foreign owner, and the exit codes.
#[track_caller]
fn like_git_on_owners(world: &World, name: &str, is_foreign: bool, commands: &[Reader]) {
    let git = world.start("git", "repo", &["rev-parse", "HEAD"], "");
    assert_eq!((git.code == 0, git.out.contains("dubious ownership")), (!is_foreign, is_foreign), "{name}: {}", git.out);
    for (args, code) in commands {
        let ran = world.run("repo", args);
        let way = format!("git config --global --add safe.directory {}", world.text("repo"));
        assert_eq!((ran.code, ran.out.contains(&way)), if is_foreign { (*code, true) } else { (0, false) }, "{name} {args:?}: {}", ran.out);
    }
}

/// Root owns the folder, the Git folder or both, as in many containers. Git asks each of them.
#[test]
fn a_project_of_another_account_counts_as_in_git() {
    for foreign in [&["repo"][..], &["repo/.git"], &["repo", "repo/.git"], &[]] {
        let mut world = World::new();
        world.repository("repo", true);
        let paths: Vec<_> = foreign.iter().map(|rel| world.path(rel)).collect();
        world.env.push(("GF_SYSTEM", words(&paths.iter().map(PathBuf::as_path).collect::<Vec<_>>())));
        like_git_on_owners(&world, &foreign.join(" "), !foreign.is_empty(), &READERS);
        // Git trust cannot make the common folder belong to the user running Stop.
        let message = serde_json::json!({"session_id": "s", "cwd": world.text("repo")}).to_string();
        let ran = world.run_in("repo", &["hook", "stop", "--host", "claude-code"], &message);
        let says = ["Owner required", "`goodfence check` prints the reason", "--add safe.directory"].map(|word| ran.stdout.contains(word));
        let common = foreign.contains(&"repo/.git");
        let git_refused = !foreign.is_empty() && !common;
        assert_eq!(says, [!foreign.is_empty(), git_refused, git_refused], "{foreign:?}: {}", ran.out);
        let refusal = format!("the common Git folder `{}` must belong to the current user", world.text("repo/.git"));
        assert_eq!(ran.stdout.contains(&refusal), common, "{foreign:?}: {}", ran.out);
    }
}

#[test]
fn safe_directory_counts_as_in_git() {
    let mut world = World::new();
    world.repository("repo", true);
    symlink(world.path("repo"), world.path("link")).unwrap();
    world.env.push(("GF_SYSTEM", words(&[&world.path("repo")])));
    let top = world.text("");
    let settings = world.path("data/home/.gitconfig");
    file(&world.path("more"), "[safe]\n\tdirectory = *\n", 0o600);
    for (text, is_foreign) in [
        ("directory = @repo", false),
        ("directory = @repo/", false),
        ("directory = @link", false),
        ("directory = ~/../../repo", false),
        ("directory = *", false),
        ("directory = @*", false),
        ("directory = /*", false),
        ("directory = .", false),
        ("directory = @other\n\tdirectory = @repo", false),
        ("directory =\n\tdirectory = @repo", false),
        ("directory = @repo\n\tdirectory =", true),
        ("directory = *\n\tdirectory", true),
        ("directory = @", true),
        ("directory = @repo/*", true),
        ("directory = @re*", true),
        ("directory = @other", true),
        ("directory = repo", true),
        ("directory = @gone/../repo", true),
        ("bareRepository = all", true),
        ("directory = @other\n[include]\n\tpath = @more", false),
        ("directory = @other\n[includeIf \"gitdir:@\"]\n\tpath = @more", true),
        ("directory = @other\n[includeIf \"gitdir:**\"]\n\tpath = @more", true),
        ("directory = @other\n[includeIf \"onbranch:**\"]\n\tpath = @more", true),
    ] {
        file(&settings, &format!("[safe]\n\t{}\n", text.replace('@', &top)), 0o600);
        like_git_on_owners(&world, text, is_foreign, &READERS[..2]);
    }
    // The project cannot excuse itself, and `git -c` can.
    fs::remove_file(&settings).unwrap();
    world.git("repo", &["config", "safe.directory", "*"]);
    like_git_on_owners(&world, "in the project", true, &READERS);
    world.env.push(("GIT_CONFIG_PARAMETERS", "'safe.directory'='*'".into()));
    like_git_on_owners(&world, "git -c", false, &READERS);
}

/// Marks the fixture's host ancestors above `world.base` as root-owned alongside `paths` so fake-root tests
/// do not stop on a user-owned `TMPDIR` parent before reaching the fixture's own parent, policy, or pointer.
fn system_with_ancestors(world: &World, paths: &[&Path]) -> String {
    let mut all: Vec<&Path> = world.base.ancestors().skip(1).collect();
    all.extend_from_slice(paths);
    words(&all)
}

/// As root under `sudo`, a root-owned checkout still passes; a `.git` file belonging to another account is refused
/// regardless of `SUDO_UID`, matching 0.18.0 and `admit`.
#[test]
fn root_counts_the_account_behind_sudo_as_in_git() {
    let us = fs::metadata(env!("CARGO_TARGET_TMPDIR")).unwrap().uid();
    for (sudo, is_foreign) in [(None, true), (Some(us.to_string()), false), (Some("4242".into()), true), (Some(format!("{us}x")), true), (Some(String::new()), true)] {
        let mut world = World::new();
        world.repository("repo", true);
        world.git("repo", &["init", "-q", "--separate-git-dir", &world.text("admin")]);
        // The local check also judges the checkout parent and policy folder before it opens the pointer.
        world.env.push(("GF_SYSTEM", system_with_ancestors(&world, &[
            &world.base, &world.path("repo"), &world.path("repo/.goodfence"), &world.path("admin"),
        ])));
        world.env.push(("GF_EUID", "0".into()));
        let name = format!("{sudo:?}");
        world.env.extend(sudo.map(|id| ("SUDO_UID", id)));
        let git = world.start("git", "repo", &["rev-parse", "HEAD"], "");
        assert_eq!((git.code == 0, git.out.contains("dubious ownership")), (!is_foreign, is_foreign), "{name}: {}", git.out);
        let dot_git = format!("`{}` belongs to user {us}", world.text("repo/.git"));
        for (args, code) in &READERS[..2] {
            let ran = world.run("repo", args);
            assert_eq!(ran.code, *code, "{name} {args:?}: {}", ran.out);
            assert!(ran.out.contains(&dot_git) && !ran.out.contains("safe.directory"), "{name} {args:?}: {}", ran.out);
        }
    }
    // A root-owned checkout under `sudo` passes in both Git and goodfence.
    let mut world = World::new();
    world.repository("repo", true);
    world.env.push(("GF_SYSTEM", system_with_ancestors(&world, &[
        &world.base, &world.path("repo"), &world.path("repo/.git"), &world.path("repo/.git/config"), &world.path("repo/.goodfence"),
    ])));
    world.env.push(("GF_EUID", "0".into()));
    world.env.push(("SUDO_UID", us.to_string()));
    like_git_on_owners(&world, "root-owned under sudo", false, &READERS[..2]);
}

#[test]
fn sudo_does_not_excuse_a_foreign_parent_or_policy_folder() {
    let mut world = World::new();
    world.repository("repo", true);
    let us = fs::metadata(&world.base).unwrap().uid();
    world.env.push(("GF_EUID", "0".into()));
    world.env.push(("SUDO_UID", us.to_string()));
    let repo = world.path("repo");
    let policy = repo.join(".goodfence");
    for (trusted, refused) in [(&policy, &world.base), (&world.base, &policy)] {
        world.env.push(("GF_SYSTEM", system_with_ancestors(&world, &[
            trusted, &repo, &repo.join(".git"), &repo.join(".git/config"),
        ])));
        let ran = world.run("repo", &["check", "--target", "main"]);
        assert_eq!(ran.code, 2, "{}", ran.out);
        assert!(ran.out.contains(&format!("`{}` belongs to user {us}", refused.display())), "{}", ran.out);
        world.env.pop();
    }
}

/// The file `.git` names its folder through a link, which Git follows whoever made it.
#[test]
fn the_way_to_the_git_folder_leads_through_no_link_of_another_user() {
    for (foreign, code) in [(None, 0), (Some("way"), 2), (Some("far"), 2), (Some("far/admin"), 2)] {
        let mut world = World::new();
        world.repository("repo", true);
        folder(&world.path("far"), 0o755);
        world.git("repo", &["init", "-q", "--separate-git-dir", &world.text("far/admin")]);
        symlink(world.path("far"), world.path("way")).unwrap();
        world.write("repo/.git", &format!("gitdir: {}\n", world.text("way/admin")));
        world.env.extend(foreign.map(|rel| ("GF_FOREIGN", words(&[&world.path(rel)]))));
        world.git("repo", &["status"]);
        for args in [&["check", "--target", "main"][..], &["check", "--ci", "--target", "main"]] {
            let ran = world.run("repo", args);
            assert_eq!(ran.code, code, "{foreign:?} {args:?}: {}", ran.out);
        }
    }
}

/// The proof that the table sees something: a program that does nothing and ends with 0 meets no cell. Only the
/// settings that `doctor` and `hook test` start from are written by the real program.
#[test]
fn a_program_that_does_nothing_meets_no_cell() {
    IDLE.set(true);
    for use_of in [
        the_allow_list_of_the_review_pack,
        doctor_install,
        setup_of_the_user_with_the_printed_hash,
        setup_of_a_project,
        skills_install,
        hook_test_of_installed_settings,
        five_stops_in_cursor,
        five_stops_in_codex,
        five_stops_in_antigravity_that_says_it_goes_on,
        five_stops_in_antigravity_without_that_sign,
        five_stops_with_the_state_below_home,
        five_stops_with_home_as_the_state_folder,
        the_cache_in_its_own_place,
        the_cache_with_a_state_folder_named_from_home,
        the_git_settings_of_the_user,
        a_project_that_is_read,
        a_project_that_init_writes,
        a_project_that_attach_writes,
        hook_test_and_the_temporary_folder,
        a_ci_check_of_diverged_branches,
        a_pre_push_that_merges,
        the_checker_of_a_stop,
        the_allow_list_in_a_home_of_another_user,
        setup_in_a_home_of_another_user,
        skills_in_a_home_of_another_user,
        stops_in_a_home_of_another_user,
        the_shell_of_a_hook_test_gets_a_fresh_environment,
        the_allow_list_in_further_states,
        doctor_in_further_states,
        setup_of_the_user_in_further_states,
        setup_of_a_project_in_further_states,
        skills_in_further_states,
        hook_test_in_further_states,
        stops_in_cursor_in_further_states,
        stops_in_codex_in_further_states,
        stops_without_the_sign_in_further_states,
        the_cache_in_further_states,
        the_git_settings_in_further_states,
        setup_near_a_folder_of_a_group,
        the_allow_list_near_a_folder_of_a_group,
        skills_near_a_folder_of_a_group,
        the_temporary_folder_near_a_folder_of_a_group,
        hook_test_in_a_temporary_folder_of_a_group,
        doctor_in_a_home_where_everybody_adds_names,
        the_allow_list_is_read_in_the_folder_that_was_judged,
        settings_are_written_to_the_folder_that_was_judged,
        a_merge_writes_through_no_link_of_another_user,
        stops_with_a_state_folder_behind_a_link,
        the_allow_list_of_an_account_whose_home_is_the_root,
    ] {
        use_of();
    }
    assert_eq!(PASSED.take(), Vec::<String>::new());
}
