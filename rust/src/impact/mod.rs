#![forbid(unsafe_code)]
//! Opt-in, never-transmitted local history: which findings the checks saw and how each ended. A consent from before
//! this history still counts by month (`impact.py`): attribution, the `check` fast path and Stop pairing.
//!
//! Recording can never change a verdict, exit code, stdout or stderr: every failure is swallowed, the work runs
//! on a worker the caller waits for at most one second, and the disabled cost is one no-follow `stat`.

pub(crate) mod cli;
pub mod counts;
pub mod episodes;
mod files;
mod ledger;
pub(crate) mod report;
pub mod state;

use crate::{authority::Finding, check::report::Report, custody::state::state_base};
use counts::{EVENTS, LANGS, RULES};
use episodes::Run;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, atomic::{AtomicU8, Ordering}, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SUFFIX_LANG: [(&str, &str); 56] = [
    (".asmdef", "csharp"), (".asmref", "csharp"), (".bash", "shell"), (".c", "cpp"), (".c++", "cpp"), (".c++m", "cpp"),
    (".cc", "cpp"),
    (".ccm", "cpp"), (".cginc", "hlsl"), (".cjs", "jsts"), (".compute", "hlsl"), (".cpp", "cpp"), (".cppm", "cpp"),
    (".cs", "csharp"), (".cts", "jsts"), (".cxx", "cpp"), (".cxxm", "cpp"), (".def", "cpp"), (".fxh", "hlsl"),
    (".gdshader", "gdshader"), (".gdshaderinc", "gdshader"), (".h", "cpp"), (".h++", "cpp"), (".hh", "cpp"),
    (".hlsl", "hlsl"), (".hlsli", "hlsl"), (".hpp", "cpp"), (".hxx", "cpp"), (".inc", "cpp"), (".inl", "cpp"),
    (".ipp", "cpp"), (".ixx", "cpp"), (".js", "jsts"), (".jsx", "jsts"), (".kt", "kotlin"), (".kts", "kotlin"),
    (".mjs", "jsts"), (".mpp", "cpp"), (".mts", "jsts"), (".mxx", "cpp"), (".ps1", "powershell"),
    (".psd1", "powershell"), (".psm1", "powershell"), (".py", "python"), (".rs", "rust"), (".sh", "shell"),
    (".swift", "swift"), (".tcc", "cpp"), (".tpp", "cpp"), (".ts", "jsts"), (".tsx", "jsts"), (".txx", "cpp"),
    (".usf", "hlsl"), (".ush", "hlsl"), (".wesl", "wgsl"), (".wgsl", "wgsl"),
];

/// `posixpath.splitext(path)[1]`: the extension of the last component, ignoring its leading dots.
fn extension(path: &str) -> &str {
    let name_start = path.rfind('/').map_or(0, |i| i + 1);
    let Some(dot) = path.rfind('.').filter(|&d| d >= name_start) else { return "" };
    if path[name_start..dot].chars().all(|c| c == '.') { "" } else { &path[dot..] }
}

fn file_lang(path: &str) -> &'static str {
    if path.rsplit('/').next() == Some("Cargo.toml") { return "rust"; }
    let ext = extension(path).to_lowercase();
    SUFFIX_LANG.iter().find(|(s, _)| *s == ext).map_or("unknown", |&(_, lang)| lang)
}

/// First exact rule (in `RULES` order) among HARD FAIL `(rule, file)` rows; conflicting sites give `unknown`.
pub fn attribute<'a>(hard_fails: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<(&'static str, &'static str)> {
    let rows: Vec<_> = hard_fails.into_iter().collect();
    RULES.iter().find_map(|&rule| {
        let mut langs: Vec<&str> = rows.iter().filter(|(r, _)| *r == rule).map(|(_, f)| file_lang(f)).collect();
        langs.sort_unstable();
        langs.dedup();
        match langs.as_slice() {
            [] => None,
            [one] => Some((rule, LANGS.iter().copied().find(|l| l == one).unwrap_or("unknown"))),
            _ => Some((rule, "unknown")),
        }
    })
}

/// The caller and worker share one deadline, including thread startup.
fn bounded(deadline: Instant, work: impl FnOnce(Instant) + Send + 'static) {
    let (done, wait) = mpsc::channel::<()>();
    if std::thread::Builder::new().spawn(move || { work(deadline); let _ = done.send(()); }).is_ok() {
        let _ = wait.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

fn record(root: PathBuf, pick: (&'static str, &'static str), event: &'static str, deadline: Instant) {
    bounded(deadline, move |deadline| {
        let _ = state::bump_until(&root, pick.1, pick.0, event, counts::current_month(), deadline);
    });
}

/// Whether a person allowed anything. The program asks the file system once, however many callers count.
fn has_consent() -> bool {
    static ASKED: OnceLock<bool> = OnceLock::new();
    *ASKED.get_or_init(|| state::consent_file().is_some_and(|file| state::exists_nofollow(&file)))
}

/// Called after a failing native `check` has written its output. With nothing attributable, in CI, under
/// `GOODFENCE_NO_LOCAL_METRICS` or without consent it costs at most one no-follow `stat`.
pub fn observe_check(root: &Path, ci: bool, findings: &[Finding]) {
    let hard = findings.iter().filter(|f| f.severity == "HARD FAIL").map(|f| (f.rule.as_str(), f.file.as_str()));
    let Some(pick) = attribute(hard) else { return };
    if ci || state::env_veto() { return; }
    if !has_consent() { return; }
    record(std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf()), pick, "blocked", Instant::now() + Duration::from_secs(1));
}

/// Seconds since 1970.
pub(crate) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs() as i64)
}

/// Called after every `check` with a verdict, also a clean one: only a clean run shows that a finding was repaired.
pub(crate) fn observe_run(report: &Report, commit: &str) {
    observe_until(report, commit, Instant::now() + episodes::TIME);
}

/// Records what a run saw in the history. It takes at most a second, and a store that fails is no matter for the caller.
pub fn observe(root: &Path, run: Run, deadline: Instant) {
    if state::env_veto() || !has_consent() { return; }
    let root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
    bounded(deadline.min(Instant::now() + episodes::TIME), move |deadline| {
        let _ = state_base(false).and_then(|base| episodes::record(&base, &root, &run, now(), deadline));
    });
}

/// The same for an answer that has to be out before the deadline.
pub(crate) fn observe_until(report: &Report, commit: &str, deadline: Instant) {
    if let Some(run) = Run::of(report, commit) { observe(&report.root, run, deadline); }
}

/// Stop-hook eligibility prepared alongside the checker. Only a finished `true` counts; the child checker
/// runs with `GOODFENCE_NO_LOCAL_METRICS=1`, so this parent is the only recorder.
pub struct Ready {
    root: PathBuf,
    ok: Arc<AtomicU8>,
}

impl Ready {
    const OK: u8 = 1;

    pub fn start(root: &Path) -> Option<Self> {
        if state::env_veto() { return None; }
        let root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
        let ok = Arc::new(AtomicU8::new(0));
        let (probe_root, flag) = (root.clone(), ok.clone());
        let probe = move || {
            let eligible = state::consent_file().is_some_and(|c| state::exists_nofollow(&c)) && state::eligible(&probe_root);
            flag.store(if eligible { Self::OK } else { 2 }, Ordering::SeqCst);
        };
        std::thread::Builder::new().spawn(probe).ok()?;
        Some(Self { root, ok })
    }

    /// The `[rule, lang]` seed for a denied cycle, or `None` when counting is off or nothing is attributable.
    pub fn seed<'a>(&self, hard_fails: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<[String; 2]> {
        if self.ok.load(Ordering::SeqCst) != Self::OK { return None; }
        attribute(hard_fails).map(|(rule, lang)| [rule.to_owned(), lang.to_owned()])
    }

    /// Record `event` for a seed read back from session state, which is untrusted until re-validated.
    pub fn observe(&self, deadline: Instant, pick: Option<&[String; 2]>, event: &'static str) {
        debug_assert!(EVENTS.contains(&event));
        let Some([rule, lang]) = pick.filter(|_| self.ok.load(Ordering::SeqCst) == Self::OK) else { return };
        let (Some(rule), Some(lang)) = (RULES.iter().find(|r| *r == rule), LANGS.iter().find(|l| *l == lang)) else { return };
        let deadline = deadline.min(Instant::now() + Duration::from_secs(1));
        record(self.root.clone(), (rule, lang), event, deadline);
    }
}

#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, unix))]
mod history_tests;
