#![forbid(unsafe_code)]

//! Test-only deterministic failpoint barriers (`QA-M5-1`).
//!
//! When `feature = "failpoints"` is NOT enabled (all shipped/release builds),
//! `hit` compiles away to an inline empty function with zero symbols or env reads.

// Tests installing process-wide hooks must not clear another suite's barriers.
#[cfg(all(test, feature = "failpoints"))]
pub(crate) static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(feature = "failpoints")]
#[used]
static GOODFENCE_FAILPOINTS_BUILD_ACTIVE: &[u8] = b"GOODFENCE_FAILPOINTS_BUILD_ACTIVE";

#[cfg(feature = "failpoints")]
mod inner {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    pub type HookFn = Box<dyn Fn(&str) + Send + Sync>;

    static HOOKS: OnceLock<Mutex<HashMap<String, HookFn>>> = OnceLock::new();

    fn registry() -> &'static Mutex<HashMap<String, HookFn>> {
        HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn install(name: impl Into<String>, hook: HookFn) {
        if let Ok(mut guard) = registry().lock() {
            guard.insert(name.into(), hook);
        }
    }

    pub fn clear(name: &str) {
        if let Ok(mut guard) = registry().lock() {
            guard.remove(name);
        }
    }

    pub fn clear_all() {
        if let Ok(mut guard) = registry().lock() {
            guard.clear();
        }
    }

    pub fn hit(name: &str) {
        // Check registered in-process test hook first (for Rust unit/integration barriers).
        if let Ok(guard) = registry().lock()
            && let Some(cb) = guard.get(name)
        {
            cb(name);
            return;
        }
        // Optional process-level test-only env hook strictly inside failpoints-enabled builds.
        if let Ok(spec) = std::env::var("GOODFENCE_FAILPOINT_SPEC") {
            for item in spec.split(',') {
                if let Some((k, action)) = item.split_once('=')
                    && k.trim() == name
                {
                    if let Some(ms_str) = action.trim().strip_prefix("sleep:")
                        && let Ok(ms) = ms_str.parse::<u64>()
                    {
                        std::thread::sleep(std::time::Duration::from_millis(ms.min(5_000)));
                    } else if action.trim() == "trace" {
                        eprintln!("failpoint reached: {name}");
                    } else if action.trim() == "abort" {
                        std::process::abort();
                    } else if action.trim() == "panic" {
                        panic!("failpoint triggered: {name}");
                    }
                }
            }
        }
    }
}

#[cfg(feature = "failpoints")]
pub use inner::{HookFn, clear, clear_all, hit, install};

#[cfg(not(feature = "failpoints"))]
#[inline(always)]
pub fn hit(_name: &str) {}
