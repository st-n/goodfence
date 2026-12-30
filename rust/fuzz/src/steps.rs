//! Counts work instead of time: one step is one comparison in instrumented code.
//! The compiler reports each of them to the fuzzer; the linker sends the call here first.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static STEPS: AtomicU64 = AtomicU64::new(0);

macro_rules! count {
    ($($wrap:ident $real:ident $int:ty),* $(,)?) => {$(
        unsafe extern "C" {
            fn $real(a: $int, b: $int);
        }
        #[unsafe(no_mangle)]
        extern "C" fn $wrap(a: $int, b: $int) {
            STEPS.fetch_add(1, Relaxed);
            // SAFETY: the same call that the compiler made.
            unsafe { $real(a, b) }
        }
    )*};
}
count! {
    __wrap___sanitizer_cov_trace_cmp1 __real___sanitizer_cov_trace_cmp1 u8,
    __wrap___sanitizer_cov_trace_cmp2 __real___sanitizer_cov_trace_cmp2 u16,
    __wrap___sanitizer_cov_trace_cmp4 __real___sanitizer_cov_trace_cmp4 u32,
    __wrap___sanitizer_cov_trace_cmp8 __real___sanitizer_cov_trace_cmp8 u64,
    __wrap___sanitizer_cov_trace_const_cmp1 __real___sanitizer_cov_trace_const_cmp1 u8,
    __wrap___sanitizer_cov_trace_const_cmp2 __real___sanitizer_cov_trace_const_cmp2 u16,
    __wrap___sanitizer_cov_trace_const_cmp4 __real___sanitizer_cov_trace_const_cmp4 u32,
    __wrap___sanitizer_cov_trace_const_cmp8 __real___sanitizer_cov_trace_const_cmp8 u64,
}

unsafe extern "C" {
    fn __real___sanitizer_cov_trace_switch(value: u64, cases: *const u64);
}
#[unsafe(no_mangle)]
extern "C" fn __wrap___sanitizer_cov_trace_switch(value: u64, cases: *const u64) {
    STEPS.fetch_add(1, Relaxed);
    // SAFETY: the same call that the compiler made.
    unsafe { __real___sanitizer_cov_trace_switch(value, cases) }
}

/// Steps that `work` takes.
pub fn of(work: impl FnOnce()) -> u64 {
    let before = STEPS.load(Relaxed);
    work();
    STEPS.load(Relaxed) - before
}
