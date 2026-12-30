//! Lets `src/steps.rs` see each comparison before the fuzzer does.
fn main() {
    for name in ["cmp1", "cmp2", "cmp4", "cmp8", "const_cmp1", "const_cmp2", "const_cmp4", "const_cmp8", "switch"] {
        println!("cargo:rustc-link-arg-bins=-Wl,--wrap=__sanitizer_cov_trace_{name}");
    }
}
