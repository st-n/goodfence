//! Every target is this file. The name of the binary selects the reader.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| goodfence_fuzz::run(env!("CARGO_BIN_NAME"), data));
