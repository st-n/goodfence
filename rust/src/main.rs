#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let code = goodfence_native::cli::run(std::env::args_os().skip(1));
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(2))
}
