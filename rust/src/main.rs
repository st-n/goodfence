#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("goodfence: arguments must be UTF-8");
        return std::process::ExitCode::from(2);
    };
    let code = goodfence_native::cli::dispatch(&args);
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(2))
}
