//! `settle_batch`: one settlement run over a local inbox directory. See `scoreboard_settle::run`.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match scoreboard_settle::run::run(&args) {
        Ok(report) => {
            println!("{report}");
            std::process::ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("settle_batch: {message}");
            std::process::ExitCode::from(2)
        }
    }
}
