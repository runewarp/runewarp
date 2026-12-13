mod commands;
mod config_hints;
mod error_handling;
mod panic_report;

use std::env;
use std::io;
use std::process::ExitCode;

use error_handling::{RunTermination, finish_run_after};

mod cli;

fn main() -> ExitCode {
    // Before the runtime exists, so even its worker threads use the hook.
    panic_report::install();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("failed to start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run());
    // Waiting would hang on a blocking call that nothing can cancel, such as a read of stdin.
    runtime.shutdown_background();
    code
}

async fn run() -> ExitCode {
    match finish_run_after(commands::run(env::args().skip(1)), || io::stderr().lock()).await {
        RunTermination::Exit(code) => code,
        RunTermination::Clap(error) => error.exit(),
    }
}
