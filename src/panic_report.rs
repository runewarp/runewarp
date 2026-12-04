//! Process-wide panic report for the `runewarp` binary.
//!
//! Rust's default hook prints the panic message, which may carry peer-derived
//! data such as a hostname or address. This hook keeps the thread name, the
//! source location and, when `RUST_BACKTRACE` asks for one, the backtrace, but
//! never the message. Only the binary installs it; the library leaves the host
//! process's hook alone.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::io::{self, Write};
use std::panic::{self, Location, PanicHookInfo};
use std::thread;

/// Replaces Rust's default panic hook for this process.
pub(crate) fn install() {
    panic::set_hook(Box::new(report));
}

fn report(info: &PanicHookInfo<'_>) {
    let current = thread::current();
    let mut report = render(current.name(), info.location());
    let backtrace = Backtrace::capture();
    if backtrace.status() == BacktraceStatus::Captured {
        report.push_str(&format!("stack backtrace:\n{backtrace}\n"));
    }
    // One write keeps concurrent reports from interleaving. A failed write has
    // nowhere better to go.
    let _ = io::stderr().lock().write_all(report.as_bytes());
}

fn render(thread: Option<&str>, location: Option<&Location<'_>>) -> String {
    let thread = thread.unwrap_or("<unnamed>");
    match location {
        Some(location) => format!("thread '{thread}' panicked at {location}; message omitted\n"),
        None => format!("thread '{thread}' panicked at <unknown location>; message omitted\n"),
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::process::Command;
    use std::thread;

    use super::*;

    const CHILD_ENV: &str = "RUNEWARP_PANIC_REPORT_CHILD";
    const CHILD_TEST: &str = "panic_report::tests::child_panics_with_peer_data";

    #[test]
    fn render_names_the_thread_and_location_without_a_message() {
        let location = Location::caller();

        let report = render(Some("tokio-runtime-worker"), Some(location));

        assert_eq!(
            report,
            format!(
                "thread 'tokio-runtime-worker' panicked at {}:{}:{}; message omitted\n",
                location.file(),
                location.line(),
                location.column()
            )
        );
    }

    #[test]
    fn render_handles_an_unnamed_thread_and_unknown_location() {
        assert_eq!(
            render(None, None),
            "thread '<unnamed>' panicked at <unknown location>; message omitted\n"
        );
    }

    /// Runs only inside the child process that
    /// `installed_hook_keeps_peer_data_out_of_stderr` starts, because the
    /// hook is process-wide.
    #[test]
    fn child_panics_with_peer_data() {
        if env::var_os(CHILD_ENV).is_none() {
            return;
        }
        install();
        let result = thread::Builder::new()
            .name("peer-task".to_owned())
            .spawn(|| panic!("no route for visitor.example.com\nsecond line from 203.0.113.7"))
            .map(|handle| handle.join());
        assert!(matches!(result, Ok(Err(_))));
    }

    #[test]
    fn installed_hook_keeps_peer_data_out_of_stderr() -> Result<(), Box<dyn std::error::Error>> {
        let output = Command::new(env::current_exe()?)
            .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;

        assert!(output.status.success(), "child failed: {stderr}");
        assert!(
            stderr.contains(&format!("thread 'peer-task' panicked at {}:", file!())),
            "{stderr}"
        );
        assert!(stderr.contains("message omitted"), "{stderr}");
        assert!(!stderr.contains("visitor.example.com"), "{stderr}");
        assert!(!stderr.contains("203.0.113.7"), "{stderr}");
        assert!(!stderr.contains("second line"), "{stderr}");
        Ok(())
    }
}
