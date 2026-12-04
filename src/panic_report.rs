//! Process-wide panic report for the `runewarp` binary.
//!
//! Rust's default hook prints the panic message, which may carry peer-derived
//! data such as a hostname or address. This hook keeps the thread name, the
//! source location, the backtrace `RUST_BACKTRACE` asks for and the default
//! hook's hints, but never the message. Only the binary installs it; the
//! library leaves the host process's hook alone.

use std::backtrace::Backtrace;
use std::env;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::panic::{self, Location, PanicHookInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// The default hook's hints, printed under the same conditions.
const BACKTRACE_HINT: &str =
    "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n";
const SHORT_BACKTRACE_HINT: &str =
    "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.\n";

/// Whether no panic has been reported yet. Like the default hook, the report
/// gives the `RUST_BACKTRACE=1` hint only once per process.
static FIRST_PANIC: AtomicBool = AtomicBool::new(true);

/// Replaces Rust's default panic hook for this process.
pub(crate) fn install() {
    panic::set_hook(Box::new(report));
}

fn report(info: &PanicHookInfo<'_>) {
    let current = thread::current();
    let mut report = render(current.name(), info.location());
    match backtrace_style(env::var_os("RUST_BACKTRACE").as_deref()) {
        BacktraceStyle::Off => {
            if FIRST_PANIC.swap(false, Ordering::Relaxed) {
                report.push_str(BACKTRACE_HINT);
            }
        }
        BacktraceStyle::Short => {
            report.push_str(&format!(
                "stack backtrace:\n{}\n",
                Backtrace::force_capture()
            ));
            report.push_str(SHORT_BACKTRACE_HINT);
        }
        BacktraceStyle::Full => {
            report.push_str(&format!(
                "stack backtrace:\n{:#}\n",
                Backtrace::force_capture()
            ));
        }
    }
    // One write keeps concurrent reports from interleaving. A failed write has
    // nowhere better to go.
    let _ = io::stderr().lock().write_all(report.as_bytes());
}

/// How much backtrace a report carries, chosen from `RUST_BACKTRACE` exactly
/// as the default hook chooses it. `RUST_LIB_BACKTRACE` plays no part.
#[derive(Debug, PartialEq, Eq)]
enum BacktraceStyle {
    Off,
    Short,
    Full,
}

fn backtrace_style(value: Option<&OsStr>) -> BacktraceStyle {
    match value {
        None => BacktraceStyle::Off,
        Some(value) if value == "0" => BacktraceStyle::Off,
        Some(value) if value == "full" => BacktraceStyle::Full,
        Some(_) => BacktraceStyle::Short,
    }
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
    use std::ffi::OsStr;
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
    fn backtrace_style_follows_rust_backtrace_like_the_default_hook() {
        assert_eq!(backtrace_style(None), BacktraceStyle::Off);
        assert_eq!(backtrace_style(Some(OsStr::new("0"))), BacktraceStyle::Off);
        assert_eq!(
            backtrace_style(Some(OsStr::new("1"))),
            BacktraceStyle::Short
        );
        assert_eq!(
            backtrace_style(Some(OsStr::new("full"))),
            BacktraceStyle::Full
        );
    }

    #[test]
    fn installed_hook_keeps_peer_data_out_of_stderr() -> Result<(), Box<dyn std::error::Error>> {
        let stderr = child_stderr(&[])?;

        let report = stderr
            .lines()
            .find_map(|line| {
                line.strip_prefix(&format!("thread 'peer-task' panicked at {}:", file!()))
            })
            .ok_or("no panic report")?;
        let (position, rest) = report.split_once(';').ok_or("no position")?;
        let (line, column) = position.split_once(':').ok_or("no column")?;
        line.parse::<u32>()?;
        column.parse::<u32>()?;
        assert_eq!(rest, " message omitted", "{stderr}");
        assert!(stderr.contains(BACKTRACE_HINT), "{stderr}");
        assert!(!stderr.contains("stack backtrace:"), "{stderr}");
        assert_no_peer_data(&stderr);
        Ok(())
    }

    #[test]
    fn installed_hook_prints_a_short_backtrace_for_rust_backtrace_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let stderr = child_stderr(&[("RUST_BACKTRACE", "1"), ("RUST_LIB_BACKTRACE", "0")])?;

        assert!(
            stderr.contains("message omitted\nstack backtrace:\n"),
            "{stderr}"
        );
        assert!(stderr.contains(SHORT_BACKTRACE_HINT), "{stderr}");
        assert_no_peer_data(&stderr);
        Ok(())
    }

    #[test]
    fn installed_hook_prints_a_full_backtrace_without_the_short_hint()
    -> Result<(), Box<dyn std::error::Error>> {
        let stderr = child_stderr(&[("RUST_BACKTRACE", "full")])?;

        assert!(
            stderr.contains("message omitted\nstack backtrace:\n"),
            "{stderr}"
        );
        assert!(!stderr.contains(SHORT_BACKTRACE_HINT), "{stderr}");
        assert_no_peer_data(&stderr);
        Ok(())
    }

    /// Runs `child_panics_with_peer_data` in a fresh process with only the
    /// given backtrace variables set, and returns its stderr.
    fn child_stderr(vars: &[(&str, &str)]) -> Result<String, Box<dyn std::error::Error>> {
        let output = Command::new(env::current_exe()?)
            .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .envs(vars.iter().copied())
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(output.status.success(), "child failed: {stderr}");
        Ok(stderr)
    }

    fn assert_no_peer_data(stderr: &str) {
        assert!(!stderr.contains("visitor.example.com"), "{stderr}");
        assert!(!stderr.contains("203.0.113.7"), "{stderr}");
        assert!(!stderr.contains("second line"), "{stderr}");
    }
}
