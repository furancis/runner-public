//! Scheduled-task entry for the native Runner supervisor and watchdog.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(runner_mcp::supervisor::cli(&args));
}

#[cfg(not(windows))]
fn main() {
    eprintln!("runner-supervisor is Windows-only");
    std::process::exit(2);
}
