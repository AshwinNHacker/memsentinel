use clap::{Parser, Subcommand};
use memsentinel::{demo, scanner};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "memsentinel",
    about = "Live process memory anomaly scanner — flags RWX and anonymous-executable memory regions.",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a running process by PID. Reading another process's
    /// memory contents (not just its region list) typically requires
    /// the same UID plus ptrace permission, or root — see README.
    Scan {
        #[arg(long)]
        pid: u32,
        #[arg(long, default_value = "report.json")]
        out: PathBuf,
    },
    /// Self-contained demo: creates a deliberately suspicious
    /// (anonymous, RWX, high-entropy) memory region in this very
    /// process, then scans itself and reports the finding. Works
    /// anywhere, no privileges required.
    Demo {
        #[arg(long, default_value = "report.json")]
        out: PathBuf,
    },
}

fn run_scan_and_report(pid: u32, out: &PathBuf) -> ExitCode {
    match scanner::scan_process(pid) {
        Ok(findings) => {
            let json = serde_json::to_string_pretty(&findings).unwrap();
            if let Err(e) = std::fs::write(out, json) {
                eprintln!("[ERROR] failed to write report: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "[INFO] scanned pid {pid}: {} suspicious region(s) found. Report: {}",
                findings.len(),
                out.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[ERROR] scan failed for pid {pid}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan { pid, out } => run_scan_and_report(pid, &out),
        Command::Demo { out } => {
            // Keep the region alive for the duration of the scan —
            // it would be unmapped (and the finding would vanish) the
            // moment this binding is dropped.
            let _region = match demo::create_suspicious_region(64 * 1024) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[ERROR] failed to create demo region: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "[INFO] created a demo anonymous RWX region at {} bytes, scanning self (pid {})...",
                _region.len(),
                std::process::id()
            );
            run_scan_and_report(std::process::id(), &out)
        }
    }
}
