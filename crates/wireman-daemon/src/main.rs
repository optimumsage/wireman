//! `wireman-daemon [run|install|uninstall] [--data-dir DIR] [--socket PATH]
//! [--foreground] [--log-level LEVEL]`

use std::path::PathBuf;
use std::process::ExitCode;

use wireman_daemon::{Options, logger, service};

const USAGE: &str = "\
usage: wireman-daemon [COMMAND] [OPTIONS]

commands:
  run         run the service (default)
  install     install and start the system service (root / Administrator)
  uninstall   stop and remove the system service

options:
  --data-dir DIR      profile/settings directory (default: system location)
  --socket PATH       IPC socket / pipe (default: WIREMAN_SOCKET or system path)
  --foreground        stay attached (Windows: do not try the service dispatcher)
  --log-level LEVEL   error | warn | info | debug | trace
  -h, --help          show this help
  -V, --version       show the version";

fn main() -> ExitCode {
    let mut cmd = "run".to_string();
    let mut opts = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        let r: Result<(), String> = match a.as_str() {
            "run" | "install" | "uninstall" => {
                cmd = a.clone();
                Ok(())
            }
            "--data-dir" => value("--data-dir").map(|v| opts.data_dir = Some(PathBuf::from(v))),
            "--socket" => value("--socket").map(|v| opts.socket = Some(v)),
            "--log-level" => value("--log-level").map(|v| opts.log_level = Some(v)),
            "--foreground" | "-f" => {
                opts.foreground = true;
                Ok(())
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("wireman-daemon {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            other => Err(format!("unknown argument: {other}")),
        };
        if let Err(e) = r {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    }

    logger::init(opts.log_level.as_deref().unwrap_or("info"));
    let result = match cmd.as_str() {
        "install" => service::install(),
        "uninstall" => service::uninstall(),
        _ => run(opts),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run(opts: Options) -> Result<(), String> {
    // defguard loads wireguard-nt from a path relative to the working
    // directory; services start in System32.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)) {
        let _ = std::env::set_current_dir(dir);
    }
    if !opts.foreground && service::winsvc::try_dispatch(opts.clone())? {
        return Ok(());
    }
    wireman_daemon::run_blocking(opts, std::future::pending())
}

#[cfg(not(windows))]
fn run(opts: Options) -> Result<(), String> {
    wireman_daemon::run_blocking(opts, std::future::pending())
}
