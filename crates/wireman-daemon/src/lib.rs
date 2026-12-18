//! Wireman privileged service: owns tunnels (WireGuard via
//! `defguard_wireguard_rs`, OpenVPN via the system `openvpn` binary),
//! split-tunnel routes, the kill switch, profile storage, and serves the
//! JSON-lines IPC protocol from `wireman_core::ipc`.

pub mod bypass;
pub mod daemon;
pub mod dns;
pub mod firewall;
pub mod ipc;
pub mod logger;
pub mod ovpn;
pub mod paths;
pub mod peer;
pub mod service;
pub mod store;
pub mod tunnel;
pub mod util;
pub mod wg;
#[cfg(windows)]
pub mod winacl;

use std::future::Future;

pub use daemon::{Options, run};

/// Build the single-threaded runtime and run the daemon until `shutdown`
/// resolves or a termination signal arrives.
pub fn run_blocking(opts: Options, shutdown: impl Future<Output = ()>) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        // Blocking pool is only used for WireGuard setup and DNS; keep it small.
        .max_blocking_threads(8)
        .thread_keep_alive(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    rt.block_on(run(opts, shutdown))
}
