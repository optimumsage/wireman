//! Wireman core: profile model, importers/exporters, split-tunnel math and
//! the daemon IPC protocol. Dependency-light so the daemon stays small.

pub mod cidr;
pub mod ipc;
pub mod keys;
pub mod profile;
#[cfg(feature = "import")]
pub mod import;
#[cfg(feature = "update")]
pub mod update;
pub mod wgconf;
pub mod ovpn;

pub use profile::*;
