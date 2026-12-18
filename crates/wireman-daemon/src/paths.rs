//! Filesystem locations and the root-owned administrator config.

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Clone, Debug)]
pub struct Paths {
    /// Profiles + settings (0700).
    pub data_dir: PathBuf,
    /// Ephemeral files: OpenVPN configs, pid files, pf token (0700).
    pub runtime_dir: PathBuf,
    /// IPC endpoint (Unix socket path or Windows pipe name).
    pub socket: String,
    /// Root-owned administrator config (`daemon.json`).
    pub admin_config: PathBuf,
}

impl Paths {
    pub fn new(data_dir: Option<PathBuf>, socket: Option<String>) -> Self {
        let custom_data = data_dir.is_some();
        let data_dir = data_dir.unwrap_or_else(default_data_dir);
        // With a custom data dir (dev / tests) keep everything inside it.
        let runtime_dir = if custom_data { data_dir.join("run") } else { default_runtime_dir() };
        let admin_config = if custom_data { data_dir.join("daemon.json") } else { default_admin_config() };
        Self {
            data_dir,
            runtime_dir,
            socket: socket.unwrap_or_else(wireman_core::ipc::default_socket_path),
            admin_config,
        }
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }

    pub fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }
}

fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        program_data().join("Wireman")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Wireman")
    } else {
        PathBuf::from("/var/lib/wireman")
    }
}

pub fn default_runtime_dir() -> PathBuf {
    if cfg!(windows) {
        program_data().join("Wireman").join("run")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/wireman")
    } else {
        PathBuf::from("/run/wireman")
    }
}

/// macOS: root-owned folder for the service binary and the OpenVPN copy
/// shipped with the app (`/usr/local/bin` can be user-owned there, e.g.
/// with Homebrew on Intel Macs, and root must not run user-replaceable files).
pub const MACOS_HELPER_DIR: &str = "/Library/PrivilegedHelperTools";

/// The OpenVPN binary `wireman-daemon install` copies from the app bundle.
pub fn bundled_openvpn() -> Option<PathBuf> {
    cfg!(target_os = "macos").then(|| Path::new(MACOS_HELPER_DIR).join("wireman-openvpn"))
}

pub fn default_admin_config() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/etc/wireman/daemon.json")
    } else {
        default_data_dir().join("daemon.json")
    }
}

/// Settings only an administrator can change (the file must be owned by
/// root / Administrators and not writable by others; the GUI can never
/// write it).
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct AdminConfig {
    /// Execute wg-quick PreUp/PostUp/PreDown/PostDown hooks and keep OpenVPN
    /// script directives (up/down/...). Off by default: any user that can
    /// reach the socket could otherwise run commands as root.
    pub allow_scripts: bool,
    /// Explicit openvpn binary. Clients cannot set this (it is executed as
    /// root); the binary must still pass the ownership checks.
    pub openvpn_path: Option<String>,
}

impl AdminConfig {
    pub fn load(path: &Path, privileged: bool) -> Self {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return Self::default(),
        };
        if privileged && !trusted_file(path) {
            log::warn!("ignoring {}: must be owned by root/Administrators and not writable by others", path.display());
            return Self::default();
        }
        match serde_json::from_str(&text) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("ignoring invalid {}: {e}", path.display());
                Self::default()
            }
        }
    }
}

#[cfg(unix)]
fn trusted_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).map(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0).unwrap_or(false)
}

#[cfg(windows)]
fn trusted_file(path: &Path) -> bool {
    // The data dir gets a protected SYSTEM/Administrators DACL at startup;
    // additionally require an administrative owner so a file planted by a
    // user before installation is not honoured.
    std::fs::symlink_metadata(path).map(|m| m.is_file()).unwrap_or(false) && crate::winacl::owner_is_admin(path)
}
