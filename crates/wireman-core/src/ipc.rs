//! GUI/CLI <-> daemon protocol.
//!
//! Transport: a local socket (Unix domain socket, or a Windows named pipe).
//! Framing: one JSON object per line. The client sends a [`Request`] line and
//! reads exactly one [`Response`] line. Connections may be kept open and reused.

use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::profile::{Bypass, Profile, ProfileId, ProfileSummary, Protocol};

pub const PROTOCOL_VERSION: u32 = 1;

/// Default socket path. Override with `WIREMAN_SOCKET`.
pub fn default_socket_path() -> String {
    if let Ok(p) = std::env::var("WIREMAN_SOCKET") {
        return p;
    }
    if cfg!(windows) {
        r"\\.\pipe\wireman".into()
    } else if cfg!(target_os = "macos") {
        "/var/run/wireman.sock".into()
    } else {
        "/run/wireman.sock".into()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // transient wire messages
pub enum Request {
    Hello { version: u32 },
    ListProfiles,
    /// Returns the profile with secrets (passwords) redacted.
    GetProfile { id: ProfileId },
    /// Create or replace a profile. Secrets that are `None` in the request keep
    /// their stored value when the profile already exists.
    SaveProfile { profile: Profile },
    DeleteProfile { id: ProfileId },
    Connect { id: ProfileId },
    Disconnect { id: ProfileId },
    DisconnectAll,
    /// Provide OpenVPN credentials for a profile (optionally persisted).
    SetCredentials { id: ProfileId, username: Option<String>, password: Option<String>, key_password: Option<String>, save: bool },
    Status,
    GetSettings,
    SetSettings { settings: Settings },
    /// Recent log lines for a tunnel (or the daemon when `id` is None).
    Logs { id: Option<ProfileId>, max: usize },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "res", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum Response {
    Ok,
    Error { message: String },
    Hello { version: u32, daemon_version: String, platform: String, capabilities: Capabilities },
    Profiles { profiles: Vec<ProfileSummary> },
    Profile { profile: Profile },
    Saved { id: ProfileId },
    Status { tunnels: Vec<TunnelStatus> },
    Settings { settings: Settings },
    Logs { lines: Vec<String> },
}

/// What this daemon instance can do on this machine.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Capabilities {
    /// "kernel", "wireguard-nt", "userspace" ...
    pub wireguard_backend: String,
    /// Path / version of the OpenVPN binary, if found.
    pub openvpn: Option<String>,
    pub kill_switch: bool,
    /// Daemon runs with privileges (root / SYSTEM).
    pub privileged: bool,
    /// Administrator enabled wg-quick / OpenVPN script hooks.
    pub scripts_allowed: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    /// Waiting for username/password or key passphrase.
    NeedsCredentials,
    Failed,
}

impl TunnelState {
    pub fn is_active(self) -> bool {
        !matches!(self, TunnelState::Disconnected | TunnelState::Failed)
    }
    pub fn label(self) -> &'static str {
        match self {
            TunnelState::Disconnected => "Disconnected",
            TunnelState::Connecting => "Connecting…",
            TunnelState::Connected => "Connected",
            TunnelState::Reconnecting => "Reconnecting…",
            TunnelState::Disconnecting => "Disconnecting…",
            TunnelState::NeedsCredentials => "Credentials required",
            TunnelState::Failed => "Failed",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TunnelStatus {
    pub id: ProfileId,
    pub protocol: Protocol,
    pub state: TunnelState,
    /// Unix seconds when the tunnel reached `Connected`.
    pub connected_since: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Unix seconds of the latest WireGuard handshake.
    pub last_handshake: Option<u64>,
    pub interface: Option<String>,
    /// Tunnel addresses assigned to us.
    pub addresses: Vec<String>,
    /// Current server endpoint.
    pub endpoint: Option<String>,
    /// Number of bypass routes currently installed.
    pub bypass_routes: usize,
    pub error: Option<String>,
    /// While `NeedsCredentials`: what OpenVPN asked for (`Auth` for a
    /// username/password, `Private Key` for the key passphrase).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_prompt: Option<String>,
}

impl TunnelStatus {
    pub fn idle(id: ProfileId, protocol: Protocol) -> Self {
        Self {
            id,
            protocol,
            state: TunnelState::Disconnected,
            connected_since: None,
            rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: None,
            interface: None,
            addresses: vec![],
            endpoint: None,
            bypass_routes: 0,
            error: None,
            credential_prompt: None,
        }
    }
}

/// Global daemon settings (stored by the daemon, editable from the GUI).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Block traffic outside the tunnel while a VPN is connected.
    pub kill_switch: bool,
    /// Keep LAN reachable when a full-tunnel VPN is up.
    pub allow_lan: bool,
    /// Websites / networks bypassing every VPN.
    pub bypass: Bypass,
    /// How often bypass domains are re-resolved (seconds, 0 = never).
    pub bypass_refresh_secs: u32,
    /// Allow more than one tunnel at a time.
    pub allow_multiple: bool,
    /// Reconnect tunnels that drop.
    pub auto_reconnect: bool,
    /// Explicit path to the openvpn binary (auto-detected when None).
    pub openvpn_path: Option<String>,
    /// DNS servers used when a profile has none (empty = keep system DNS).
    pub fallback_dns: Vec<IpAddr>,
    /// Seconds without a WireGuard handshake before the tunnel is considered stale.
    pub handshake_timeout_secs: u32,
    /// "error" | "warn" | "info" | "debug"
    pub log_level: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            kill_switch: false,
            allow_lan: true,
            bypass: Bypass { enabled: true, ..Bypass::default() },
            bypass_refresh_secs: 300,
            allow_multiple: false,
            auto_reconnect: true,
            openvpn_path: None,
            fallback_dns: vec![],
            handshake_timeout_secs: 180,
            log_level: "info".into(),
        }
    }
}

// ---------------------------------------------------------------- client

#[derive(Debug)]
pub enum ClientError {
    /// Daemon not reachable (not installed / not running / no permission).
    Unavailable(std::io::Error),
    Io(std::io::Error),
    Protocol(String),
    Daemon(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Unavailable(e) => write!(f, "Wireman service is not running ({e})"),
            ClientError::Io(e) => write!(f, "I/O error: {e}"),
            ClientError::Protocol(e) => write!(f, "protocol error: {e}"),
            ClientError::Daemon(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ClientError {}

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Stream = std::fs::File;

/// Small blocking client; one request in flight at a time. Zero extra deps.
/// Longest wait for one response (Unix clients).
pub const CLIENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

pub struct Client {
    reader: BufReader<Stream>,
    writer: Stream,
    buf: String,
}

impl Client {
    pub fn connect() -> Result<Self, ClientError> {
        Self::connect_to(&default_socket_path())
    }

    pub fn connect_to(path: &str) -> Result<Self, ClientError> {
        #[cfg(unix)]
        let s = Stream::connect(path).map_err(ClientError::Unavailable)?;
        // A wedged daemon must not hang the caller forever. The slowest
        // requests (stopping tunnels) are bounded well below this.
        #[cfg(unix)]
        s.set_read_timeout(Some(CLIENT_TIMEOUT)).map_err(ClientError::Io)?;
        #[cfg(windows)]
        let s = std::fs::OpenOptions::new().read(true).write(true).open(path).map_err(ClientError::Unavailable)?;
        let writer = s.try_clone().map_err(ClientError::Io)?;
        Ok(Self { reader: BufReader::new(s), writer, buf: String::with_capacity(4096) })
    }

    pub fn request(&mut self, req: &Request) -> Result<Response, ClientError> {
        let mut line = serde_json::to_vec(req).map_err(|e| ClientError::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.writer.write_all(&line).map_err(ClientError::Io)?;
        self.writer.flush().map_err(ClientError::Io)?;
        self.buf.clear();
        let n = self.reader.read_line(&mut self.buf).map_err(ClientError::Io)?;
        if n == 0 {
            return Err(ClientError::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "daemon closed connection")));
        }
        match serde_json::from_str::<Response>(&self.buf) {
            Ok(Response::Error { message }) => Err(ClientError::Daemon(message)),
            Ok(r) => Ok(r),
            Err(e) => Err(ClientError::Protocol(e.to_string())),
        }
    }

    // Convenience wrappers --------------------------------------------------

    pub fn hello(&mut self) -> Result<Response, ClientError> {
        self.request(&Request::Hello { version: PROTOCOL_VERSION })
    }

    pub fn list(&mut self) -> Result<Vec<ProfileSummary>, ClientError> {
        match self.request(&Request::ListProfiles)? {
            Response::Profiles { profiles } => Ok(profiles),
            r => Err(unexpected(r)),
        }
    }

    pub fn get(&mut self, id: &str) -> Result<Profile, ClientError> {
        match self.request(&Request::GetProfile { id: id.into() })? {
            Response::Profile { profile } => Ok(profile),
            r => Err(unexpected(r)),
        }
    }

    pub fn save(&mut self, profile: Profile) -> Result<ProfileId, ClientError> {
        match self.request(&Request::SaveProfile { profile })? {
            Response::Saved { id } => Ok(id),
            r => Err(unexpected(r)),
        }
    }

    pub fn status(&mut self) -> Result<Vec<TunnelStatus>, ClientError> {
        match self.request(&Request::Status)? {
            Response::Status { tunnels } => Ok(tunnels),
            r => Err(unexpected(r)),
        }
    }

    pub fn settings(&mut self) -> Result<Settings, ClientError> {
        match self.request(&Request::GetSettings)? {
            Response::Settings { settings } => Ok(settings),
            r => Err(unexpected(r)),
        }
    }

    pub fn simple(&mut self, req: &Request) -> Result<(), ClientError> {
        match self.request(req)? {
            Response::Ok | Response::Saved { .. } => Ok(()),
            r => Err(unexpected(r)),
        }
    }

    pub fn logs(&mut self, id: Option<ProfileId>, max: usize) -> Result<Vec<String>, ClientError> {
        match self.request(&Request::Logs { id, max })? {
            Response::Logs { lines } => Ok(lines),
            r => Err(unexpected(r)),
        }
    }
}

fn unexpected(r: Response) -> ClientError {
    ClientError::Protocol(format!("unexpected response: {r:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_is_stable() {
        let s = serde_json::to_string(&Request::Connect { id: "ab".into() }).unwrap();
        assert_eq!(s, r#"{"cmd":"connect","id":"ab"}"#);
        let r: Response = serde_json::from_str(r#"{"res":"error","message":"x"}"#).unwrap();
        assert_eq!(r, Response::Error { message: "x".into() });
    }
}
