//! VPN profile data model shared by the GUI, CLI and daemon.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Stable profile identifier (16 lowercase hex chars).
pub type ProfileId = String;

/// Generate a new random profile id.
pub fn new_profile_id() -> ProfileId {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Profile {
    pub id: ProfileId,
    pub name: String,
    pub kind: ProfileKind,
    #[serde(default)]
    pub options: ProfileOptions,
    /// Unix seconds when the profile was created / imported.
    #[serde(default)]
    pub created: u64,
    /// Original file name the profile was imported from, if any.
    #[serde(default)]
    pub source: Option<String>,
}

impl Profile {
    pub fn new(name: impl Into<String>, kind: ProfileKind) -> Self {
        Self {
            id: new_profile_id(),
            name: name.into(),
            kind,
            options: ProfileOptions::default(),
            created: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            source: None,
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self.kind {
            ProfileKind::WireGuard(_) => Protocol::WireGuard,
            ProfileKind::OpenVpn(_) => Protocol::OpenVpn,
        }
    }

    pub fn summary(&self) -> ProfileSummary {
        let endpoint = match &self.kind {
            ProfileKind::WireGuard(wg) => wg.peers.iter().find_map(|p| p.endpoint.clone()),
            ProfileKind::OpenVpn(o) => o.remotes.first().map(|r| r.to_string()),
        };
        ProfileSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            protocol: self.protocol(),
            endpoint,
            auto_connect: self.options.auto_connect,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    WireGuard,
    OpenVpn,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Protocol::WireGuard => "WireGuard",
            Protocol::OpenVpn => "OpenVPN",
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProfileKind {
    WireGuard(WgConfig),
    OpenVpn(OvpnConfig),
}

// ---------------------------------------------------------------- WireGuard

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct WgConfig {
    pub interface: WgInterface,
    pub peers: Vec<WgPeer>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct WgInterface {
    /// Base64 private key.
    pub private_key: String,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    /// Non-IP entries of the `DNS =` line (search domains).
    #[serde(default)]
    pub dns_search: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub fwmark: Option<u32>,
    /// wg-quick `Table =` (kept for round-tripping; "off" disables route setup).
    #[serde(default)]
    pub table: Option<String>,
    /// wg-quick hooks. Preserved, but only executed when the administrator
    /// enabled `allow_scripts` in the root-owned daemon config.
    #[serde(default)]
    pub pre_up: Vec<String>,
    #[serde(default)]
    pub post_up: Vec<String>,
    #[serde(default)]
    pub pre_down: Vec<String>,
    #[serde(default)]
    pub post_down: Vec<String>,
    /// Unknown `[Interface]` keys, preserved verbatim (e.g. AmneziaWG `Jc`, `S1`).
    #[serde(default)]
    pub extra: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct WgPeer {
    /// Base64 public key.
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// `host:port`; host may be a DNS name or `[v6]`.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    /// Friendly name (from `# Name = ...` comments, wg-easy, etc.).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub extra: Vec<(String, String)>,
}

// ---------------------------------------------------------------- OpenVPN

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct OvpnConfig {
    /// Complete, self-contained config text: all referenced files
    /// (ca/cert/key/tls-auth/tls-crypt/...) are inlined as `<tag>` blocks.
    pub config: String,
    /// Parsed `remote` entries, for display and split-tunnel endpoint handling.
    #[serde(default)]
    pub remotes: Vec<OvpnRemote>,
    /// Config contains `auth-user-pass` without an inline/file credential.
    #[serde(default)]
    pub needs_credentials: bool,
    /// Private key is encrypted and needs a passphrase.
    #[serde(default)]
    pub needs_key_password: bool,
    #[serde(default)]
    pub username: Option<String>,
    /// Stored only in the root-owned daemon store, never sent back to clients.
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub key_password: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OvpnRemote {
    pub host: String,
    pub port: Option<u16>,
    /// "udp", "tcp", "udp6", "tcp-client", ...
    pub proto: Option<String>,
}

impl std::fmt::Display for OvpnRemote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.host)?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        if let Some(pr) = &self.proto {
            write!(f, " ({pr})")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- Options

/// Per-profile behaviour. Every field has a sensible default so normal users
/// never need to touch this; advanced users can tune everything.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct ProfileOptions {
    /// Connect automatically when the service starts (boot / login).
    pub auto_connect: bool,
    /// Block all non-tunnel traffic while connected. `None` = use global setting.
    pub kill_switch: Option<bool>,
    /// Override the DNS servers pushed by the config.
    pub dns_override: Option<Vec<IpAddr>>,
    /// Override MTU.
    pub mtu: Option<u32>,
    /// Allow access to the local network (RFC1918, link-local) outside the tunnel.
    /// `None` = use global setting.
    pub allow_lan: Option<bool>,
    /// Automatically reconnect on failure / network change.
    pub auto_reconnect: bool,
    /// Per-profile websites / networks that bypass the tunnel (merged with global list).
    pub bypass: Bypass,
    /// Extra raw OpenVPN directives appended at connect time (advanced).
    pub openvpn_extra: Vec<String>,
}

impl Default for ProfileOptions {
    fn default() -> Self {
        Self {
            auto_connect: false,
            kill_switch: None,
            dns_override: None,
            mtu: None,
            allow_lan: None,
            auto_reconnect: true,
            bypass: Bypass::default(),
            openvpn_extra: Vec::new(),
        }
    }
}

/// Websites / networks that are routed outside the VPN.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Bypass {
    pub enabled: bool,
    /// Domain names (e.g. `netflix.com`). Resolved to IPs at connect time and
    /// periodically re-resolved.
    pub domains: Vec<String>,
    /// Literal networks (e.g. `192.0.2.0/24`, `203.0.113.7/32`).
    pub networks: Vec<IpNet>,
}

impl Bypass {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.networks.is_empty()
    }

    /// Parse a user-entered list (newline / comma separated) of domains, IPs,
    /// CIDRs or URLs into domains + networks. Invalid entries are returned.
    pub fn parse_entries(text: &str) -> (Vec<String>, Vec<IpNet>, Vec<String>) {
        let mut domains = Vec::new();
        let mut nets = Vec::new();
        let mut bad = Vec::new();
        for raw in text.split(|c: char| c == '\n' || c == ',' || c.is_whitespace()) {
            let e = raw.trim();
            if e.is_empty() || e.starts_with('#') {
                continue;
            }
            if let Ok(n) = e.parse::<IpNet>() {
                nets.push(n.trunc());
            } else if let Ok(ip) = e.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else if let Some(d) = normalize_domain(e) {
                if !domains.contains(&d) {
                    domains.push(d);
                }
            } else {
                bad.push(e.to_string());
            }
        }
        (domains, nets, bad)
    }
}

/// Turn `https://www.Example.com/path` / `*.example.com` / `example.com.` into
/// `www.example.com` / `example.com`. Returns `None` if not a plausible hostname.
pub fn normalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().to_ascii_lowercase();
    if let Some(i) = s.find("://") {
        s = s[i + 3..].to_string();
    }
    if let Some(i) = s.find(['/', '?', '#']) {
        s.truncate(i);
    }
    if let Some(i) = s.rfind('@') {
        s = s[i + 1..].to_string();
    }
    if let Some(i) = s.rfind(':')
        && s[i + 1..].chars().all(|c| c.is_ascii_digit()) {
            s.truncate(i);
        }
    let s = s.trim_start_matches("*.").trim_end_matches('.').to_string();
    let valid = !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    valid.then_some(s)
}

/// Lightweight listing entry (no secrets).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProfileSummary {
    pub id: ProfileId,
    pub name: String,
    pub protocol: Protocol,
    pub endpoint: Option<String>,
    pub auto_connect: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_normalize() {
        assert_eq!(normalize_domain("https://www.Example.com/x?y").as_deref(), Some("www.example.com"));
        assert_eq!(normalize_domain("*.netflix.com").as_deref(), Some("netflix.com"));
        assert_eq!(normalize_domain("example.com:443").as_deref(), Some("example.com"));
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("bad_-.com."), None);
    }

    #[test]
    fn bypass_entries() {
        let (d, n, bad) = Bypass::parse_entries("netflix.com, 10.0.0.0/8\n1.2.3.4 https://bank.example.org/login !!");
        assert_eq!(d, vec!["netflix.com", "bank.example.org"]);
        assert_eq!(n.len(), 2);
        assert_eq!(bad, vec!["!!"]);
    }
}
