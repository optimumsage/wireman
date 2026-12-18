//! WireGuard backend on top of `defguard_wireguard_rs`.
//!
//! * Linux: kernel module via netlink (`WGApi<Kernel>`), falling back to
//!   in-process boringtun (`WGApi<Userspace>`) when the module is missing.
//! * macOS: in-process boringtun on a free `utunN`.
//! * Windows: wireguard-nt (`WGApi<Kernel>`). The driver DLL is loaded by
//!   defguard from the *relative* path
//!   `resources-windows/binaries/wireguard-{amd64,arm64}.dll`; the daemon
//!   changes its working directory to the executable's folder at startup,
//!   so ship the DLL there (see packaging/windows/README.md).
//!
//! Everything here is blocking; callers run it on `spawn_blocking`.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use defguard_wireguard_rs::{
    InterfaceConfiguration, WireguardInterfaceApi, key::Key, net::IpAddrMask, peer::Peer,
};
use ipnet::IpNet;
use wireman_core::WgConfig;

use crate::util::{now_unix, run_shell_blocking};

type Api = Box<dyn WireguardInterfaceApi + Send>;

/// Split `host:port` / `[v6]:port` into its parts.
pub fn split_endpoint(ep: &str) -> Option<(String, u16)> {
    let ep = ep.trim();
    let (host, port) = if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        let (h, p) = ep.rsplit_once(':')?;
        if h.contains(':') {
            return None; // bare IPv6 without brackets is ambiguous
        }
        (h, p)
    };
    let port: u16 = port.parse().ok()?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// Resolve a peer endpoint (blocking). Prefers IPv4 when both exist, like
/// wg-quick does in practice on dual-stack hosts.
pub fn resolve_endpoint(ep: &str) -> Result<SocketAddr, String> {
    let (host, port) = split_endpoint(ep).ok_or_else(|| format!("invalid endpoint {ep:?}"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("{host} has no addresses"))
}

/// Interface name prefix / allocation.
pub fn alloc_ifname(in_use: &[String]) -> String {
    let taken = |name: &str| in_use.iter().any(|n| n == name) || iface_exists(name);
    let (prefix, start) = if cfg!(target_os = "macos") {
        ("utun", 4)
    } else if cfg!(windows) {
        ("Wireman", 0)
    } else {
        ("wireman", 0)
    };
    (start..start + 256)
        .map(|i| format!("{prefix}{i}"))
        .find(|n| !taken(n))
        .unwrap_or_else(|| format!("{prefix}{}", start + 256))
}

#[cfg(unix)]
pub fn iface_exists(name: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(name) else { return false };
    // SAFETY: valid NUL-terminated string.
    unsafe { libc::if_nametoindex(c.as_ptr()) != 0 }
}

#[cfg(windows)]
pub fn iface_exists(_name: &str) -> bool {
    false
}

fn to_mask(n: &IpNet) -> IpAddrMask {
    IpAddrMask::new(n.network(), n.prefix_len())
}

pub struct UpParams {
    pub ifname: String,
    pub cfg: WgConfig,
    pub endpoints: Vec<Option<SocketAddr>>,
    pub allowed: Vec<Vec<IpNet>>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub allow_scripts: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub rx: u64,
    pub tx: u64,
    pub last_handshake: Option<u64>,
}

pub struct WgTunnel {
    api: Api,
    pub ifname: String,
    pub backend: &'static str,
    peers: Vec<Peer>,
    /// Currently applied AllowedIPs per peer.
    pub allowed: Vec<Vec<IpNet>>,
    routes: bool,
    pre_down: Vec<String>,
    post_down: Vec<String>,
    allow_scripts: bool,
    /// Endpoints defguard added host routes for (macOS), removed on teardown.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    routed_endpoints: Vec<SocketAddr>,
    /// DNS was applied through `crate::dns` (macOS).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    own_dns: bool,
}

fn hooks(cmds: &[String], ifname: &str, stage: &str, fatal: bool) -> Result<(), String> {
    for c in cmds {
        let c = c.replace("%i", ifname);
        log::info!("{stage}: {c}");
        if let Err(e) = run_shell_blocking(&c) {
            if fatal {
                return Err(format!("{stage} hook failed: {e}"));
            }
            log::warn!("{stage} hook failed: {e}");
        }
    }
    Ok(())
}

fn build_peers(p: &UpParams) -> Result<Vec<Peer>, String> {
    p.cfg
        .peers
        .iter()
        .enumerate()
        .map(|(i, wp)| {
            let key = Key::try_from(wp.public_key.trim()).map_err(|e| format!("peer {}: bad public key: {e}", i + 1))?;
            let mut peer = Peer::new(key);
            if let Some(psk) = &wp.preshared_key {
                peer.preshared_key =
                    Some(Key::try_from(psk.trim()).map_err(|e| format!("peer {}: bad preshared key: {e}", i + 1))?);
            }
            peer.endpoint = p.endpoints.get(i).copied().flatten();
            peer.persistent_keepalive_interval = wp.persistent_keepalive.filter(|k| *k > 0);
            peer.allowed_ips = p.allowed.get(i).map(|v| v.iter().map(to_mask).collect()).unwrap_or_default();
            Ok(peer)
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn create(ifname: &str) -> Result<(Api, &'static str), String> {
    use defguard_wireguard_rs::{Userspace, WGApi};
    let mut api = WGApi::<Userspace>::new(ifname).map_err(|e| e.to_string())?;
    api.create_interface().map_err(|e| format!("cannot create {ifname}: {e}"))?;
    Ok((Box::new(api), "userspace"))
}

#[cfg(target_os = "linux")]
fn create(ifname: &str) -> Result<(Api, &'static str), String> {
    use defguard_wireguard_rs::{Kernel, Userspace, WGApi};
    let mut k = WGApi::<Kernel>::new(ifname).map_err(|e| e.to_string())?;
    match k.create_interface() {
        Ok(()) => Ok((Box::new(k), "kernel")),
        Err(e) => {
            log::warn!("kernel WireGuard unavailable ({e}); using userspace boringtun");
            let mut u = WGApi::<Userspace>::new(ifname).map_err(|e| e.to_string())?;
            u.create_interface().map_err(|e| format!("cannot create {ifname}: {e}"))?;
            Ok((Box::new(u), "userspace"))
        }
    }
}

#[cfg(windows)]
pub const WIREGUARD_DLL: &str = if cfg!(target_arch = "aarch64") {
    "resources-windows/binaries/wireguard-arm64.dll"
} else {
    "resources-windows/binaries/wireguard-amd64.dll"
};

#[cfg(windows)]
fn create(ifname: &str) -> Result<(Api, &'static str), String> {
    use defguard_wireguard_rs::{Kernel, WGApi};
    // defguard panics if the DLL is missing; check first.
    if !std::path::Path::new(WIREGUARD_DLL).is_file() {
        return Err(format!("{WIREGUARD_DLL} not found next to wireman-daemon.exe"));
    }
    let mut api = WGApi::<Kernel>::new(ifname).map_err(|e| e.to_string())?;
    api.create_interface().map_err(|e| format!("cannot create {ifname}: {e}"))?;
    Ok((Box::new(api), "wireguard-nt"))
}

/// Description of the backend for `Capabilities`.
pub fn backend_name() -> String {
    if cfg!(target_os = "linux") {
        if std::path::Path::new("/sys/module/wireguard").exists() { "kernel" } else { "userspace" }.into()
    } else if cfg!(windows) {
        "wireguard-nt".into()
    } else {
        "userspace".into()
    }
}

/// Bring the interface up: PreUp, create, configure, routes, DNS, PostUp.
pub fn bring_up(p: UpParams) -> Result<WgTunnel, String> {
    let iface = &p.cfg.interface;
    if p.allow_scripts {
        hooks(&iface.pre_up, &p.ifname, "PreUp", true)?;
    }
    let peers = build_peers(&p)?;
    #[cfg(windows)]
    if peers.iter().any(|x| x.endpoint.is_none()) {
        return Err("every peer needs an endpoint on Windows".into());
    }
    let (api, backend) = create(&p.ifname)?;
    let mut t = WgTunnel {
        api,
        ifname: p.ifname.clone(),
        backend,
        peers,
        allowed: p.allowed.clone(),
        routes: !iface.table.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("off")),
        pre_down: iface.pre_down.clone(),
        post_down: iface.post_down.clone(),
        allow_scripts: p.allow_scripts,
        routed_endpoints: Vec::new(),
        own_dns: false,
    };
    if let Err(e) = t.configure(&p) {
        t.remove();
        return Err(e);
    }
    Ok(t)
}

impl WgTunnel {
    fn configure(&mut self, p: &UpParams) -> Result<(), String> {
        let iface = &p.cfg.interface;
        let conf = InterfaceConfiguration {
            fwmark: iface.fwmark.or_else(|| self.default_fwmark()),
            name: self.ifname.clone(),
            prvkey: iface.private_key.trim().to_string(),
            addresses: iface.addresses.iter().map(|a| IpAddrMask::new(a.addr(), a.prefix_len())).collect(),
            port: iface.listen_port.unwrap_or(0),
            peers: self.peers.clone(),
            mtu: p.mtu,
        };
        self.api.configure_interface(&conf).map_err(|e| format!("configure {}: {e}", self.ifname))?;
        if self.routes {
            self.routed_endpoints = self.peers.iter().filter_map(|p| p.endpoint).collect();
            self.api.configure_peer_routing(&self.peers).map_err(|e| format!("routing: {e}"))?;
        }
        if !p.dns.is_empty() {
            // macOS: our own dynamic-store DNS (see dns.rs) instead of
            // defguard's `networksetup` on every network service.
            #[cfg(target_os = "macos")]
            let r = {
                self.own_dns = true;
                crate::dns::apply(&self.ifname, &p.dns, &iface.dns_search)
            };
            #[cfg(not(target_os = "macos"))]
            let r = {
                let search: Vec<&str> = iface.dns_search.iter().map(String::as_str).collect();
                self.api.configure_dns(&p.dns, &search).map_err(|e| e.to_string())
            };
            if let Err(e) = r {
                // Tunnel still works; report it but do not fail the connect.
                log::warn!("DNS setup failed on {}: {e}", self.ifname);
            }
        }
        if p.allow_scripts {
            hooks(&iface.post_up, &self.ifname, "PostUp", true)?;
        }
        Ok(())
    }

    /// Linux full tunnel (AllowedIPs contains a /0): pick the fwmark /
    /// routing table up front. Otherwise defguard chooses one after the peer
    /// is configured and rewrites the device config, which discards the
    /// first handshake and delays every connect by REKEY_TIMEOUT (5 s).
    /// 51820 + interface index keeps parallel tunnels apart.
    fn default_fwmark(&self) -> Option<u32> {
        if !cfg!(target_os = "linux") || !self.routes {
            return None;
        }
        let full = self.peers.iter().flat_map(|p| &p.allowed_ips).any(IpAddrMask::is_default_route);
        let idx: u32 = self.ifname.trim_start_matches(|c: char| !c.is_ascii_digit()).parse().unwrap_or(0);
        full.then_some(51820 + idx)
    }

    pub fn stats(&self) -> Result<Stats, String> {
        let host = self.api.read_interface_data().map_err(|e| e.to_string())?;
        let mut s = Stats::default();
        for p in host.peers.values() {
            s.rx += p.rx_bytes;
            s.tx += p.tx_bytes;
            let hs = p
                .last_handshake
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .filter(|s| *s > 0);
            s.last_handshake = s.last_handshake.max(hs);
        }
        Ok(s)
    }

    /// True if any peer uses a persistent keepalive (only then is the
    /// handshake age a meaningful liveness signal).
    pub fn has_keepalive(&self) -> bool {
        self.peers.iter().any(|p| p.persistent_keepalive_interval.is_some())
    }

    /// Seconds since the last handshake (None = never).
    pub fn handshake_age(&self) -> Option<u64> {
        self.stats().ok()?.last_handshake.map(|h| now_unix().saturating_sub(h))
    }

    /// Apply new per-peer AllowedIPs (bypass refresh). New routes are added
    /// before peers change and stale ones removed afterwards, so traffic is
    /// never black-holed in between.
    pub fn apply_allowed(&mut self, allowed: Vec<Vec<IpNet>>) -> Result<(), String> {
        if allowed == self.allowed {
            return Ok(());
        }
        let old: Vec<IpNet> = self.allowed.iter().flatten().copied().collect();
        let new: Vec<IpNet> = allowed.iter().flatten().copied().collect();
        if cfg!(windows) {
            // wireguard-nt applies peers and routes together.
            for (peer, a) in self.peers.iter_mut().zip(&allowed) {
                peer.allowed_ips = a.iter().map(to_mask).collect();
            }
            return Err("bypass changes on Windows apply on reconnect".into());
        }
        if self.routes {
            for n in new.iter().filter(|n| !old.contains(n)) {
                route(true, n, &self.ifname);
            }
        }
        for (peer, a) in self.peers.iter_mut().zip(&allowed) {
            peer.allowed_ips = a.iter().map(to_mask).collect();
            self.api.configure_peer(peer).map_err(|e| format!("update peer: {e}"))?;
        }
        if self.routes {
            for n in old.iter().filter(|n| !new.contains(n)) {
                route(false, n, &self.ifname);
            }
        }
        self.allowed = allowed;
        Ok(())
    }

    /// Re-set endpoints (used after re-resolving hostnames).
    pub fn set_endpoints(&mut self, endpoints: &[Option<SocketAddr>]) -> Result<bool, String> {
        let mut changed = false;
        for (peer, ep) in self.peers.iter_mut().zip(endpoints) {
            if ep.is_some() && peer.endpoint != *ep {
                peer.endpoint = *ep;
                self.api.configure_peer(peer).map_err(|e| format!("update peer: {e}"))?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// PreDown, remove interface (routes / DNS go with it), PostDown.
    pub fn down(mut self) {
        if self.allow_scripts {
            let _ = hooks(&self.pre_down, &self.ifname, "PreDown", false);
        }
        self.remove();
        if self.allow_scripts {
            let _ = hooks(&self.post_down, &self.ifname, "PostDown", false);
        }
    }

    fn remove(&mut self) {
        // macOS: defguard's `remove_interface` also resets DNS with
        // `networksetup` on every network service (slow, and it erases DNS
        // servers the user set by hand). Do its other steps here; the utun
        // device itself closes when the API handle is dropped.
        #[cfg(target_os = "macos")]
        {
            for ep in std::mem::take(&mut self.routed_endpoints) {
                if let Err(e) = self.api.remove_endpoint_routing(&ep.to_string()) {
                    log::debug!("endpoint route {ep}: {e}");
                }
            }
            let sock = format!("/var/run/wireguard/{}.sock", self.ifname);
            if let Ok(s) = std::os::unix::net::UnixStream::connect(&sock) {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            let _ = std::fs::remove_file(&sock);
            if std::mem::take(&mut self.own_dns) {
                crate::dns::revert(&self.ifname);
            }
        }
        #[cfg(not(target_os = "macos"))]
        if let Err(e) = self.api.remove_interface() {
            log::warn!("removing {}: {e}", self.ifname);
        }
        // defguard aborts `remove_interface` on the first failing step (e.g.
        // no DNS backend on Linux) before deleting the link: make sure the
        // interface (and with it its routes) is really gone.
        #[cfg(target_os = "linux")]
        if iface_exists(&self.ifname)
            && let Err(e) = crate::util::run_cmd_blocking("ip", &["link", "del", &self.ifname])
        {
            log::error!("cannot delete {}: {e}", self.ifname);
        }
    }
}

/// Add/remove one route via the platform tool (used for incremental
/// bypass updates; initial routes are installed by defguard).
#[allow(unused_variables)]
fn route(add: bool, net: &IpNet, ifname: &str) {
    let net_s = net.to_string();
    #[cfg(target_os = "linux")]
    let r = crate::util::run_cmd_blocking(
        "ip",
        &[if net.addr().is_ipv4() { "-4" } else { "-6" }, "route", if add { "add" } else { "del" }, &net_s, "dev", ifname],
    );
    #[cfg(target_os = "macos")]
    let r = crate::util::run_cmd_blocking(
        "/sbin/route",
        &[
            "-q",
            "-n",
            if add { "add" } else { "delete" },
            if net.addr().is_ipv4() { "-inet" } else { "-inet6" },
            &net_s,
            "-interface",
            ifname,
        ],
    );
    #[cfg(windows)]
    let r: Result<String, String> = Ok(String::new());
    if let Err(e) = r {
        log::debug!("route {} {net_s}: {e}", if add { "add" } else { "del" });
    }
}

/// Remove interfaces left behind by a crashed daemon (Linux kernel ones;
/// boringtun / wireguard-nt adapters die with the process).
pub async fn cleanup_stale() {
    #[cfg(target_os = "linux")]
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let ours = ["wireman", "wiremantun"].iter().any(|p| {
                name.strip_prefix(p).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            });
            if ours {
                log::info!("removing stale interface {name}");
                let _ = crate::util::run_cmd("ip", &["link", "del", &name], None).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        assert_eq!(split_endpoint("vpn.example.com:51820"), Some(("vpn.example.com".into(), 51820)));
        assert_eq!(split_endpoint("[2001:db8::1]:443"), Some(("2001:db8::1".into(), 443)));
        assert_eq!(split_endpoint("2001:db8::1:443"), None);
        assert_eq!(split_endpoint("host"), None);
        assert_eq!(split_endpoint("host:99999"), None);
        assert_eq!(resolve_endpoint("192.0.2.1:51820").unwrap(), "192.0.2.1:51820".parse().unwrap());
    }

    #[test]
    fn ifname_allocation_skips_in_use() {
        let a = alloc_ifname(&[]);
        let b = alloc_ifname(std::slice::from_ref(&a));
        assert_ne!(a, b);
    }
}
