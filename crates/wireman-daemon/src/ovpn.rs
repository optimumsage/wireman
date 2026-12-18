//! OpenVPN helpers: binary detection, config / argument building and the
//! management-interface protocol parser. The process supervisor lives in
//! `tunnel.rs`.
//!
//! The daemon runs `openvpn` with
//! `--management 127.0.0.1 PORT --management-client --management-hold
//! --management-query-passwords`: we listen on an ephemeral loopback port
//! and openvpn connects *to us*, so no other local process can take over
//! the management session, and credentials are answered over that socket
//! (they never touch the disk). If the daemon dies, openvpn sees the
//! management connection drop and exits.

use std::path::{Path, PathBuf};

use wireman_core::{OvpnConfig, OvpnRemote};

/// Locate the openvpn binary: the administrator's daemon.json path, else
/// `PATH` and well-known install locations. With `check` (privileged
/// daemon) a candidate is only accepted if root could not be tricked into
/// running a user-replaceable file ([`crate::util::trusted_executable`]).
pub fn find_openvpn(admin_path: Option<&str>, check: bool) -> Option<PathBuf> {
    let accept = |p: PathBuf| -> Option<PathBuf> {
        if !p.is_file() {
            return None;
        }
        if !check {
            return Some(p);
        }
        match crate::util::trusted_executable(&p) {
            Ok(real) => Some(real),
            Err(e) => {
                log::warn!("not using {}: {e}", p.display());
                None
            }
        }
    };
    if let Some(p) = admin_path.filter(|p| !p.is_empty()) {
        return accept(PathBuf::from(p));
    }
    // The copy shipped with the app (macOS) comes first: it is the tested one.
    let mut candidates: Vec<PathBuf> = crate::paths::bundled_openvpn().into_iter().collect();
    candidates.extend(crate::util::which("openvpn"));
    let fixed: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\OpenVPN\bin\openvpn.exe", r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"]
    } else {
        &["/usr/sbin/openvpn", "/usr/local/sbin/openvpn", "/opt/homebrew/sbin/openvpn", "/opt/local/sbin/openvpn"]
    };
    candidates.extend(fixed.iter().map(PathBuf::from));
    candidates.into_iter().find_map(accept)
}

/// First line of `openvpn --version` (e.g. "OpenVPN 2.6.12 x86_64-pc-linux-gnu ...").
pub async fn version(path: &Path) -> Option<String> {
    let out = tokio::process::Command::new(path)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    // `openvpn --version` exits with status 1 on many builds; just read stdout.
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s.lines().next()?.trim();
    let short: Vec<&str> = line.split_whitespace().take(2).collect();
    (!short.is_empty()).then(|| short.join(" "))
}

/// `remote` entries of a config (delegates to the core parser).
pub fn remotes(config: &str) -> Vec<OvpnRemote> {
    wireman_core::ovpn::remotes(config)
}

/// Directives OpenVPN 2.6 rejects ("Unrecognized option") on this
/// platform although clients like OpenVPN Connect ignore them: Windows-only
/// ones elsewhere, and ones removed from OpenVPN. Provider profiles often
/// carry them, so they are dropped instead of failing the connect.
fn unsupported_directive(name: &str) -> bool {
    const REMOVED: &[&str] = &["key-method", "ncp-disable", "no-iv", "no-replay", "tls-remote", "max-routes", "comp-noadapt"];
    const WINDOWS_ONLY: &[&str] = &[
        "block-outside-dns", "register-dns", "ip-win32", "windows-driver", "route-method", "tap-sleep", "dhcp-renew",
        "dhcp-release", "dhcp-pre-release", "show-net-up", "allow-nonadmin", "show-adapters", "show-valid-subnets",
        "win-sys",
    ];
    REMOVED.contains(&name) || (!cfg!(windows) && WINDOWS_ONLY.contains(&name))
}

/// Remove [`unsupported_directive`] lines; returns the text and their names.
fn drop_unsupported(text: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(text.len());
    let mut dropped = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.split_whitespace().next()
            && unsupported_directive(name)
        {
            if !dropped.iter().any(|d| d == name) {
                dropped.push(name.to_string());
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, dropped)
}

/// Sanitized config text written to disk for openvpn: the profile config
/// plus the (separately sanitized) advanced extra directives. Also returns
/// the directives dropped as unsupported by OpenVPN 2.x on this platform.
pub fn build_config_report(cfg: &OvpnConfig, extra: &[String], allow_scripts: bool) -> Result<(String, Vec<String>), String> {
    let text = build_config(cfg, extra, allow_scripts)?;
    Ok(drop_unsupported(&text))
}

/// [`build_config_report`] without the report and without dropping.
pub fn build_config(cfg: &OvpnConfig, extra: &[String], allow_scripts: bool) -> Result<String, String> {
    let mut text = wireman_core::ovpn::sanitize(&cfg.config, allow_scripts)?;
    if !extra.is_empty() {
        let extra_text = extra.join("\n") + "\n";
        let extra_clean = wireman_core::ovpn::sanitize(&extra_text, allow_scripts)?;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("# --- wireman: extra directives ---\n");
        text.push_str(&extra_clean);
    }
    Ok(text)
}

/// Replace `remote <host> ...` lines by one line per pre-resolved address.
/// Used with the kill switch, which blocks openvpn's own DNS lookups.
/// Safe for TLS: OpenVPN authenticates the server certificate
/// (`verify-x509-name` / CA), not the hostname it dialled.
pub fn pin_remotes(config: &str, resolved: &std::collections::HashMap<String, Vec<std::net::IpAddr>>) -> String {
    let mut out = String::with_capacity(config.len());
    for line in config.lines() {
        let mut toks = line.split_whitespace();
        if toks.next() == Some("remote")
            && let Some(host) = toks.next()
            && let Some(ips) = resolved.get(host).filter(|v| !v.is_empty())
        {
            let rest: Vec<&str> = toks.collect();
            for ip in ips.iter().take(8) {
                out.push_str("remote ");
                out.push_str(&ip.to_string());
                for r in &rest {
                    out.push(' ');
                    out.push_str(r);
                }
                out.push('\n');
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// DNS settings for the tunnel: `dhcp-option DNS/DNS6/DOMAIN/DOMAIN-SEARCH`
/// and OpenVPN 2.6 `dns server N address` / `dns search-domains`, from a
/// config or a `PUSH_REPLY` (comma-separated options).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsOpts {
    pub servers: Vec<std::net::IpAddr>,
    pub search: Vec<String>,
}

impl DnsOpts {
    fn add_option(&mut self, opt: &str) {
        let t: Vec<&str> = opt.split_whitespace().collect();
        let server = |s: &str| -> Option<std::net::IpAddr> {
            // `dns server N address 10.0.0.1:53` / `[fd00::1]:53` / bare.
            s.parse().ok().or_else(|| s.parse::<std::net::SocketAddr>().ok().map(|a| a.ip())).or_else(|| {
                s.rsplit_once(':').and_then(|(h, _)| h.parse().ok())
            })
        };
        match t.as_slice() {
            ["dhcp-option", "DNS" | "DNS6", ip, ..] => self.push_server(server(ip)),
            ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", d, ..] => self.push_domain(d),
            ["dns", "server", _, "address", addrs @ ..] => {
                for a in addrs {
                    self.push_server(server(a));
                }
            }
            ["dns", "search-domains", ds @ ..] => {
                for d in ds {
                    self.push_domain(d);
                }
            }
            _ => {}
        }
    }

    fn push_server(&mut self, ip: Option<std::net::IpAddr>) {
        if let Some(ip) = ip
            && !self.servers.contains(&ip)
        {
            self.servers.push(ip);
        }
    }

    fn push_domain(&mut self, d: &str) {
        let d = d.trim_matches('"');
        if crate::dns::valid_domain(d) && !self.search.iter().any(|x| x == d) {
            self.search.push(d.to_string());
        }
    }

    /// From config lines.
    pub fn from_config(config: &str) -> Self {
        let mut o = Self::default();
        for l in config.lines() {
            o.add_option(l.trim());
        }
        o
    }

    /// Merge a `PUSH_REPLY,...` message (pushed values come first).
    pub fn merge_push(&mut self, push: &str) {
        let mut pushed = Self::default();
        for opt in push.split(',') {
            pushed.add_option(opt.trim());
        }
        for ip in std::mem::take(&mut self.servers) {
            pushed.push_server(Some(ip));
        }
        for d in std::mem::take(&mut self.search) {
            pushed.push_domain(&d);
        }
        *self = pushed;
    }
}

/// The `PUSH_REPLY,...` part of openvpn's "PUSH: Received control message" log line.
pub fn push_reply(log_line: &str) -> Option<&str> {
    let start = log_line.find("PUSH_REPLY,")?;
    let rest = &log_line[start..];
    Some(rest.trim_end().trim_end_matches('\''))
}

/// `dev` directive of the config (first token), if any.
pub fn dev_type(config: &str) -> Option<String> {
    config.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next() == Some("dev")).then(|| it.next().map(str::to_string)).flatten()
    })
}

/// Management endpoint openvpn connects to (`--management-client`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtAddr {
    /// Unix domain socket in the root-only runtime dir.
    Unix(PathBuf),
    /// Loopback TCP port (Windows).
    Tcp(u16),
}

/// Command line for openvpn. Options after `--config` override the file.
pub fn build_args(
    config_path: &Path,
    mgmt: &MgmtAddr,
    dev_name: Option<&str>,
    route_args: &[String],
    allow_scripts: bool,
) -> Vec<String> {
    let mut a: Vec<String> = vec!["--config".into(), config_path.display().to_string()];
    match mgmt {
        MgmtAddr::Unix(p) => a.extend(["--management".into(), p.display().to_string(), "unix".into()]),
        MgmtAddr::Tcp(port) => a.extend(["--management".into(), "127.0.0.1".into(), port.to_string()]),
    }
    for s in [
        "--management-client",
        "--management-hold",
        "--management-query-passwords",
        "--auth-retry",
        "interact",
        "--verb",
        "3",
        "--suppress-timestamps",
        "--script-security",
        if allow_scripts { "2" } else { "1" },
    ] {
        a.push(s.to_string());
    }
    if let Some(dev) = dev_name {
        if cfg!(target_os = "macos") {
            // macOS: utun devices are selected through --dev-node.
            a.extend(["--dev".into(), "tun".into(), "--dev-node".into(), dev.into()]);
        } else {
            a.extend(["--dev".into(), dev.into(), "--dev-type".into(), "tun".into()]);
        }
    }
    a.extend(route_args.iter().cloned());
    a
}

/// One parsed line from the management interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtEvent {
    State { state: String, local_ip: Option<String>, remote: Option<String> },
    ByteCount { rx: u64, tx: u64 },
    /// `TCP/UDP read bytes,N` from a `status` reply (link bytes received).
    StatRx(u64),
    /// `TCP/UDP write bytes,N` from a `status` reply (link bytes sent).
    StatTx(u64),
    /// `Need 'Auth'` / `Need 'Private Key'` / `Need 'HTTP Proxy'` ...
    NeedPassword { kind: String, username: bool },
    PasswordFailed { kind: String },
    Hold,
    Fatal(String),
    Log(String),
    /// INFO / SUCCESS / ERROR / anything else.
    Other(String),
}

pub fn parse_mgmt_line(line: &str) -> MgmtEvent {
    let line = line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = line.strip_prefix(">STATE:") {
        // time,state,desc,local_ip,remote_ip,remote_port,local_addr,local_port,local_ipv6
        let f: Vec<&str> = rest.split(',').collect();
        let nonempty = |i: usize| f.get(i).map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string);
        let remote = nonempty(4).map(|ip| match nonempty(5) {
            Some(port) if ip.contains(':') => format!("[{ip}]:{port}"),
            Some(port) => format!("{ip}:{port}"),
            None => ip,
        });
        return MgmtEvent::State { state: f.get(1).copied().unwrap_or("").to_string(), local_ip: nonempty(3), remote };
    }
    if let Some(rest) = line.strip_prefix(">BYTECOUNT:") {
        let mut it = rest.split(',').map(|s| s.trim().parse::<u64>().unwrap_or(0));
        return MgmtEvent::ByteCount { rx: it.next().unwrap_or(0), tx: it.next().unwrap_or(0) };
    }
    // `status` reply lines. With DCO the data path is in the kernel and
    // openvpn's event loop rarely wakes for `bytecount` timers, but a
    // `status` command is answered immediately with the driver's counters.
    if let Some(n) = line.strip_prefix("TCP/UDP read bytes,") {
        return MgmtEvent::StatRx(n.trim().parse().unwrap_or(0));
    }
    if let Some(n) = line.strip_prefix("TCP/UDP write bytes,") {
        return MgmtEvent::StatTx(n.trim().parse().unwrap_or(0));
    }
    if let Some(rest) = line.strip_prefix(">PASSWORD:") {
        if let Some(r) = rest.strip_prefix("Verification Failed:") {
            return MgmtEvent::PasswordFailed { kind: quoted(r).unwrap_or_default() };
        }
        if let Some(r) = rest.strip_prefix("Need ") {
            let kind = quoted(r).unwrap_or_default();
            return MgmtEvent::NeedPassword { username: r.contains("username/password"), kind };
        }
        return MgmtEvent::Other(line.to_string());
    }
    if line.starts_with(">HOLD:") {
        return MgmtEvent::Hold;
    }
    if let Some(rest) = line.strip_prefix(">FATAL:") {
        return MgmtEvent::Fatal(rest.to_string());
    }
    if let Some(rest) = line.strip_prefix(">LOG:") {
        // time,flags,message
        let msg = rest.splitn(3, ',').nth(2).unwrap_or(rest);
        return MgmtEvent::Log(msg.to_string());
    }
    MgmtEvent::Other(line.to_string())
}

fn quoted(s: &str) -> Option<String> {
    let start = s.find('\'')? + 1;
    let end = s[start..].find('\'')? + start;
    Some(s[start..end].to_string())
}

/// Quote a value for a management command (`password "Auth" "..."`).
pub fn mgmt_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Map an OpenVPN state name to our tunnel state. `was_connected` turns
/// connecting phases after a first success into `Reconnecting`.
pub fn map_state(state: &str, was_connected: bool) -> wireman_core::ipc::TunnelState {
    use wireman_core::ipc::TunnelState as T;
    match state {
        "CONNECTED" => T::Connected,
        "RECONNECTING" => T::Reconnecting,
        "EXITING" => T::Disconnecting,
        _ if was_connected => T::Reconnecting,
        _ => T::Connecting,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wireman_core::ipc::TunnelState;

    #[test]
    fn parse_state_lines() {
        assert_eq!(
            parse_mgmt_line(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.6,203.0.113.5,1194,,\r\n"),
            MgmtEvent::State {
                state: "CONNECTED".into(),
                local_ip: Some("10.8.0.6".into()),
                remote: Some("203.0.113.5:1194".into())
            }
        );
        assert_eq!(
            parse_mgmt_line(">STATE:1700000000,WAIT,,,,,,"),
            MgmtEvent::State { state: "WAIT".into(), local_ip: None, remote: None }
        );
        assert_eq!(
            parse_mgmt_line(">STATE:1,CONNECTED,SUCCESS,10.8.0.6,2001:db8::1,443,,"),
            MgmtEvent::State { state: "CONNECTED".into(), local_ip: Some("10.8.0.6".into()), remote: Some("[2001:db8::1]:443".into()) }
        );
    }

    #[test]
    fn parse_other_lines() {
        assert_eq!(parse_mgmt_line(">BYTECOUNT:12345,678"), MgmtEvent::ByteCount { rx: 12345, tx: 678 });
        assert_eq!(parse_mgmt_line("TCP/UDP read bytes,9876\r"), MgmtEvent::StatRx(9876));
        assert_eq!(parse_mgmt_line("TCP/UDP write bytes,5432"), MgmtEvent::StatTx(5432));
        assert_eq!(parse_mgmt_line("TUN/TAP read bytes,1"), MgmtEvent::Other("TUN/TAP read bytes,1".into()));
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Need 'Auth' username/password"),
            MgmtEvent::NeedPassword { kind: "Auth".into(), username: true }
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Need 'Private Key' password"),
            MgmtEvent::NeedPassword { kind: "Private Key".into(), username: false }
        );
        assert_eq!(
            parse_mgmt_line(">PASSWORD:Verification Failed: 'Auth'"),
            MgmtEvent::PasswordFailed { kind: "Auth".into() }
        );
        assert_eq!(parse_mgmt_line(">HOLD:Waiting for hold release:0"), MgmtEvent::Hold);
        assert_eq!(parse_mgmt_line(">FATAL:Cannot open TUN/TAP dev"), MgmtEvent::Fatal("Cannot open TUN/TAP dev".into()));
        assert_eq!(parse_mgmt_line(">LOG:1700000000,I,Initialization Sequence Completed"), MgmtEvent::Log("Initialization Sequence Completed".into()));
        assert!(matches!(parse_mgmt_line("SUCCESS: hold release succeeded"), MgmtEvent::Other(_)));
    }

    #[test]
    fn quoting_and_states() {
        assert_eq!(mgmt_quote(r#"pa"ss\word"#), r#""pa\"ss\\word""#);
        assert_eq!(mgmt_quote("a\nb"), "\"ab\"");
        assert_eq!(map_state("CONNECTED", false), TunnelState::Connected);
        assert_eq!(map_state("AUTH", false), TunnelState::Connecting);
        assert_eq!(map_state("AUTH", true), TunnelState::Reconnecting);
        assert_eq!(map_state("EXITING", true), TunnelState::Disconnecting);
    }

    #[test]
    fn remotes_pinned() {
        let mut m = std::collections::HashMap::new();
        m.insert("vpn.example.org".to_string(), vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()]);
        let out = pin_remotes("client\nremote vpn.example.org 1194 udp\nremote 198.51.100.1 443\n", &m);
        assert_eq!(out, "client\nremote 192.0.2.1 1194 udp\nremote 192.0.2.2 1194 udp\nremote 198.51.100.1 443\n");
    }

    #[test]
    fn unsupported_directives_dropped() {
        let (out, dropped) = drop_unsupported("client\nkey-method 2\nncp-disable\nblock-outside-dns\nremote a 1\n<ca>\nMIIB\n</ca>\n");
        assert!(!out.contains("key-method") && !out.contains("ncp-disable"));
        assert!(out.contains("<ca>\nMIIB\n</ca>\n"));
        assert!(dropped.contains(&"key-method".to_string()));
        if cfg!(windows) {
            assert!(out.contains("block-outside-dns"));
        } else {
            assert!(!out.contains("block-outside-dns"));
        }
    }

    #[test]
    fn dns_options() {
        let mut d = DnsOpts::from_config("client\ndhcp-option DNS 192.0.2.53\n");
        let line = "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example,route-gateway 10.8.0.1,dns server 0 address [fd00::1]:53 10.8.0.2,ifconfig 10.8.0.6 255.255.255.0'";
        let push = push_reply(line).unwrap();
        assert!(push.starts_with("PUSH_REPLY,") && !push.ends_with('\''));
        d.merge_push(push);
        let ips: Vec<String> = d.servers.iter().map(ToString::to_string).collect();
        assert_eq!(ips, ["10.8.0.1", "fd00::1", "10.8.0.2", "192.0.2.53"]);
        assert_eq!(d.search, ["corp.example"]);
        assert!(push_reply("Initialization Sequence Completed").is_none());
    }

    #[test]
    fn config_and_args() {
        let cfg = OvpnConfig { config: "client\ndev tun\nremote a.example 1194\nup /tmp/x.sh\n".into(), ..Default::default() };
        let text = build_config(&cfg, &["route-nopull".into(), "down /bin/evil".into()], false).unwrap();
        assert!(text.contains("route-nopull"));
        assert!(!text.contains("/tmp/x.sh"), "{text}");
        assert!(!text.contains("evil"), "{text}");
        assert_eq!(dev_type(&text).as_deref(), Some("tun"));
        let args = build_args(Path::new("/run/wireman/x.conf"), &MgmtAddr::Tcp(4000), Some("wiremantun0"), &["--route".into()], false);
        assert_eq!(&args[..2], &["--config", "/run/wireman/x.conf"]);
        assert!(args.windows(2).any(|w| w[0] == "--script-security" && w[1] == "1"));
        assert!(args.windows(3).any(|w| w[0] == "--management" && w[2] == "4000"));
        assert_eq!(args.last().unwrap(), "--route");
        let args = build_args(Path::new("/c"), &MgmtAddr::Unix("/run/wireman/mgmt-x.sock".into()), None, &[], false);
        assert!(args.windows(3).any(|w| w == ["--management", "/run/wireman/mgmt-x.sock", "unix"]));
        assert!(args.contains(&"--management-client".to_string()));
    }
}
