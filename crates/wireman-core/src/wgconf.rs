//! WireGuard `.conf` (wg-quick format) parser and serializer.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::keys::is_valid_key;
use crate::profile::{WgConfig, WgInterface, WgPeer};

#[derive(Clone, Copy, PartialEq)]
enum Sec {
    None,
    Iface,
    Peer,
}

pub(crate) fn parse_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>().ok().or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

pub(crate) fn parse_mark(s: &str) -> Result<Option<u32>, String> {
    let l = s.to_ascii_lowercase();
    if l == "off" {
        return Ok(None);
    }
    let r = match l.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16),
        None => l.parse::<u32>(),
    };
    r.map(Some).map_err(|_| format!("invalid FwMark '{s}'"))
}

/// Recognise `# Name = foo`, `# friendly_name = foo`, `# Client: foo (id)`.
fn comment_name(line: &str) -> Option<String> {
    let body = line.trim_start_matches(['#', ';']).trim();
    let lower = body.to_ascii_lowercase();
    let value = if let Some((k, v)) = body.split_once('=') {
        match k.trim().to_ascii_lowercase().as_str() {
            "name" | "friendly_name" | "friendly name" | "friendlyname" => v.trim(),
            _ => return None,
        }
    } else if lower.starts_with("client:") || lower.starts_with("name:") {
        let v = body[body.find(':')? + 1..].trim();
        // wg-easy: "Client: laptop (uuid)"
        match v.rfind(" (") {
            Some(i) if v.ends_with(')') => v[..i].trim(),
            _ => v,
        }
    } else {
        return None;
    };
    (!value.is_empty()).then(|| value.to_string())
}

fn split_list(v: &str) -> impl Iterator<Item = &str> {
    v.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Validate `host:port`: IPv6 literals must be bracketed, port 1-65535.
pub(crate) fn validate_endpoint(v: &str) -> Result<(), String> {
    let bad = || format!("invalid Endpoint '{v}' (expected host:port, IPv6 as [addr]:port)");
    let (host, port) = v.rsplit_once(':').ok_or_else(bad)?;
    if port.parse::<u16>().ok().filter(|p| *p != 0).is_none() {
        return Err(bad());
    }
    let ok = if let Some(inner) = host.strip_prefix('[') {
        inner.strip_suffix(']').is_some_and(|i| i.parse::<std::net::Ipv6Addr>().is_ok())
    } else {
        !host.is_empty() && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'))
    };
    if ok { Ok(()) } else { Err(bad()) }
}

fn check_endpoint(v: &str, n: usize) -> Result<(), String> {
    validate_endpoint(v).map_err(|e| format!("line {n}: {e}"))
}

/// Validate a config built outside the text parser (JSON, NetworkManager).
#[cfg(feature = "import")]
pub(crate) fn validate(cfg: &WgConfig) -> Result<(), String> {
    if !is_valid_key(&cfg.interface.private_key) {
        return Err("invalid or missing private key".into());
    }
    if cfg.peers.is_empty() {
        return Err("config has no peers".into());
    }
    for p in &cfg.peers {
        if !is_valid_key(&p.public_key) {
            return Err("peer has an invalid public key".into());
        }
        if p.preshared_key.as_deref().is_some_and(|k| !is_valid_key(k)) {
            return Err("peer has an invalid preshared key".into());
        }
        if let Some(e) = &p.endpoint {
            validate_endpoint(e)?;
        }
    }
    Ok(())
}

/// Parse wg-quick style config text. Returns the config and an optional
/// name hint (e.g. from a leading `# Name = ...` comment).
pub fn parse(text: &str) -> Result<(WgConfig, Option<String>), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut iface = WgInterface::default();
    let mut have_iface = false;
    let mut have_key = false;
    let mut peers: Vec<(usize, WgPeer)> = Vec::new();
    let mut sec = Sec::None;
    let mut sec_keys = 0usize;
    let mut hint: Option<String> = None;
    let mut pending: Option<String> = None;

    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') {
            if let Some(name) = comment_name(line) {
                match sec {
                    Sec::Iface if sec_keys == 0 && hint.is_none() => hint = Some(name),
                    Sec::Peer if sec_keys == 0 && peers.last().is_some_and(|p| p.1.name.is_none()) => {
                        peers.last_mut().unwrap().1.name = Some(name)
                    }
                    _ => pending = Some(name),
                }
            }
            continue;
        }
        if line.starts_with('[') {
            let end = line.find(']').ok_or_else(|| format!("line {n}: unterminated section header"))?;
            match line[1..end].trim().to_ascii_lowercase().as_str() {
                "interface" => {
                    if have_iface {
                        return Err(format!("line {n}: duplicate [Interface] section"));
                    }
                    have_iface = true;
                    sec = Sec::Iface;
                    if hint.is_none() {
                        hint = pending.take();
                    }
                }
                "peer" => {
                    sec = Sec::Peer;
                    peers.push((n, WgPeer { name: pending.take(), ..Default::default() }));
                }
                other => return Err(format!("line {n}: unknown section [{other}]")),
            }
            sec_keys = 0;
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("line {n}: expected 'Key = Value', got '{line}'"))?;
        let key = k.trim();
        let lk = key.to_ascii_lowercase();
        let is_hook = matches!(lk.as_str(), "preup" | "postup" | "predown" | "postdown");
        let mut val = v.trim();
        if !is_hook && let Some(c) = val.find('#') {
            val = val[..c].trim();
        }
        sec_keys += 1;
        match sec {
            Sec::None => return Err(format!("line {n}: '{key}' appears before any [Interface] or [Peer] section")),
            Sec::Iface => {
                if val.is_empty() && !is_hook {
                    continue;
                }
                match lk.as_str() {
                    "privatekey" => {
                        if !is_valid_key(val) {
                            return Err(format!("line {n}: PrivateKey is not a valid base64 WireGuard key"));
                        }
                        iface.private_key = val.to_string();
                        have_key = true;
                    }
                    "address" => {
                        for a in split_list(val) {
                            iface.addresses.push(
                                parse_net(a).ok_or_else(|| format!("line {n}: invalid Address '{a}'"))?,
                            );
                        }
                    }
                    "listenport" => {
                        iface.listen_port =
                            Some(val.parse().map_err(|_| format!("line {n}: invalid ListenPort '{val}'"))?)
                    }
                    "dns" => {
                        for d in split_list(val) {
                            match d.parse::<IpAddr>() {
                                Ok(ip) => iface.dns.push(ip),
                                Err(_) => iface.dns_search.push(d.to_string()),
                            }
                        }
                    }
                    "mtu" => iface.mtu = Some(val.parse().map_err(|_| format!("line {n}: invalid MTU '{val}'"))?),
                    "fwmark" => iface.fwmark = parse_mark(val).map_err(|e| format!("line {n}: {e}"))?,
                    "table" => iface.table = Some(val.to_string()),
                    "preup" => iface.pre_up.push(val.to_string()),
                    "postup" => iface.post_up.push(val.to_string()),
                    "predown" => iface.pre_down.push(val.to_string()),
                    "postdown" => iface.post_down.push(val.to_string()),
                    "saveconfig" => {}
                    _ => iface.extra.push((key.to_string(), val.to_string())),
                }
            }
            Sec::Peer => {
                if val.is_empty() {
                    continue;
                }
                let p = &mut peers.last_mut().unwrap().1;
                match lk.as_str() {
                    "publickey" => {
                        if !is_valid_key(val) {
                            return Err(format!("line {n}: PublicKey is not a valid base64 WireGuard key"));
                        }
                        p.public_key = val.to_string();
                    }
                    "presharedkey" => {
                        if !is_valid_key(val) {
                            return Err(format!("line {n}: PresharedKey is not a valid base64 WireGuard key"));
                        }
                        p.preshared_key = Some(val.to_string());
                    }
                    "endpoint" => {
                        check_endpoint(val, n)?;
                        p.endpoint = Some(val.to_string());
                    }
                    "allowedips" => {
                        for a in split_list(val) {
                            p.allowed_ips
                                .push(parse_net(a).ok_or_else(|| format!("line {n}: invalid AllowedIPs entry '{a}'"))?);
                        }
                    }
                    "persistentkeepalive" => {
                        p.persistent_keepalive = if val.eq_ignore_ascii_case("off") {
                            None
                        } else {
                            Some(val.parse().map_err(|_| format!("line {n}: invalid PersistentKeepalive '{val}'"))?)
                        }
                    }
                    _ => p.extra.push((key.to_string(), val.to_string())),
                }
            }
        }
    }

    if !have_iface {
        return Err("missing [Interface] section".into());
    }
    if !have_key {
        return Err("[Interface] is missing PrivateKey".into());
    }
    if peers.is_empty() {
        return Err("config has no [Peer] section".into());
    }
    for (n, p) in &peers {
        if p.public_key.is_empty() {
            return Err(format!("line {n}: [Peer] is missing PublicKey"));
        }
    }
    let peers: Vec<WgPeer> = peers.into_iter().map(|(_, p)| p).collect();
    if hint.is_none() && peers.len() == 1 {
        hint = peers[0].name.clone();
    }
    Ok((WgConfig { interface: iface, peers }, hint))
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

/// Serialize back to wg-quick format (round-trips with `parse`).
pub fn to_string(cfg: &WgConfig) -> String {
    use std::fmt::Write;
    let i = &cfg.interface;
    let mut s = String::from("[Interface]\n");
    let _ = writeln!(s, "PrivateKey = {}", i.private_key);
    if !i.addresses.is_empty() {
        let v: Vec<String> = i.addresses.iter().map(|a| a.to_string()).collect();
        let _ = writeln!(s, "Address = {}", v.join(", "));
    }
    if let Some(p) = i.listen_port {
        let _ = writeln!(s, "ListenPort = {p}");
    }
    if !i.dns.is_empty() || !i.dns_search.is_empty() {
        let v: Vec<String> = i.dns.iter().map(|d| d.to_string()).chain(i.dns_search.iter().cloned()).collect();
        let _ = writeln!(s, "DNS = {}", v.join(", "));
    }
    if let Some(m) = i.mtu {
        let _ = writeln!(s, "MTU = {m}");
    }
    if let Some(m) = i.fwmark {
        let _ = writeln!(s, "FwMark = {m}");
    }
    if let Some(t) = &i.table {
        let _ = writeln!(s, "Table = {}", one_line(t));
    }
    for (k, list) in [("PreUp", &i.pre_up), ("PostUp", &i.post_up), ("PreDown", &i.pre_down), ("PostDown", &i.post_down)] {
        for h in list {
            let _ = writeln!(s, "{k} = {}", one_line(h));
        }
    }
    for (k, v) in &i.extra {
        let _ = writeln!(s, "{} = {}", one_line(k), one_line(v));
    }
    for p in &cfg.peers {
        s.push('\n');
        if let Some(n) = &p.name {
            let _ = writeln!(s, "# Name = {}", one_line(n));
        }
        s.push_str("[Peer]\n");
        let _ = writeln!(s, "PublicKey = {}", p.public_key);
        if let Some(k) = &p.preshared_key {
            let _ = writeln!(s, "PresharedKey = {k}");
        }
        if let Some(e) = &p.endpoint {
            let _ = writeln!(s, "Endpoint = {e}");
        }
        if !p.allowed_ips.is_empty() {
            let v: Vec<String> = p.allowed_ips.iter().map(|a| a.to_string()).collect();
            let _ = writeln!(s, "AllowedIPs = {}", v.join(", "));
        }
        if let Some(k) = p.persistent_keepalive {
            let _ = writeln!(s, "PersistentKeepalive = {k}");
        }
        for (k, v) in &p.extra {
            let _ = writeln!(s, "{} = {}", one_line(k), one_line(v));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate_private_key, public_key};

    fn k() -> String {
        generate_private_key()
    }

    #[test]
    fn mullvad_style() {
        let (sk, pk) = (k(), public_key(&k()).unwrap());
        let t = format!(
            "[Interface]\nPrivateKey = {sk}\nAddress = 10.66.12.34/32,fc00:bbbb:bbbb:bb01::3:c22/128\nDNS = 10.64.0.1\n\n[Peer]\nPublicKey = {pk}\nAllowedIPs = 0.0.0.0/0,::0/0\nEndpoint = 185.213.154.68:51820\n"
        );
        let (c, hint) = parse(&t).unwrap();
        assert_eq!(hint, None);
        assert_eq!(c.interface.addresses.len(), 2);
        assert_eq!(c.interface.dns, vec!["10.64.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(c.peers[0].allowed_ips.len(), 2);
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("185.213.154.68:51820"));
    }

    #[test]
    fn proton_style_with_comments_crlf_bom() {
        let (sk, pk) = (k(), public_key(&k()).unwrap());
        let t = format!(
            "\u{feff}# Name = ProtonUS\r\n# Bouncing = 0\r\n# NetShield = 0\r\n[Interface]\r\n# Key for ProtonUS\r\nPrivateKey = {sk}\r\nAddress = 10.2.0.2/32\r\nDNS = 10.2.0.1, corp.example\r\n\r\n[Peer]\r\n# US-CA#1\r\npublickey = {pk}\r\nallowedips = 0.0.0.0/0 # all\r\nEndpoint = 1.2.3.4:51820\r\nPersistentKeepalive = off\r\n"
        );
        let (c, hint) = parse(&t).unwrap();
        assert_eq!(hint.as_deref(), Some("ProtonUS"));
        assert_eq!(c.interface.dns_search, vec!["corp.example"]);
        assert_eq!(c.peers[0].persistent_keepalive, None);
        assert_eq!(c.peers[0].allowed_ips.len(), 1);
    }

    #[test]
    fn amnezia_extras_and_bare_addresses() {
        let (sk, pk) = (k(), public_key(&k()).unwrap());
        let t = format!(
            "[Interface]\nPrivateKey = {sk}\nAddress = 10.0.0.2\nAddress = fd00::2\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 23\nH1 = 1020325451\nH4 = 3\nFwMark = 0xca6c\nSaveConfig = true\nMTU =\nPostUp = iptables -A FORWARD -i %i -j ACCEPT # keep\nPostUp = echo two\n[Peer]\nPublicKey = {pk}\nAllowedIPs = 10.0.0.0/24\nAllowedIPs = 192.168.0.0/16\n"
        );
        let (c, _) = parse(&t).unwrap();
        assert_eq!(c.interface.addresses[0].to_string(), "10.0.0.2/32");
        assert_eq!(c.interface.addresses[1].to_string(), "fd00::2/128");
        assert_eq!(c.interface.extra.len(), 7);
        assert_eq!(c.interface.extra[0], ("Jc".into(), "4".into()));
        assert_eq!(c.interface.fwmark, Some(0xca6c));
        assert_eq!(c.interface.mtu, None);
        assert_eq!(c.interface.post_up.len(), 2);
        assert!(c.interface.post_up[0].ends_with("# keep"));
        assert_eq!(c.peers[0].allowed_ips.len(), 2);
    }

    #[test]
    fn wg_easy_peer_names() {
        let (sk, pk, pk2) = (k(), public_key(&k()).unwrap(), public_key(&k()).unwrap());
        let t = format!(
            "[Interface]\nPrivateKey = {sk}\n\n# Name = alpha\n[Peer]\nPublicKey = {pk}\n\n# friendly_name = beta\n[Peer]\nPublicKey = {pk2}\n# friendly_name =\n"
        );
        let (c, hint) = parse(&t).unwrap();
        assert_eq!(hint, None);
        assert_eq!(c.peers[0].name.as_deref(), Some("alpha"));
        assert_eq!(c.peers[1].name.as_deref(), Some("beta"));
    }

    #[test]
    fn errors() {
        let sk = k();
        let pk = public_key(&k()).unwrap();
        assert!(parse("").unwrap_err().contains("[Interface]"));
        let e = parse("[Interface]\nPrivateKey = nope\n").unwrap_err();
        assert!(e.starts_with("line 2"), "{e}");
        let e = parse(&format!("[Interface]\nPrivateKey = {sk}\n[Peer]\nEndpoint = a:1\n")).unwrap_err();
        assert!(e.contains("PublicKey") && e.starts_with("line 3"), "{e}");
        let e = parse(&format!("[Interface]\nPrivateKey = {sk}\n[Peer]\nPublicKey = {pk}\nEndpoint = nohost\n")).unwrap_err();
        assert!(e.starts_with("line 5"), "{e}");
        assert!(parse(&format!("[Interface]\nPrivateKey = {sk}\n")).unwrap_err().contains("no [Peer]"));
        assert!(parse(&format!("PrivateKey = {sk}")).unwrap_err().starts_with("line 1"));
        for bad in ["2001:db8::1:51820", "[2001:db8::1]:0", "[1.2.3.4]:5", "[::1:5", ":51820", "h:65536", "a b:1", "h:"] {
            assert!(validate_endpoint(bad).is_err(), "{bad}");
        }
        for ok in ["[2001:db8::1]:51820", "1.2.3.4:1", "vpn.example.com:65535"] {
            assert!(validate_endpoint(ok).is_ok(), "{ok}");
        }
        assert!(parse("[Interface]\njunk\n").unwrap_err().starts_with("line 2"));
    }

    #[test]
    fn round_trip() {
        let (sk, pk, psk) = (k(), public_key(&k()).unwrap(), k());
        let t = format!(
            "[Interface]\nPrivateKey = {sk}\nAddress = 10.0.0.2/24, fd00::2/64\nListenPort = 51820\nDNS = 1.1.1.1, 9.9.9.9, lan.example\nMTU = 1380\nFwMark = 51820\nTable = off\nPreUp = a\nPostUp = b\nPreDown = c\nPostDown = d\nJc = 5\n\n# Name = server one\n[Peer]\nPublicKey = {pk}\nPresharedKey = {psk}\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\nFoo = bar\n"
        );
        let (c, _) = parse(&t).unwrap();
        let out = to_string(&c);
        let (c2, _) = parse(&out).unwrap();
        assert_eq!(c, c2);
        assert_eq!(out, to_string(&c2));
    }
}
