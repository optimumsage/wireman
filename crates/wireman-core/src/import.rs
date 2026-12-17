//! High-level importers: detect format from file name / content and produce
//! profiles. Supports WireGuard `.conf`, OpenVPN `.ovpn`/`.conf`, wg-easy JSON,
//! NetworkManager keyfiles, Wireman's own JSON, zip bundles, Tunnelblick
//! `.tblk` directories and WireGuard QR-code images.

use std::cell::Cell;
use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::keys::{is_valid_key, public_key};
use crate::profile::{OvpnConfig, Profile, ProfileKind, WgConfig, WgInterface, WgPeer, new_profile_id};
use crate::{ovpn, wgconf};

type Resolver<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

const MAX_FILE: u64 = 32 << 20;
/// Total bytes (files read, zip entries inflated, text generated) per import call.
const MAX_TOTAL: u64 = 128 << 20;
const MAX_PROFILES: usize = 256;
const MAX_DEPTH: u8 = 3;
const ZIP_EXTS: &[&str] = &["conf", "wg", "ovpn", "opvn", "json", "png", "jpg", "jpeg", "nmconnection", "zip"];

/// Shared across a whole import call (including nested zips and directories).
struct Budget {
    left: Cell<u64>,
    exceeded: Cell<bool>,
}

impl Budget {
    fn new() -> Self {
        Budget { left: Cell::new(MAX_TOTAL), exceeded: Cell::new(false) }
    }

    fn take(&self, n: u64) -> bool {
        if n > self.left.get() {
            self.exceeded.set(true);
            false
        } else {
            self.left.set(self.left.get() - n);
            true
        }
    }

    fn finish(&self, r: Result<Vec<Profile>, String>) -> Result<Vec<Profile>, String> {
        if self.exceeded.get() {
            return Err(format!("import exceeds the {} MiB size limit", MAX_TOTAL >> 20));
        }
        match r {
            Ok(v) if v.len() > MAX_PROFILES => Err(format!("too many profiles (limit {MAX_PROFILES})")),
            r => r,
        }
    }
}

struct Ctx<'a> {
    budget: &'a Budget,
    stem: &'a str,
    source: Option<&'a str>,
    resolve: Resolver<'a>,
    depth: u8,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Wg,
    Ovpn,
    Nm,
    Json,
}

fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn ext_of(name: &str) -> String {
    let b = base_name(name);
    b.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

fn stem_of(name: &str) -> String {
    let b = base_name(name);
    b.rsplit_once('.').map(|(s, _)| s).unwrap_or(b).to_string()
}

fn name_or(hint: Option<String>, stem: &str) -> String {
    hint.filter(|h| !h.trim().is_empty())
        .or_else(|| Some(stem.trim().to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "Imported".to_string())
}

fn make(name: String, kind: ProfileKind, ctx: &Ctx) -> Profile {
    let mut p = Profile::new(name, kind);
    p.source = ctx.source.map(str::to_string);
    p
}

fn detect(text: &str) -> Option<Kind> {
    let t = text.trim_start();
    if t.starts_with('{')
        || (t.starts_with('[') && matches!(t[1..].trim_start().chars().next(), Some('{' | '"' | ']') | None))
    {
        return Some(Kind::Json);
    }
    let has = |h: &str| text.lines().any(|l| l.trim().to_ascii_lowercase().starts_with(h));
    if has("[interface]") {
        Some(Kind::Wg)
    } else if has("[connection]") {
        Some(Kind::Nm)
    } else if ovpn::looks_like_openvpn(text) {
        Some(Kind::Ovpn)
    } else {
        None
    }
}

fn dispatch(kind: Kind, text: &str, ctx: &Ctx) -> Result<Vec<Profile>, String> {
    match kind {
        Kind::Wg => wg_profile(text, ctx, None).map(|p| vec![p]),
        Kind::Ovpn => ovpn_profile(text, ctx).map(|p| vec![p]),
        Kind::Nm => nm_profile(text, ctx).map(|p| vec![p]),
        Kind::Json => json_profiles(text, ctx),
    }
}

fn import_text_ctx(text: &str, ctx: &Ctx) -> Result<Vec<Profile>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let kind = detect(text).ok_or("unrecognized format: expected a WireGuard config, OpenVPN config, wg-easy JSON or NetworkManager keyfile")?;
    dispatch(kind, text, ctx)
}

fn import_with(file_name: &str, data: &[u8], resolve: Resolver, depth: u8, budget: &Budget) -> Result<Vec<Profile>, String> {
    let name = base_name(file_name);
    let ext = ext_of(name);
    let stem = stem_of(name);
    let ctx = Ctx { budget, stem: &stem, source: Some(name).filter(|n| !n.is_empty()), resolve, depth };
    if data.starts_with(b"PK\x03\x04") || ext == "zip" {
        return import_zip(data, &ctx);
    }
    if data.starts_with(b"\x89PNG") || data.starts_with(&[0xFF, 0xD8, 0xFF]) || matches!(ext.as_str(), "png" | "jpg" | "jpeg") {
        return import_qr(data, &ctx);
    }
    let text = String::from_utf8_lossy(data);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    match ext.as_str() {
        "ovpn" | "opvn" => dispatch(Kind::Ovpn, text, &ctx),
        "nmconnection" => dispatch(Kind::Nm, text, &ctx),
        "json" => dispatch(Kind::Json, text, &ctx),
        _ => import_text_ctx(text, &ctx),
    }
}

/// Import from in-memory bytes, using `file_name` as a format hint.
/// OpenVPN configs that reference external files (`ca ca.crt`) fail with an
/// error naming the file; use [`import_path`] or a zip bundle for those.
pub fn import_bytes(file_name: &str, data: &[u8]) -> Result<Vec<Profile>, String> {
    let b = Budget::new();
    b.finish(import_with(file_name, data, &|_| None, 0, &b))
}

/// Import pasted text (clipboard) — auto-detects the format.
pub fn import_text(text: &str) -> Result<Vec<Profile>, String> {
    let b = Budget::new();
    let ctx = Ctx { budget: &b, stem: "", source: None, resolve: &|_| None, depth: 0 };
    b.finish(import_text_ctx(text, &ctx))
}

// ------------------------------------------------------------ WireGuard

fn wg_profile(text: &str, ctx: &Ctx, name: Option<String>) -> Result<Profile, String> {
    let (cfg, hint) = wgconf::parse(text)?;
    Ok(make(name_or(name.or(hint), ctx.stem), ProfileKind::WireGuard(cfg), ctx))
}

fn ovpn_profile(text: &str, ctx: &Ctx) -> Result<Profile, String> {
    let cfg = ovpn::parse(text, ctx.resolve)?;
    ovpn::sanitize(&cfg.config, true)?; // rejects server configs / malformed blocks early
    if !ctx.budget.take(cfg.config.len() as u64) {
        return Err("import exceeds the size limit".into());
    }
    Ok(make(name_or(None, ctx.stem), ProfileKind::OpenVpn(cfg), ctx))
}

// ------------------------------------------------------------ JSON

fn gs<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k)?.as_str().map(str::trim).filter(|s| !s.is_empty()))
}

fn list_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).collect(),
        _ => vec![],
    }
}

fn json_profiles(text: &str, ctx: &Ctx) -> Result<Vec<Profile>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let mut out = Vec::new();
    let mut errs = Vec::new();
    collect_json(&v, ctx, &mut out, &mut errs, 0);
    if out.is_empty() {
        return Err(errs.into_iter().next().unwrap_or_else(|| "JSON contains no recognizable VPN profiles".into()));
    }
    Ok(out)
}

fn collect_json(v: &Value, ctx: &Ctx, out: &mut Vec<Profile>, errs: &mut Vec<String>, depth: u8) {
    if depth > 4 || out.len() > MAX_PROFILES {
        return;
    }
    match v {
        Value::Array(a) => a.iter().for_each(|x| collect_json(x, ctx, out, errs, depth + 1)),
        Value::Object(o) => {
            if o.contains_key("kind")
                && let Ok(mut p) = serde_json::from_value::<Profile>(v.clone())
            {
                if let ProfileKind::WireGuard(c) = &p.kind
                    && let Err(e) = wgconf::validate(c)
                {
                    errs.push(format!("profile '{}': {e}", p.name));
                    return;
                }
                p.id = new_profile_id();
                p.created = Profile::new("", p.kind.clone()).created;
                p.source = p.source.take().or_else(|| ctx.source.map(str::to_string));
                out.push(p);
                return;
            }
            if o.contains_key("server") && o.get("clients").is_some_and(|c| c.is_object() || c.is_array()) {
                match wg_easy_backup(v, ctx) {
                    Ok(ps) => out.extend(ps),
                    Err(e) => errs.push(e),
                }
            } else if let Some(conf) = gs(v, &["config"]) {
                let name = gs(v, &["name", "friendly_name", "friendlyName"]).map(str::to_string);
                match wg_profile(conf, ctx, name) {
                    Ok(p) => out.push(p),
                    Err(e) => match ovpn_profile(conf, ctx) {
                        Ok(p) if ovpn::looks_like_openvpn(conf) => out.push(p),
                        _ => errs.push(e),
                    },
                }
            } else if o.contains_key("interface") && o.contains_key("peers") {
                match serde_json::from_value::<WgConfig>(v.clone()).map_err(|e| e.to_string()).and_then(|c| wgconf::validate(&c).map(|_| c)) {
                    Ok(cfg) => out.push(make(
                        name_or(gs(v, &["name"]).map(str::to_string), ctx.stem),
                        ProfileKind::WireGuard(cfg),
                        ctx,
                    )),
                    Err(e) => errs.push(format!("invalid interface/peers JSON: {e}")),
                }
            } else {
                o.values().filter(|x| x.is_object() || x.is_array()).for_each(|x| collect_json(x, ctx, out, errs, depth + 1));
            }
        }
        _ => {}
    }
}

/// wg-easy v14 and older `wg0.json`: every enabled client becomes a profile
/// whose single peer is the server.
fn wg_easy_backup(v: &Value, ctx: &Ctx) -> Result<Vec<Profile>, String> {
    let server = &v["server"];
    let spub = match gs(server, &["publicKey", "public_key"]) {
        Some(k) => k.to_string(),
        None => gs(server, &["privateKey", "private_key"])
            .and_then(public_key)
            .ok_or("wg-easy backup: server public key missing")?,
    };
    if !is_valid_key(&spub) {
        return Err("wg-easy backup: server public key is invalid".into());
    }
    let port = match v.get("WG_PORT").or_else(|| v.get("port")) {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if s.trim().parse::<u16>().is_ok() => s.trim().to_string(),
        _ => "51820".into(),
    };
    let endpoint = gs(v, &["WG_HOST", "wg_host", "host"]).or_else(|| gs(server, &["host", "endpoint", "WG_HOST"])).map(|h| {
        if h.parse::<Ipv6Addr>().is_ok() {
            format!("[{h}]:{port}")
        } else if h.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
            h.to_string()
        } else {
            format!("{h}:{port}")
        }
    });
    if let Some(e) = &endpoint {
        wgconf::validate_endpoint(e).map_err(|m| format!("wg-easy backup: {m}"))?;
    }
    let dns_v = v.get("WG_DEFAULT_DNS").or_else(|| v.get("dns")).or_else(|| server.get("dns"));
    let mut dns_list = list_of(dns_v);
    if dns_list.is_empty() {
        dns_list.push("1.1.1.1".into());
    }
    let default_allowed = {
        let l = list_of(v.get("WG_ALLOWED_IPS"));
        if l.is_empty() { vec!["0.0.0.0/0".to_string(), "::/0".to_string()] } else { l }
    };
    let clients: Vec<(String, &Value)> = match v.get("clients") {
        Some(Value::Object(o)) => o.iter().map(|(k, c)| (k.clone(), c)).collect(),
        Some(Value::Array(a)) => a.iter().enumerate().map(|(i, c)| (i.to_string(), c)).collect(),
        _ => vec![],
    };
    let mut out = Vec::new();
    let mut errs = Vec::new();
    let mut disabled = 0;
    for (id, c) in clients {
        if c.get("enabled").and_then(Value::as_bool) == Some(false) {
            disabled += 1;
            continue;
        }
        let name = gs(c, &["name"]).unwrap_or(&id).to_string();
        let r = (|| -> Result<WgConfig, String> {
            let sk = gs(c, &["privateKey", "private_key"]).ok_or("missing privateKey")?;
            if !is_valid_key(sk) {
                return Err("invalid privateKey".into());
            }
            let addr = gs(c, &["address"]).ok_or("missing address")?;
            let psk = gs(c, &["preSharedKey", "presharedKey", "preshared_key"]);
            if psk.is_some_and(|k| !is_valid_key(k)) {
                return Err("invalid preSharedKey".into());
            }
            let mut allowed = list_of(c.get("allowedIPs").or_else(|| c.get("allowed_ips")));
            if allowed.is_empty() {
                allowed = default_allowed.clone();
            }
            let mut iface = WgInterface { private_key: sk.to_string(), ..Default::default() };
            iface.addresses.push(wgconf::parse_net(addr).ok_or_else(|| format!("invalid address '{addr}'"))?);
            for d in &dns_list {
                match d.parse::<IpAddr>() {
                    Ok(ip) => iface.dns.push(ip),
                    Err(_) => iface.dns_search.push(d.clone()),
                }
            }
            let allowed_ips = allowed
                .iter()
                .map(|a| wgconf::parse_net(a).ok_or_else(|| format!("invalid allowed IP '{a}'")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(WgConfig {
                interface: iface,
                peers: vec![WgPeer {
                    public_key: spub.clone(),
                    preshared_key: psk.map(str::to_string),
                    endpoint: endpoint.clone(),
                    allowed_ips,
                    persistent_keepalive: Some(25),
                    ..Default::default()
                }],
            })
        })();
        match r {
            Ok(cfg) => out.push(make(name, ProfileKind::WireGuard(cfg), ctx)),
            Err(e) => errs.push(format!("wg-easy client '{name}': {e}")),
        }
    }
    if out.is_empty() {
        return Err(errs.into_iter().next().unwrap_or_else(|| {
            if disabled > 0 { "wg-easy backup: all clients are disabled".into() } else { "wg-easy backup contains no clients".into() }
        }));
    }
    Ok(out)
}

// ------------------------------------------------------------ NetworkManager

type Ini = Vec<(String, Vec<(String, String)>)>;

fn parse_ini(text: &str) -> Ini {
    let mut out: Ini = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            out.push((name.trim().to_string(), Vec::new()));
        } else if let (Some((k, v)), Some(sec)) = (l.split_once('='), out.last_mut()) {
            sec.1.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

fn ini_sec<'a>(ini: &'a Ini, name: &str) -> Option<&'a [(String, String)]> {
    ini.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
}

fn kv<'a>(sec: &'a [(String, String)], key: &str) -> Option<&'a str> {
    sec.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
}

fn nm_list(v: &str) -> impl Iterator<Item = &str> {
    v.split([';', ',']).map(str::trim).filter(|s| !s.is_empty())
}

fn nm_profile(text: &str, ctx: &Ctx) -> Result<Profile, String> {
    let ini = parse_ini(text);
    let conn = ini_sec(&ini, "connection").ok_or("NetworkManager file has no [connection] section")?;
    let id = kv(conn, "id").map(str::to_string);
    match kv(conn, "type").unwrap_or("").to_ascii_lowercase().as_str() {
        "wireguard" => Ok(make(name_or(id, ctx.stem), ProfileKind::WireGuard(nm_wireguard(&ini)?), ctx)),
        "vpn" => Ok(make(name_or(id, ctx.stem), ProfileKind::OpenVpn(nm_openvpn(&ini, ctx)?), ctx)),
        other => Err(format!("NetworkManager connection type '{other}' is not a supported VPN")),
    }
}

fn nm_wireguard(ini: &Ini) -> Result<WgConfig, String> {
    let wg = ini_sec(ini, "wireguard").ok_or("missing [wireguard] section")?;
    let sk = kv(wg, "private-key")
        .ok_or("[wireguard] has no private-key (it may be stored in the keyring: private-key-flags)")?;
    if !is_valid_key(sk) {
        return Err("[wireguard] private-key is not a valid key".into());
    }
    let mut iface = WgInterface { private_key: sk.to_string(), ..Default::default() };
    iface.listen_port = kv(wg, "listen-port").and_then(|v| v.parse().ok()).filter(|p| *p != 0);
    iface.mtu = kv(wg, "mtu").and_then(|v| v.parse().ok()).filter(|m| *m != 0);
    iface.fwmark = kv(wg, "fwmark").and_then(|v| wgconf::parse_mark(v).ok().flatten()).filter(|m| *m != 0);
    for s in ["ipv4", "ipv6"] {
        let Some(sec) = ini_sec(ini, s) else { continue };
        for (k, v) in sec {
            if k.starts_with("address") && !k.starts_with("address-") {
                let a = v.split(',').next().unwrap_or("").trim();
                iface.addresses.push(wgconf::parse_net(a).ok_or_else(|| format!("[{s}] invalid address '{a}'"))?);
            }
        }
        for d in kv(sec, "dns").map(nm_list).into_iter().flatten() {
            match d.parse::<IpAddr>() {
                Ok(ip) => iface.dns.push(ip),
                Err(_) => iface.dns_search.push(d.to_string()),
            }
        }
        iface.dns_search.extend(kv(sec, "dns-search").map(nm_list).into_iter().flatten().map(str::to_string));
    }
    let mut peers = Vec::new();
    for (name, sec) in ini {
        let Some(pk) = name.get(..15).filter(|p| p.eq_ignore_ascii_case("wireguard-peer.")).map(|_| &name[15..]) else {
            continue;
        };
        if !is_valid_key(pk) {
            return Err(format!("[{name}]: section name is not a valid public key"));
        }
        let mut p = WgPeer { public_key: pk.to_string(), ..Default::default() };
        p.endpoint = kv(sec, "endpoint").map(str::to_string);
        if let Some(k) = kv(sec, "preshared-key") {
            if !is_valid_key(k) {
                return Err(format!("[{name}]: preshared-key is not a valid key"));
            }
            p.preshared_key = Some(k.to_string());
        }
        p.persistent_keepalive = kv(sec, "persistent-keepalive").and_then(|v| v.parse().ok()).filter(|k| *k != 0);
        for a in kv(sec, "allowed-ips").map(nm_list).into_iter().flatten() {
            p.allowed_ips.push(wgconf::parse_net(a).ok_or_else(|| format!("[{name}]: invalid allowed-ips entry '{a}'"))?);
        }
        peers.push(p);
    }
    if peers.is_empty() {
        return Err("NetworkManager WireGuard connection has no [wireguard-peer.*] section".into());
    }
    let cfg = WgConfig { interface: iface, peers };
    wgconf::validate(&cfg)?;
    Ok(cfg)
}

fn q(s: &str) -> String {
    if s.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\\') {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

fn nm_openvpn(ini: &Ini, ctx: &Ctx) -> Result<OvpnConfig, String> {
    let vpn = ini_sec(ini, "vpn").ok_or("missing [vpn] section")?;
    if !kv(vpn, "service-type").unwrap_or("").to_ascii_lowercase().contains("openvpn") {
        return Err(format!("unsupported VPN plugin '{}'", kv(vpn, "service-type").unwrap_or("?")));
    }
    let remote = kv(vpn, "remote").ok_or("[vpn] has no remote")?;
    let mut t = String::from("client\ndev tun\n");
    let proto = if kv(vpn, "proto-tcp").is_some_and(|v| v.eq_ignore_ascii_case("yes")) { "tcp" } else { "udp" };
    t.push_str(&format!("proto {proto}\n"));
    for r in remote.split(',').map(str::trim).filter(|r| !r.is_empty()) {
        let mut parts = r.split(':');
        let host = parts.next().unwrap_or("");
        let port = parts.next().filter(|p| !p.is_empty()).or(kv(vpn, "port"));
        t.push_str(&format!("remote {}", q(host)));
        if let Some(p) = port {
            t.push_str(&format!(" {p}"));
        }
        if let Some(pr) = parts.next().filter(|p| !p.is_empty()) {
            if port.is_none() {
                t.push_str(" 1194");
            }
            t.push_str(&format!(" {pr}"));
        }
        t.push('\n');
    }
    let ctype = kv(vpn, "connection-type").unwrap_or("").to_ascii_lowercase();
    for (k, d) in [("ca", "ca"), ("cert", "cert"), ("key", "key")] {
        if let Some(p) = kv(vpn, k) {
            t.push_str(&format!("{d} {}\n", q(p)));
        }
    }
    if ctype.contains("password") {
        t.push_str("auth-user-pass\n");
    }
    if let Some(p) = kv(vpn, "static-key") {
        t.push_str(&format!("secret {} {}\n", q(p), kv(vpn, "static-key-direction").unwrap_or("")));
    }
    if let Some(p) = kv(vpn, "ta") {
        t.push_str(&format!("tls-auth {} {}\n", q(p), kv(vpn, "ta-dir").unwrap_or("")));
    }
    if let Some(p) = kv(vpn, "tls-crypt") {
        t.push_str(&format!("tls-crypt {}\n", q(p)));
    }
    for (k, d) in [
        ("cipher", "cipher"),
        ("auth", "auth"),
        ("remote-cert-tls", "remote-cert-tls"),
        ("reneg-seconds", "reneg-sec"),
        ("tunnel-mtu", "tun-mtu"),
        ("ping", "ping"),
        ("ping-exit", "ping-exit"),
        ("ping-restart", "ping-restart"),
        ("tls-cipher", "tls-cipher"),
        ("data-ciphers", "data-ciphers"),
        ("ncp-ciphers", "data-ciphers"),
        ("compress", "compress"),
    ] {
        if let Some(v) = kv(vpn, k) {
            t.push_str(&format!("{d} {}\n", q(v)));
        }
    }
    if let Some(v) = kv(vpn, "mssfix") {
        t.push_str(if v.eq_ignore_ascii_case("yes") { "mssfix\n".to_string() } else { format!("mssfix {v}\n") }.as_str());
    }
    if kv(vpn, "comp-lzo").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
        t.push_str("comp-lzo yes\n");
    }
    if kv(vpn, "float").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
        t.push_str("float\n");
    }
    if let Some(v) = kv(vpn, "verify-x509-name") {
        let (n, ty) = v.rsplit_once(':').unwrap_or((v, "name"));
        t.push_str(&format!("verify-x509-name {} {ty}\n", q(n)));
    }
    t.push_str("nobind\npersist-key\npersist-tun\nresolv-retry infinite\n");
    // `secret FILE ` with an empty direction leaves a trailing blank; harmless.
    let mut cfg = ovpn::parse(&t, ctx.resolve)?;
    let secrets = ini_sec(ini, "vpn-secrets").unwrap_or(&[]);
    if cfg.config.lines().any(|l| l == "auth-user-pass") {
        cfg.username = kv(vpn, "username").map(str::to_string);
        cfg.password = kv(secrets, "password").map(str::to_string);
        cfg.needs_credentials = !(cfg.username.is_some() && cfg.password.is_some());
    }
    if let Some(p) = kv(secrets, "cert-pass") {
        cfg.key_password = Some(p.to_string());
        cfg.needs_key_password = false;
    }
    Ok(cfg)
}

// ------------------------------------------------------------ QR

fn import_qr(data: &[u8], ctx: &Ctx) -> Result<Vec<Profile>, String> {
    let img = image::load_from_memory(data).map_err(|e| format!("cannot read image: {e}"))?.to_luma8();
    let (w, h) = img.dimensions();
    let mut prep = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
        img.get_pixel(x as u32, y as u32).0[0]
    });
    let grids = prep.detect_grids();
    if grids.is_empty() {
        return Err("no QR code found in image".into());
    }
    let mut out = Vec::new();
    let mut first_err = None;
    for g in grids {
        match g.decode() {
            Ok((_, content)) => match import_text_ctx(&content, ctx) {
                Ok(p) => out.extend(p),
                Err(e) => first_err = first_err.or(Some(format!("QR code content: {e}"))),
            },
            Err(e) => first_err = first_err.or(Some(format!("cannot decode QR code: {e}"))),
        }
    }
    if out.is_empty() { Err(first_err.unwrap_or_default()) } else { Ok(out) }
}

// ------------------------------------------------------------ zip

fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.join("/")
}

fn zip_lookup(files: &[(String, Vec<u8>)], dir: &str, p: &str) -> Option<Vec<u8>> {
    let p = p.replace('\\', "/");
    let find = |n: &str| files.iter().find(|(f, _)| f == n).map(|(_, d)| d.clone());
    let joined = if p.starts_with('/') || dir.is_empty() { normalize(&p) } else { normalize(&format!("{dir}/{p}")) };
    find(&joined).or_else(|| find(&normalize(&p))).or_else(|| {
        let b = base_name(&p);
        let mut m = files.iter().filter(|(f, _)| base_name(f) == b);
        let first = m.next()?;
        m.next().is_none().then(|| first.1.clone())
    })
}

fn import_zip(data: &[u8], ctx: &Ctx) -> Result<Vec<Profile>, String> {
    if ctx.depth >= MAX_DEPTH {
        return Err("zip archives nested too deeply".into());
    }
    let mut ar = zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("invalid zip archive: {e}"))?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..ar.len() {
        let f = ar.by_index(i).map_err(|e| format!("invalid zip entry: {e}"))?;
        if f.is_dir() {
            continue;
        }
        let Ok(raw) = f.name() else { continue };
        let name = normalize(&raw.replace('\\', "/"));
        if name.is_empty() || name.starts_with("__MACOSX/") || name.contains("/__MACOSX/") || base_name(&name).starts_with('.') {
            continue;
        }
        let limit = MAX_FILE.min(ctx.budget.left.get());
        let mut buf = Vec::new();
        f.take(limit + 1).read_to_end(&mut buf).map_err(|e| format!("cannot read '{name}' from zip: {e}"))?;
        if buf.len() as u64 > limit || !ctx.budget.take(buf.len() as u64) {
            ctx.budget.exceeded.set(true);
            return Err("zip archive is too large".into());
        }
        files.push((name, buf));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    let mut first_err: Option<String> = None;
    for (name, bytes) in &files {
        if !ZIP_EXTS.contains(&ext_of(name).as_str()) {
            continue;
        }
        let dir = name.rsplit_once('/').map(|x| x.0).unwrap_or("").to_string();
        let resolver = |p: &str| zip_lookup(&files, &dir, p).filter(|d| ctx.budget.take(d.len() as u64));
        match import_with(name, bytes, &resolver, ctx.depth + 1, ctx.budget) {
            Ok(p) => {
                out.extend(p);
                if out.len() > MAX_PROFILES || ctx.budget.exceeded.get() {
                    return Err(format!("too many profiles or data (limit {MAX_PROFILES} profiles, {} MiB)", MAX_TOTAL >> 20));
                }
            }
            Err(e) => first_err = first_err.or(Some(format!("{}: {e}", base_name(name)))),
        }
    }
    if out.is_empty() {
        return Err(first_err.unwrap_or_else(|| "no VPN configuration files found in zip".into()));
    }
    Ok(out)
}

// ------------------------------------------------------------ filesystem

fn read_limited(p: &Path, budget: &Budget) -> Option<Vec<u8>> {
    let md = std::fs::metadata(p).ok()?;
    if !md.is_file() || md.len() > MAX_FILE || !budget.take(md.len()) {
        return None;
    }
    std::fs::read(p).ok()
}

/// A relative path that stays below its base (no root, drive, `..`).
fn safe_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with(['/', '\\'])
        && p.as_bytes().get(1) != Some(&b':')
        && Path::new(p).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Resolve referenced files strictly beneath `dir` (symlinks are followed
/// only if they stay beneath it). Absolute paths and `..` are never used
/// as given; as a convenience the bare file name is tried inside `dir`.
fn fs_resolver<'a>(dir: &Path, budget: &'a Budget) -> impl Fn(&str) -> Option<Vec<u8>> + 'a {
    let root = dir.canonicalize().ok();
    move |p: &str| {
        let root = root.as_ref()?;
        let norm = p.replace('\\', "/");
        let base = base_name(p);
        let mut cands: Vec<&str> = Vec::new();
        for c in [p, norm.as_str(), base] {
            if safe_rel(c) && !cands.contains(&c) {
                cands.push(c);
            }
        }
        cands.into_iter().find_map(|c| {
            let canon = root.join(c).canonicalize().ok()?;
            canon.starts_with(root).then(|| read_limited(&canon, budget)).flatten()
        })
    }
}

fn file_name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn import_file(path: &Path, budget: &Budget) -> Result<Vec<Profile>, String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if md.len() > MAX_FILE {
        return Err(format!("{}: file is too large", path.display()));
    }
    if !budget.take(md.len()) {
        return Err("import exceeds the size limit".into());
    }
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    import_with(&file_name_of(path), &data, &fs_resolver(dir, budget), 0, budget)
}

fn is_tblk(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("tblk"))
}

fn sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    v.sort();
    Ok(v)
}

fn import_tblk(path: &Path, budget: &Budget) -> Result<Vec<Profile>, String> {
    for d in [path.join("Contents").join("Resources"), path.to_path_buf()] {
        let Ok(entries) = sorted_entries(&d) else { continue };
        let cfg = entries.iter().find(|p| {
            p.is_file() && matches!(ext_of(&file_name_of(p)).as_str(), "ovpn" | "opvn" | "conf")
        });
        if let Some(f) = cfg {
            let data = read_limited(f, budget).ok_or_else(|| format!("{}: cannot read (missing or too large)", f.display()))?;
            let mut v = import_with(&file_name_of(f), &data, &fs_resolver(&d, budget), 0, budget)?;
            let src = file_name_of(path);
            for p in &mut v {
                p.source = Some(src.clone());
            }
            if v.len() == 1 {
                v[0].name = name_or(None, &stem_of(&src));
            }
            return Ok(v);
        }
    }
    Err(format!("{}: no .ovpn or .conf found in Tunnelblick bundle", path.display()))
}

fn import_dir(path: &Path, budget: &Budget) -> Result<Vec<Profile>, String> {
    if is_tblk(path) {
        return import_tblk(path, budget);
    }
    let mut out = Vec::new();
    let mut first_err = None;
    for p in sorted_entries(path)? {
        let name = file_name_of(&p);
        if name.starts_with('.') {
            continue;
        }
        let r = if p.is_dir() {
            if !is_tblk(&p) {
                continue;
            }
            import_tblk(&p, budget)
        } else if ZIP_EXTS.contains(&ext_of(&name).as_str()) {
            import_file(&p, budget)
        } else {
            continue;
        };
        match r {
            Ok(v) => {
                out.extend(v);
                if out.len() > MAX_PROFILES || budget.exceeded.get() {
                    return Err(format!("too many profiles or data (limit {MAX_PROFILES} profiles, {} MiB)", MAX_TOTAL >> 20));
                }
            }
            Err(e) => first_err = first_err.or(Some(format!("{name}: {e}"))),
        }
    }
    if out.is_empty() {
        return Err(first_err.unwrap_or_else(|| format!("{}: no supported VPN files found", path.display())));
    }
    Ok(out)
}

/// Import every profile found at `path` (file, zip bundle, `.tblk` dir ...).
/// OpenVPN file references are resolved relative to the config's directory.
pub fn import_path(path: &Path) -> Result<Vec<Profile>, String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let b = Budget::new();
    let r = if md.is_dir() { import_dir(path, &b) } else { import_file(path, &b) };
    b.finish(r)
}

// ------------------------------------------------------------ export

/// Make a safe file-name stem from a profile name.
pub fn sanitize_file_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.') { c } else { '_' })
        .collect();
    let s: String = s.trim_matches(|c: char| c == '.' || c == ' ').chars().take(64).collect();
    if s.is_empty() { "profile".into() } else { s }
}

/// Export a profile to its native file format: (suggested file name, bytes).
/// OpenVPN exports never include stored credentials.
pub fn export(profile: &Profile) -> (String, Vec<u8>) {
    let base = sanitize_file_name(&profile.name);
    match &profile.kind {
        ProfileKind::WireGuard(c) => {
            let mut s = String::new();
            let n = profile.name.replace(['\n', '\r'], " ");
            if !n.trim().is_empty() {
                s.push_str(&format!("# Name = {}\n", n.trim()));
            }
            s.push_str(&wgconf::to_string(c));
            (format!("{base}.conf"), s.into_bytes())
        }
        ProfileKind::OpenVpn(o) => (format!("{base}.ovpn"), o.config.clone().into_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_private_key;
    use std::io::Write;

    fn keypair() -> (String, String) {
        let sk = generate_private_key();
        let pk = public_key(&sk).unwrap();
        (sk, pk)
    }

    fn wg_text() -> String {
        let (sk, _) = keypair();
        let (_, pk) = keypair();
        format!("[Interface]\nPrivateKey = {sk}\nAddress = 10.66.1.2/32\nDNS = 10.64.0.1\n\n[Peer]\nPublicKey = {pk}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n")
    }

    const OVPN: &str = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n";
    const OVPN_REFS: &str = "client\ndev tun\nremote vpn.example.net 443 tcp\nca ca.crt\ntls-auth ta.key 1\n";

    fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (n, d) in files {
            w.start_file(*n, o).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn wireguard_conf_by_name_and_content() {
        let t = wg_text();
        let p = import_bytes("mullvad-se1.conf", t.as_bytes()).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, "mullvad-se1");
        assert_eq!(p[0].source.as_deref(), Some("mullvad-se1.conf"));
        assert!(matches!(p[0].kind, ProfileKind::WireGuard(_)));
        let p = import_text(&format!("# Name = Home\n{t}")).unwrap();
        assert_eq!(p[0].name, "Home");
        assert_eq!(import_text(&t).unwrap()[0].name, "Imported");
        assert!(import_bytes("x.txt", b"hello").is_err());
    }

    #[test]
    fn conf_extension_with_openvpn_content() {
        let p = import_bytes("work.conf", OVPN.as_bytes()).unwrap();
        let ProfileKind::OpenVpn(o) = &p[0].kind else { panic!() };
        assert!(o.needs_credentials);
        assert_eq!(p[0].name, "work");
        assert_eq!(p[0].summary().endpoint.as_deref(), Some("vpn.example.net:1194 (udp)"));
    }

    #[test]
    fn ovpn_bytes_with_references_fail_clearly() {
        let e = import_bytes("a.ovpn", OVPN_REFS.as_bytes()).unwrap_err();
        assert!(e.contains("ca.crt"), "{e}");
    }

    #[test]
    fn ovpn_server_config_rejected() {
        assert!(import_bytes("s.ovpn", b"server 10.8.0.0 255.255.255.0\nport 1194\n").is_err());
    }

    #[test]
    fn zip_bundle_with_references() {
        let (sk, _) = keypair();
        let (_, pk) = keypair();
        let wg = format!("[Interface]\nPrivateKey = {sk}\nAddress = 10.0.0.2\n[Peer]\nPublicKey = {pk}\nEndpoint = h.example:1\nAllowedIPs = 0.0.0.0/0\n");
        let z = zip_of(&[
            ("bundle/us.ovpn", OVPN_REFS.as_bytes()),
            ("bundle/ca.crt", b"CA-CERT\n"),
            ("ta.key", b"TA-KEY\n"),
            ("bundle/wg/eu.conf", wg.as_bytes()),
            ("__MACOSX/bundle/._us.ovpn", b"junk"),
            ("README.txt", b"read me"),
        ]);
        let p = import_bytes("provider.zip", &z).unwrap();
        assert_eq!(p.len(), 2);
        let o = p.iter().find(|p| p.name == "us").unwrap();
        let ProfileKind::OpenVpn(c) = &o.kind else { panic!() };
        assert!(c.config.contains("<ca>\nCA-CERT\n</ca>"));
        assert!(c.config.contains("<tls-auth>\nTA-KEY\n</tls-auth>\nkey-direction 1"));
        assert_eq!(o.source.as_deref(), Some("us.ovpn"));
        assert!(p.iter().any(|p| p.name == "eu" && p.protocol() == crate::Protocol::WireGuard));
    }

    #[test]
    fn zip_without_vpn_files_errors() {
        let z = zip_of(&[("a.txt", b"x")]);
        assert!(import_bytes("x.zip", &z).is_err());
        assert!(import_bytes("bad.zip", b"not a zip").is_err());
    }

    fn wg_easy_json() -> String {
        let (ssk, spk) = keypair();
        let (c1, _) = keypair();
        let (c2, _) = keypair();
        let (c3, _) = keypair();
        let psk = generate_private_key();
        format!(
            r#"{{"server":{{"privateKey":"{ssk}","publicKey":"{spk}","address":"10.8.0.1"}},"clients":{{
            "id-1":{{"id":"id-1","name":"Laptop","address":"10.8.0.2","privateKey":"{c1}","publicKey":"x","preSharedKey":"{psk}","enabled":true}},
            "id-2":{{"id":"id-2","name":"Phone","address":"10.8.0.3","privateKey":"{c2}","publicKey":"x","preSharedKey":"{psk}","enabled":true,"allowedIPs":["10.8.0.0/24"]}},
            "id-3":{{"id":"id-3","name":"Old","address":"10.8.0.4","privateKey":"{c3}","publicKey":"x","preSharedKey":"{psk}","enabled":false}}}},
            "WG_HOST":"vpn.example.org"}}"#
        )
    }

    #[test]
    fn wg_easy_backup() {
        let j = wg_easy_json();
        let mut p = import_bytes("wg0.json", j.as_bytes()).unwrap();
        p.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(p.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Laptop", "Phone"]);
        let ProfileKind::WireGuard(c) = &p[0].kind else { panic!() };
        assert_eq!(c.interface.addresses[0].to_string(), "10.8.0.2/32");
        assert_eq!(c.interface.dns[0].to_string(), "1.1.1.1");
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("vpn.example.org:51820"));
        assert_eq!(c.peers[0].allowed_ips.len(), 2);
        assert!(c.peers[0].preshared_key.is_some());
        let ProfileKind::WireGuard(c) = &p[1].kind else { panic!() };
        assert_eq!(c.peers[0].allowed_ips[0].to_string(), "10.8.0.0/24");
        // pasted text works too, and without WG_HOST the endpoint is empty
        let j2 = j.replace("\"WG_HOST\":\"vpn.example.org\"", "\"x\":1");
        let p = import_text(&j2).unwrap();
        let ProfileKind::WireGuard(c) = &p[0].kind else { panic!() };
        assert_eq!(c.peers[0].endpoint, None);
    }

    #[test]
    fn json_name_config_list_and_object() {
        let t = wg_text();
        let arr = serde_json::json!([{"name": "A", "config": t}, {"name": "B", "config": t}]).to_string();
        let p = import_bytes("export.json", arr.as_bytes()).unwrap();
        assert_eq!(p.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["A", "B"]);
        let obj = serde_json::json!({"x1": {"name": "C", "config": t}}).to_string();
        assert_eq!(import_text(&obj).unwrap()[0].name, "C");
        assert!(import_bytes("e.json", b"{\"a\":1}").is_err());
        assert!(import_bytes("e.json", b"{nope").is_err());
    }

    #[test]
    fn own_profile_json_round_trip() {
        let t = wg_text();
        let mut p = import_text(&t).unwrap().remove(0);
        p.name = "Mine".into();
        let one = serde_json::to_string(&p).unwrap();
        let back = import_bytes("p.json", one.as_bytes()).unwrap();
        assert_eq!(back[0].name, "Mine");
        assert_eq!(back[0].kind, p.kind);
        assert_ne!(back[0].id, p.id);
        let many = serde_json::to_string(&vec![p.clone(), p]).unwrap();
        assert_eq!(import_text(&many).unwrap().len(), 2);
    }

    #[test]
    fn nm_wireguard() {
        let (sk, _) = keypair();
        let (_, pk) = keypair();
        let psk = generate_private_key();
        let t = format!(
            "[connection]\nid=Work WG\nuuid=1234\ntype=wireguard\ninterface-name=wg0\n\n[wireguard]\nprivate-key={sk}\nlisten-port=0\nmtu=1380\n\n[wireguard-peer.{pk}]\nendpoint=203.0.113.9:51820\nallowed-ips=0.0.0.0/0;::/0;\npreshared-key={psk}\npersistent-keepalive=25\n\n[ipv4]\naddress1=10.10.0.2/24,10.10.0.1\ndns=1.1.1.1;9.9.9.9;\ndns-search=corp.example;\nmethod=manual\n\n[ipv6]\nmethod=ignore\n"
        );
        let p = import_bytes("Work WG.nmconnection", t.as_bytes()).unwrap();
        assert_eq!(p[0].name, "Work WG");
        let ProfileKind::WireGuard(c) = &p[0].kind else { panic!() };
        assert_eq!(c.interface.private_key, sk);
        assert_eq!(c.interface.mtu, Some(1380));
        assert_eq!(c.interface.listen_port, None);
        assert_eq!(c.interface.addresses[0].to_string(), "10.10.0.2/24");
        assert_eq!(c.interface.dns.len(), 2);
        assert_eq!(c.interface.dns_search, vec!["corp.example"]);
        assert_eq!(c.peers[0].public_key, pk);
        assert_eq!(c.peers[0].allowed_ips.len(), 2);
        assert_eq!(c.peers[0].persistent_keepalive, Some(25));
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("203.0.113.9:51820"));
        // content sniffing of pasted keyfile
        assert_eq!(import_text(&t).unwrap()[0].name, "Work WG");
        assert!(import_text("[connection]\nid=x\ntype=ethernet\n").is_err());
    }

    #[test]
    fn nm_openvpn() {
        let t = "[connection]\nid=Office\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nremote=gw.example.com:1194:udp\nconnection-type=password-tls\nca=/home/u/ca.pem\ncert=/home/u/cert.pem\nkey=/home/u/key.pem\nusername=carol\ncipher=AES-256-GCM\nta=/home/u/ta.key\nta-dir=1\n\n[vpn-secrets]\npassword=pw\n";
        let dir = std::env::temp_dir().join(format!("wm-nm-{}", new_profile_id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (n, d) in [("ca.pem", "CA"), ("cert.pem", "CERT"), ("key.pem", "KEY"), ("ta.key", "TA")] {
            std::fs::write(dir.join(n), d).unwrap();
        }
        std::fs::write(dir.join("Office.nmconnection"), t).unwrap();
        let p = import_path(&dir.join("Office.nmconnection")).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let ProfileKind::OpenVpn(c) = &p[0].kind else { panic!() };
        assert_eq!(p[0].name, "Office");
        assert_eq!(c.username.as_deref(), Some("carol"));
        assert_eq!(c.password.as_deref(), Some("pw"));
        assert!(!c.needs_credentials);
        assert!(c.config.contains("<ca>\nCA\n</ca>") && c.config.contains("<cert>\nCERT\n</cert>"));
        assert!(c.config.contains("<tls-auth>\nTA\n</tls-auth>\nkey-direction 1"));
        assert!(c.config.contains("cipher AES-256-GCM"));
        assert_eq!(c.remotes[0].host, "gw.example.com");
        assert_eq!(c.remotes[0].port, Some(1194));
        // missing files are reported
        assert!(import_bytes("o.nmconnection", t.as_bytes()).unwrap_err().contains("ca.pem"));
    }

    fn qr_png(text: &str) -> Vec<u8> {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = code.width();
        let colors = code.to_colors();
        let scale = 4usize;
        let quiet = 4usize;
        let side = ((w + quiet * 2) * scale) as u32;
        let img = image::GrayImage::from_fn(side, side, |x, y| {
            let (cx, cy) = ((x as usize / scale).wrapping_sub(quiet), (y as usize / scale).wrapping_sub(quiet));
            let dark = cx < w && cy < w && colors[cy * w + cx] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    #[test]
    fn qr_round_trip() {
        let t = wg_text();
        let png = qr_png(&t);
        let p = import_bytes("phone-qr.png", &png).unwrap();
        assert_eq!(p[0].name, "phone-qr");
        let ProfileKind::WireGuard(c) = &p[0].kind else { panic!() };
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("198.51.100.7:51820"));
        // same via zip, detected by magic bytes even with a wrong extension
        assert!(import_bytes("scan.bin", &png).is_ok());
        let blank = {
            let img = image::GrayImage::from_pixel(64, 64, image::Luma([255]));
            let mut b = Cursor::new(Vec::new());
            img.write_to(&mut b, image::ImageFormat::Png).unwrap();
            b.into_inner()
        };
        assert!(import_bytes("blank.png", &blank).unwrap_err().contains("no QR"));
    }

    #[test]
    fn path_import_resolves_relative_and_tblk() {
        let dir = std::env::temp_dir().join(format!("wm-imp-{}", new_profile_id()));
        let tblk = dir.join("Corp.tblk").join("Contents").join("Resources");
        std::fs::create_dir_all(&tblk).unwrap();
        std::fs::write(dir.join("a.ovpn"), OVPN_REFS).unwrap();
        std::fs::write(dir.join("ca.crt"), "CA1").unwrap();
        std::fs::write(dir.join("ta.key"), "TA1").unwrap();
        std::fs::write(dir.join("notes.txt"), "ignore me").unwrap();
        std::fs::write(tblk.join("config.ovpn"), OVPN_REFS).unwrap();
        std::fs::write(tblk.join("ca.crt"), "CA2").unwrap();
        std::fs::write(tblk.join("ta.key"), "TA2").unwrap();

        let one = import_path(&dir.join("a.ovpn")).unwrap();
        let ProfileKind::OpenVpn(c) = &one[0].kind else { panic!() };
        assert!(c.config.contains("CA1"));

        let t = import_path(&dir.join("Corp.tblk")).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].name, "Corp");
        assert_eq!(t[0].source.as_deref(), Some("Corp.tblk"));
        let ProfileKind::OpenVpn(c) = &t[0].kind else { panic!() };
        assert!(c.config.contains("CA2"));

        let all = import_path(&dir).unwrap();
        assert_eq!(all.len(), 2);
        assert!(import_path(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn export_names_and_content() {
        let p = import_text(&format!("# Name = ../We:ird/Name?\n{}", wg_text())).unwrap().remove(0);
        let (n, bytes) = export(&p);
        assert_eq!(n, "_We_ird_Name_.conf");
        let back = import_bytes(&n, &bytes).unwrap();
        assert_eq!(back[0].kind, p.kind);
        assert_eq!(back[0].name, p.name);

        let mut o = import_bytes("w.ovpn", OVPN.as_bytes()).unwrap().remove(0);
        if let ProfileKind::OpenVpn(c) = &mut o.kind {
            c.username = Some("u".into());
            c.password = Some("topsecret".into());
        }
        let (n, bytes) = export(&o);
        assert_eq!(n, "w.ovpn");
        assert!(!String::from_utf8(bytes).unwrap().contains("topsecret"));
        assert_eq!(sanitize_file_name("   "), "profile");
    }

    #[test]
    fn path_resolution_cannot_escape_config_dir() {
        let base = std::env::temp_dir().join(format!("wm-esc-{}", new_profile_id()));
        let dir = base.join("cfg");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(base.join("secret.pem"), "TOP-SECRET").unwrap();
        std::fs::write(base.join("abs.pem"), "ABS-SECRET").unwrap();
        let try_cfg = |name: &str, body: &str| {
            std::fs::write(dir.join(name), body).unwrap();
            import_path(&dir.join(name))
        };
        let e = try_cfg("up.ovpn", "client\nremote a 1\nca ../secret.pem\n").unwrap_err();
        assert!(e.contains("secret.pem"), "{e}");
        let abs = format!("client\nremote a 1\nca {}\n", base.join("abs.pem").display());
        assert!(try_cfg("abs.ovpn", &abs).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("secret.pem"), dir.join("link.pem")).unwrap();
            assert!(try_cfg("sym.ovpn", "client\nremote a 1\nca link.pem\n").is_err());
        }
        // a file inside the directory still works, with a relative subpath
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::write(dir.join("keys").join("ca.pem"), "OK-CA").unwrap();
        let p = try_cfg("ok.ovpn", "client\nremote a 1\nca keys/ca.pem\n").unwrap();
        let ProfileKind::OpenVpn(c) = &p[0].kind else { panic!() };
        assert!(c.config.contains("OK-CA"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn zip_references_stay_inside_archive() {
        let z = zip_of(&[("a/x.ovpn", b"client\nremote a 1\nca ../../etc/passwd\n")]);
        assert!(import_bytes("b.zip", &z).unwrap_err().contains("passwd"));
    }

    #[test]
    fn nm_invalid_psk_and_endpoint_are_errors() {
        let (sk, _) = keypair();
        let (_, pk) = keypair();
        let mk = |extra: &str| {
            format!("[connection]\nid=x\ntype=wireguard\n[wireguard]\nprivate-key={sk}\n[wireguard-peer.{pk}]\nallowed-ips=0.0.0.0/0;\n{extra}\n")
        };
        assert!(import_text(&mk("endpoint=1.2.3.4:51820")).is_ok());
        let e = import_text(&mk("preshared-key=bogus")).unwrap_err();
        assert!(e.contains("preshared"), "{e}");
        assert!(import_text(&mk("endpoint=2001:db8::1:51820")).is_err());
    }

    #[test]
    fn json_wireguard_is_validated() {
        let j = wg_easy_json().replace("vpn.example.org", "2001:db8::1:51820");
        assert!(import_text(&j).is_err());
        let j = wg_easy_json().replace("vpn.example.org", "2001:db8::1");
        let p = import_text(&j).unwrap();
        let ProfileKind::WireGuard(c) = &p[0].kind else { panic!() };
        assert_eq!(c.peers[0].endpoint.as_deref(), Some("[2001:db8::1]:51820"));
        let bad = serde_json::json!({"interface": {"private_key": "nope"}, "peers": []}).to_string();
        assert!(import_text(&bad).is_err());
    }

    #[test]
    fn profile_count_is_capped() {
        let t = wg_text();
        let names: Vec<String> = (0..MAX_PROFILES + 5).map(|i| format!("p{i:04}.conf")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), t.as_bytes())).collect();
        let e = import_bytes("many.zip", &zip_of(&files)).unwrap_err();
        assert!(e.contains("too many"), "{e}");
    }

    #[test]
    fn budget_is_shared_and_enforced() {
        let b = Budget::new();
        assert!(b.take(MAX_TOTAL - 10));
        assert!(!b.take(11));
        assert!(b.exceeded.get());
        assert!(b.finish(Ok(vec![])).is_err());
    }
}
