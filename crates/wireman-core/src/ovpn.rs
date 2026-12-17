//! OpenVPN `.ovpn` parsing, file inlining and sanitizing.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::profile::{OvpnConfig, OvpnRemote};

/// Upper bound for the bytes inlined into one config.
const MAX_INLINED: usize = 32 << 20;

enum Seg<'a> {
    Line { no: usize, text: &'a str },
    Block { no: usize, tag: &'a str, body: Vec<&'a str> },
}

fn open_tag(t: &str) -> Option<&str> {
    let inner = t.strip_prefix('<')?.strip_suffix('>')?;
    let ok = !inner.is_empty()
        && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then_some(inner)
}

/// Split config text into plain lines and inline `<tag>...</tag>` blocks.
/// Follows OpenVPN: a block ends at the first line that starts with the
/// closing tag. Anything after the closing tag, malformed tag lines and NUL
/// bytes are rejected instead of guessed at. `base` offsets reported line numbers.
fn segments(text: &str, base: usize) -> Result<Vec<Seg<'_>>, String> {
    if text.contains('\0') {
        return Err("config contains NUL bytes".into());
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, l)) = lines.next() {
        let t = l.trim();
        if t.starts_with('<') {
            let tag = open_tag(t).ok_or_else(|| format!("line {}: malformed block tag '{t}'", base + i + 1))?;
            let close = format!("</{tag}>");
            let mut body = Vec::new();
            let mut closed = false;
            for (j, bl) in lines.by_ref() {
                let bt = bl.trim_start();
                if let Some(rest) = bt.strip_prefix(close.as_str()) {
                    if !rest.trim().is_empty() {
                        return Err(format!("line {}: unexpected text after {close}", base + j + 1));
                    }
                    closed = true;
                    break;
                }
                body.push(bl);
            }
            if !closed {
                return Err(format!("line {}: unterminated <{tag}> block", base + i + 1));
            }
            out.push(Seg::Block { no: base + i + 1, tag, body });
        } else {
            out.push(Seg::Line { no: base + i + 1, text: l });
        }
    }
    Ok(out)
}

/// OpenVPN-style tokenizer: whitespace separated, `"`/`'` quotes, backslash
/// escapes for space/quote/backslash, `#`/`;` comments.
fn tokenize(line: &str) -> Vec<String> {
    let is_ws = |c: char| c.is_ascii_whitespace() || c == '\x0b';
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' && matches!(it.peek(), Some('"' | '\\')) {
                cur.push(it.next().unwrap());
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '#' | ';' if !in_tok => break,
            c if is_ws(c) => {
                if in_tok {
                    toks.push(std::mem::take(&mut cur));
                    in_tok = false;
                }
            }
            '"' | '\'' => {
                quote = Some(c);
                in_tok = true;
            }
            '\\' => {
                in_tok = true;
                if matches!(it.peek(), Some(' ' | '"' | '\'' | '\\')) {
                    cur.push(it.next().unwrap());
                } else {
                    cur.push('\\');
                }
            }
            c => {
                cur.push(c);
                in_tok = true;
            }
        }
    }
    if in_tok {
        toks.push(cur);
    }
    toks
}

/// Tokens of a directive line (name lowercased, leading `--` removed).
fn directive(line: &str) -> Option<Vec<String>> {
    let mut t = tokenize(line);
    let first = t.first_mut()?;
    *first = first.trim_start_matches("--").to_ascii_lowercase();
    (!first.is_empty()).then_some(t)
}

/// Quote a token so that `tokenize` reads it back unchanged.
fn quote_tok(s: &str) -> String {
    let plain = !s.is_empty()
        && !s.starts_with("--")
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '#' | ';' | '<'));
    if plain {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn emit_directive(out: &mut String, t: &[String]) {
    let line: Vec<String> = t.iter().map(|s| quote_tok(s)).collect();
    out.push_str(&line.join(" "));
    out.push('\n');
}

fn push_block(out: &mut String, tag: &str, content: &str) {
    out.push_str(&format!("<{tag}>\n{}\n</{tag}>\n", content.replace("\r\n", "\n").trim()));
}

fn push_raw_block(out: &mut String, tag: &str, body: &[&str]) {
    out.push_str(&format!("<{tag}>\n"));
    for l in body {
        out.push_str(l.trim_end_matches('\r'));
        out.push('\n');
    }
    out.push_str(&format!("</{tag}>\n"));
}

fn is_inline_marker(s: &str) -> bool {
    matches!(s.to_ascii_lowercase().as_str(), "[inline]" | "[[inline]]")
}

#[derive(Default)]
struct State {
    cfg: OvpnConfig,
    saw_auth: bool,
    key_encrypted: bool,
    askpass_bare: bool,
    inlined: usize,
}

type Resolve<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

fn process(text: &str, base: usize, resolve: Resolve, st: &mut State, out: &mut String, in_conn: bool) -> Result<(), String> {
    for seg in segments(text, base)? {
        match seg {
            Seg::Block { no, tag, body } => match tag.to_ascii_lowercase().as_str() {
                "connection" if !in_conn => {
                    let inner = body.join("\n");
                    let mut inner_out = String::new();
                    process(&inner, no, resolve, st, &mut inner_out, true)?;
                    out.push_str("<connection>\n");
                    out.push_str(&inner_out);
                    out.push_str("</connection>\n");
                }
                "auth-user-pass" => {
                    st.saw_auth = true;
                    let mut l = body.iter().map(|l| l.trim()).filter(|l| !l.is_empty());
                    st.cfg.username = l.next().map(str::to_string);
                    st.cfg.password = l.next().map(str::to_string);
                    out.push_str("auth-user-pass\n");
                }
                t => {
                    if t == "key" && body.iter().any(|l| l.contains("ENCRYPTED")) {
                        st.key_encrypted = true;
                    }
                    push_raw_block(out, tag, &body);
                }
            },
            Seg::Line { no, text } => {
                let Some(tok) = directive(text) else {
                    out.push_str(text.trim_end_matches('\r'));
                    out.push('\n');
                    continue;
                };
                let name = tok[0].as_str();
                let arg = tok.get(1).map(String::as_str);
                let fetch = |path: &str| -> Result<Vec<u8>, String> {
                    resolve(path).ok_or_else(|| {
                        format!("line {no}: file '{path}' referenced by '{name}' was not found")
                    })
                };
                match (name, arg) {
                    ("auth-user-pass", None) => {
                        st.saw_auth = true;
                        out.push_str("auth-user-pass\n");
                    }
                    ("auth-user-pass", Some(f)) => {
                        st.saw_auth = true;
                        let data = String::from_utf8_lossy(&fetch(f)?).into_owned();
                        let mut l = data.lines().map(str::trim).filter(|l| !l.is_empty());
                        st.cfg.username = l.next().map(str::to_string);
                        st.cfg.password = l.next().map(str::to_string);
                        out.push_str("auth-user-pass\n");
                    }
                    ("askpass", Some(f)) => {
                        let data = String::from_utf8_lossy(&fetch(f)?).into_owned();
                        st.cfg.key_password = data.lines().next().map(|l| l.trim().to_string());
                    }
                    ("askpass", None) => st.askpass_bare = true,
                    ("dh", Some("none")) => out.push_str("dh none\n"),
                    ("crl-verify", Some(_)) if tok.get(2).is_some_and(|d| d == "dir") => {
                        out.push_str(text.trim_end_matches('\r'));
                        out.push('\n');
                    }
                    (
                        "ca" | "cert" | "key" | "extra-certs" | "tls-crypt" | "tls-crypt-v2" | "secret" | "dh"
                        | "crl-verify" | "pkcs12" | "tls-auth" | "http-proxy-user-pass",
                        Some(f),
                    ) if !is_inline_marker(f) => {
                        let bytes = fetch(f)?;
                        st.inlined += bytes.len();
                        if st.inlined > MAX_INLINED {
                            return Err(format!("line {no}: referenced files exceed the {} MiB limit", MAX_INLINED >> 20));
                        }
                        if name == "pkcs12" {
                            let b64 = STANDARD.encode(&bytes);
                            let wrapped: Vec<&str> = b64
                                .as_bytes()
                                .chunks(64)
                                .map(|c| std::str::from_utf8(c).unwrap_or_default())
                                .collect();
                            push_block(out, name, &wrapped.join("\n"));
                        } else {
                            let content = String::from_utf8_lossy(&bytes).into_owned();
                            if content.contains('\0') {
                                return Err(format!("line {no}: file '{f}' contains NUL bytes"));
                            }
                            if name == "key" && content.contains("ENCRYPTED") {
                                st.key_encrypted = true;
                            }
                            push_block(out, name, &content);
                        }
                        if matches!(name, "tls-auth" | "secret")
                            && let Some(d) = tok.get(2).filter(|d| matches!(d.as_str(), "0" | "1"))
                        {
                            out.push_str(&format!("key-direction {d}\n"));
                        }
                    }
                    _ => {
                        out.push_str(text.trim_end_matches('\r'));
                        out.push('\n');
                    }
                }
            }
        }
    }
    Ok(())
}

/// Parse an OpenVPN config. `resolve` is called with the path of every file
/// referenced by `ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `pkcs12`,
/// `auth-user-pass <file>` ... and should return its bytes (relative to the
/// config's directory). Referenced files are inlined into `config`
/// (including those inside `<connection>` blocks).
pub fn parse(text: &str, resolve: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<OvpnConfig, String> {
    let mut st = State::default();
    let mut out = String::new();
    process(text, 0, resolve, &mut st, &mut out, false)?;
    let mut cfg = std::mem::take(&mut st.cfg);
    cfg.needs_credentials = st.saw_auth && !(cfg.username.is_some() && cfg.password.is_some());
    cfg.needs_key_password = (st.key_encrypted || st.askpass_bare) && cfg.key_password.is_none();
    cfg.remotes = remotes(&out);
    cfg.config = out;
    Ok(cfg)
}

fn defaults<'a>(dirs: impl Iterator<Item = &'a Vec<String>>, base: (Option<String>, Option<u16>)) -> (Option<String>, Option<u16>) {
    let (mut proto, mut port) = base;
    for t in dirs {
        match (t[0].as_str(), t.get(1)) {
            ("proto", Some(p)) => proto = Some(p.clone()),
            ("port" | "rport", Some(p)) => port = p.parse().ok().or(port),
            _ => {}
        }
    }
    (proto, port)
}

fn make_remote(t: &[String], (proto, port): &(Option<String>, Option<u16>)) -> Option<OvpnRemote> {
    let host = t.get(1)?.clone();
    Some(OvpnRemote {
        host,
        port: t.get(2).and_then(|p| p.parse().ok()).or(*port).or(Some(1194)),
        proto: t.get(3).cloned().or_else(|| proto.clone()),
    })
}

/// Parsed `remote` lines (including those in `<connection>` blocks).
pub fn remotes(config: &str) -> Vec<OvpnRemote> {
    let Ok(segs) = segments(config, 0) else { return vec![] };
    let top: Vec<Vec<String>> = segs
        .iter()
        .filter_map(|s| if let Seg::Line { text, .. } = s { directive(text) } else { None })
        .collect();
    let global = defaults(top.iter(), (None, None));
    let mut out: Vec<OvpnRemote> = top
        .iter()
        .filter(|t| t[0] == "remote")
        .filter_map(|t| make_remote(t, &global))
        .collect();
    // connection blocks keep their own order after top-level remotes
    for s in &segs {
        if let Seg::Block { tag, body, .. } = s
            && tag.eq_ignore_ascii_case("connection")
        {
            let d: Vec<Vec<String>> = body.iter().filter_map(|l| directive(l)).collect();
            let local = defaults(d.iter(), global.clone());
            out.extend(d.iter().filter(|t| t[0] == "remote").filter_map(|t| make_remote(t, &local)));
        }
    }
    out
}

/// True if the text looks like an OpenVPN client config.
pub fn looks_like_openvpn(text: &str) -> bool {
    let Ok(segs) = segments(text, 0) else { return false };
    segs.iter().any(|s| match s {
        Seg::Line { text, .. } => directive(text)
            .is_some_and(|t| matches!(t[0].as_str(), "client" | "remote" | "tls-client")),
        Seg::Block { tag, .. } => tag.eq_ignore_ascii_case("connection") || tag.eq_ignore_ascii_case("ca"),
    })
}

/// Always removed (any mode): conflict with how the daemon runs openvpn.
const ALWAYS_DROP: &[&str] = &[
    "script-security", "daemon", "log", "log-append", "syslog", "writepid", "config", "inetd", "status",
    "cd", "chroot", "user", "group", "tmp-dir", "memstats", "ifconfig-pool-persist",
];
const SERVER_DIRECTIVES: &[&str] = &["server", "tls-server", "server-bridge"];

/// Directives allowed inside `<connection>` blocks (strict mode).
const CONN_OK: &[&str] = &[
    "remote", "proto", "port", "rport", "lport", "local", "bind", "nobind", "connect-retry", "connect-retry-max",
    "connect-timeout", "float", "http-proxy", "http-proxy-option", "http-proxy-retry", "socks-proxy",
    "socks-proxy-retry", "explicit-exit-notify", "mssfix", "tun-mtu", "link-mtu", "fragment", "key-direction",
    "tls-auth", "tls-crypt", "tls-crypt-v2",
];
/// Directives allowed at top level (strict mode), in addition to `CONN_OK`.
/// Nothing here executes code, reads or writes a host path.
const GLOBAL_OK: &[&str] = &[
    "client", "dev", "dev-type", "remote-random", "remote-random-hostname", "resolv-retry", "persist-key",
    "persist-tun", "persist-remote-ip", "remote-cert-tls", "remote-cert-ku", "remote-cert-eku", "verify-x509-name",
    "ns-cert-type", "tls-client", "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites",
    "tls-groups", "tls-cert-profile", "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers",
    "ncp-disable", "auth", "auth-nocache", "auth-retry", "auth-user-pass", "comp-lzo", "compress",
    "allow-compression", "verb", "mute", "mute-replay-warnings", "reneg-sec", "reneg-bytes", "reneg-pkts",
    "hand-window", "tran-window", "keepalive", "ping", "ping-restart", "ping-exit", "ping-timer-rem", "inactive",
    "server-poll-timeout", "redirect-gateway", "redirect-private", "route", "route-ipv6", "route-gateway",
    "route-metric", "route-delay", "route-nopull", "route-noexec", "pull", "pull-filter", "dhcp-option",
    "block-outside-dns", "block-ipv6", "ifconfig-ipv6", "topology", "tun-mtu-extra", "mtu-disc", "mtu-test",
    "sndbuf", "rcvbuf", "fast-io", "txqueuelen", "tun-ipv6", "setenv", "push-peer-info", "ignore-unknown-option",
    "x509-username-field", "tls-exit", "key-method", "tls-timeout", "replay-window", "single-session",
    "machine-readable-output", "windows-driver", "register-dns", "ip-win32", "route-method", "tap-sleep",
    "static-challenge", "peer-fingerprint", "verify-hash", "max-routes",
];
/// Directives whose only acceptable form is `[inline]` (data comes from a block).
const INLINE_ONLY: &[&str] = &[
    "ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "crl-verify", "pkcs12",
    "http-proxy-user-pass", "dh",
];
const BLOCKS_TOP: &[&str] = &[
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12", "secret", "dh",
    "crl-verify", "auth-user-pass", "http-proxy-user-pass", "connection",
];
const BLOCKS_CONN: &[&str] = &["tls-auth", "tls-crypt", "tls-crypt-v2"];

fn strict_allows(t: &[String], in_conn: bool) -> bool {
    let name = t[0].as_str();
    let arg = |i: usize| t.get(i).map(String::as_str);
    if INLINE_ONLY.contains(&name) {
        if in_conn && !BLOCKS_CONN.contains(&name) {
            return false;
        }
        return match (arg(1), t.len()) {
            (Some(a), 2) if is_inline_marker(a) => true,
            (Some(a), 3) if is_inline_marker(a) => matches!(arg(2), Some("0" | "1")) && matches!(name, "tls-auth" | "secret"),
            (Some("none"), 2) => name == "dh",
            _ => false,
        };
    }
    if !(CONN_OK.contains(&name) || (!in_conn && GLOBAL_OK.contains(&name))) {
        return false;
    }
    match name {
        "auth-user-pass" => t.len() == 1,
        "key-direction" => t.len() == 2 && matches!(arg(1), Some("0" | "1")),
        "http-proxy" => matches!(t.len(), 2 | 3) || (t.len() == 4 && arg(3) == Some("none")),
        "socks-proxy" => matches!(t.len(), 2 | 3),
        "auth-retry" => t.len() == 2 && matches!(arg(1), Some("none" | "nointeract")),
        "static-challenge" => t.len() == 3,
        "dev" => {
            t.len() == 2 && arg(1).is_some_and(|d| d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '%')))
        }
        _ => true,
    }
}

/// Remove/deny directives that would let a config run code or touch files as
/// root. Used by the daemon before every connect. Returns the sanitized text.
///
/// Without `allow_scripts` this is an allowlist: only known-safe client
/// directives survive (see `GLOBAL_OK` / `CONN_OK`), re-emitted canonically;
/// comments, unknown directives, file references, `setenv opt ...`, unknown
/// blocks and everything inside `<connection>` that is not allowlisted are
/// dropped. With `allow_scripts` the script/plugin directives are kept, but
/// the daemon-owned ones (`management`, `log`, `script-security`, ...) and
/// `setenv opt` are still removed. Server configs are rejected, as are
/// malformed block structures and NUL bytes.
pub fn sanitize(config: &str, allow_scripts: bool) -> Result<String, String> {
    sanitize_report(config, allow_scripts).map(|r| r.0)
}

/// Like [`sanitize`], also returning the names of removed directives/blocks.
pub fn sanitize_report(config: &str, allow_scripts: bool) -> Result<(String, Vec<String>), String> {
    let mut removed = Vec::new();
    let out = sanitize_text(config, 0, !allow_scripts, false, &mut removed)?;
    Ok((out, removed))
}

fn sanitize_text(text: &str, base: usize, strict: bool, in_conn: bool, removed: &mut Vec<String>) -> Result<String, String> {
    let mut out = String::new();
    for seg in segments(text, base)? {
        match seg {
            Seg::Block { no, tag, body } => {
                if tag == "connection" && !in_conn {
                    let inner = sanitize_text(&body.join("\n"), no, strict, true, removed)?;
                    out.push_str("<connection>\n");
                    out.push_str(&inner);
                    out.push_str("</connection>\n");
                    continue;
                }
                let ok = if !strict {
                    tag != "connection"
                } else if in_conn {
                    BLOCKS_CONN.contains(&tag)
                } else {
                    BLOCKS_TOP.contains(&tag)
                };
                if ok {
                    push_raw_block(&mut out, tag, &body);
                } else {
                    removed.push(format!("<{tag}>"));
                }
            }
            Seg::Line { no, text } => {
                let Some(t) = directive(text) else { continue };
                let name = t[0].as_str();
                if SERVER_DIRECTIVES.contains(&name) || (name == "mode" && t.get(1).is_some_and(|m| m == "server")) {
                    return Err(format!("line {no}: '{name}' marks a server config; only client configs are supported"));
                }
                // `setenv opt <directive>` makes openvpn run the wrapped directive.
                let wrapped = matches!(name, "setenv" | "setenv-safe") && t.get(1).is_some_and(|a| a.eq_ignore_ascii_case("opt"));
                let keep = !wrapped
                    && !ALWAYS_DROP.contains(&name)
                    && !name.starts_with("management")
                    && (!strict || strict_allows(&t, in_conn));
                if keep {
                    emit_directive(&mut out, &t);
                } else {
                    removed.push(name.to_string());
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Option<Vec<u8>> {
        None
    }

    const INLINE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nremote 203.0.113.5 443 tcp\nresolv-retry infinite\nauth-user-pass\nkey-direction 1\n<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n<cert>\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nCCC\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\nDDD\n-----END OpenVPN Static key V1-----\n</tls-auth>\n";

    #[test]
    fn inline_config() {
        let c = parse(&INLINE.replace('\n', "\r\n"), &none).unwrap();
        assert!(c.needs_credentials);
        assert!(c.needs_key_password);
        assert_eq!(c.remotes.len(), 2);
        assert_eq!(c.remotes[0], OvpnRemote { host: "vpn.example.com".into(), port: Some(1194), proto: Some("udp".into()) });
        assert_eq!(c.remotes[1].proto.as_deref(), Some("tcp"));
        assert_eq!(c.remotes[1].port, Some(443));
        assert!(c.config.contains("<ca>\n-----BEGIN CERTIFICATE-----\nAAA"));
        assert!(!c.config.contains('\r'));
    }

    #[test]
    fn file_refs_are_inlined() {
        let t = "client\nremote a.example 1194\nca \"my certs/ca.crt\"\ncert client.crt\nkey client\\ key.pem\ntls-auth ta.key 1\ndh none\nauth-user-pass creds.txt\ncrl-verify crl.pem\n";
        let res = |p: &str| -> Option<Vec<u8>> {
            Some(match p {
                "my certs/ca.crt" => b"CA-DATA\n".to_vec(),
                "client.crt" => b"CERT-DATA".to_vec(),
                "client key.pem" => b"-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----".to_vec(),
                "ta.key" => b"TA-DATA\n".to_vec(),
                "creds.txt" => b"alice\nhunter2\n".to_vec(),
                "crl.pem" => b"CRL".to_vec(),
                _ => return None,
            })
        };
        let c = parse(t, &res).unwrap();
        assert!(c.config.contains("<ca>\nCA-DATA\n</ca>"));
        assert!(c.config.contains("<tls-auth>\nTA-DATA\n</tls-auth>\nkey-direction 1\n"));
        assert!(c.config.contains("<key>"));
        assert!(c.config.contains("<crl-verify>\nCRL\n</crl-verify>"));
        assert!(c.config.contains("dh none"));
        assert!(c.config.lines().any(|l| l == "auth-user-pass"));
        assert_eq!(c.username.as_deref(), Some("alice"));
        assert_eq!(c.password.as_deref(), Some("hunter2"));
        assert!(!c.needs_credentials);
        assert!(!c.needs_key_password);
        assert!(!c.config.contains("ca.crt"));
    }

    #[test]
    fn missing_file_errors() {
        let e = parse("client\nca missing-ca.pem\n", &none).unwrap_err();
        assert!(e.contains("missing-ca.pem") && e.starts_with("line 2"), "{e}");
    }

    #[test]
    fn pkcs12_and_askpass() {
        let res = |p: &str| -> Option<Vec<u8>> {
            match p {
                "c.p12" => Some(vec![1, 2, 3, 4]),
                "pw" => Some(b"secret\n".to_vec()),
                _ => None,
            }
        };
        let c = parse("client\npkcs12 c.p12\naskpass pw\n", &res).unwrap();
        assert!(c.config.contains("<pkcs12>\nAQIDBA==\n</pkcs12>"));
        assert_eq!(c.key_password.as_deref(), Some("secret"));
        assert!(!c.config.contains("askpass"));
    }

    #[test]
    fn inline_creds_and_connection_blocks() {
        let t = "client\nproto tcp\nport 443\n<auth-user-pass>\nbob\npw\n</auth-user-pass>\n<connection>\nremote a.example\n</connection>\n<connection>\nremote b.example 1195 udp\n</connection>\n";
        let c = parse(t, &none).unwrap();
        assert_eq!(c.username.as_deref(), Some("bob"));
        assert_eq!(c.password.as_deref(), Some("pw"));
        assert!(!c.needs_credentials);
        assert!(!c.config.contains("bob"));
        assert_eq!(c.remotes.len(), 2);
        assert_eq!(c.remotes[0], OvpnRemote { host: "a.example".into(), port: Some(443), proto: Some("tcp".into()) });
        assert_eq!(c.remotes[1].proto.as_deref(), Some("udp"));
    }

    #[test]
    fn remotes_helper_defaults() {
        let r = remotes("remote h1\n--remote h2 99\n# remote h3\n");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].port, Some(1194));
        assert_eq!(r[1].port, Some(99));
    }

    #[test]
    fn unterminated_block() {
        assert!(parse("<ca>\nabc\n", &none).unwrap_err().contains("unterminated"));
    }

    #[test]
    fn sanitize_scripts() {
        let t = "client\nremote a 1\nup /etc/openvpn/up.sh\ndown /x\nroute-up /x\n--plugin foo.so\nscript-security 2\ntls-verify /bin/x\nauth-user-pass-verify /x via-env\nipchange /x\nmanagement 127.0.0.1 7505\nmanagement-hold\nlog /var/log/x\nlog-append /x\nwritepid /run/x\nstatus /x\ncd /\nchroot /x\ndaemon\nuser nobody\ngroup nogroup\nconfig other.conf\nnobind\n<ca>\nup not-a-directive\n</ca>\n";
        let s = sanitize(t, false).unwrap();
        assert_eq!(s, "client\nremote a 1\nnobind\n<ca>\nup not-a-directive\n</ca>\n");
        let s = sanitize(t, true).unwrap();
        assert!(s.contains("up /etc/openvpn/up.sh") && s.contains("plugin foo.so") && s.contains("tls-verify"));
        for bad in ["script-security", "management", "log ", "writepid", "daemon", "config", "chroot", "user nobody", "status"] {
            assert!(!s.contains(bad), "{bad} survived");
        }
    }

    #[test]
    fn sanitize_file_refs_and_server() {
        let t = "client\nauth-user-pass /root/secret\nauth-user-pass\nca /etc/shadow\ndh none\nhttp-proxy p.example 3128 /root/auth\n";
        assert_eq!(sanitize(t, false).unwrap(), "client\nauth-user-pass\ndh none\n");
        assert!(sanitize(t, true).unwrap().contains("/etc/shadow"));
        for srv in ["server 10.8.0.0 255.255.255.0", "mode server", "tls-server"] {
            assert!(sanitize(&format!("{srv}\n"), true).is_err());
        }
        assert!(sanitize("client\nmode p2p\n", false).is_ok());
    }

    #[test]
    fn detection() {
        assert!(looks_like_openvpn("# x\nclient\ndev tun\n"));
        assert!(looks_like_openvpn("remote a 1"));
        assert!(!looks_like_openvpn("[Interface]\nPrivateKey = x\n"));
    }

    // ---- security regressions ----

    #[test]
    fn setenv_opt_cannot_smuggle_directives() {
        for strict in [true, false] {
            let t = "client\nsetenv opt plugin /tmp/evil.so\nsetenv-safe opt up /x\nsetenv OPT management 127.0.0.1 1\nsetenv CLIENT_CERT 0\n";
            let s = sanitize(t, strict).unwrap();
            assert!(!s.contains("plugin") && !s.contains("evil") && !s.contains("management") && !s.contains("up /x"), "{s}");
            assert!(s.contains("setenv CLIENT_CERT 0"));
        }
    }

    #[test]
    fn block_close_semantics_match_openvpn() {
        // OpenVPN closes at a line that merely starts with the closing tag.
        let t = "<connection>\nremote a 1\n</connection>plugin /tmp/evil.so\n";
        assert!(sanitize(t, false).unwrap_err().contains("after </connection>"));
        assert!(parse(t, &none).is_err());
        assert!(sanitize("<ca>\nx\n</ca> # c\n", false).is_err());
        // indented closer still closes (never hide lines in a block)
        assert_eq!(sanitize("<ca>\nx\n  </ca>\nplugin y\nclient\n", false).unwrap(), "<ca>\nx\n</ca>\nclient\n");
        assert!(sanitize("client\n</ca>\n", false).is_err());
        assert!(sanitize("<ca >\nx\n</ca>\n", false).is_err());
        assert!(sanitize("client\0\nplugin x\n", false).unwrap_err().contains("NUL"));
        assert!(parse("client\0", &none).is_err());
    }

    #[test]
    fn connection_blocks_are_sanitized() {
        let t = "client\n<connection>\nremote a.example 1194 udp\nhttp-proxy p 3128 /etc/shadow\nsocks-proxy s 1080 /root/auth\ntls-auth /etc/shadow 1\nplugin /x.so\nsetenv opt plugin /x\nnobind\n<tls-auth>\nKEY\n</tls-auth>\n<ca>\nCA\n</ca>\n</connection>\n";
        let s = sanitize(t, false).unwrap();
        assert_eq!(s, "client\n<connection>\nremote a.example 1194 udp\nnobind\n<tls-auth>\nKEY\n</tls-auth>\n</connection>\n");
        let s = sanitize(t, true).unwrap();
        assert!(!s.contains("setenv") && s.contains("plugin /x.so"));
        // nesting is not allowed
        assert!(sanitize("<connection>\n<connection>\nremote b\n</connection>\n</connection>\n", false).is_err());
    }

    #[test]
    fn connection_file_refs_are_inlined_on_parse() {
        let res = |p: &str| (p == "ta.key").then(|| b"TA".to_vec());
        let c = parse("client\n<connection>\nremote a 1\ntls-auth ta.key 1\n</connection>\n", &res).unwrap();
        assert!(c.config.contains("<tls-auth>\nTA\n</tls-auth>"));
        assert_eq!(c.remotes.len(), 1);
        let e = parse("<connection>\nremote a 1\nca nope.crt\n</connection>\n", &none).unwrap_err();
        assert!(e.contains("nope.crt") && e.starts_with("line 3"), "{e}");
    }

    #[test]
    fn allowlist_drops_unknown_and_file_directives() {
        let t = "client\nsocks-proxy h 1080 /root/a\nreplay-persist /tmp/x\ndev-node /dev/x\ndev tun\nfrobnicate 1\nauth-user-pass /root/s\nauth-retry interact\nauth-retry nointeract\nca ca.crt\ntls-auth [inline] 1\ndh none\nhttp-proxy h 8080 none\nhttp-proxy h 8080 basic\nlog-append /x\nengine dynamic\nup /x\nsetenv-safe FOO 1\nstatic-challenge \"enter code\" 1\n<weird>\nx\n</weird>\n# comment\nverb 3 # trailing\n";
        let (s, removed) = sanitize_report(t, false).unwrap();
        assert_eq!(
            s,
            "client\ndev tun\nauth-retry nointeract\ntls-auth [inline] 1\ndh none\nhttp-proxy h 8080 none\nstatic-challenge \"enter code\" 1\nverb 3\n"
        );
        for r in ["socks-proxy", "replay-persist", "dev-node", "frobnicate", "<weird>", "engine", "up", "setenv-safe"] {
            assert!(removed.iter().any(|x| x == r), "{r} not reported: {removed:?}");
        }
    }

    #[test]
    fn canonical_reemit_survives_reparse() {
        let s = sanitize("remote \"my host\" 1194\nroute 10.0.0.0 255.0.0.0 # x\n", false).unwrap();
        assert_eq!(s, "remote \"my host\" 1194\nroute 10.0.0.0 255.0.0.0\n");
        assert_eq!(remotes(&s)[0].host, "my host");
    }
}
