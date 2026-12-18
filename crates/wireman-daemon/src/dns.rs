//! Tunnel DNS on macOS, through the configd dynamic store (`scutil`).
//!
//! The primary network service's resolver is overridden while a tunnel
//! needs it, the way Tunnelblick and OpenVPN Connect do it:
//!
//! * `State:/Network/Service/<primary>/DNS` and `Setup:/Network/Service/<primary>/DNS`
//!   get the tunnel's servers and search domains (`Setup:` wins over DHCP,
//!   so a lease renewal does not undo it);
//! * the original values are first copied to `State:/Network/Wireman/Backup*`
//!   and put back when the last tunnel that set DNS goes down, or by the
//!   next daemon start after a crash.
//!
//! Dynamic-store keys are volatile: nothing is written to the persistent
//! network preferences, so a reboot always returns to the user's settings.
//! This replaces `networksetup -setdnsservers` on every network service
//! (defguard's approach), which took seconds per connect and per
//! disconnect and erased DNS servers the user had configured by hand.
//!
//! Everything here is blocking; callers run it on `spawn_blocking`.

use std::net::IpAddr;

/// Apply `servers` / `search` for `owner` (an interface name). Several
/// owners may be active; the most recent one's servers come first.
pub fn apply(owner: &str, servers: &[IpAddr], search: &[String]) -> Result<(), String> {
    imp::apply(owner, servers, search)
}

/// Drop `owner`'s DNS; restores the original settings when it was the last.
pub fn revert(owner: &str) {
    imp::revert(owner);
}

/// Restore settings a crashed daemon left overridden.
pub fn cleanup_stale() {
    imp::cleanup_stale();
}

/// Search domains safe to pass on (`scutil` reads whitespace-separated words).
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 253 && d.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(target_os = "macos")]
mod imp {
    use std::io::Write;
    use std::net::IpAddr;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    const BACKUP: &str = "State:/Network/Wireman/Backup";
    const BACKUP_STATE: &str = "State:/Network/Wireman/Backup/State";
    const BACKUP_SETUP: &str = "State:/Network/Wireman/Backup/Setup";
    const ABSENT: &str = "WiremanAbsent";

    struct Owner {
        name: String,
        servers: Vec<IpAddr>,
        search: Vec<String>,
    }

    #[derive(Default)]
    struct Shared {
        owners: Vec<Owner>,
        /// Primary service whose DNS is overridden (backup taken).
        service: Option<String>,
    }

    static SHARED: Mutex<Shared> = Mutex::new(Shared { owners: Vec::new(), service: None });

    fn scutil(script: &str) -> Result<String, String> {
        let mut child = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("scutil: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).map_err(|e| format!("scutil: {e}"))?;
            stdin.write_all(b"quit\n").map_err(|e| format!("scutil: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("scutil: {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// `Key : value` from `scutil show` output.
    fn field(out: &str, key: &str) -> Option<String> {
        out.lines().find_map(|l| {
            let (k, v) = l.split_once(" : ")?;
            (k.trim() == key).then(|| v.trim().to_string())
        })
    }

    fn valid_service_id(s: &str) -> bool {
        !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }

    fn primary_service() -> Result<String, String> {
        for family in ["IPv4", "IPv6"] {
            let out = scutil(&format!("open\nshow State:/Network/Global/{family}\n"))?;
            if let Some(id) = field(&out, "PrimaryService").filter(|s| valid_service_id(s)) {
                return Ok(id);
            }
        }
        Err("no primary network service (offline?)".into())
    }

    fn override_script(service: &str, owners: &[Owner]) -> String {
        let mut servers: Vec<IpAddr> = Vec::new();
        let mut search: Vec<&str> = Vec::new();
        for o in owners.iter().rev() {
            for s in &o.servers {
                if !servers.contains(s) {
                    servers.push(*s);
                }
            }
            for d in &o.search {
                if !search.contains(&d.as_str()) {
                    search.push(d);
                }
            }
        }
        let mut s = String::from("d.init\nd.add ServerAddresses *");
        for ip in &servers {
            s.push(' ');
            s.push_str(&ip.to_string());
        }
        s.push('\n');
        if !search.is_empty() {
            s.push_str("d.add SearchDomains *");
            for d in &search {
                s.push(' ');
                s.push_str(d);
            }
            s.push('\n');
        }
        s.push_str(&format!("set State:/Network/Service/{service}/DNS\nset Setup:/Network/Service/{service}/DNS\n"));
        s
    }

    fn flush_caches() {
        let _ = Command::new("/usr/bin/dscacheutil").arg("-flushcache").stderr(Stdio::null()).status();
        let _ = Command::new("/usr/bin/killall").args(["-HUP", "mDNSResponder"]).stderr(Stdio::null()).status();
    }

    pub fn apply(owner: &str, servers: &[IpAddr], search: &[String]) -> Result<(), String> {
        if servers.is_empty() {
            return Ok(());
        }
        let mut g = SHARED.lock().unwrap_or_else(|p| p.into_inner());
        let search: Vec<String> = search.iter().filter(|d| super::valid_domain(d)).cloned().collect();
        g.owners.retain(|o| o.name != owner);
        g.owners.push(Owner { name: owner.to_string(), servers: servers.to_vec(), search });
        let mut script = String::from("open\n");
        let service = match g.service.clone() {
            Some(s) => s,
            None => {
                let ps = match primary_service() {
                    Ok(ps) => ps,
                    Err(e) => {
                        g.owners.retain(|o| o.name != owner);
                        return Err(e);
                    }
                };
                // Back up the current values (or mark them absent) first.
                for (src, dst) in
                    [(format!("State:/Network/Service/{ps}/DNS"), BACKUP_STATE), (format!("Setup:/Network/Service/{ps}/DNS"), BACKUP_SETUP)]
                {
                    script.push_str(&format!("d.init\nd.add {ABSENT} 1\nget {src}\nset {dst}\n"));
                }
                script.push_str(&format!("d.init\nd.add ServiceID {ps}\nset {BACKUP}\n"));
                g.service = Some(ps.clone());
                ps
            }
        };
        script.push_str(&override_script(&service, &g.owners));
        scutil(&script)?;
        drop(g);
        flush_caches();
        Ok(())
    }

    pub fn revert(owner: &str) {
        let mut g = SHARED.lock().unwrap_or_else(|p| p.into_inner());
        let before = g.owners.len();
        g.owners.retain(|o| o.name != owner);
        if g.owners.len() == before {
            return;
        }
        if g.owners.is_empty() {
            restore();
            g.service = None;
        } else if let Some(service) = g.service.clone() {
            let script = format!("open\n{}", override_script(&service, &g.owners));
            if let Err(e) = scutil(&script) {
                log::warn!("DNS update failed: {e}");
            }
        }
        drop(g);
        flush_caches();
    }

    /// Put the backed-up values back and delete the backup keys.
    fn restore() {
        let Ok(out) = scutil(&format!("open\nshow {BACKUP}\n")) else { return };
        let Some(service) = field(&out, "ServiceID").filter(|s| valid_service_id(s)) else { return };
        let mut script = String::from("open\n");
        for (backup, target) in [
            (BACKUP_STATE, format!("State:/Network/Service/{service}/DNS")),
            (BACKUP_SETUP, format!("Setup:/Network/Service/{service}/DNS")),
        ] {
            let Ok(saved) = scutil(&format!("open\nshow {backup}\n")) else { continue };
            if saved.contains("No such key") {
                continue;
            }
            if field(&saved, ABSENT).is_some() {
                script.push_str(&format!("remove {target}\n"));
            } else {
                script.push_str(&format!("get {backup}\nset {target}\n"));
            }
            script.push_str(&format!("remove {backup}\n"));
        }
        script.push_str(&format!("remove {BACKUP}\n"));
        match scutil(&script) {
            Ok(_) => log::info!("DNS settings restored"),
            Err(e) => log::error!("restoring DNS settings failed: {e}"),
        }
    }

    pub fn cleanup_stale() {
        let g = SHARED.lock().unwrap_or_else(|p| p.into_inner());
        if g.owners.is_empty() {
            restore();
            drop(g);
            flush_caches();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_and_script() {
            let out = "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : 860950D4-075A-425E-92DC-8131FE3F2813\n}\n";
            assert_eq!(field(out, "PrimaryService").as_deref(), Some("860950D4-075A-425E-92DC-8131FE3F2813"));
            assert!(valid_service_id("860950D4-075A-425E-92DC-8131FE3F2813"));
            assert!(!valid_service_id("x\nremove State:/"));
            let owners = vec![
                Owner { name: "utun4".into(), servers: vec!["10.0.0.1".parse().unwrap()], search: vec!["a.example".into()] },
                Owner { name: "utun5".into(), servers: vec!["10.8.0.1".parse().unwrap(), "10.0.0.1".parse().unwrap()], search: vec![] },
            ];
            let s = override_script("SVC", &owners);
            assert!(s.contains("d.add ServerAddresses * 10.8.0.1 10.0.0.1\n"), "{s}");
            assert!(s.contains("d.add SearchDomains * a.example\n"), "{s}");
            assert!(s.contains("set State:/Network/Service/SVC/DNS\nset Setup:/Network/Service/SVC/DNS\n"), "{s}");
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use std::net::IpAddr;

    pub fn apply(_owner: &str, _servers: &[IpAddr], _search: &[String]) -> Result<(), String> {
        Ok(())
    }

    pub fn revert(_owner: &str) {}

    pub fn cleanup_stale() {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn domains() {
        assert!(super::valid_domain("corp.example.com"));
        assert!(!super::valid_domain("a b"));
        assert!(!super::valid_domain("x\nremove"));
        assert!(!super::valid_domain(""));
    }
}
