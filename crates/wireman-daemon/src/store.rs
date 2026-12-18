//! Profile + settings storage: one JSON file per profile in
//! `<data>/profiles/<id>.json` (0600, dir 0700), atomic writes.
//!
//! Mutations are split into `prepare_*` (validate + serialize, in memory,
//! under the daemon's state lock), a [`Write`] that the caller performs
//! on the blocking pool *without* holding the lock, and `commit_*`.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use wireman_core::ipc::Settings;
use wireman_core::keys::is_valid_key;
use wireman_core::{Profile, ProfileId, ProfileKind, ProfileSummary, normalize_domain};

use crate::paths::Paths;
use crate::util::{ensure_private_dir, now_unix, write_atomic};

/// Quotas (any local user can reach the socket).
pub const MAX_PROFILES: usize = 500;
pub const MAX_PROFILE_BYTES: usize = 1024 * 1024;

pub struct Store {
    profiles_dir: PathBuf,
    settings_file: PathBuf,
    profiles: BTreeMap<ProfileId, Profile>,
    settings: Settings,
}

/// A pending disk operation produced by `prepare_*`.
#[derive(Debug)]
pub enum Write {
    Put { path: PathBuf, data: Vec<u8> },
    Remove { path: PathBuf },
}

impl Write {
    /// Perform the I/O (blocking; run it on `spawn_blocking`).
    pub fn run(&self) -> io::Result<()> {
        match self {
            Write::Put { path, data } => write_atomic(path, data),
            Write::Remove { path } => match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }
}

/// Result of [`Store::prepare_save`].
#[derive(Debug)]
pub struct PreparedSave {
    pub profile: Profile,
    pub write: Write,
    /// Stored OpenVPN credentials were dropped because the connection
    /// details changed (callers must also forget session credentials).
    pub creds_dropped: bool,
}

/// Profile ids become file names: allow only a safe character set.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Store {
    pub fn open(paths: &Paths) -> io::Result<Self> {
        ensure_private_dir(&paths.data_dir)?;
        let profiles_dir = paths.profiles_dir();
        ensure_private_dir(&profiles_dir)?;
        let mut profiles = BTreeMap::new();
        for entry in std::fs::read_dir(&profiles_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.is_file() && m.len() <= MAX_PROFILE_BYTES as u64 => {}
                _ => {
                    log::warn!("{}: not a regular file or larger than 1 MiB, skipped", path.display());
                    continue;
                }
            }
            if profiles.len() >= MAX_PROFILES {
                log::warn!("more than {MAX_PROFILES} profiles on disk; ignoring the rest");
                break;
            }
            match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| {
                serde_json::from_slice::<Profile>(&b).map_err(|e| e.to_string())
            }) {
                Ok(p) if valid_id(&p.id) => {
                    profiles.insert(p.id.clone(), p);
                }
                Ok(_) => log::warn!("{}: invalid profile id, skipped", path.display()),
                Err(e) => log::warn!("{}: unreadable profile ({e}), skipped", path.display()),
            }
        }
        let settings_file = paths.settings_file();
        let mut settings: Settings = match std::fs::read(&settings_file) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::warn!("{}: invalid settings ({e}), using defaults", settings_file.display());
                Settings::default()
            }),
            Err(_) => Settings::default(),
        };
        // Never trusted from the settings file (clients used to write it).
        settings.openvpn_path = None;
        log::info!("loaded {} profile(s) from {}", profiles.len(), profiles_dir.display());
        Ok(Self { profiles_dir, settings_file, profiles, settings })
    }

    pub fn list(&self) -> Vec<ProfileSummary> {
        let mut v: Vec<_> = self.profiles.values().map(Profile::summary).collect();
        v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
        v
    }

    pub fn ids(&self) -> impl Iterator<Item = &ProfileId> {
        self.profiles.keys()
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.get(id)
    }

    /// Profile as sent to clients: OpenVPN passwords removed. The WireGuard
    /// private key is kept (the owner's edit/export screen shows it, like
    /// the official client does).
    pub fn get_redacted(&self, id: &str) -> Option<Profile> {
        let mut p = self.profiles.get(id)?.clone();
        redact(&mut p);
        Some(p)
    }

    /// Validate, merge retained secrets and serialize (no I/O).
    pub fn prepare_save(&self, mut profile: Profile, allow_scripts: bool) -> Result<PreparedSave, String> {
        if profile.id.is_empty() {
            profile.id = wireman_core::new_profile_id();
        }
        if !valid_id(&profile.id) {
            return Err("invalid profile id".into());
        }
        if !self.profiles.contains_key(&profile.id) && self.profiles.len() >= MAX_PROFILES {
            return Err(format!("too many profiles (maximum {MAX_PROFILES})"));
        }
        profile.name = profile.name.trim().to_string();
        if let ProfileKind::OpenVpn(o) = &mut profile.kind
            && o.remotes.is_empty()
        {
            o.remotes = wireman_core::ovpn::remotes(&o.config);
        }
        let mut creds_dropped = false;
        if let Some(old) = self.profiles.get(&profile.id) {
            creds_dropped = merge_secrets(&mut profile, old);
            if profile.created == 0 {
                profile.created = old.created;
            }
        }
        if profile.created == 0 {
            profile.created = now_unix();
        }
        validate(&profile, allow_scripts)?;
        let data = serde_json::to_vec_pretty(&profile).map_err(|e| e.to_string())?;
        if data.len() > MAX_PROFILE_BYTES {
            return Err("profile is too large (maximum 1 MiB)".into());
        }
        let write = Write::Put { path: self.profile_path(&profile.id), data };
        Ok(PreparedSave { profile, write, creds_dropped })
    }

    pub fn commit_save(&mut self, profile: Profile) -> ProfileId {
        let id = profile.id.clone();
        self.profiles.insert(id.clone(), profile);
        id
    }

    pub fn prepare_delete(&self, id: &str) -> Result<Write, String> {
        if !self.profiles.contains_key(id) || !valid_id(id) {
            return Err(format!("no such profile: {id}"));
        }
        Ok(Write::Remove { path: self.profile_path(id) })
    }

    pub fn commit_delete(&mut self, id: &str) {
        self.profiles.remove(id);
    }

    /// New profile with the given OpenVPN credentials. Only the fields given
    /// change (a key passphrase does not erase the username / password and
    /// vice versa); an empty string clears that field.
    pub fn prepare_credentials(
        &self,
        id: &str,
        username: Option<String>,
        password: Option<String>,
        key_password: Option<String>,
    ) -> Result<PreparedSave, String> {
        let mut p = self.profiles.get(id).cloned().ok_or_else(|| format!("no such profile: {id}"))?;
        let ProfileKind::OpenVpn(o) = &mut p.kind else {
            return Err("credentials only apply to OpenVPN profiles".into());
        };
        for (field, value) in [(&mut o.username, username), (&mut o.password, password), (&mut o.key_password, key_password)] {
            if let Some(v) = value {
                *field = (!v.is_empty()).then_some(v);
            }
        }
        let data = serde_json::to_vec_pretty(&p).map_err(|e| e.to_string())?;
        if data.len() > MAX_PROFILE_BYTES {
            return Err("credentials too large".into());
        }
        let write = Write::Put { path: self.profile_path(id), data };
        Ok(PreparedSave { profile: p, write, creds_dropped: false })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Validate and serialize new settings. `openvpn_path` from clients is
    /// ignored (it would be executed as root); only daemon.json sets it.
    pub fn prepare_settings(&self, mut s: Settings) -> Result<(Settings, Write), String> {
        s.openvpn_path = None;
        validate_settings(&s)?;
        let data = serde_json::to_vec_pretty(&s).map_err(|e| e.to_string())?;
        Ok((s, Write::Put { path: self.settings_file.clone(), data }))
    }

    pub fn commit_settings(&mut self, s: Settings) {
        self.settings = s;
    }

    // Synchronous conveniences (startup, tests).

    pub fn save(&mut self, profile: Profile, allow_scripts: bool) -> Result<ProfileId, String> {
        let p = self.prepare_save(profile, allow_scripts)?;
        p.write.run().map_err(|e| format!("cannot write profile: {e}"))?;
        Ok(self.commit_save(p.profile))
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        self.prepare_delete(id)?.run().map_err(|e| format!("cannot delete profile: {e}"))?;
        self.commit_delete(id);
        Ok(())
    }

    pub fn set_credentials(
        &mut self,
        id: &str,
        username: Option<String>,
        password: Option<String>,
        key_password: Option<String>,
    ) -> Result<(), String> {
        let p = self.prepare_credentials(id, username, password, key_password)?;
        p.write.run().map_err(|e| format!("cannot write profile: {e}"))?;
        self.commit_save(p.profile);
        Ok(())
    }

    pub fn set_settings(&mut self, s: Settings) -> Result<(), String> {
        let (s, w) = self.prepare_settings(s)?;
        w.run().map_err(|e| format!("cannot write settings: {e}"))?;
        self.commit_settings(s);
        Ok(())
    }

    fn profile_path(&self, id: &str) -> PathBuf {
        self.profiles_dir.join(format!("{id}.json"))
    }
}

pub fn redact(p: &mut Profile) {
    if let ProfileKind::OpenVpn(o) = &mut p.kind {
        o.password = None;
        o.key_password = None;
    }
}

/// Secrets that are `None` (or an empty WireGuard private key) in an update
/// keep their stored value — except stored OpenVPN credentials when the
/// connection details (config text / remotes) change: otherwise anyone who
/// can reach the socket could point a profile at their own server and
/// harvest the saved password. Returns true if credentials were dropped.
fn merge_secrets(new: &mut Profile, old: &Profile) -> bool {
    match (&mut new.kind, &old.kind) {
        (ProfileKind::OpenVpn(n), ProfileKind::OpenVpn(o)) => {
            if n.config != o.config || n.remotes != o.remotes {
                return o.password.is_some() || o.key_password.is_some();
            }
            if n.password.is_none() {
                n.password.clone_from(&o.password);
            }
            if n.key_password.is_none() {
                n.key_password.clone_from(&o.key_password);
            }
            false
        }
        (ProfileKind::WireGuard(n), ProfileKind::WireGuard(o)) if n.interface.private_key.trim().is_empty() => {
            n.interface.private_key.clone_from(&o.interface.private_key);
            false
        }
        _ => false,
    }
}

pub fn validate(p: &Profile, allow_scripts: bool) -> Result<(), String> {
    if p.name.is_empty() {
        return Err("profile name must not be empty".into());
    }
    if p.name.len() > 128 {
        return Err("profile name is too long (max 128 characters)".into());
    }
    match &p.kind {
        ProfileKind::WireGuard(wg) => {
            if !is_valid_key(&wg.interface.private_key) {
                return Err("invalid WireGuard private key".into());
            }
            if wg.peers.is_empty() {
                return Err("a WireGuard profile needs at least one peer".into());
            }
            if wg.interface.addresses.is_empty() {
                return Err("a WireGuard profile needs at least one interface address".into());
            }
            for (i, peer) in wg.peers.iter().enumerate() {
                if !is_valid_key(&peer.public_key) {
                    return Err(format!("peer {}: invalid public key", i + 1));
                }
                if let Some(psk) = &peer.preshared_key
                    && !is_valid_key(psk)
                {
                    return Err(format!("peer {}: invalid preshared key", i + 1));
                }
                if let Some(ep) = &peer.endpoint
                    && crate::wg::split_endpoint(ep).is_none()
                {
                    return Err(format!("peer {}: invalid endpoint {ep:?} (expected host:port)", i + 1));
                }
            }
            if let Some(mtu) = p.options.mtu.or(wg.interface.mtu)
                && !(576..=9000).contains(&mtu)
            {
                return Err(format!("MTU {mtu} out of range (576-9000)"));
            }
        }
        ProfileKind::OpenVpn(o) => {
            if o.config.trim().is_empty() {
                return Err("OpenVPN config is empty".into());
            }
            if p.options.openvpn_extra.iter().any(|l| l.contains(['\n', '\r'])) {
                return Err("extra OpenVPN directives must be single lines".into());
            }
            crate::ovpn::build_config(o, &p.options.openvpn_extra, allow_scripts)?;
        }
    }
    validate_bypass(&p.options.bypass)
}

fn validate_bypass(b: &wireman_core::Bypass) -> Result<(), String> {
    for d in &b.domains {
        if normalize_domain(d).is_none() {
            return Err(format!("invalid bypass domain: {d}"));
        }
    }
    if b.domains.len() + b.networks.len() > 4096 {
        return Err("too many bypass entries (max 4096)".into());
    }
    Ok(())
}

pub fn validate_settings(s: &Settings) -> Result<(), String> {
    validate_bypass(&s.bypass)?;
    if s.bypass_refresh_secs != 0 && s.bypass_refresh_secs < 30 {
        return Err("bypass refresh interval must be 0 (off) or at least 30 seconds".into());
    }
    // WireGuard only re-handshakes every ~120 s (REKEY_AFTER_TIME) while
    // traffic flows, so anything shorter would cause spurious reconnects.
    if s.handshake_timeout_secs != 0 && s.handshake_timeout_secs < 150 {
        return Err("handshake timeout must be 0 (off) or at least 150 seconds".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp_paths;
    use wireman_core::{OvpnConfig, WgConfig, WgInterface, WgPeer};

    fn wg_profile() -> Profile {
        let key = wireman_core::keys::generate_private_key();
        let peer_pub = wireman_core::keys::public_key(&wireman_core::keys::generate_private_key()).unwrap();
        Profile::new(
            "Home",
            ProfileKind::WireGuard(WgConfig {
                interface: WgInterface {
                    private_key: key,
                    addresses: vec!["10.6.0.2/32".parse().unwrap()],
                    ..Default::default()
                },
                peers: vec![WgPeer {
                    public_key: peer_pub,
                    endpoint: Some("vpn.example.com:51820".into()),
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    ..Default::default()
                }],
            }),
        )
    }

    fn ovpn_profile() -> Profile {
        Profile::new(
            "Work",
            ProfileKind::OpenVpn(OvpnConfig {
                config: "client\ndev tun\nremote vpn.example.org 1194 udp\nauth-user-pass\n".into(),
                needs_credentials: true,
                username: Some("alice".into()),
                password: Some("s3cret".into()),
                ..Default::default()
            }),
        )
    }

    #[test]
    fn round_trip_and_secret_retention() {
        let paths = temp_paths("store");
        let mut st = Store::open(&paths).unwrap();
        let wg = wg_profile();
        let wg_id = st.save(wg.clone(), false).unwrap();
        let ov_id = st.save(ovpn_profile(), false).unwrap();

        // Reload from disk.
        let mut st = Store::open(&paths).unwrap();
        assert_eq!(st.list().len(), 2);
        assert_eq!(st.get(&wg_id).unwrap(), &wg);
        // Remotes are filled in from the config when missing.
        match &st.get(&ov_id).unwrap().kind {
            ProfileKind::OpenVpn(o) => assert_eq!(o.remotes[0].host, "vpn.example.org"),
            _ => unreachable!(),
        }

        // Redacted view hides the password but keeps the WG key.
        let red = st.get_redacted(&ov_id).unwrap();
        let ProfileKind::OpenVpn(o) = &red.kind else { unreachable!() };
        assert!(o.password.is_none());
        assert_eq!(o.username.as_deref(), Some("alice"));
        assert_eq!(st.get_redacted(&wg_id).unwrap(), wg);

        // Saving the redacted profile back keeps the stored password.
        let mut edited = red.clone();
        edited.name = "Work 2".into();
        st.save(edited, false).unwrap();
        let st2 = Store::open(&paths).unwrap();
        let ProfileKind::OpenVpn(o) = &st2.get(&ov_id).unwrap().kind else { unreachable!() };
        assert_eq!(o.password.as_deref(), Some("s3cret"));
        assert_eq!(st2.get(&ov_id).unwrap().name, "Work 2");

        // Empty WG private key keeps the stored one.
        let mut wg2 = wg.clone();
        if let ProfileKind::WireGuard(c) = &mut wg2.kind {
            c.interface.private_key.clear();
        }
        st.save(wg2, false).unwrap();
        assert_eq!(st.get(&wg_id).unwrap(), &wg);

        // Fields not given are kept (a key passphrase alone must not erase
        // the login); an empty string clears one explicitly.
        st.set_credentials(&ov_id, Some("bob".into()), None, Some("kp".into())).unwrap();
        let ProfileKind::OpenVpn(o) = &st.get(&ov_id).unwrap().kind else { unreachable!() };
        assert_eq!(o.username.as_deref(), Some("bob"));
        assert_eq!(o.password.as_deref(), Some("s3cret"));
        assert_eq!(o.key_password.as_deref(), Some("kp"));
        st.set_credentials(&ov_id, None, Some(String::new()), None).unwrap();
        let ProfileKind::OpenVpn(o) = &st.get(&ov_id).unwrap().kind else { unreachable!() };
        assert!(o.password.is_none());
        assert_eq!(o.username.as_deref(), Some("bob"));

        st.delete(&wg_id).unwrap();
        assert!(st.delete(&wg_id).is_err());
        assert_eq!(Store::open(&paths).unwrap().list().len(), 1);

        // Settings round trip.
        let mut s = Settings { kill_switch: true, ..Settings::default() };
        s.bypass.domains.push("netflix.com".into());
        st.set_settings(s.clone()).unwrap();
        assert_eq!(Store::open(&paths).unwrap().settings(), &s);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(paths.profiles_dir().join(format!("{ov_id}.json"))).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let mode = std::fs::metadata(paths.profiles_dir()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn creds_dropped_when_connection_changes() {
        let paths = temp_paths("creds");
        let mut st = Store::open(&paths).unwrap();
        let id = st.save(ovpn_profile(), false).unwrap();
        // Same config, redacted secrets: password kept.
        let red = st.get_redacted(&id).unwrap();
        let p = st.prepare_save(red.clone(), false).unwrap();
        assert!(!p.creds_dropped);
        let ProfileKind::OpenVpn(o) = &p.profile.kind else { unreachable!() };
        assert_eq!(o.password.as_deref(), Some("s3cret"));
        // Remote changed: stored password must not follow it.
        let mut evil = red.clone();
        if let ProfileKind::OpenVpn(o) = &mut evil.kind {
            o.config = o.config.replace("vpn.example.org", "attacker.example");
            o.remotes.clear();
        }
        let p = st.prepare_save(evil.clone(), false).unwrap();
        assert!(p.creds_dropped);
        let ProfileKind::OpenVpn(o) = &p.profile.kind else { unreachable!() };
        assert!(o.password.is_none());
        st.save(evil, false).unwrap();
        let ProfileKind::OpenVpn(o) = &st.get(&id).unwrap().kind else { unreachable!() };
        assert!(o.password.is_none() && o.key_password.is_none());
        // ... unless the request supplies a new password itself.
        let mut again = st.get_redacted(&id).unwrap();
        if let ProfileKind::OpenVpn(o) = &mut again.kind {
            o.config.push_str("verb 4\n");
            o.password = Some("new".into());
        }
        st.save(again, false).unwrap();
        let ProfileKind::OpenVpn(o) = &st.get(&id).unwrap().kind else { unreachable!() };
        assert_eq!(o.password.as_deref(), Some("new"));
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn quotas_and_openvpn_path() {
        let paths = temp_paths("quota");
        let mut st = Store::open(&paths).unwrap();
        // Oversized profile rejected.
        let mut big = ovpn_profile();
        if let ProfileKind::OpenVpn(o) = &mut big.kind {
            o.config.push_str(&format!("# {}\n", "x".repeat(MAX_PROFILE_BYTES)));
        }
        assert!(st.save(big, false).unwrap_err().contains("too large"));
        // Profile count limit (fill the map directly; writing 500 files is slow).
        for i in 0..MAX_PROFILES {
            let mut p = wg_profile();
            p.id = format!("p{i}");
            st.commit_save(p);
        }
        assert!(st.prepare_save(wg_profile(), false).unwrap_err().contains("too many"));
        // Existing profiles can still be updated at the limit.
        let mut p = wg_profile();
        p.id = "p1".into();
        assert!(st.prepare_save(p, false).is_ok());

        // openvpn_path from a client is never stored or used.
        let s = Settings { openvpn_path: Some("/tmp/evil".into()), ..Settings::default() };
        st.set_settings(s).unwrap();
        assert_eq!(st.settings().openvpn_path, None);
        assert_eq!(Store::open(&paths).unwrap().settings().openvpn_path, None);
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn validation() {
        let paths = temp_paths("validate");
        let mut st = Store::open(&paths).unwrap();
        let mut p = wg_profile();
        if let ProfileKind::WireGuard(c) = &mut p.kind {
            c.interface.private_key = "nope".into();
        }
        assert!(st.save(p, false).unwrap_err().contains("private key"));

        let mut p = wg_profile();
        if let ProfileKind::WireGuard(c) = &mut p.kind {
            c.peers.clear();
        }
        assert!(st.save(p, false).is_err());

        let mut p = wg_profile();
        p.id = "../../etc/passwd".into();
        assert!(st.save(p, false).is_err());

        let mut p = wg_profile();
        p.options.bypass.domains.push("not a domain".into());
        assert!(st.save(p, false).is_err());

        assert!(validate_settings(&Settings { bypass_refresh_secs: 5, ..Settings::default() }).is_err());
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
}
