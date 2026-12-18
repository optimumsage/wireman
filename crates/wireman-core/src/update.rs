//! Update detection against GitHub releases.
//!
//! Every release carries `latest.json`, signed with the project's minisign
//! (Ed25519) key in CI. The app verifies that signature with the public key
//! compiled in below, and then verifies the installer's SHA-256 from the signed
//! manifest before anything is run. A compromised download host or a tampered
//! asset is therefore rejected even without paid code signing.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Public half of the release signing key (`minisign.pub`).
pub const PUBLIC_KEY: &str = "RWT1QN38QOcT3wXH6X0Uk/ELZbIz6aOOHnPS2lo45uWIMA1ViXbzNrrM";
/// Where the newest release's signed manifest lives (a redirect, so no API rate limit).
pub const MANIFEST_URL: &str = "https://github.com/optimumsage/wireman/releases/latest/download/latest.json";
/// Release pages, for "release notes" links and manual downloads.
pub const RELEASES_URL: &str = "https://github.com/optimumsage/wireman/releases";
/// Installer URLs must point here; anything else in a manifest is refused.
const ASSET_PREFIX: &str = "https://github.com/optimumsage/wireman/releases/download/";
/// Version of this build.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_SIG: u64 = 4 * 1024;
const MAX_INSTALLER: u64 = 512 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub notes_url: String,
    #[serde(default)]
    pub pub_date: String,
    /// Keyed by [`platform_key`].
    pub assets: BTreeMap<String, Asset>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

/// A newer release than the running one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub notes_url: String,
    /// The installer for this platform, if the release has one.
    pub asset: Option<Asset>,
}

/// Manifest key for the installer that fits this build.
pub fn platform_key() -> &'static str {
    if cfg!(target_os = "windows") {
        if cfg!(target_arch = "aarch64") { "windows-aarch64" } else { "windows-x86_64" }
    } else if cfg!(target_os = "macos") {
        "macos-universal"
    } else if cfg!(target_arch = "aarch64") {
        "linux-aarch64-deb"
    } else {
        "linux-x86_64-deb"
    }
}

/// `major.minor.patch` with an optional `v` prefix and `-pre`/`+build` suffix.
/// Returns the numbers and whether it is a pre-release.
pub fn parse_version(s: &str) -> Option<([u64; 3], bool)> {
    let s = s.trim().trim_start_matches('v');
    let s = s.split('+').next()?;
    let (core, pre) = match s.split_once('-') {
        Some((c, _)) => (c, true),
        None => (s, false),
    };
    let mut it = core.split('.');
    let mut n = [0u64; 3];
    for slot in &mut n {
        *slot = it.next()?.parse().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some((n, pre))
}

/// True if `candidate` is a newer version than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        // 1.2.0 > 1.2.0-rc1; equal numbers otherwise are not newer
        (Some((a, a_pre)), Some((b, b_pre))) => a > b || (a == b && b_pre && !a_pre),
        _ => false,
    }
}

/// Check the signature and contents of a downloaded manifest.
pub fn verify_manifest(json: &[u8], minisig: &str, public_key: &str) -> Result<Manifest, String> {
    let pk = minisign_verify::PublicKey::from_base64(public_key).map_err(|e| format!("public key: {e}"))?;
    let sig = minisign_verify::Signature::decode(minisig).map_err(|e| format!("signature: {e}"))?;
    pk.verify(json, &sig, false).map_err(|_| "update manifest signature is not valid".to_string())?;
    let m: Manifest = serde_json::from_slice(json).map_err(|e| format!("update manifest: {e}"))?;
    if parse_version(&m.version).is_none() {
        return Err(format!("update manifest: bad version {:?}", m.version));
    }
    for (k, a) in &m.assets {
        if !a.url.starts_with(ASSET_PREFIX) {
            return Err(format!("update manifest: {k} points outside the project's releases"));
        }
        if a.sha256.len() != 64 || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("update manifest: {k} has a bad sha256"));
        }
    }
    Ok(m)
}

/// The update this build should offer from a verified manifest, if any.
pub fn update_from(m: &Manifest, current: &str) -> Option<Update> {
    if !is_newer(&m.version, current) {
        return None;
    }
    Some(Update {
        version: m.version.trim_start_matches('v').to_string(),
        notes_url: if m.notes_url.is_empty() { RELEASES_URL.to_string() } else { m.notes_url.clone() },
        asset: m.assets.get(platform_key()).cloned(),
    })
}

fn agent(timeout: Duration) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .user_agent(format!("wireman/{CURRENT_VERSION}"))
        .build()
        .new_agent()
}

fn get(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut res = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    res.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| format!("{url}: {e}"))
}

/// Fetch and verify the latest manifest; `Ok(None)` means up to date.
pub fn check() -> Result<Option<Update>, String> {
    let agent = agent(Duration::from_secs(30));
    let json = get(&agent, MANIFEST_URL, MAX_MANIFEST)?;
    let sig = get(&agent, &format!("{MANIFEST_URL}.minisig"), MAX_SIG)?;
    let sig = String::from_utf8(sig).map_err(|_| "signature is not text".to_string())?;
    let m = verify_manifest(&json, &sig, PUBLIC_KEY)?;
    Ok(update_from(&m, CURRENT_VERSION))
}

/// Download an installer into `dir`, verifying its SHA-256 while streaming.
/// `progress(done, total)` is called as data arrives (total is 0 if unknown).
/// The verified installer is later run with administrator rights, so the
/// download folder must belong to us alone: otherwise another local user
/// could pre-create it (or plant a symlink) and swap the file after the
/// hash check.
#[cfg(unix)]
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(format!("{} is not a plain folder", dir.display()));
    }
    // Our uid, without libc: the owner of a file we just created.
    let probe = dir.join(".owner-check");
    let _ = std::fs::remove_file(&probe);
    let mine = std::fs::File::create_new(&probe)
        .and_then(|f| f.metadata())
        .map(|pm| pm.uid())
        .map_err(|e| format!("{}: {e}", dir.display()));
    let _ = std::fs::remove_file(&probe);
    if mine? != m.uid() {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))
}

pub fn download(asset: &Asset, dir: &Path, mut progress: impl FnMut(u64, u64)) -> Result<PathBuf, String> {
    if !asset.url.starts_with(ASSET_PREFIX) {
        return Err("installer URL is outside the project's releases".into());
    }
    let name = asset.url.rsplit('/').next().unwrap_or("");
    let ok_name = !name.is_empty()
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
    if !ok_name {
        return Err(format!("unexpected installer name {name:?}"));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    private_dir(dir)?;
    let path = dir.join(name);
    let partial = dir.join(format!("{name}.part"));
    let _ = std::fs::remove_file(&partial);

    let agent = agent(Duration::from_secs(30 * 60));
    let mut res = agent.get(&asset.url).call().map_err(|e| format!("download: {e}"))?;
    let total = res.body().content_length().unwrap_or(asset.size);
    let mut reader = res.body_mut().with_config().limit(MAX_INSTALLER).reader();
    let mut file = std::fs::File::create(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("download: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(|e| format!("write: {e}"))?;
        done += n as u64;
        progress(done, total);
    }
    file.sync_all().map_err(|e| format!("write: {e}"))?;
    drop(file);
    let got = hex(&hasher.finalize());
    if !got.eq_ignore_ascii_case(&asset.sha256) {
        let _ = std::fs::remove_file(&partial);
        return Err("downloaded installer does not match the signed checksum".into());
    }
    std::fs::rename(&partial, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 of a file, hex-encoded.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex(&h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway test key and a manifest signed with it (minisign -S, pre-hashed).
    const TEST_PK: &str = include_str!("../tests/fixtures/update/test.pub");
    const TEST_MANIFEST: &[u8] = include_bytes!("../tests/fixtures/update/latest.json");
    const TEST_SIG: &str = include_str!("../tests/fixtures/update/latest.json.minisig");

    fn test_pk() -> &'static str {
        TEST_PK.lines().nth(1).unwrap().trim()
    }

    #[test]
    fn versions() {
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(is_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_newer("1.0.0-rc.1", "1.0.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        assert!(!is_newer("1.2", "0.1.0"));
        assert_eq!(parse_version("1.2.3+build.5"), Some(([1, 2, 3], false)));
    }

    #[test]
    fn signed_manifest_is_accepted() {
        let m = verify_manifest(TEST_MANIFEST, TEST_SIG, test_pk()).unwrap();
        assert_eq!(m.version, "9.9.9");
        let u = update_from(&m, "0.1.0").unwrap();
        assert_eq!(u.version, "9.9.9");
        assert!(u.asset.is_some(), "fixture has an asset for {}", platform_key());
        assert!(update_from(&m, "9.9.9").is_none());
    }

    #[test]
    fn tampered_manifest_is_rejected() {
        let mut bad = TEST_MANIFEST.to_vec();
        let i = bad.iter().position(|&b| b == b'9').unwrap();
        bad[i] = b'8';
        assert!(verify_manifest(&bad, TEST_SIG, test_pk()).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        // The real release key did not sign the test manifest.
        assert!(verify_manifest(TEST_MANIFEST, TEST_SIG, PUBLIC_KEY).is_err());
    }

    #[test]
    fn real_public_key_parses() {
        minisign_verify::PublicKey::from_base64(PUBLIC_KEY).unwrap();
    }

    #[test]
    fn checksum_of_file() {
        let dir = std::env::temp_dir().join(format!("wm-upd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x");
        std::fs::write(&f, b"abc").unwrap();
        assert_eq!(sha256_file(&f).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_rejects_foreign_urls() {
        let a = Asset { url: "https://example.com/x.msi".into(), sha256: "0".repeat(64), size: 0 };
        assert!(download(&a, &std::env::temp_dir(), |_, _| {}).is_err());
    }
}
