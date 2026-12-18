//! Who is on the other end of an IPC connection.
//!
//! The endpoint is open to every local account (the GUI runs unprivileged),
//! but only a *trusted* caller may read key material or change anything:
//!
//! * root / SYSTEM, or the account the daemon runs as (test instances);
//! * macOS: the user logged in at the console, or a member of `admin`;
//! * Linux: the user of the active local seat (logind), or a member of
//!   `sudo`, `wheel`, `admin` or `wireman`;
//! * Windows: a process in the active console session (or session 0), or
//!   one whose account is in the local Administrators group.
//!
//! Anyone else (another account over SSH, a service user, a second
//! fast-user-switching session) can list profiles, see status and connect
//! or disconnect, but gets profiles without keys and cannot save, delete,
//! set credentials, change settings or read logs.

use wireman_core::ipc::Request;
use wireman_core::{Profile, ProfileKind};

#[derive(Debug, Clone)]
pub struct Peer {
    pub trusted: bool,
    /// For logs: "uid 501", "pid 1234 (session 2)", ...
    pub who: String,
}

impl Peer {
    pub fn trusted(who: impl Into<String>) -> Self {
        Self { trusted: true, who: who.into() }
    }
}

pub const NOT_ALLOWED: &str =
    "not allowed: only the logged-in console user or an administrator can view keys or change Wireman";

/// Requests an untrusted caller may not make. `GetProfile` is allowed, with
/// secrets stripped from the answer ([`strip_secrets`]).
pub fn requires_trust(req: &Request) -> bool {
    matches!(
        req,
        Request::SaveProfile { .. }
            | Request::DeleteProfile { .. }
            | Request::SetCredentials { .. }
            | Request::SetSettings { .. }
            | Request::Logs { .. }
    )
}

/// Remove all key material from a profile (for untrusted callers).
pub fn strip_secrets(p: &mut Profile) {
    match &mut p.kind {
        ProfileKind::WireGuard(w) => {
            w.interface.private_key.clear();
            for peer in &mut w.peers {
                peer.preshared_key = None;
            }
        }
        ProfileKind::OpenVpn(o) => {
            o.username = None;
            o.password = None;
            o.key_password = None;
            o.config = strip_ovpn_secret_blocks(&o.config);
        }
    }
}

/// Drop the bodies of inline blocks holding private keys / shared secrets.
fn strip_ovpn_secret_blocks(config: &str) -> String {
    const SECRET: &[&str] =
        &["key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12", "auth-user-pass", "http-proxy-user-pass"];
    let mut out = String::with_capacity(config.len());
    let mut skipping: Option<String> = None;
    for line in config.lines() {
        let t = line.trim();
        if let Some(tag) = &skipping {
            if t.eq_ignore_ascii_case(&format!("</{tag}>")) {
                out.push_str(line);
                out.push('\n');
                skipping = None;
            }
            continue;
        }
        if let Some(tag) = t.strip_prefix('<').and_then(|r| r.strip_suffix('>'))
            && SECRET.iter().any(|s| s.eq_ignore_ascii_case(tag))
        {
            out.push_str(line);
            out.push_str("\n# (hidden)\n");
            skipping = Some(tag.to_string());
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

// ------------------------------------------------------------------- Unix

#[cfg(unix)]
pub fn unix_peer(stream: &tokio::net::UnixStream) -> Peer {
    match stream.peer_cred() {
        Ok(c) => {
            let uid = c.uid();
            Peer { trusted: uid_trusted(uid), who: format!("uid {uid}") }
        }
        Err(e) => {
            log::warn!("cannot identify IPC peer: {e}");
            Peer { trusted: false, who: "unknown".into() }
        }
    }
}

#[cfg(unix)]
fn uid_trusted(uid: u32) -> bool {
    // SAFETY: geteuid has no preconditions.
    if uid == 0 || uid == unsafe { libc::geteuid() } {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/dev/console").is_ok_and(|m| m.uid() == uid) || in_group(uid, "admin") {
            return true;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if seat_uid() == Some(uid) || ["sudo", "wheel", "admin", "wireman"].iter().any(|g| in_group(uid, g)) {
            return true;
        }
    }
    false
}

/// User of the active session on the local seat (systemd-logind).
#[cfg(target_os = "linux")]
fn seat_uid() -> Option<u32> {
    let text = std::fs::read_to_string("/run/systemd/seats/seat0").ok()?;
    text.lines().find_map(|l| l.strip_prefix("ACTIVE_UID=")).and_then(|v| v.trim().parse().ok())
}

/// Is `uid` a member of group `name` (primary group or listed member)?
#[cfg(unix)]
fn in_group(uid: u32, name: &str) -> bool {
    use std::ffi::{CStr, CString};
    let Ok(cname) = CString::new(name) else { return false };
    let mut buf = vec![0u8; 16 * 1024];

    // SAFETY: zeroed passwd / group structs are valid out-parameters; the
    // buffers outlive every use of the pointers the calls store in them.
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut pw_res: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut pw_res) != 0 || pw_res.is_null() {
            return false;
        }
        let user = CStr::from_ptr(pw.pw_name).to_owned();
        let primary = pw.pw_gid;

        let mut gbuf = vec![0u8; 64 * 1024];
        let mut gr: libc::group = std::mem::zeroed();
        let mut gr_res: *mut libc::group = std::ptr::null_mut();
        if libc::getgrnam_r(cname.as_ptr(), &mut gr, gbuf.as_mut_ptr().cast(), gbuf.len(), &mut gr_res) != 0
            || gr_res.is_null()
        {
            return false;
        }
        if gr.gr_gid == primary {
            return true;
        }
        let mut m = gr.gr_mem;
        while !m.is_null() && !(*m).is_null() {
            if CStr::from_ptr(*m) == user.as_c_str() {
                return true;
            }
            m = m.add(1);
        }
    }
    false
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
pub fn pipe_peer(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> Peer {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};

    let mut pid = 0u32;
    // SAFETY: valid pipe handle and out-pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) } == 0 {
        return Peer { trusted: false, who: "unknown".into() };
    }
    let mut session = 0u32;
    // SAFETY: plain out-pointer.
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 {
        return Peer { trusted: false, who: format!("pid {pid}") };
    }
    // SAFETY: no preconditions.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let trusted = session == 0 || session == console || process_is_admin(pid);
    Peer { trusted, who: format!("pid {pid} (session {session})") }
}

/// Is the account running `pid` a member of the local Administrators group
/// (elevated or not)? Lets administrators on Remote Desktop manage Wireman.
#[cfg(windows)]
fn process_is_admin(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TOKEN_GROUPS, TOKEN_QUERY, TokenGroups,
        WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: every handle is checked and closed; buffers outlive the calls
    // that write into them, and the group array is read within its length.
    unsafe {
        let proc: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc.is_null() {
            return false;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let ok = OpenProcessToken(proc, TOKEN_QUERY, &mut token);
        CloseHandle(proc);
        if ok == 0 {
            return false;
        }
        let mut admin = [0u8; 68]; // SECURITY_MAX_SID_SIZE
        let mut admin_len = admin.len() as u32;
        let mut need = 0u32;
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut need);
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let found = CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admin.as_mut_ptr().cast(), &mut admin_len)
            != 0
            && need > 0
            && GetTokenInformation(token, TokenGroups, buf.as_mut_ptr().cast(), need, &mut need) != 0
            && {
                let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
                let list = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
                list.iter().any(|g| EqualSid(g.Sid, admin.as_mut_ptr().cast()) != 0)
            };
        CloseHandle(token);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ovpn_blocks_hidden() {
        let cfg = "client\nremote a 1\n<ca>\nCA-DATA\n</ca>\n<key>\nKEY-DATA\n</key>\n<tls-crypt>\nTC-DATA\n</tls-crypt>\nverb 3\n";
        let out = strip_ovpn_secret_blocks(cfg);
        assert!(out.contains("CA-DATA"), "{out}");
        assert!(!out.contains("KEY-DATA") && !out.contains("TC-DATA"), "{out}");
        assert!(out.contains("<key>\n# (hidden)\n</key>\n") && out.ends_with("verb 3\n"), "{out}");
    }

    #[test]
    fn gating() {
        assert!(requires_trust(&Request::Logs { id: None, max: 1 }));
        assert!(!requires_trust(&Request::Status));
        assert!(!requires_trust(&Request::Connect { id: "x".into() }));
    }

    #[cfg(unix)]
    #[test]
    fn own_uid_trusted() {
        // SAFETY: no preconditions.
        assert!(uid_trusted(unsafe { libc::geteuid() }));
        assert!(!uid_trusted(4_000_000_000));
    }
}
