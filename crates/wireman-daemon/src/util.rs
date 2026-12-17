//! Small helpers: time, ring buffers, atomic file writes, privilege checks,
//! external command execution.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Bounded line buffer (oldest lines dropped first).
#[derive(Debug)]
pub struct Ring {
    buf: VecDeque<String>,
    cap: usize,
}

impl Ring {
    pub fn new(cap: usize) -> Self {
        Self { buf: VecDeque::with_capacity(cap.min(64)), cap }
    }

    pub fn push(&mut self, line: impl Into<String>) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(line.into());
    }

    /// Last `max` lines, oldest first.
    pub fn tail(&self, max: usize) -> Vec<String> {
        let skip = self.buf.len().saturating_sub(max);
        self.buf.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Create a directory (and parents) restricted to the owner (0700 on Unix,
/// protected SYSTEM/Administrators DACL on Windows when privileged).
///
/// A pre-existing directory must be a real directory (not a symlink /
/// reparse point) owned by us; otherwise an unprivileged user could have
/// planted it to redirect root's writes. Unix refuses such a directory;
/// Windows (where %ProgramData% lets users pre-create folders) moves it
/// aside and creates a fresh one.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if let Err(why) = dir_trusted(&m) {
                #[cfg(windows)]
                {
                    let aside = path.with_extension(format!("untrusted-{}", now_unix()));
                    log::warn!("{}: {why}; moving it to {}", path.display(), aside.display());
                    std::fs::rename(path, &aside)?;
                    std::fs::create_dir_all(path)?;
                }
                #[cfg(unix)]
                return Err(io::Error::other(format!("{}: {why}; refusing to use it", path.display())));
            }
            #[cfg(windows)]
            if is_privileged() && !crate::winacl::owner_is_admin(path) {
                let aside = path.with_extension(format!("untrusted-{}", now_unix()));
                log::warn!("{}: not owned by SYSTEM/Administrators; moving it to {}", path.display(), aside.display());
                std::fs::rename(path, &aside)?;
                std::fs::create_dir_all(path)?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::create_dir_all(path)?,
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    if is_privileged() {
        crate::winacl::protect_dir(path)?;
    }
    Ok(())
}

/// Checks on an `lstat` result for a directory we are about to trust.
pub fn dir_trusted(m: &std::fs::Metadata) -> Result<(), &'static str> {
    if m.file_type().is_symlink() {
        return Err("is a symlink");
    }
    if !m.is_dir() {
        return Err("is not a directory");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("is a reparse point (junction)");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if m.uid() != unsafe { libc::geteuid() } {
            return Err("is owned by another user");
        }
    }
    Ok(())
}

/// May root execute this file? On Unix the file and every ancestor
/// directory (after resolving symlinks) must be owned by root and not
/// group/world writable, otherwise an unprivileged user could swap the
/// binary. (Homebrew installs under /opt/homebrew are user-owned and
/// therefore refused; point daemon.json at a root-owned copy.)
pub fn trusted_executable(path: &Path) -> Result<PathBuf, String> {
    let real = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !real.is_file() {
        return Err(format!("{} is not a file", real.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for p in real.ancestors() {
            let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
            if m.uid() != 0 {
                return Err(format!("{} is not owned by root", p.display()));
            }
            if m.mode() & 0o022 != 0 {
                return Err(format!("{} is group/world writable", p.display()));
            }
        }
    }
    #[cfg(windows)]
    let real = {
        for p in real.ancestors().filter(|p| p.parent().is_some()) {
            if !crate::winacl::owner_is_admin(p) {
                return Err(format!("{} is not owned by SYSTEM/Administrators/TrustedInstaller", p.display()));
            }
        }
        strip_verbatim(real)
    };
    Ok(real)
}

/// `\\?\C:\...` (what canonicalize returns on Windows) -> `C:\...`, for
/// display and for programs that dislike verbatim paths. UNC and other
/// verbatim forms are kept.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

/// Read one `\n`-terminated line (without the newline / trailing `\r`)
/// into `buf`, refusing lines longer than `max`. Ok(false) = clean EOF.
pub async fn read_line_limited<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<bool> {
    use tokio::io::AsyncBufReadExt;
    buf.clear();
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return if buf.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated line"))
            };
        }
        let (take, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if buf.len() + take > max + 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(&chunk[..take]);
        r.consume(take);
        if done {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(true);
        }
    }
}

/// Write `data` to `path` atomically: write a 0600 temp file in the same
/// directory, fsync it, then rename over the destination.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.{}.tmp", wireman_core::new_profile_id()));
    let res = (|| {
        let mut f = create_private_file(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Create (truncate) a file readable/writable by the owner only.
pub fn create_private_file(path: &Path) -> io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// True when running as root (Unix) or elevated / SYSTEM (Windows).
pub fn is_privileged() -> bool {
    static P: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *P.get_or_init(privileged_uncached)
}

fn privileged_uncached() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows_elevated()
    }
}

#[cfg(windows)]
fn windows_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: plain Win32 calls with valid out-pointers; the handle is closed.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Find an executable in `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).find_map(|d| {
        let p = d.join(name);
        if p.is_file() {
            return Some(p);
        }
        #[cfg(windows)]
        {
            let p = d.join(format!("{name}.exe"));
            if p.is_file() {
                return Some(p);
            }
        }
        None
    })
}

/// Run a command, optionally feeding `stdin`, returning stdout on success or
/// a readable error (stderr) on failure.
pub async fn run_cmd(prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("{prog}: {e}"))?;
    if let (Some(data), Some(mut sin)) = (stdin, child.stdin.take()) {
        sin.write_all(data.as_bytes()).await.map_err(|e| format!("{prog}: {e}"))?;
        drop(sin);
    }
    let out = child.wait_with_output().await.map_err(|e| format!("{prog}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = if stderr.trim().is_empty() { stdout.trim().to_string() } else { stderr.trim().to_string() };
        Err(format!("{prog} {} failed ({}): {msg}", args.join(" "), out.status))
    }
}

/// Blocking variant of [`run_cmd`] for use inside `spawn_blocking`.
pub fn run_cmd_blocking(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{prog} {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Run a user / admin hook command through the platform shell.
pub fn run_shell_blocking(command: &str) -> Result<String, String> {
    #[cfg(unix)]
    let r = run_cmd_blocking("/bin/sh", &["-c", command]);
    #[cfg(windows)]
    let r = run_cmd_blocking("cmd", &["/C", command]);
    r
}

/// Format unix seconds as `YYYY-MM-DD HH:MM:SS` (UTC) without a time crate.
pub fn fmt_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Unique scratch data dir for tests.
#[cfg(test)]
pub fn temp_paths(tag: &str) -> crate::paths::Paths {
    let dir = std::env::temp_dir().join(format!("wireman-test-{tag}-{}", wireman_core::new_profile_id()));
    crate::paths::Paths::new(Some(dir), Some("unused".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_keeps_tail() {
        let mut r = Ring::new(3);
        for i in 0..5 {
            r.push(i.to_string());
        }
        assert_eq!(r.tail(10), vec!["2", "3", "4"]);
        assert_eq!(r.tail(1), vec!["4"]);
    }

    #[test]
    fn private_dir_refuses_symlinks() {
        let base = std::env::temp_dir().join(format!("wm-dir-{}", wireman_core::new_profile_id()));
        let real = base.join("real");
        ensure_private_dir(&real).unwrap();
        ensure_private_dir(&real).unwrap(); // idempotent
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o700);
            let link = base.join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let e = ensure_private_dir(&link).unwrap_err();
            assert!(e.to_string().contains("symlink"), "{e}");
            let file = base.join("file");
            std::fs::write(&file, b"x").unwrap();
            assert!(ensure_private_dir(&file).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn executable_ownership() {
        // /bin/sh is root-owned with root-owned, non-writable parents.
        assert!(trusted_executable(Path::new("/bin/sh")).is_ok());
        // A file we just created is owned by us (not root) -> refused,
        // unless the test runs as root, where the temp dir check (sticky,
        // world-writable /tmp) or ownership still applies.
        let f = std::env::temp_dir().join(format!("wm-exe-{}", wireman_core::new_profile_id()));
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        assert!(trusted_executable(&f).is_err());
        let _ = std::fs::remove_file(&f);
        assert!(trusted_executable(Path::new("/nonexistent/openvpn")).is_err());
    }

    #[test]
    fn verbatim_prefix() {
        assert_eq!(strip_verbatim(PathBuf::from(r"\\?\C:\Program Files\x.exe")), PathBuf::from(r"C:\Program Files\x.exe"));
        assert_eq!(strip_verbatim(PathBuf::from(r"\\?\UNC\srv\s")), PathBuf::from(r"\\?\UNC\srv\s"));
        assert_eq!(strip_verbatim(PathBuf::from("/usr/sbin/openvpn")), PathBuf::from("/usr/sbin/openvpn"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounded_lines() {
        let data: &[u8] = b"abc\r\nxyz";
        let mut r = tokio::io::BufReader::new(data);
        let mut buf = Vec::new();
        assert!(read_line_limited(&mut r, &mut buf, 10).await.unwrap());
        assert_eq!(buf, b"abc");
        assert!(read_line_limited(&mut r, &mut buf, 10).await.is_err());
        let long = [b'x'; 100];
        let mut r = tokio::io::BufReader::new(&long[..]);
        assert_eq!(read_line_limited(&mut r, &mut buf, 10).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn utc_format() {
        assert_eq!(fmt_utc(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(fmt_utc(951_782_400), "2000-02-29 00:00:00");
    }
}
