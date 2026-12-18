//! IPC server: newline-delimited JSON over a Unix socket (macOS / Linux) or
//! a named pipe (Windows). One response per request, many requests per
//! connection, any number of concurrent clients.
//!
//! Security model: the endpoint is reachable by every local user (socket
//! mode 0666 / pipe DACL for Authenticated Users) so the unprivileged GUI
//! can talk to it. Each connection's peer is identified (`crate::peer`):
//! only a trusted caller (console user / administrator) gets key material
//! or may change profiles and settings. No request can make the daemon run code as root:
//! scripts in profiles are stripped unless an administrator enabled them in
//! the root-owned `daemon.json`; OpenVPN passwords are never returned.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use wireman_core::ipc::{Request, Response};

use crate::daemon::Daemon;

pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// Concurrent client connections; extra ones get an error and are closed.
pub const MAX_CONNECTIONS: usize = 64;
/// A connection with no request for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Sanity cap on a single response line.
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// Decrements the connection count when a connection task ends.
struct ConnSlot;

impl ConnSlot {
    fn acquire() -> Option<Self> {
        let prev = CONNECTIONS.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_CONNECTIONS {
            CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ConnSlot)
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn read_line_limited<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    crate::util::read_line_limited(r, buf, MAX_LINE).await
}

async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response) -> std::io::Result<()> {
    let mut out = serde_json::to_vec(resp).unwrap_or_else(|e| {
        format!(r#"{{"res":"error","message":"serialization failed: {e}"}}"#).into_bytes()
    });
    if out.len() > MAX_RESPONSE {
        out = br#"{"res":"error","message":"response too large"}"#.to_vec();
    }
    out.push(b'\n');
    w.write_all(&out).await?;
    w.flush().await
}

pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(daemon: Arc<Daemon>, stream: S, peer: crate::peer::Peer) {
    let (r, mut w) = tokio::io::split(stream);
    let Some(_slot) = ConnSlot::acquire() else {
        let msg = format!("too many connections (maximum {MAX_CONNECTIONS})");
        let _ = write_response(&mut w, &Response::Error { message: msg }).await;
        return;
    };
    let mut r = BufReader::new(r);
    let mut buf = Vec::with_capacity(1024);
    loop {
        let line = match tokio::time::timeout(IDLE_TIMEOUT, read_line_limited(&mut r, &mut buf)).await {
            Ok(l) => l,
            Err(_) => return, // idle
        };
        match line {
            Ok(false) => return,
            Ok(true) => {}
            Err(e) => {
                let _ = write_response(&mut w, &Response::Error { message: e.to_string() }).await;
                return;
            }
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let resp = match serde_json::from_slice::<Request>(&buf) {
            Ok(req) => {
                log::debug!("request: {} from {}", request_name(&req), peer.who);
                if !peer.trusted && crate::peer::requires_trust(&req) {
                    log::warn!("refused {} from untrusted {}", request_name(&req), peer.who);
                    Response::Error { message: crate::peer::NOT_ALLOWED.into() }
                } else {
                    let mut resp = daemon.handle(req).await;
                    if !peer.trusted
                        && let Response::Profile { profile } = &mut resp
                    {
                        crate::peer::strip_secrets(profile);
                    }
                    resp
                }
            }
            Err(e) => Response::Error { message: format!("invalid request: {e}") },
        };
        if write_response(&mut w, &resp).await.is_err() {
            return;
        }
        // Do not keep a multi-MiB buffer around per idle connection.
        if buf.capacity() > 64 * 1024 {
            buf = Vec::with_capacity(1024);
        }
    }
}

fn request_name(r: &Request) -> &'static str {
    match r {
        Request::Hello { .. } => "hello",
        Request::ListProfiles => "list_profiles",
        Request::GetProfile { .. } => "get_profile",
        Request::SaveProfile { .. } => "save_profile",
        Request::DeleteProfile { .. } => "delete_profile",
        Request::Connect { .. } => "connect",
        Request::Disconnect { .. } => "disconnect",
        Request::DisconnectAll => "disconnect_all",
        Request::SetCredentials { .. } => "set_credentials",
        Request::Status => "status",
        Request::GetSettings => "get_settings",
        Request::SetSettings { .. } => "set_settings",
        Request::Logs { .. } => "logs",
    }
}

// ------------------------------------------------------------------- Unix

#[cfg(unix)]
pub struct Server {
    listener: tokio::net::UnixListener,
    untrusted: bool,
}

#[cfg(unix)]
impl Server {
    pub fn bind(path: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let p = std::path::Path::new(path);
        if p.exists() {
            // A live daemon answers; a stale socket file does not.
            if std::os::unix::net::UnixStream::connect(p).is_ok() {
                return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "another wireman-daemon is running"));
            }
            std::fs::remove_file(p)?;
        }
        if let Some(dir) = p.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)?;
        }
        let listener = tokio::net::UnixListener::bind(p)?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o666))?;
        Ok(Self { listener, untrusted: false })
    }

    pub async fn run(self, daemon: Arc<Daemon>) {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    let mut peer = crate::peer::unix_peer(&stream);
                    peer.trusted &= !self.untrusted;
                    tokio::spawn(serve_connection(daemon.clone(), stream, peer));
                }
                Err(e) => {
                    log::error!("accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

impl Server {
    /// Treat every client as untrusted (tests).
    pub fn untrusted(mut self, yes: bool) -> Self {
        self.untrusted = yes;
        self
    }
}

pub fn cleanup(path: &str) {
    #[cfg(unix)]
    let _ = std::fs::remove_file(path);
    #[cfg(windows)]
    let _ = path;
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
pub struct Server {
    path: String,
    first: tokio::net::windows::named_pipe::NamedPipeServer,
    untrusted: bool,
}

#[cfg(windows)]
mod pipe_security {
    use std::sync::OnceLock;

    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    /// SYSTEM + Administrators: full control; Authenticated Users: read/write.
    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

    struct Sd(PSECURITY_DESCRIPTOR);
    // SAFETY: the descriptor is immutable after creation and lives forever.
    unsafe impl Send for Sd {}
    unsafe impl Sync for Sd {}

    static SD: OnceLock<Option<Sd>> = OnceLock::new();

    /// Security attributes for new pipe instances (None = default DACL).
    pub fn attributes() -> Option<SECURITY_ATTRIBUTES> {
        let sd = SD.get_or_init(|| {
            let wide: Vec<u16> = SDDL.encode_utf16().chain(std::iter::once(0)).collect();
            let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: valid NUL-terminated wide string and out-pointer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut psd, std::ptr::null_mut())
            };
            (ok != 0).then_some(Sd(psd))
        });
        sd.as_ref().map(|sd| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        })
    }
}

#[cfg(windows)]
fn create_pipe(path: &str, first: bool) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first).reject_remote_clients(true);
    match pipe_security::attributes() {
        Some(mut sa) => {
            // SAFETY: `sa` points to a valid SECURITY_ATTRIBUTES whose
            // descriptor outlives the call.
            unsafe { opts.create_with_security_attributes_raw(path, (&mut sa as *mut _) as *mut std::ffi::c_void) }
        }
        None => opts.create(path),
    }
}

#[cfg(windows)]
impl Server {
    pub fn bind(path: &str) -> std::io::Result<Self> {
        Ok(Self { path: path.to_string(), first: create_pipe(path, true)?, untrusted: false })
    }

    pub async fn run(self, daemon: Arc<Daemon>) {
        let mut server = self.first;
        loop {
            if let Err(e) = server.connect().await {
                log::error!("pipe connect: {e}");
            }
            let next = match create_pipe(&self.path, false) {
                Ok(n) => n,
                Err(e) => {
                    log::error!("cannot create pipe instance: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    continue;
                }
            };
            let client = std::mem::replace(&mut server, next);
            let mut peer = crate::peer::pipe_peer(&client);
            peer.trusted &= !self.untrusted;
            tokio::spawn(serve_connection(daemon.clone(), client, peer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn line_reader_limits() {
        let data: &[u8] = b"{\"a\":1}\r\n\nlast";
        let mut r = BufReader::new(data);
        let mut buf = Vec::new();
        assert!(read_line_limited(&mut r, &mut buf).await.unwrap());
        assert_eq!(buf, b"{\"a\":1}");
        assert!(read_line_limited(&mut r, &mut buf).await.unwrap());
        assert!(buf.is_empty());
        assert!(read_line_limited(&mut r, &mut buf).await.is_err(), "unterminated line is an error");

        let big = vec![b'x'; MAX_LINE + 10];
        let mut r = BufReader::new(&big[..]);
        let e = read_line_limited(&mut r, &mut buf).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn connection_quota() {
        let slots: Vec<_> = (0..MAX_CONNECTIONS).map_while(|_| ConnSlot::acquire()).collect();
        // Other tests may hold slots concurrently; we got at most the max.
        assert!(slots.len() <= MAX_CONNECTIONS);
        assert!(ConnSlot::acquire().is_none(), "65th connection must be refused");
        drop(slots);
        assert!(ConnSlot::acquire().is_some());
    }
}
