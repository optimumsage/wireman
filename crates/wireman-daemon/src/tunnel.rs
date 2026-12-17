//! One task per active tunnel (actor). It owns the backend (WireGuard
//! interface or openvpn child process), publishes its status into a shared
//! `TunnelStatus`, and only runs timers while it is alive: the health check
//! (WireGuard, every 10 s, only with keepalive + auto-reconnect) and the
//! bypass re-resolution (only with bypass domains). When nothing is
//! connected no task exists, so the idle daemon has zero wakeups.

/// Default WireGuard interface MTU when neither the profile nor the user sets one.
const DEFAULT_WG_MTU: u32 = 1420;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Interval, MissedTickBehavior};
use wireman_core::ipc::{TunnelState, TunnelStatus};
use wireman_core::{Bypass, Profile, ProfileId, ProfileKind, WgConfig};

use crate::bypass::{self, MAX_RESOLVED};
use crate::firewall::{Firewall, FwTunnel};
use crate::ovpn::{self as ov, MgmtEvent};
use crate::util::{Ring, now_unix, write_atomic};
use crate::wg::{self, WgTunnel};

pub const TUNNEL_LOG_LINES: usize = 200;
const HEALTH_PERIOD: Duration = Duration::from_secs(10);
const MAX_BACKOFF: u64 = 60;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Creds {
    pub username: Option<String>,
    pub password: Option<String>,
    pub key_password: Option<String>,
}

impl Creds {
    /// Overlay non-empty values from `other`.
    pub fn merge(&mut self, other: &Creds) {
        if other.username.is_some() {
            self.username.clone_from(&other.username);
        }
        if other.password.is_some() {
            self.password.clone_from(&other.password);
        }
        if other.key_password.is_some() {
            self.key_password.clone_from(&other.key_password);
        }
    }
}

pub enum TunnelCmd {
    Stop(oneshot::Sender<()>),
    /// Refresh statistics, then ack.
    Refresh(oneshot::Sender<()>),
    Credentials(Creds),
    /// Global settings changed: new effective bypass list / LAN access.
    Settings { bypass: Bypass, allow_lan: bool },
}

/// Everything a tunnel task needs, snapshotted at connect time.
pub struct TunnelCtx {
    pub id: ProfileId,
    pub profile: Profile,
    pub ifname: String,
    pub kill_switch: bool,
    pub allow_lan: bool,
    pub bypass: Bypass,
    pub auto_reconnect: bool,
    pub handshake_timeout: u32,
    pub refresh_secs: u32,
    pub fallback_dns: Vec<IpAddr>,
    pub allow_scripts: bool,
    pub openvpn: Option<PathBuf>,
    pub runtime_dir: PathBuf,
    pub firewall: Arc<tokio::sync::Mutex<Firewall>>,
    pub status: Arc<Mutex<TunnelStatus>>,
    pub logs: Arc<Mutex<Ring>>,
    pub creds: Creds,
}

impl TunnelCtx {
    fn log(&self, level: log::Level, msg: impl AsRef<str>) {
        let msg = msg.as_ref();
        log::log!(level, "[{}] {msg}", self.profile.name);
        self.push_log(format!("{} {}", crate::util::fmt_utc(now_unix()), msg));
    }

    fn push_log(&self, line: String) {
        if let Ok(mut l) = self.logs.lock() {
            l.push(line);
        }
    }

    fn update(&self, f: impl FnOnce(&mut TunnelStatus)) {
        if let Ok(mut s) = self.status.lock() {
            f(&mut s);
        }
    }

    fn set_state(&self, state: TunnelState, error: Option<String>) {
        self.update(|s| {
            s.state = state;
            s.error = error;
            if state != TunnelState::Connected && !matches!(state, TunnelState::NeedsCredentials) {
                s.connected_since = None;
            }
            if !state.is_active() {
                s.rx_bytes = 0;
                s.tx_bytes = 0;
                s.last_handshake = None;
                s.bypass_routes = 0;
            }
        });
    }

    fn dns(&self, wg: &WgConfig) -> Vec<IpAddr> {
        if let Some(d) = &self.profile.options.dns_override {
            return d.clone();
        }
        if !wg.interface.dns.is_empty() {
            return wg.interface.dns.clone();
        }
        self.fallback_dns.clone()
    }

    async fn fw_set(&self, endpoints: Vec<IpAddr>, bypass: Vec<ipnet::IpNet>) -> Result<(), String> {
        if !self.kill_switch {
            return Ok(());
        }
        let spec = FwTunnel { iface: self.ifname.clone(), endpoints, allow_lan: self.allow_lan, bypass };
        self.firewall.lock().await.set(&self.id, spec).await
    }

    async fn fw_remove(&self) {
        if self.kill_switch {
            self.firewall.lock().await.remove(&self.id).await;
        }
    }
}

/// Entry point of a tunnel task.
pub async fn run(ctx: TunnelCtx, rx: mpsc::Receiver<TunnelCmd>) {
    match ctx.profile.kind {
        ProfileKind::WireGuard(_) => run_wg(ctx, rx).await,
        ProfileKind::OpenVpn(_) => run_ovpn(ctx, rx).await,
    }
}

fn interval(period: Duration) -> Interval {
    let mut i = tokio::time::interval_at(Instant::now() + period, period);
    i.set_missed_tick_behavior(MissedTickBehavior::Delay);
    i
}

async fn tick(i: &mut Option<Interval>) {
    match i {
        Some(i) => {
            i.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Wait `secs` (backoff) while still answering commands. Returns the stop
/// acknowledgement sender if a stop was requested.
async fn wait_or_stop(
    ctx: &mut TunnelCtx,
    rx: &mut mpsc::Receiver<TunnelCmd>,
    secs: u64,
) -> Option<Option<oneshot::Sender<()>>> {
    let sleep = tokio::time::sleep(Duration::from_secs(secs));
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => return None,
            cmd = rx.recv() => match cmd {
                None => return Some(None),
                Some(TunnelCmd::Stop(ack)) => return Some(Some(ack)),
                Some(TunnelCmd::Refresh(ack)) => { let _ = ack.send(()); }
                Some(TunnelCmd::Credentials(c)) => ctx.creds.merge(&c),
                Some(TunnelCmd::Settings { bypass, allow_lan }) => { ctx.bypass = bypass; ctx.allow_lan = allow_lan; }
            }
        }
    }
}

fn finish(ack: Option<oneshot::Sender<()>>) {
    if let Some(a) = ack {
        let _ = a.send(());
    }
}

// ------------------------------------------------------------------ WireGuard

struct ConnErr {
    msg: String,
    retryable: bool,
}

struct WgUp {
    tunnel: Option<WgTunnel>,
    endpoints: Vec<Option<SocketAddr>>,
    resolved: BTreeSet<IpAddr>,
    managed: bool,
    dns: Vec<IpAddr>,
}

enum WgExit {
    Stop(Option<oneshot::Sender<()>>),
    Reconnect(String),
}

async fn run_wg(mut ctx: TunnelCtx, mut rx: mpsc::Receiver<TunnelCmd>) {
    let mut backoff = 2;
    let mut reconnecting = false;
    // Last good endpoint addresses: with the kill switch up, DNS outside
    // the tunnel is blocked during a reconnect, so fall back to these.
    let mut last_endpoints: Option<Vec<Option<SocketAddr>>> = None;
    loop {
        ctx.set_state(if reconnecting { TunnelState::Reconnecting } else { TunnelState::Connecting }, None);
        match wg_connect(&ctx, last_endpoints.as_deref()).await {
            Ok(mut up) => {
                backoff = 2;
                last_endpoints = Some(up.endpoints.clone());
                let t = up.tunnel.as_ref().expect("tunnel present");
                ctx.log(log::Level::Info, format!("connected on {} ({})", t.ifname, t.backend));
                ctx.update(|s| {
                    s.state = TunnelState::Connected;
                    s.error = None;
                    s.connected_since = Some(now_unix());
                    s.interface = Some(t.ifname.clone());
                    s.endpoint = up.endpoints.iter().flatten().next().map(|e| e.to_string());
                });
                let exit = wg_loop(&mut ctx, &mut rx, &mut up).await;
                if let Some(t) = up.tunnel.take() {
                    let _ = tokio::task::spawn_blocking(move || t.down()).await;
                }
                match exit {
                    WgExit::Stop(ack) => {
                        ctx.fw_remove().await;
                        ctx.set_state(TunnelState::Disconnected, None);
                        ctx.log(log::Level::Info, "disconnected");
                        finish(ack);
                        return;
                    }
                    WgExit::Reconnect(why) => {
                        ctx.log(log::Level::Warn, format!("reconnecting: {why}"));
                        reconnecting = true;
                    }
                }
            }
            Err(e) => {
                ctx.log(log::Level::Error, format!("connect failed: {}", e.msg));
                if ctx.auto_reconnect && e.retryable {
                    ctx.set_state(TunnelState::Reconnecting, Some(e.msg));
                    if let Some(ack) = wait_or_stop(&mut ctx, &mut rx, backoff).await {
                        ctx.fw_remove().await;
                        ctx.set_state(TunnelState::Disconnected, None);
                        finish(ack);
                        return;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    reconnecting = true;
                    continue;
                }
                ctx.fw_remove().await;
                ctx.set_state(TunnelState::Failed, Some(e.msg));
                return;
            }
        }
    }
}

fn wg_cfg(ctx: &TunnelCtx) -> &WgConfig {
    match &ctx.profile.kind {
        ProfileKind::WireGuard(w) => w,
        ProfileKind::OpenVpn(_) => unreachable!("WireGuard task with OpenVPN profile"),
    }
}

async fn resolve_endpoints(cfg: &WgConfig) -> Result<Vec<Option<SocketAddr>>, String> {
    let eps: Vec<Option<String>> = cfg.peers.iter().map(|p| p.endpoint.clone()).collect();
    tokio::task::spawn_blocking(move || {
        eps.iter().map(|e| e.as_deref().map(wg::resolve_endpoint).transpose()).collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn wg_connect(ctx: &TunnelCtx, fallback: Option<&[Option<SocketAddr>]>) -> Result<WgUp, ConnErr> {
    let cfg = wg_cfg(ctx).clone();
    let endpoints = match (resolve_endpoints(&cfg).await, fallback) {
        (Ok(e), _) => e,
        (Err(msg), Some(prev)) => {
            ctx.log(log::Level::Warn, format!("{msg}; reusing previous endpoint addresses"));
            prev.to_vec()
        }
        (Err(msg), None) => return Err(ConnErr { msg, retryable: true }),
    };
    // Resolve bypass domains before the tunnel exists (real network DNS).
    let resolved = bypass::resolve_domains(&ctx.bypass.domains).await;
    let nets = bypass::bypass_nets(&ctx.bypass.networks, &resolved);
    let dns = ctx.dns(&cfg);
    let plan = bypass::plan_wg(&cfg, &endpoints, &nets, ctx.allow_lan, &dns);
    let ep_ips: Vec<IpAddr> = endpoints.iter().flatten().map(|e| e.ip()).collect();
    ctx.fw_set(ep_ips, nets).await.map_err(|e| ConnErr { msg: format!("kill switch: {e}"), retryable: false })?;
    let excluded = plan.excluded;
    let managed = plan.managed;
    let params = wg::UpParams {
        ifname: ctx.ifname.clone(),
        // Same default as wg-quick and the official clients: 1420 fits a
        // 1500-byte link after WireGuard's 80 bytes of overhead. Without it the
        // userspace utun on macOS stays at 1500 and full-size packets fragment.
        mtu: ctx.profile.options.mtu.or(cfg.interface.mtu).or(Some(DEFAULT_WG_MTU)),
        cfg,
        endpoints: endpoints.clone(),
        allowed: plan.allowed,
        dns: dns.clone(),
        allow_scripts: ctx.allow_scripts,
    };
    let tunnel = tokio::task::spawn_blocking(move || wg::bring_up(params))
        .await
        .map_err(|e| ConnErr { msg: e.to_string(), retryable: false })?
        .map_err(|msg| ConnErr { msg, retryable: false })?;
    ctx.update(|s| s.bypass_routes = excluded);
    // Windows filters the tunnel by interface LUID, which only exists now.
    if ctx.kill_switch && cfg!(windows) {
        let r = ctx.firewall.lock().await.reapply().await;
        if let Err(e) = r {
            let _ = tokio::task::spawn_blocking(move || tunnel.down()).await;
            return Err(ConnErr { msg: format!("kill switch: {e}"), retryable: false });
        }
    }
    Ok(WgUp { tunnel: Some(tunnel), endpoints, resolved, managed, dns })
}

async fn wg_loop(ctx: &mut TunnelCtx, rx: &mut mpsc::Receiver<TunnelCmd>, up: &mut WgUp) -> WgExit {
    let keepalive = up.tunnel.as_ref().is_some_and(WgTunnel::has_keepalive);
    let mut health =
        (ctx.auto_reconnect && ctx.handshake_timeout > 0 && keepalive).then(|| interval(HEALTH_PERIOD));
    let mut refresh = (!ctx.bypass.domains.is_empty() && ctx.refresh_secs > 0)
        .then(|| interval(Duration::from_secs(ctx.refresh_secs.into())));
    let connected_at = now_unix();
    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                None => return WgExit::Stop(None),
                Some(TunnelCmd::Stop(ack)) => return WgExit::Stop(Some(ack)),
                Some(TunnelCmd::Refresh(ack)) => {
                    match with_tunnel(up, |t| t.stats()).await {
                        Some(Ok(st)) => ctx.update(|s| { s.rx_bytes = st.rx; s.tx_bytes = st.tx; s.last_handshake = st.last_handshake; }),
                        Some(Err(e)) => log::debug!("stats: {e}"),
                        None => {}
                    }
                    let _ = ack.send(());
                }
                Some(TunnelCmd::Credentials(_)) => {}
                Some(TunnelCmd::Settings { bypass, allow_lan }) => {
                    ctx.bypass = bypass;
                    ctx.allow_lan = allow_lan;
                    refresh = (!ctx.bypass.domains.is_empty() && ctx.refresh_secs > 0)
                        .then(|| interval(Duration::from_secs(ctx.refresh_secs.into())));
                    if let Err(why) = wg_refresh_bypass(ctx, up, true).await {
                        return WgExit::Reconnect(why);
                    }
                }
            },
            _ = tick(&mut health) => {
                let timeout = u64::from(ctx.handshake_timeout);
                if now_unix().saturating_sub(connected_at) > timeout {
                    let age = with_tunnel(up, |t| t.handshake_age()).await.flatten();
                    if age.is_none_or(|a| a > timeout) {
                        return WgExit::Reconnect(format!("no handshake for more than {timeout}s"));
                    }
                }
            }
            _ = tick(&mut refresh) => {
                if let Err(why) = wg_refresh_bypass(ctx, up, false).await {
                    return WgExit::Reconnect(why);
                }
            }
        }
    }
}

/// Run a (blocking) operation on the tunnel on the blocking pool: netlink /
/// UAPI round trips must not stall the single-threaded runtime.
async fn with_tunnel<R: Send + 'static>(
    up: &mut WgUp,
    f: impl FnOnce(&mut WgTunnel) -> R + Send + 'static,
) -> Option<R> {
    let mut t = up.tunnel.take()?;
    match tokio::task::spawn_blocking(move || {
        let r = f(&mut t);
        (t, r)
    })
    .await
    {
        Ok((t, r)) => {
            up.tunnel = Some(t);
            Some(r)
        }
        Err(e) => {
            log::error!("tunnel worker failed: {e}");
            None
        }
    }
}

/// Re-resolve bypass domains and update AllowedIPs / routes / firewall if
/// the set changed. `reset` drops previously accumulated addresses (used
/// when the bypass list itself changed). Err = a reconnect is needed.
async fn wg_refresh_bypass(ctx: &TunnelCtx, up: &mut WgUp, reset: bool) -> Result<(), String> {
    let fresh = bypass::resolve_domains(&ctx.bypass.domains).await;
    let mut merged = if reset { BTreeSet::new() } else { up.resolved.clone() };
    for ip in fresh {
        if merged.len() >= MAX_RESOLVED {
            break;
        }
        merged.insert(ip);
    }
    if !reset && merged == up.resolved {
        return Ok(());
    }
    up.resolved = merged;
    let nets = bypass::bypass_nets(&ctx.bypass.networks, &up.resolved);
    let cfg = wg_cfg(ctx);
    let plan = bypass::plan_wg(cfg, &up.endpoints, &nets, ctx.allow_lan, &up.dns);
    if plan.managed != up.managed || cfg!(windows) {
        return Err("bypass list changed".into());
    }
    let ep_ips: Vec<IpAddr> = up.endpoints.iter().flatten().map(|e| e.ip()).collect();
    if let Err(e) = ctx.fw_set(ep_ips, nets).await {
        ctx.log(log::Level::Error, format!("kill switch update failed: {e}"));
    }
    let excluded = plan.excluded;
    let Some(mut t) = up.tunnel.take() else { return Err("tunnel missing".into()) };
    let (t, r) = tokio::task::spawn_blocking(move || {
        let r = t.apply_allowed(plan.allowed);
        (t, r)
    })
    .await
    .map_err(|e| e.to_string())?;
    up.tunnel = Some(t);
    r?;
    ctx.update(|s| s.bypass_routes = excluded);
    ctx.log(log::Level::Info, format!("bypass updated: {excluded} network(s) outside the tunnel"));
    Ok(())
}

// ------------------------------------------------------------------- OpenVPN

enum SessionEnd {
    Stopped(Option<oneshot::Sender<()>>),
    Exited { error: String, retry: bool },
}

async fn run_ovpn(mut ctx: TunnelCtx, mut rx: mpsc::Receiver<TunnelCmd>) {
    let mut backoff = 2;
    let mut ever_connected = false;
    loop {
        ctx.set_state(if ever_connected { TunnelState::Reconnecting } else { TunnelState::Connecting }, None);
        match ovpn_session(&mut ctx, &mut rx, &mut ever_connected).await {
            SessionEnd::Stopped(ack) => {
                ctx.fw_remove().await;
                ctx.set_state(TunnelState::Disconnected, None);
                ctx.log(log::Level::Info, "disconnected");
                finish(ack);
                return;
            }
            SessionEnd::Exited { error, retry } => {
                ctx.log(log::Level::Error, &error);
                if retry && ctx.auto_reconnect {
                    ctx.set_state(TunnelState::Reconnecting, Some(error));
                    if let Some(ack) = wait_or_stop(&mut ctx, &mut rx, backoff).await {
                        ctx.fw_remove().await;
                        ctx.set_state(TunnelState::Disconnected, None);
                        finish(ack);
                        return;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                ctx.fw_remove().await;
                ctx.set_state(TunnelState::Failed, Some(error));
                return;
            }
        }
    }
}

/// Longest line accepted from openvpn (management or log output).
const MAX_OVPN_LINE: usize = 64 * 1024;

fn spawn_log_reader<R: AsyncRead + Unpin + Send + 'static>(r: R, logs: Arc<Mutex<Ring>>) {
    tokio::spawn(async move {
        let mut r = BufReader::new(r);
        let mut buf = Vec::new();
        loop {
            let line = match crate::util::read_line_limited(&mut r, &mut buf, MAX_OVPN_LINE).await {
                Ok(true) => String::from_utf8_lossy(&buf).into_owned(),
                Ok(false) => return,
                // Keep draining the pipe so openvpn never blocks on it.
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => "[overlong log line dropped]".into(),
                Err(_) => return,
            };
            if let Ok(mut g) = logs.lock() {
                g.push(line);
            }
        }
    });
}

type MgmtRead = Box<dyn AsyncRead + Unpin + Send>;
type MgmtWrite = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// Where openvpn connects its management interface (`--management-client`).
///
/// * Unix: a socket in the root-only (0700) runtime directory, so no other
///   user can connect; the peer's pid is also checked against the child.
/// * Windows: an ephemeral loopback port; the connecting socket's owning
///   process must be our openvpn child (checked via the TCP table) before
///   anything is read from or sent to it.
struct MgmtListener {
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    listener: tokio::net::TcpListener,
    #[cfg(windows)]
    port: u16,
}

impl MgmtListener {
    #[cfg(unix)]
    fn bind(runtime_dir: &std::path::Path, id: &str) -> std::io::Result<Self> {
        let path = runtime_dir.join(format!("mgmt-{id}.sock"));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self { listener, path })
    }

    #[cfg(windows)]
    fn bind(_runtime_dir: &std::path::Path, _id: &str) -> std::io::Result<Self> {
        let std_l = std::net::TcpListener::bind("127.0.0.1:0")?;
        std_l.set_nonblocking(true)?;
        let port = std_l.local_addr()?.port();
        Ok(Self { listener: tokio::net::TcpListener::from_std(std_l)?, port })
    }

    fn addr(&self) -> ov::MgmtAddr {
        #[cfg(unix)]
        return ov::MgmtAddr::Unix(self.path.clone());
        #[cfg(windows)]
        return ov::MgmtAddr::Tcp(self.port);
    }

    /// Accept one connection; Ok(None) = peer rejected (keep waiting).
    async fn accept(&self, child_pid: Option<u32>) -> std::io::Result<Option<(MgmtRead, MgmtWrite)>> {
        #[cfg(unix)]
        {
            let (s, _) = self.listener.accept().await?;
            if let (Ok(cred), Some(child)) = (s.peer_cred(), child_pid)
                && let Some(pid) = cred.pid()
                && pid as u32 != child
            {
                log::warn!("management socket: rejected connection from pid {pid}");
                return Ok(None);
            }
            let (r, w) = s.into_split();
            Ok(Some((Box::new(r), Box::new(w))))
        }
        #[cfg(windows)]
        {
            let (s, peer) = self.listener.accept().await?;
            let owner = crate::winacl::tcp_owner_pid(peer.port(), self.port);
            if !peer.ip().is_loopback() || owner.is_none() || owner != child_pid {
                log::warn!("management socket: rejected connection from {peer} (pid {owner:?})");
                return Ok(None);
            }
            let (r, w) = s.into_split();
            Ok(Some((Box::new(r), Box::new(w))))
        }
    }
}

#[cfg(unix)]
impl Drop for MgmtListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Read management lines on a separate task (cancel-safe for `select!`).
/// Lines over 64 KiB close the channel, which drops the session.
fn spawn_mgmt_reader(r: MgmtRead) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut r = BufReader::new(r);
        let mut buf = Vec::new();
        while let Ok(true) = crate::util::read_line_limited(&mut r, &mut buf, MAX_OVPN_LINE).await {
            if tx.send(String::from_utf8_lossy(&buf).into_owned()).await.is_err() {
                return;
            }
        }
    });
    rx
}

fn exited(error: impl Into<String>, retry: bool) -> SessionEnd {
    SessionEnd::Exited { error: error.into(), retry }
}

async fn ovpn_session(
    ctx: &mut TunnelCtx,
    rx: &mut mpsc::Receiver<TunnelCmd>,
    ever_connected: &mut bool,
) -> SessionEnd {
    let ProfileKind::OpenVpn(cfg) = &ctx.profile.kind else { unreachable!("OpenVPN task with WireGuard profile") };
    let Some(bin) = ctx.openvpn.clone() else {
        return exited("OpenVPN is not installed (set its path in Settings)", false);
    };
    let text = match ov::build_config(cfg, &ctx.profile.options.openvpn_extra, ctx.allow_scripts) {
        Ok(t) => t,
        Err(e) => return exited(format!("invalid OpenVPN config: {e}"), false),
    };
    let dev = ov::dev_type(&text)
        .filter(|d| d.starts_with("tun") && !cfg!(windows))
        .map(|_| ctx.ifname.clone());
    ctx.update(|s| s.interface.clone_from(&dev));

    // Resolve server + bypass names before the tunnel changes routing.
    let hosts: Vec<String> = cfg.remotes.iter().map(|r| r.host.clone()).collect();
    let mut ep_ips: BTreeSet<IpAddr> = hosts.iter().filter_map(|h| h.parse().ok()).collect();
    let mut pinned = std::collections::HashMap::new();
    for name in hosts.iter().filter(|h| h.parse::<IpAddr>().is_err()) {
        let ips = bypass::resolve_domains(std::slice::from_ref(name)).await;
        ep_ips.extend(ips.iter().copied());
        pinned.insert(name.clone(), ips.into_iter().collect::<Vec<_>>());
    }
    // The kill switch blocks openvpn's own DNS lookups: dial the
    // addresses we just resolved instead.
    let text = if ctx.kill_switch { ov::pin_remotes(&text, &pinned) } else { text };
    let resolved = bypass::resolve_domains(&ctx.bypass.domains).await;
    let nets = bypass::bypass_nets(&ctx.bypass.networks, &resolved);
    let route_args = bypass::ovpn_route_args(&nets, ctx.allow_lan);
    ctx.update(|s| s.bypass_routes = route_args.len() / 4);
    // Windows identifies the adapter by its address once connected.
    if dev.is_none() && ctx.kill_switch && !cfg!(windows) {
        return exited("kill switch needs a 'dev tun' OpenVPN config on this platform", false);
    }
    if let Err(e) = ctx.fw_set(ep_ips.into_iter().collect(), nets).await {
        return exited(format!("kill switch: {e}"), false);
    }

    if let Err(e) = crate::util::ensure_private_dir(&ctx.runtime_dir) {
        return exited(format!("runtime dir: {e}"), false);
    }
    let conf_path = ctx.runtime_dir.join(format!("ovpn-{}.conf", ctx.id));
    let pid_path = ctx.runtime_dir.join(format!("ovpn-{}.pid", ctx.id));
    if let Err(e) = write_atomic(&conf_path, text.as_bytes()) {
        return exited(format!("cannot write config: {e}"), false);
    }
    let end = ovpn_run_process(ctx, rx, ever_connected, &bin, &conf_path, &pid_path, dev.as_deref(), &route_args).await;
    let _ = std::fs::remove_file(&conf_path);
    let _ = std::fs::remove_file(&pid_path);
    end
}

#[allow(clippy::too_many_arguments)]
async fn ovpn_run_process(
    ctx: &mut TunnelCtx,
    rx: &mut mpsc::Receiver<TunnelCmd>,
    ever_connected: &mut bool,
    bin: &std::path::Path,
    conf_path: &std::path::Path,
    pid_path: &std::path::Path,
    dev: Option<&str>,
    route_args: &[String],
) -> SessionEnd {
    let listener = match MgmtListener::bind(&ctx.runtime_dir, &ctx.id) {
        Ok(l) => l,
        Err(e) => return exited(format!("management socket: {e}"), false),
    };
    let args = ov::build_args(conf_path, &listener.addr(), dev, route_args, ctx.allow_scripts);
    let mut child = match tokio::process::Command::new(bin)
        .args(&args)
        .current_dir(&ctx.runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return exited(format!("cannot start {}: {e}", bin.display()), false),
    };
    if let Some(pid) = child.id() {
        let _ = write_atomic(pid_path, pid.to_string().as_bytes());
    }
    if let Some(o) = child.stdout.take() {
        spawn_log_reader(o, ctx.logs.clone());
    }
    if let Some(e) = child.stderr.take() {
        spawn_log_reader(e, ctx.logs.clone());
    }
    ctx.log(log::Level::Info, format!("started openvpn (pid {:?})", child.id()));

    // Wait for openvpn to connect to our management listener.
    let accept_deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(accept_deadline);
    let child_pid = child.id();
    let (rd, mut wr) = loop {
        tokio::select! {
            r = listener.accept(child_pid) => match r {
                Ok(Some(pair)) => break pair,
                Ok(None) => continue,
                Err(e) => { let _ = child.kill().await; return exited(format!("management accept: {e}"), false) }
            },
            _ = &mut accept_deadline => {
                let _ = child.kill().await;
                return exited("openvpn did not open its management connection", false);
            }
            st = child.wait() => {
                let last = ctx.logs.lock().ok().and_then(|l| l.tail(1).pop()).unwrap_or_default();
                return exited(format!("openvpn exited ({}): {last}", st.map(|s| s.to_string()).unwrap_or_default()), false);
            }
            cmd = rx.recv() => match cmd {
                None => { let _ = child.kill().await; return SessionEnd::Stopped(None) }
                Some(TunnelCmd::Stop(a)) => { let _ = child.kill().await; return SessionEnd::Stopped(Some(a)) }
                Some(TunnelCmd::Refresh(a)) => { let _ = a.send(()); }
                Some(TunnelCmd::Credentials(c)) => ctx.creds.merge(&c),
                Some(TunnelCmd::Settings { bypass, allow_lan }) => { ctx.bypass = bypass; ctx.allow_lan = allow_lan; }
            }
        }
    };
    drop(listener);
    let mut mgmt = spawn_mgmt_reader(rd);
    let _ = wr.write_all(b"state on\nhold release\n").await;

    let mut session_connected = false;
    let mut auth_failed = false;
    let mut pending: Option<String> = None;
    let mut last_fatal: Option<String> = None;
    let mut bytecount_until: Option<Instant> = None;

    loop {
        let bc_sleep = async {
            match bytecount_until {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            line = mgmt.recv() => match line {
                Some(line) => {
                    match ov::parse_mgmt_line(&line) {
                        MgmtEvent::State { state, local_ip, remote } => {
                            let st = ov::map_state(&state, *ever_connected);
                            #[cfg(windows)]
                            if st == TunnelState::Connected
                                && let Err(e) = ovpn_windows_adapter(ctx, local_ip.as_deref()).await
                            {
                                let _ = wr.write_all(b"signal SIGTERM\n").await;
                                let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                                let _ = child.kill().await;
                                return exited(format!("kill switch: {e}"), false);
                            }
                            if st == TunnelState::Connected {
                                session_connected = true;
                                *ever_connected = true;
                                auth_failed = false;
                                ctx.log(log::Level::Info, "connected");
                            }
                            ctx.update(|s| {
                                s.state = st;
                                if st == TunnelState::Connected {
                                    s.connected_since = Some(now_unix());
                                    s.error = None;
                                }
                                if let Some(ip) = local_ip { s.addresses = vec![ip]; }
                                if remote.is_some() { s.endpoint = remote; }
                            });
                        }
                        MgmtEvent::ByteCount { rx: r, tx: t } => ctx.update(|s| { s.rx_bytes = r; s.tx_bytes = t; }),
                        MgmtEvent::StatRx(r) => ctx.update(|s| s.rx_bytes = r),
                        MgmtEvent::StatTx(t) => ctx.update(|s| s.tx_bytes = t),
                        MgmtEvent::NeedPassword { kind, .. } => {
                            if !auth_failed && answer_password(&mut wr, &kind, &ctx.creds).await {
                                pending = None;
                            } else {
                                ctx.log(log::Level::Warn, format!("credentials required ({kind})"));
                                pending = Some(kind);
                                let err = auth_failed.then(|| "Authentication failed".to_string());
                                ctx.set_state(TunnelState::NeedsCredentials, err);
                            }
                        }
                        MgmtEvent::PasswordFailed { kind } => {
                            auth_failed = true;
                            if kind == "Private Key" { ctx.creds.key_password = None } else { ctx.creds.password = None }
                            ctx.log(log::Level::Error, format!("authentication failed ({kind})"));
                            ctx.set_state(TunnelState::NeedsCredentials, Some("Authentication failed".into()));
                        }
                        MgmtEvent::Fatal(m) => {
                            ctx.log(log::Level::Error, format!("fatal: {m}"));
                            last_fatal = Some(m);
                        }
                        MgmtEvent::Hold => { let _ = wr.write_all(b"hold release\n").await; }
                        MgmtEvent::Log(m) => ctx.push_log(m),
                        MgmtEvent::Other(m) => log::trace!("mgmt: {m}"),
                    }
                }
                // Management connection closed (openvpn exiting, or an
                // overlong line made us drop it).
                None => {
                    let st = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                    if st.is_err() { let _ = child.kill().await; }
                    let err = last_fatal.unwrap_or_else(|| "openvpn exited".into());
                    return exited(err, session_connected && !auth_failed);
                }
            },
            st = child.wait() => {
                let err = last_fatal.unwrap_or_else(|| format!("openvpn exited ({})", st.map(|s| s.to_string()).unwrap_or_default()));
                return exited(err, session_connected && !auth_failed);
            }
            _ = bc_sleep => {
                let _ = wr.write_all(b"bytecount 0\n").await;
                bytecount_until = None;
            }
            cmd = rx.recv() => match cmd {
                None | Some(TunnelCmd::Stop(_)) => {
                    let ack = match cmd { Some(TunnelCmd::Stop(a)) => Some(a), _ => None };
                    ctx.set_state(TunnelState::Disconnecting, None);
                    let _ = wr.write_all(b"signal SIGTERM\n").await;
                    if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                        ctx.log(log::Level::Warn, "openvpn did not exit in time; killing");
                        let _ = child.kill().await;
                    }
                    return SessionEnd::Stopped(ack);
                }
                Some(TunnelCmd::Refresh(ack)) => {
                    // Byte counts are pushed by openvpn only while someone is
                    // looking: enable 1 s updates for 15 s after each poll.
                    if bytecount_until.is_none() {
                        let _ = wr.write_all(b"bytecount 1\n").await;
                    }
                    bytecount_until = Some(Instant::now() + Duration::from_secs(15));
                    // Answered at once, also with DCO (see MgmtEvent::StatRx).
                    if session_connected {
                        let _ = wr.write_all(b"status\n").await;
                    }
                    let _ = ack.send(());
                }
                Some(TunnelCmd::Credentials(c)) => {
                    ctx.creds.merge(&c);
                    auth_failed = false;
                    if let Some(kind) = pending.take() {
                        if answer_password(&mut wr, &kind, &ctx.creds).await {
                            ctx.set_state(TunnelState::Connecting, None);
                        } else {
                            pending = Some(kind);
                        }
                    }
                }
                Some(TunnelCmd::Settings { bypass, allow_lan }) => {
                    ctx.bypass = bypass;
                    ctx.allow_lan = allow_lan;
                    ctx.log(log::Level::Info, "bypass settings changed; they apply on the next connect");
                }
            }
        }
    }
}

/// Windows: find the adapter openvpn put `local_ip` on, report it and, with
/// the kill switch, permit it (the filters key on the adapter's LUID).
#[cfg(windows)]
async fn ovpn_windows_adapter(ctx: &mut TunnelCtx, local_ip: Option<&str>) -> Result<(), String> {
    let Some(ip) = local_ip.and_then(|s| s.parse::<IpAddr>().ok()) else {
        return if ctx.kill_switch { Err("openvpn reported no tunnel address".into()) } else { Ok(()) };
    };
    let mut alias = None;
    for _ in 0..20 {
        alias = tokio::task::spawn_blocking(move || crate::winacl::iface_alias_for_ip(ip)).await.ok().flatten();
        if alias.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let Some(alias) = alias else {
        return if ctx.kill_switch { Err(format!("no adapter holds {ip}")) } else { Ok(()) };
    };
    ctx.log(log::Level::Info, format!("tunnel adapter: {alias}"));
    ctx.update(|s| s.interface = Some(alias.clone()));
    ctx.ifname = alias.clone();
    if ctx.kill_switch {
        ctx.firewall.lock().await.set_iface(&ctx.id, &alias).await?;
    }
    Ok(())
}

/// Send credentials for a `>PASSWORD:Need '<kind>'` request. False if we
/// do not have them.
async fn answer_password(wr: &mut MgmtWrite, kind: &str, c: &Creds) -> bool {
    let kq = ov::mgmt_quote(kind);
    let msg = if kind == "Private Key" {
        match &c.key_password {
            Some(p) => format!("password {kq} {}\n", ov::mgmt_quote(p)),
            None => return false,
        }
    } else {
        match (&c.username, &c.password) {
            (Some(u), Some(p)) => format!("username {kq} {}\npassword {kq} {}\n", ov::mgmt_quote(u), ov::mgmt_quote(p)),
            _ => return false,
        }
    };
    wr.write_all(msg.as_bytes()).await.is_ok()
}

/// Kill openvpn processes left behind by a crashed daemon (pid files in the
/// runtime dir). Unix only; Windows relies on openvpn exiting when the
/// management connection drops.
pub async fn cleanup_stale(runtime_dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(runtime_dir) else { return };
    for e in rd.flatten() {
        let path = e.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if name.starts_with("ovpn-") && name.ends_with(".pid") {
            #[cfg(unix)]
            if let Some(pid) = std::fs::read_to_string(&path).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
                let comm = crate::util::run_cmd("ps", &["-p", &pid.to_string(), "-o", "comm="], None).await;
                if comm.is_ok_and(|c| c.contains("openvpn")) {
                    log::info!("killing stale openvpn (pid {pid})");
                    // SAFETY: plain kill(2).
                    unsafe { libc::kill(pid, libc::SIGTERM) };
                }
            }
            let _ = std::fs::remove_file(&path);
        } else if name.starts_with("ovpn-") && name.ends_with(".conf") {
            let _ = std::fs::remove_file(&path);
        }
    }
}
