//! Daemon state and request handling.
//!
//! Concurrency model: a single-threaded tokio runtime. Shared state sits in
//! a `std::sync::Mutex` that is never held across an `.await`; each active
//! tunnel is its own task (see `tunnel.rs`) reached through a channel.
//! Blocking work (WireGuard netlink/route calls, DNS) runs on tokio's
//! blocking pool, whose threads exit after 10 s idle.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use wireman_core::ipc::{Capabilities, PROTOCOL_VERSION, Request, Response, Settings, TunnelState, TunnelStatus};
use wireman_core::{Profile, ProfileId, ProfileKind};

use crate::firewall::{self, Firewall};
use crate::paths::{AdminConfig, Paths};
use crate::store::Store;
use crate::tunnel::{self, Creds, TunnelCmd, TunnelCtx};
use crate::util::Ring;

const STATS_CACHE: Duration = Duration::from_millis(500);
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
pub const NO_PRIVILEGES: &str =
    "the Wireman service lacks privileges: run it as root / Administrator (wireman-daemon install)";

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub data_dir: Option<PathBuf>,
    pub socket: Option<String>,
    pub log_level: Option<String>,
    pub foreground: bool,
    /// Never touch the system (tests): behave as if not root.
    pub force_unprivileged: bool,
    /// Treat every IPC client as untrusted (tests of the access rules).
    pub force_untrusted_clients: bool,
}

struct TunnelHandle {
    status: Arc<Mutex<TunnelStatus>>,
    tx: mpsc::Sender<TunnelCmd>,
    stats_at: Option<Instant>,
}

impl TunnelHandle {
    fn snapshot(&self) -> TunnelStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_else(|p| p.into_inner().clone())
    }
}

struct Inner {
    store: Store,
    tunnels: HashMap<ProfileId, TunnelHandle>,
    logs: HashMap<ProfileId, Arc<Mutex<Ring>>>,
    /// Credentials given with `save: false` (memory only, until restart).
    session_creds: HashMap<ProfileId, Creds>,
    /// Detected openvpn: (path, description). Re-detected while not found.
    openvpn: Option<(PathBuf, String)>,
}

pub struct Daemon {
    paths: Paths,
    admin: AdminConfig,
    privileged: bool,
    inner: Mutex<Inner>,
    /// Serializes disk writes (taken before the state lock is used for a
    /// mutation; the state lock itself is never held during I/O).
    writer: tokio::sync::Mutex<()>,
    /// Serializes connects, so two clients cannot both pass the
    /// one-tunnel-at-a-time check.
    connecting: tokio::sync::Mutex<()>,
    firewall: Arc<tokio::sync::Mutex<Firewall>>,
}

fn err(m: impl Into<String>) -> Response {
    Response::Error { message: m.into() }
}

impl Daemon {
    pub fn new(paths: Paths, admin: AdminConfig, privileged: bool, store: Store) -> Arc<Self> {
        let firewall = Arc::new(tokio::sync::Mutex::new(Firewall::new(paths.runtime_dir.clone())));
        Arc::new(Self {
            paths,
            admin,
            privileged,
            inner: Mutex::new(Inner {
                store,
                tunnels: HashMap::new(),
                logs: HashMap::new(),
                session_creds: HashMap::new(),
                openvpn: None,
            }),
            writer: tokio::sync::Mutex::new(()),
            connecting: tokio::sync::Mutex::new(()),
            firewall,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run a prepared store write on the blocking pool.
    async fn persist(w: crate::store::Write) -> Result<(), String> {
        tokio::task::spawn_blocking(move || w.run())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("cannot write to the data directory: {e}"))
    }

    pub async fn handle(self: &Arc<Self>, req: Request) -> Response {
        match req {
            Request::Hello { version } => {
                if version != PROTOCOL_VERSION {
                    log::warn!("client protocol version {version}, daemon speaks {PROTOCOL_VERSION}");
                }
                Response::Hello {
                    version: PROTOCOL_VERSION,
                    daemon_version: env!("CARGO_PKG_VERSION").into(),
                    platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
                    capabilities: self.capabilities().await,
                }
            }
            Request::ListProfiles => Response::Profiles { profiles: self.lock().store.list() },
            Request::GetProfile { id } => match self.lock().store.get_redacted(&id) {
                Some(profile) => Response::Profile { profile },
                None => err(format!("no such profile: {id}")),
            },
            Request::SaveProfile { profile } => {
                let _w = self.writer.lock().await;
                let prepared = match self.lock().store.prepare_save(profile, self.admin.allow_scripts) {
                    Ok(p) => p,
                    Err(e) => return err(e),
                };
                if let Err(e) = Self::persist(prepared.write).await {
                    return err(e);
                }
                let mut g = self.lock();
                let id = g.store.commit_save(prepared.profile);
                if prepared.creds_dropped {
                    log::info!("profile {id}: connection details changed, stored credentials cleared");
                }
                if prepared.creds_dropped || !matches!(g.store.get(&id).map(|p| &p.kind), Some(ProfileKind::OpenVpn(_))) {
                    g.session_creds.remove(&id);
                }
                g.logs.entry(id.clone()).or_insert_with(new_ring);
                Response::Saved { id }
            }
            Request::DeleteProfile { id } => {
                if self.lock().store.get(&id).is_none() {
                    return err(format!("no such profile: {id}"));
                }
                self.disconnect(&id).await;
                let _w = self.writer.lock().await;
                let write = match self.lock().store.prepare_delete(&id) {
                    Ok(w) => w,
                    Err(e) => return err(e),
                };
                if let Err(e) = Self::persist(write).await {
                    return err(e);
                }
                let mut g = self.lock();
                g.store.commit_delete(&id);
                g.tunnels.remove(&id);
                g.logs.remove(&id);
                g.session_creds.remove(&id);
                Response::Ok
            }
            Request::Connect { id } => match self.connect(&id).await {
                Ok(()) => Response::Ok,
                Err(e) => err(e),
            },
            Request::Disconnect { id } => {
                self.disconnect(&id).await;
                Response::Ok
            }
            Request::DisconnectAll => {
                self.disconnect_all().await;
                Response::Ok
            }
            Request::SetCredentials { id, username, password, key_password, save } => {
                self.set_credentials(&id, Creds { username, password, key_password }, save).await
            }
            Request::Status => Response::Status { tunnels: self.status().await },
            Request::GetSettings => {
                let mut settings = self.lock().store.settings().clone();
                // Read-only for clients: the effective (detected) binary.
                settings.openvpn_path = self.openvpn_info().await.0.map(|p| p.display().to_string());
                Response::Settings { settings }
            }
            Request::SetSettings { settings } => self.set_settings(settings).await,
            Request::Logs { id, max } => {
                let max = max.clamp(1, 2000);
                let lines = match id {
                    None => crate::logger::tail(max),
                    Some(id) => self.lock().logs.get(&id).and_then(|r| r.lock().ok().map(|r| r.tail(max))).unwrap_or_default(),
                };
                Response::Logs { lines }
            }
        }
    }

    async fn capabilities(&self) -> Capabilities {
        Capabilities {
            wireguard_backend: crate::wg::backend_name(),
            openvpn: self.openvpn_info().await.1,
            kill_switch: firewall::supported(),
            privileged: self.privileged,
            scripts_allowed: self.admin.allow_scripts,
        }
    }

    /// (path, "path (OpenVPN 2.x)"). The binary comes only from the
    /// root-owned daemon.json or auto-detection, never from clients, and
    /// (when privileged) must pass [`crate::util::trusted_executable`]
    /// before it is ever executed. Cached once found.
    async fn openvpn_info(&self) -> (Option<PathBuf>, Option<String>) {
        if let Some((p, d)) = &self.lock().openvpn {
            return (Some(p.clone()), Some(d.clone()));
        }
        let privileged = self.privileged;
        let admin_path = self.admin.openvpn_path.clone();
        let found = tokio::task::spawn_blocking(move || crate::ovpn::find_openvpn(admin_path.as_deref(), privileged))
            .await
            .ok()
            .flatten();
        let Some(path) = found else { return (None, None) };
        let desc = match crate::ovpn::version(&path).await {
            Some(v) => format!("{} ({v})", path.display()),
            None => path.display().to_string(),
        };
        self.lock().openvpn = Some((path.clone(), desc.clone()));
        (Some(path), Some(desc))
    }

    fn is_active(&self, id: &str) -> bool {
        self.lock().tunnels.get(id).is_some_and(|h| h.snapshot().state.is_active())
    }

    pub async fn connect(self: &Arc<Self>, id: &str) -> Result<(), String> {
        if !self.privileged {
            return Err(NO_PRIVILEGES.into());
        }
        let _one_at_a_time = self.connecting.lock().await;
        let (profile, settings) = {
            let g = self.lock();
            let p = g.store.get(id).cloned().ok_or_else(|| format!("no such profile: {id}"))?;
            (p, g.store.settings().clone())
        };
        if self.is_active(id) {
            return Ok(());
        }
        if !settings.allow_multiple {
            let others: Vec<ProfileId> = {
                let g = self.lock();
                g.tunnels.iter().filter(|(k, h)| *k != id && h.snapshot().state.is_active()).map(|(k, _)| k.clone()).collect()
            };
            for o in others {
                self.disconnect(&o).await;
            }
        }
        let openvpn = match profile.kind {
            ProfileKind::OpenVpn(_) => self.openvpn_info().await.0,
            ProfileKind::WireGuard(_) => None,
        };
        let kill_switch = profile.options.kill_switch.unwrap_or(settings.kill_switch);
        if kill_switch && !firewall::supported() {
            return Err("the kill switch is not supported on this system (Linux needs nft)".into());
        }

        let mut g = self.lock();
        // Re-check after the awaits above.
        if g.tunnels.get(id).is_some_and(|h| h.snapshot().state.is_active()) {
            return Ok(());
        }
        let in_use: Vec<String> = g
            .tunnels
            .values()
            .map(TunnelHandle::snapshot)
            .filter(|s| s.state.is_active())
            .filter_map(|s| s.interface)
            .collect();
        let ifname = match profile.kind {
            ProfileKind::WireGuard(_) => crate::wg::alloc_ifname(&in_use),
            ProfileKind::OpenVpn(_) => alloc_ovpn_ifname(&in_use),
        };
        let mut creds = Creds::default();
        if let ProfileKind::OpenVpn(o) = &profile.kind {
            creds = Creds { username: o.username.clone(), password: o.password.clone(), key_password: o.key_password.clone() };
        }
        if let Some(c) = g.session_creds.get(id) {
            creds.merge(c);
        }
        let mut st = TunnelStatus::idle(id.to_string(), profile.protocol());
        st.state = TunnelState::Connecting;
        st.interface = Some(ifname.clone());
        if let ProfileKind::WireGuard(w) = &profile.kind {
            st.addresses = w.interface.addresses.iter().map(ToString::to_string).collect();
        }
        let status = Arc::new(Mutex::new(st));
        let logs = g.logs.entry(id.to_string()).or_insert_with(new_ring).clone();
        let ctx = TunnelCtx {
            id: id.to_string(),
            ifname,
            kill_switch,
            allow_lan: profile.options.allow_lan.unwrap_or(settings.allow_lan),
            bypass: crate::bypass::effective(&settings, &profile.options),
            auto_reconnect: settings.auto_reconnect && profile.options.auto_reconnect,
            handshake_timeout: settings.handshake_timeout_secs,
            refresh_secs: settings.bypass_refresh_secs,
            fallback_dns: settings.fallback_dns.clone(),
            allow_scripts: self.admin.allow_scripts,
            openvpn,
            runtime_dir: self.paths.runtime_dir.clone(),
            firewall: self.firewall.clone(),
            status: status.clone(),
            logs,
            creds,
            profile,
        };
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(tunnel::run(ctx, rx));
        g.tunnels.insert(id.to_string(), TunnelHandle { status, tx, stats_at: None });
        log::info!("connecting profile {id}");
        Ok(())
    }

    pub async fn disconnect(&self, id: &str) {
        self.disconnect_many(&[id.to_string()]).await;
    }

    /// Stop tunnels concurrently and wait (bounded) until they are down.
    /// The state flips to `Disconnecting` at once, so status polls show it
    /// even while a tunnel task is still busy connecting. A tunnel that is
    /// no longer active but left kill-switch rules (it failed after being
    /// up) has them lifted here.
    async fn disconnect_many(&self, ids: &[ProfileId]) {
        let mut acks = Vec::new();
        let mut inactive = Vec::new();
        for id in ids {
            let tx = {
                let g = self.lock();
                match g.tunnels.get(id) {
                    Some(h) if h.snapshot().state.is_active() => {
                        if let Ok(mut s) = h.status.lock() {
                            s.state = TunnelState::Disconnecting;
                        }
                        Some(h.tx.clone())
                    }
                    _ => None,
                }
            };
            let Some(tx) = tx else {
                inactive.push(id.clone());
                continue;
            };
            let (ack_tx, ack_rx) = oneshot::channel();
            // The task answers commands while connecting too; the timeout only
            // guards against a wedged task with a full queue.
            match tokio::time::timeout(Duration::from_secs(2), tx.send(TunnelCmd::Stop(ack_tx))).await {
                Ok(Ok(())) => acks.push((id.clone(), ack_rx)),
                _ => log::warn!("tunnel {id} did not take the stop request"),
            }
        }
        if !inactive.is_empty() && self.privileged {
            let mut fw = self.firewall.lock().await;
            for id in &inactive {
                fw.remove(id).await;
            }
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        for (id, ack) in acks {
            if tokio::time::timeout_at(deadline, ack).await.is_err() {
                log::warn!("tunnel {id} did not stop within {}s", STOP_TIMEOUT.as_secs());
            }
        }
    }

    pub async fn disconnect_all(&self) {
        let ids: Vec<ProfileId> = self.lock().tunnels.keys().cloned().collect();
        self.disconnect_many(&ids).await;
    }

    async fn status(&self) -> Vec<TunnelStatus> {
        // Refresh stale stats of connected tunnels (cached for 500 ms), all
        // at once and bounded: a status poll must stay fast whatever a
        // tunnel task is doing. Tunnels still connecting have no stats.
        let now = Instant::now();
        let stale: Vec<mpsc::Sender<TunnelCmd>> = {
            let mut g = self.lock();
            g.tunnels
                .values_mut()
                .filter(|h| h.snapshot().state == TunnelState::Connected && h.stats_at.is_none_or(|t| now - t > STATS_CACHE))
                .map(|h| {
                    h.stats_at = Some(now);
                    h.tx.clone()
                })
                .collect()
        };
        let mut pending = Vec::with_capacity(stale.len());
        for tx in stale {
            let (a, r) = oneshot::channel();
            if tx.try_send(TunnelCmd::Refresh(a)).is_ok() {
                pending.push(r);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        for r in pending {
            let _ = tokio::time::timeout_at(deadline, r).await;
        }
        let g = self.lock();
        g.store
            .list()
            .into_iter()
            .map(|p| match g.tunnels.get(&p.id) {
                Some(h) => h.snapshot(),
                None => TunnelStatus::idle(p.id, p.protocol),
            })
            .collect()
    }

    async fn set_credentials(&self, id: &str, creds: Creds, save: bool) -> Response {
        match self.lock().store.get(id) {
            Some(Profile { kind: ProfileKind::OpenVpn(_), .. }) => {}
            Some(_) => return err("credentials only apply to OpenVPN profiles"),
            None => return err(format!("no such profile: {id}")),
        }
        if save {
            let _w = self.writer.lock().await;
            let prepared = match self.lock().store.prepare_credentials(
                id,
                creds.username.clone(),
                creds.password.clone(),
                creds.key_password.clone(),
            ) {
                Ok(p) => p,
                Err(e) => return err(e),
            };
            if let Err(e) = Self::persist(prepared.write).await {
                return err(e);
            }
            let mut g = self.lock();
            g.store.commit_save(prepared.profile);
            g.session_creds.remove(id);
        } else {
            self.lock().session_creds.entry(id.to_string()).or_default().merge(&creds);
        }
        let tx = self.lock().tunnels.get(id).filter(|h| h.snapshot().state.is_active()).map(|h| h.tx.clone());
        if let Some(tx) = tx {
            let _ = tx.send(TunnelCmd::Credentials(creds)).await;
        }
        Response::Ok
    }

    async fn set_settings(&self, settings: Settings) -> Response {
        let _w = self.writer.lock().await;
        let (settings, write) = match self.lock().store.prepare_settings(settings) {
            Ok(x) => x,
            Err(e) => return err(e),
        };
        if let Err(e) = Self::persist(write).await {
            return err(e);
        }
        let txs = {
            let mut g = self.lock();
            g.store.commit_settings(settings.clone());
            crate::logger::set_level(&settings.log_level);
            let mut v = Vec::new();
            for (id, h) in &g.tunnels {
                if !h.snapshot().state.is_active() {
                    continue;
                }
                if let Some(p) = g.store.get(id) {
                    let bypass = crate::bypass::effective(&settings, &p.options);
                    let allow_lan = p.options.allow_lan.unwrap_or(settings.allow_lan);
                    v.push((h.tx.clone(), bypass, allow_lan));
                }
            }
            v
        };
        for (tx, bypass, allow_lan) in txs {
            let _ = tx.send(TunnelCmd::Settings { bypass, allow_lan }).await;
        }
        Response::Ok
    }

    /// Connect auto-connect profiles (only the first one unless
    /// `allow_multiple`).
    pub async fn auto_connect(self: &Arc<Self>) {
        if !self.privileged {
            return;
        }
        let (ids, multiple) = {
            let g = self.lock();
            let ids: Vec<ProfileId> =
                g.store.ids().filter(|id| g.store.get(id).is_some_and(|p| p.options.auto_connect)).cloned().collect();
            (ids, g.store.settings().allow_multiple)
        };
        for id in ids.into_iter().take(if multiple { usize::MAX } else { 1 }) {
            if let Err(e) = self.connect(&id).await {
                log::error!("auto-connect {id}: {e}");
            }
        }
    }

    /// Tear everything down (graceful shutdown).
    pub async fn shutdown(&self) {
        self.disconnect_all().await;
        if self.privileged {
            self.firewall.lock().await.clear().await;
        }
    }
}

fn new_ring() -> Arc<Mutex<Ring>> {
    Arc::new(Mutex::new(Ring::new(tunnel::TUNNEL_LOG_LINES)))
}

fn alloc_ovpn_ifname(in_use: &[String]) -> String {
    if cfg!(target_os = "macos") {
        return crate::wg::alloc_ifname(in_use);
    }
    (0..256)
        .map(|i| format!("wiremantun{i}"))
        .find(|n| !in_use.contains(n) && !crate::wg::iface_exists(n))
        .unwrap_or_else(|| "wiremantun256".into())
}

/// Run the daemon until `shutdown` resolves (or a termination signal).
pub async fn run(opts: Options, shutdown: impl Future<Output = ()>) -> Result<(), String> {
    let paths = Paths::new(opts.data_dir.clone(), opts.socket.clone());
    let privileged = !opts.force_unprivileged && crate::util::is_privileged();
    let admin = AdminConfig::load(&paths.admin_config, privileged);
    let store = Store::open(&paths).map_err(|e| {
        format!("cannot open data dir {}: {e} (use --data-dir for an unprivileged test instance)", paths.data_dir.display())
    })?;
    if opts.log_level.is_none() {
        crate::logger::set_level(&store.settings().log_level);
    }
    log::info!(
        "wireman-daemon {} starting ({}; data {}; socket {})",
        env!("CARGO_PKG_VERSION"),
        if privileged { "privileged" } else { "UNPRIVILEGED: profile management only" },
        paths.data_dir.display(),
        paths.socket
    );
    // Bind first: it doubles as the single-instance check, so a second
    // daemon never tears down the tunnels of a running one.
    let server = crate::ipc::Server::bind(&paths.socket).map_err(|e| format!("cannot listen on {}: {e}", paths.socket))?;
    if privileged {
        crate::util::ensure_private_dir(&paths.runtime_dir).map_err(|e| format!("runtime dir: {e}"))?;
        // Crash recovery: remove anything a previous instance left behind.
        Firewall::new(paths.runtime_dir.clone()).clear().await;
        let _ = tokio::task::spawn_blocking(crate::dns::cleanup_stale).await;
        crate::wg::cleanup_stale().await;
        tunnel::cleanup_stale(&paths.runtime_dir).await;
    }
    let daemon = Daemon::new(paths.clone(), admin, privileged, store);
    let accept = tokio::spawn(server.untrusted(opts.force_untrusted_clients).run(daemon.clone()));
    daemon.auto_connect().await;

    tokio::select! {
        _ = shutdown => {}
        _ = termination() => {}
    }
    log::info!("shutting down");
    accept.abort();
    daemon.shutdown().await;
    crate::ipc::cleanup(&paths.socket);
    Ok(())
}

#[cfg(unix)]
async fn termination() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(windows)]
async fn termination() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}
