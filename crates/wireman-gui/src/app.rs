//! Application state and update logic (Elm architecture).

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use iced::widget::text_editor;
use iced::{Subscription, Task, Theme, event, system, theme::Mode, window};
use wireman_core::ipc::{Capabilities, Request, Response, Settings, TunnelState, TunnelStatus};
use wireman_core::{Bypass, OvpnConfig, Profile, ProfileId, ProfileKind, ProfileSummary, keys, ovpn, wgconf};

use crate::bridge::{self, Error};
use crate::prefs::{Prefs, ThemePref};
use crate::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Bypass,
    Configuration,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Tunnel,
    Settings,
}

/// Inherit / force-on / force-off selector for per-profile overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Inherit,
    On,
    Off,
}

impl Tri {
    pub const ALL: [Tri; 3] = [Tri::Inherit, Tri::On, Tri::Off];
    pub fn from(o: Option<bool>) -> Self {
        match o {
            None => Tri::Inherit,
            Some(true) => Tri::On,
            Some(false) => Tri::Off,
        }
    }
    pub fn to(self) -> Option<bool> {
        match self {
            Tri::Inherit => None,
            Tri::On => Some(true),
            Tri::Off => Some(false),
        }
    }
}

impl std::fmt::Display for Tri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Tri::Inherit => "Use global setting",
            Tri::On => "On",
            Tri::Off => "Off",
        })
    }
}

pub enum Daemon {
    Unknown,
    Up { version: String, platform: String, caps: Capabilities },
    Down(String),
}

pub enum Modal {
    Create { name: String, content: text_editor::Content, error: Option<String> },
    /// `key`: ask for the private-key passphrase instead of username/password.
    Credentials { id: ProfileId, name: String, key: bool, user: String, pass: String, save: bool, error: Option<String> },
    ConfirmDelete { id: ProfileId, name: String },
}

/// Editable copy of the selected profile.
pub struct Draft {
    pub original: Profile,
    pub name: String,
    pub auto_connect: bool,
    pub auto_reconnect: bool,
    pub kill_switch: Tri,
    pub allow_lan: Tri,
    pub dns: String,
    pub mtu: String,
    pub config: text_editor::Content,
    pub config_dirty: bool,
    pub ovpn_extra: text_editor::Content,
    pub bypass_enabled: bool,
    pub bypass: text_editor::Content,
    pub bypass_dirty: bool,
    pub error: Option<String>,
}

impl Draft {
    pub fn new(p: Profile) -> Self {
        let o = &p.options;
        let config = match &p.kind {
            ProfileKind::WireGuard(wg) => wgconf::to_string(wg),
            ProfileKind::OpenVpn(ov) => ov.config.clone(),
        };
        Self {
            name: p.name.clone(),
            auto_connect: o.auto_connect,
            auto_reconnect: o.auto_reconnect,
            kill_switch: Tri::from(o.kill_switch),
            allow_lan: Tri::from(o.allow_lan),
            dns: o.dns_override.as_ref().map(|v| join(v)).unwrap_or_default(),
            mtu: o.mtu.map(|m| m.to_string()).unwrap_or_default(),
            config: text_editor::Content::with_text(&config),
            config_dirty: false,
            ovpn_extra: text_editor::Content::with_text(&o.openvpn_extra.join("\n")),
            bypass_enabled: o.bypass.enabled,
            bypass: text_editor::Content::with_text(&bypass_text(&o.bypass)),
            bypass_dirty: false,
            error: None,
            original: p,
        }
    }

    /// Build the profile to save. Errors are user-facing.
    pub fn build(&self) -> Result<Profile, String> {
        let mut p = self.original.clone();
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Name cannot be empty".into());
        }
        p.name = name.to_string();
        let o = &mut p.options;
        o.auto_connect = self.auto_connect;
        o.auto_reconnect = self.auto_reconnect;
        o.kill_switch = self.kill_switch.to();
        o.allow_lan = self.allow_lan.to();
        o.dns_override = if self.dns.trim().is_empty() {
            None
        } else {
            Some(
                self.dns
                    .split([',', ' ', '\n'])
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().parse().map_err(|_| format!("Invalid DNS server: {s}")))
                    .collect::<Result<_, _>>()?,
            )
        };
        o.mtu = if self.mtu.trim().is_empty() {
            None
        } else {
            let m: u32 = self.mtu.trim().parse().map_err(|_| "MTU must be a number".to_string())?;
            if !(576..=9000).contains(&m) {
                return Err("MTU must be between 576 and 9000".into());
            }
            Some(m)
        };
        o.openvpn_extra = self.ovpn_extra.text().lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        let (domains, networks, bad) = Bypass::parse_entries(&self.bypass.text());
        if !bad.is_empty() {
            return Err(format!("Not a valid website or network: {}", bad.join(", ")));
        }
        o.bypass = Bypass { enabled: self.bypass_enabled, domains, networks };
        if self.config_dirty {
            let text = self.config.text();
            p.kind = match &p.kind {
                ProfileKind::WireGuard(_) => ProfileKind::WireGuard(wgconf::parse(&text)?.0),
                ProfileKind::OpenVpn(old) => ProfileKind::OpenVpn(OvpnConfig {
                    remotes: ovpn::remotes(&text),
                    needs_credentials: text.lines().any(|l| l.trim() == "auth-user-pass") && old.username.is_none(),
                    needs_key_password: text.contains("ENCRYPTED"),
                    config: text,
                    ..old.clone()
                }),
            };
        }
        Ok(p)
    }

    pub fn dirty(&self) -> bool {
        match self.build() {
            Ok(p) => p != self.original,
            Err(_) => true,
        }
    }
}

fn join<T: ToString>(v: &[T]) -> String {
    v.iter().map(T::to_string).collect::<Vec<_>>().join(", ")
}

pub fn bypass_text(b: &Bypass) -> String {
    let mut s: Vec<String> = b.domains.clone();
    s.extend(b.networks.iter().map(|n| n.to_string()));
    s.join("\n")
}

pub struct SettingsDraft {
    pub original: Settings,
    pub s: Settings,
    pub bypass: text_editor::Content,
    pub dns: String,
    pub refresh: String,
    pub handshake: String,
    pub error: Option<String>,
}

impl SettingsDraft {
    fn new(s: Settings) -> Self {
        Self {
            bypass: text_editor::Content::with_text(&bypass_text(&s.bypass)),
            dns: join(&s.fallback_dns),
            refresh: s.bypass_refresh_secs.to_string(),
            handshake: s.handshake_timeout_secs.to_string(),
            error: None,
            original: s.clone(),
            s,
        }
    }

    pub fn build(&self) -> Result<Settings, String> {
        let mut s = self.s.clone();
        let (domains, networks, bad) = Bypass::parse_entries(&self.bypass.text());
        if !bad.is_empty() {
            return Err(format!("Not a valid website or network: {}", bad.join(", ")));
        }
        s.bypass.domains = domains;
        s.bypass.networks = networks;
        // openvpn_path is admin-only (root-owned daemon.json); never sent from the GUI.
        s.openvpn_path = self.original.openvpn_path.clone();
        s.fallback_dns = self
            .dns
            .split([',', ' '])
            .filter(|x| !x.trim().is_empty())
            .map(|x| x.trim().parse().map_err(|_| format!("Invalid DNS server: {x}")))
            .collect::<Result<_, _>>()?;
        s.bypass_refresh_secs = self.refresh.trim().parse().map_err(|_| "Refresh interval must be a number".to_string())?;
        s.handshake_timeout_secs = self.handshake.trim().parse().map_err(|_| "Handshake timeout must be a number".to_string())?;
        Ok(s)
    }

    pub fn dirty(&self) -> bool {
        self.build().map(|s| s != self.original).unwrap_or(true)
    }
}

pub struct App {
    pub prefs: Prefs,
    pub system_dark: bool,
    pub daemon: Daemon,
    pub profiles: Vec<ProfileSummary>,
    pub status: HashMap<ProfileId, TunnelStatus>,
    pub selected: Option<ProfileId>,
    pub page: Page,
    pub tab: Tab,
    pub draft: Option<Draft>,
    pub settings: Option<SettingsDraft>,
    pub logs: Vec<String>,
    pub modal: Option<Modal>,
    pub toast: Option<(String, Tone, Instant)>,
    pub focused: bool,
    pub busy: Option<ProfileId>,
    /// Connect (true) / disconnect (false) request in flight for a profile.
    /// Until the daemon answers, polls that still show the old state are
    /// overridden, so the UI reacts at once and does not flip back.
    op: Option<(ProfileId, bool)>,
    /// A status poll is in flight; `status_again` asks for one more after it.
    status_pending: bool,
    status_again: bool,
    pub installing: bool,
    /// Profile we already asked for credentials, and when the answer was
    /// submitted (then a failed attempt asks again, with the error).
    cred_prompted: Option<(ProfileId, Option<Instant>)>,
    /// Smoothed throughput per tunnel: (last rx, last tx, at, rx/s, tx/s)
    pub rates: HashMap<ProfileId, (u64, u64, Instant, f64, f64)>,
    /// The main window, when open. With the tray the app keeps running without one.
    pub window: Option<window::Id>,
    tray: Option<crate::tray::Tray>,
    tray_tried: bool,
    pub autostart: bool,
    pub update: crate::updater::State,
    #[cfg(feature = "dev")]
    dev_ticks: u32,
}

#[derive(Debug, Clone)]
pub enum Message {
    SystemTheme(Mode),
    Hello(Result<Response, Error>),
    Tick,
    Profiles(Result<Vec<ProfileSummary>, Error>),
    Status(Result<Vec<TunnelStatus>, Error>),
    ProfileLoaded(Result<Profile, String>),
    SettingsLoaded(Result<Settings, String>),
    Logs(Result<Vec<String>, String>),
    Done(Result<(), String>, &'static str),
    Saved(Result<ProfileId, String>),

    Select(ProfileId),
    ShowSettings,
    SetTab(Tab),
    Toggle(ProfileId),
    /// A connect (true) / disconnect (false) request finished.
    OpDone(ProfileId, bool, Result<(), String>),

    ImportFile,
    ImportPaths(Vec<PathBuf>),
    Imported(Result<Vec<ProfileId>, String>),
    OpenCreate,
    CreateName(String),
    CreateEdit(text_editor::Action),
    CreatePaste,
    CreatePasted(Option<String>),
    CreateSubmit,
    Export,
    Delete,
    ConfirmDelete,

    Name(String),
    AutoConnect(bool),
    AutoReconnect(bool),
    KillSwitch(Tri),
    AllowLan(Tri),
    Dns(String),
    Mtu(String),
    ConfigEdit(text_editor::Action),
    ExtraEdit(text_editor::Action),
    BypassEnabled(bool),
    BypassEdit(text_editor::Action),
    SaveDraft,
    RevertDraft,
    RefreshLogs,

    SetBool(SettingKey, bool),
    SetText(TextKey, String),
    SettingsBypassEdit(text_editor::Action),
    SaveSettings,
    RevertSettings,
    ThemePref(ThemePref),
    Advanced(bool),

    CredUser(String),
    CredPass(String),
    CredSave(bool),
    CredSubmit,
    CloseModal,

    InstallService,
    ServiceInstalled(Result<(), String>),

    Focus(bool),
    FileDropped(PathBuf),
    Tray(crate::tray::Cmd),
    WindowOpened,
    WindowClosed(window::Id),
    CloseToTray(bool),
    Autostart(bool),
    DismissToast,

    AutoUpdate(bool),
    CheckUpdates,
    UpdateTick,
    UpdateChecked(Result<Option<wireman_core::update::Update>, String>, bool),
    StartUpdate,
    UpdateProgress(Option<u8>),
    UpdateFinished(Result<(), String>),
    OpenUrl(String),

    #[cfg(feature = "dev")]
    DevSelectIndex(usize),
    #[cfg(feature = "dev")]
    DevConnectSelected,
    #[cfg(feature = "dev")]
    DevExit,
}

#[derive(Debug, Clone, Copy)]
pub enum SettingKey {
    KillSwitch,
    AllowLan,
    BypassEnabled,
    AllowMultiple,
    AutoReconnect,
}

#[derive(Debug, Clone, Copy)]
pub enum TextKey {
    Dns,
    Refresh,
    Handshake,
    LogLevel,
}

pub const NEW_TEMPLATE: &str = "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = \nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let prefs = Prefs::load();
        let app = Self {
            selected: prefs.last_selected.clone(),
            prefs,
            system_dark: true,
            daemon: Daemon::Unknown,
            profiles: vec![],
            status: HashMap::new(),
            page: Page::Tunnel,
            tab: Tab::Overview,
            draft: None,
            settings: None,
            logs: vec![],
            modal: None,
            toast: None,
            focused: true,
            busy: None,
            op: None,
            status_pending: false,
            status_again: false,
            installing: false,
            cred_prompted: None,
            rates: HashMap::new(),
            window: None,
            tray: None,
            tray_tried: false,
            autostart: crate::autostart::is_enabled(),
            update: crate::updater::State::Idle,
            #[cfg(feature = "dev")]
            dev_ticks: 0,
        };
        let mut app = app;
        let mut tasks = vec![system::theme().map(Message::SystemTheme), hello()];
        if app.prefs.auto_update {
            app.update = crate::updater::State::Checking;
            tasks.push(crate::updater::check(Duration::from_secs(10), false));
        }
        if !std::env::args().any(|a| a == "--hidden") {
            tasks.push(app.open_window());
        }
        (app, Task::batch(tasks))
    }

    pub fn theme(&self) -> Option<Theme> {
        let dark = match self.prefs.theme {
            ThemePref::System => self.system_dark,
            ThemePref::Light => false,
            ThemePref::Dark => true,
        };
        Some(crate::theme::make(dark))
    }

    pub fn subscription(&self) -> Subscription<Message> {
        // Poll fast only while the window is focused and the daemon is up;
        // when closed the GUI process exits entirely (tunnels live in the service).
        // While a connect / disconnect is under way (from the window or the
        // tray), poll quickly so the result shows as soon as it happens.
        let transitional = self.op.is_some()
            || self.status.values().any(|s| {
                matches!(s.state, TunnelState::Connecting | TunnelState::Disconnecting | TunnelState::Reconnecting)
            });
        let period = match (&self.daemon, self.focused && self.window.is_some()) {
            (Daemon::Up { .. }, _) if transitional => Duration::from_millis(250),
            (Daemon::Up { .. }, true) => Duration::from_secs(1),
            (Daemon::Up { .. }, false) => Duration::from_secs(5),
            _ => Duration::from_secs(3),
        };
        let mut subs = vec![
            iced::time::every(period).map(|_| Message::Tick),
            system::theme_changes().map(Message::SystemTheme),
            event::listen_with(|e, _status, _id| match e {
                iced::Event::Window(window::Event::FileDropped(p)) => Some(Message::FileDropped(p)),
                iced::Event::Window(window::Event::Focused) => Some(Message::Focus(true)),
                iced::Event::Window(window::Event::Unfocused) => Some(Message::Focus(false)),
                _ => None,
            }),
        ];
        subs.push(Subscription::run(crate::tray::events).map(Message::Tray));
        subs.push(window::close_events().map(Message::WindowClosed));
        if self.toast.is_some() {
            subs.push(iced::time::every(Duration::from_millis(500)).map(|_| Message::DismissToast));
        }
        if self.prefs.auto_update {
            subs.push(iced::time::every(Duration::from_secs(24 * 3600)).map(|_| Message::UpdateTick));
        }
        Subscription::batch(subs)
    }

    /// Whether the service can actually create tunnels.
    pub fn privileged(&self) -> bool {
        match &self.daemon {
            Daemon::Up { caps, .. } => caps.privileged,
            _ => false,
        }
    }

    pub fn selected_status(&self) -> Option<&TunnelStatus> {
        self.selected.as_ref().and_then(|id| self.status.get(id))
    }

    pub fn state_of(&self, id: &str) -> TunnelState {
        self.status.get(id).map(|s| s.state).unwrap_or(TunnelState::Disconnected)
    }

    fn toast(&mut self, msg: impl Into<String>, tone: Tone) {
        self.toast = Some((msg.into(), tone, Instant::now()));
    }

    fn select(&mut self, id: ProfileId) -> Task<Message> {
        self.page = Page::Tunnel;
        if self.selected.as_deref() != Some(&id) {
            self.tab = Tab::Overview;
            self.draft = None;
            self.logs.clear();
        }
        self.selected = Some(id.clone());
        self.prefs.last_selected = Some(id.clone());
        self.prefs.save();
        load_profile(id)
    }

    pub fn update(&mut self, msg: Message) -> Task<Message> {
        let task = self.update_inner(msg);
        if !self.tray_tried {
            // Created lazily so it happens on the UI thread with the event loop running (macOS requirement).
            self.tray_tried = true;
            self.tray = crate::tray::Tray::new();
            if self.tray.is_none() && self.window.is_none() {
                // No tray host available: a hidden start would leave the app unreachable.
                return Task::batch([task, self.open_window()]);
            }
        }
        self.sync_tray();
        task
    }

    fn sync_tray(&mut self) {
        let Some(tray) = &mut self.tray else { return };
        let entries = self
            .profiles
            .iter()
            .map(|p| {
                let st = self.status.get(&p.id).map(|s| s.state).unwrap_or(TunnelState::Disconnected);
                crate::tray::Entry { id: p.id.clone(), name: p.name.clone(), active: st.is_active(), connected: st == TunnelState::Connected }
            })
            .collect();
        let update = match &self.update {
            crate::updater::State::Available(u) => Some(u.version.clone()),
            _ => None,
        };
        tray.update(entries, matches!(self.daemon, Daemon::Up { .. }), update);
    }

    pub fn open_window(&mut self) -> Task<Message> {
        if let Some(id) = self.window {
            return window::gain_focus(id);
        }
        let (id, task) = window::open(crate::window_settings());
        self.window = Some(id);
        self.focused = true;
        task.map(|_| Message::WindowOpened)
    }

    fn update_inner(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::SystemTheme(m) => self.system_dark = m != Mode::Light,
            Message::Hello(r) => match r {
                Ok(Response::Hello { daemon_version, platform, capabilities, .. }) => {
                    self.daemon = Daemon::Up { version: daemon_version, platform, caps: capabilities };
                    return Task::batch([refresh_profiles(), self.refresh_status(), load_settings()]);
                }
                Ok(other) => self.daemon = Daemon::Down(format!("unexpected reply {other:?}")),
                Err(e) => self.daemon = Daemon::Down(e.to_string()),
            },
            Message::Tick => {
                #[cfg(feature = "dev")]
                if std::env::var("WIREMAN_SHOT").is_ok() {
                    self.dev_ticks += 1;
                    if self.dev_ticks == 2 {
                        let msgs = crate::devshot::steps();
                        let tasks: Vec<_> = msgs.into_iter().map(|m| self.update_inner(m)).collect();
                        return Task::batch(tasks);
                    }
                    if self.dev_ticks == 4 {
                        return crate::devshot::capture(self.window);
                    }
                }
                return match self.daemon {
                    Daemon::Up { .. } => {
                        let mut t = vec![self.refresh_status()];
                        if self.tab == Tab::Logs && self.page == Page::Tunnel {
                            t.push(load_logs(self.selected.clone()));
                        }
                        Task::batch(t)
                    }
                    _ => hello(),
                };
            }
            Message::Profiles(r) => match r {
                Ok(list) => {
                    self.profiles = list;
                    self.profiles.sort_by_key(|p| p.name.to_lowercase());
                    let valid = self.selected.as_ref().is_some_and(|s| self.profiles.iter().any(|p| &p.id == s));
                    if !valid {
                        self.selected = None;
                        self.draft = None;
                        if let Some(first) = self.profiles.first() {
                            return self.select(first.id.clone());
                        }
                    } else if self.draft.is_none() {
                        return load_profile(self.selected.clone().unwrap());
                    }
                }
                Err(e) => return self.daemon_error(e),
            },
            Message::Status(r) => {
                self.status_pending = false;
                let again = std::mem::take(&mut self.status_again).then(|| self.refresh_status());
                let t = self.on_status(r);
                return match again {
                    Some(a) => Task::batch([t, a]),
                    None => t,
                };
            }
            Message::OpDone(id, connecting, r) => {
                if self.op.as_ref().is_some_and(|(i, c)| *i == id && *c == connecting) {
                    self.op = None;
                }
                if let Err(e) = r {
                    self.busy = None;
                    self.toast(e, Tone::Danger);
                }
                return Task::batch([refresh_profiles(), self.refresh_status()]);
            }
            Message::ProfileLoaded(r) => match r {
                Ok(p) if self.selected.as_deref() == Some(&p.id) => {
                    let keep = self.draft.as_ref().is_some_and(|d| d.original == p && d.dirty());
                    if !keep {
                        self.draft = Some(Draft::new(p));
                    }
                }
                Ok(_) => {}
                Err(e) => self.toast(e, Tone::Danger),
            },
            Message::SettingsLoaded(r) => match r {
                Ok(s) => self.settings = Some(SettingsDraft::new(s)),
                Err(e) => self.toast(e, Tone::Danger),
            },
            Message::Logs(r) => {
                if let Ok(l) = r {
                    self.logs = l;
                }
            }
            Message::Done(r, ok_msg) => {
                match r {
                    Ok(()) if !ok_msg.is_empty() => self.toast(ok_msg, Tone::Success),
                    Ok(()) => {}
                    Err(e) => {
                        self.busy = None;
                        self.toast(e, Tone::Danger);
                    }
                }
                return Task::batch([refresh_profiles(), self.refresh_status()]);
            }
            Message::Saved(r) => match r {
                Ok(id) => {
                    self.toast("Changes saved", Tone::Success);
                    self.draft = None;
                    return Task::batch([refresh_profiles(), load_profile(id)]);
                }
                Err(e) => {
                    if let Some(d) = &mut self.draft {
                        d.error = Some(e.clone());
                    }
                    self.toast(e, Tone::Danger);
                }
            },

            Message::Select(id) => return self.select(id),
            Message::ShowSettings => {
                self.page = Page::Settings;
                return load_settings();
            }
            Message::SetTab(t) => {
                self.tab = t;
                if t == Tab::Logs {
                    return load_logs(self.selected.clone());
                }
            }
            Message::Toggle(id) => {
                let st = self.state_of(&id);
                if st.is_active() {
                    self.begin_op(&id, false);
                    return Task::perform(bridge::simple(Request::Disconnect { id: id.clone() }), move |r| Message::OpDone(id, false, r));
                }
                // OpenVPN profile that needs credentials we don't have: ask first.
                if let Some(d) = &self.draft
                    && d.original.id == id
                        && let ProfileKind::OpenVpn(o) = &d.original.kind
                            && o.needs_credentials && o.username.is_none() {
                                self.busy = None;
                                self.modal = Some(Modal::Credentials { id, name: d.original.name.clone(), key: false, user: String::new(), pass: String::new(), save: true, error: None });
                                return Task::none();
                            }
                self.cred_prompted = None;
                self.begin_op(&id, true);
                return Task::perform(bridge::simple(Request::Connect { id: id.clone() }), move |r| Message::OpDone(id, true, r));
            }

            Message::ImportFile => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Import VPN configuration")
                            .add_filter("VPN configurations", &["conf", "ovpn", "wg", "json", "zip", "nmconnection", "tblk", "png", "jpg", "jpeg"])
                            .add_filter("All files", &["*"])
                            .pick_files()
                            .await
                            .map(|v| v.into_iter().map(|h| h.path().to_path_buf()).collect::<Vec<_>>())
                            .unwrap_or_default()
                    },
                    Message::ImportPaths,
                );
            }
            Message::FileDropped(p) => return self.update_inner(Message::ImportPaths(vec![p])),
            Message::ImportPaths(paths) => {
                if paths.is_empty() {
                    return Task::none();
                }
                return Task::perform(import_paths(paths), Message::Imported);
            }
            Message::Imported(r) => match r {
                Ok(ids) => {
                    self.toast(
                        if ids.len() == 1 { "Tunnel imported".to_string() } else { format!("{} tunnels imported", ids.len()) },
                        Tone::Success,
                    );
                    self.modal = None;
                    let first = ids.first().cloned();
                    let mut t = vec![refresh_profiles()];
                    if let Some(id) = first {
                        t.push(self.select(id));
                    }
                    return Task::batch(t);
                }
                Err(e) => {
                    if let Some(Modal::Create { error, .. }) = &mut self.modal {
                        *error = Some(e);
                    } else {
                        self.toast(e, Tone::Danger);
                    }
                }
            },
            Message::OpenCreate => {
                let text = NEW_TEMPLATE.replace("{key}", &keys::generate_private_key());
                self.modal = Some(Modal::Create { name: String::new(), content: text_editor::Content::with_text(&text), error: None });
            }
            Message::CreateName(n) => {
                if let Some(Modal::Create { name, .. }) = &mut self.modal {
                    *name = n;
                }
            }
            Message::CreateEdit(a) => {
                if let Some(Modal::Create { content, .. }) = &mut self.modal {
                    content.perform(a);
                }
            }
            Message::CreatePaste => return iced::clipboard::read().map(Message::CreatePasted),
            Message::CreatePasted(t) => {
                if let (Some(Modal::Create { content, .. }), Some(t)) = (&mut self.modal, t) {
                    *content = text_editor::Content::with_text(&t);
                }
            }
            Message::CreateSubmit => {
                if let Some(Modal::Create { name, content, .. }) = &self.modal {
                    let (name, text) = (name.trim().to_string(), content.text());
                    return Task::perform(import_text(name, text), Message::Imported);
                }
            }
            Message::Export => {
                if let Some(d) = &self.draft {
                    let (fname, bytes) = wireman_core::import::export(&d.original);
                    return Task::perform(
                        async move {
                            let Some(h) = rfd::AsyncFileDialog::new().set_file_name(&fname).save_file().await else {
                                return Ok(());
                            };
                            let path = h.path().to_path_buf();
                            bridge::blocking(move || std::fs::write(path, bytes).map_err(|e| format!("Export failed: {e}"))).await
                        },
                        |r| Message::Done(r, "Exported"),
                    );
                }
            }
            Message::Delete => {
                if let Some(d) = &self.draft {
                    self.modal = Some(Modal::ConfirmDelete { id: d.original.id.clone(), name: d.original.name.clone() });
                }
            }
            Message::ConfirmDelete => {
                if let Some(Modal::ConfirmDelete { id, .. }) = self.modal.take() {
                    self.draft = None;
                    self.selected = None;
                    return Task::perform(bridge::simple(Request::DeleteProfile { id }), |r| Message::Done(r, "Tunnel deleted"));
                }
            }

            Message::Name(v) => self.with_draft(|d| d.name = v),
            Message::AutoConnect(v) => self.with_draft(|d| d.auto_connect = v),
            Message::AutoReconnect(v) => self.with_draft(|d| d.auto_reconnect = v),
            Message::KillSwitch(v) => self.with_draft(|d| d.kill_switch = v),
            Message::AllowLan(v) => self.with_draft(|d| d.allow_lan = v),
            Message::Dns(v) => self.with_draft(|d| d.dns = v),
            Message::Mtu(v) => self.with_draft(|d| d.mtu = v),
            Message::ConfigEdit(a) => self.with_draft(|d| {
                d.config_dirty |= a.is_edit();
                d.config.perform(a);
            }),
            Message::ExtraEdit(a) => self.with_draft(|d| d.ovpn_extra.perform(a)),
            Message::BypassEnabled(v) => self.with_draft(|d| d.bypass_enabled = v),
            Message::BypassEdit(a) => self.with_draft(|d| {
                d.bypass_dirty |= a.is_edit();
                d.bypass.perform(a);
            }),
            Message::SaveDraft => {
                if let Some(d) = &mut self.draft {
                    match d.build() {
                        Ok(p) => {
                            d.error = None;
                            return Task::perform(
                                async move {
                                    match bridge::call(Request::SaveProfile { profile: p }).await {
                                        Ok(Response::Saved { id }) => Ok(id),
                                        Ok(r) => Err(format!("unexpected reply {r:?}")),
                                        Err(e) => Err(e.to_string()),
                                    }
                                },
                                Message::Saved,
                            );
                        }
                        Err(e) => d.error = Some(e),
                    }
                }
            }
            Message::RevertDraft => {
                if let Some(d) = self.draft.take() {
                    self.draft = Some(Draft::new(d.original));
                }
            }
            Message::RefreshLogs => return load_logs(self.selected.clone()),

            Message::SetBool(k, v) => {
                if let Some(sd) = &mut self.settings {
                    let s = &mut sd.s;
                    match k {
                        SettingKey::KillSwitch => s.kill_switch = v,
                        SettingKey::AllowLan => s.allow_lan = v,
                        SettingKey::BypassEnabled => s.bypass.enabled = v,
                        SettingKey::AllowMultiple => s.allow_multiple = v,
                        SettingKey::AutoReconnect => s.auto_reconnect = v,
                    }
                }
            }
            Message::SetText(k, v) => {
                if let Some(sd) = &mut self.settings {
                    match k {
                        TextKey::Dns => sd.dns = v,
                        TextKey::Refresh => sd.refresh = v,
                        TextKey::Handshake => sd.handshake = v,
                        TextKey::LogLevel => sd.s.log_level = v,
                    }
                }
            }
            Message::SettingsBypassEdit(a) => {
                if let Some(sd) = &mut self.settings {
                    sd.bypass.perform(a);
                }
            }
            Message::SaveSettings => {
                if let Some(sd) = &mut self.settings {
                    match sd.build() {
                        Ok(s) => {
                            sd.error = None;
                            return Task::perform(bridge::simple(Request::SetSettings { settings: s }), |r| {
                                Message::Done(r, "Settings saved")
                            })
                            .chain(load_settings());
                        }
                        Err(e) => sd.error = Some(e),
                    }
                }
            }
            Message::RevertSettings => {
                if let Some(sd) = self.settings.take() {
                    self.settings = Some(SettingsDraft::new(sd.original));
                }
            }
            Message::ThemePref(t) => {
                self.prefs.theme = t;
                self.prefs.save();
            }
            Message::Advanced(v) => {
                self.prefs.advanced = v;
                self.prefs.save();
                if !v && matches!(self.tab, Tab::Logs) {
                    self.tab = Tab::Overview;
                }
            }

            Message::CredUser(v) => {
                if let Some(Modal::Credentials { user, .. }) = &mut self.modal {
                    *user = v;
                }
            }
            Message::CredPass(v) => {
                if let Some(Modal::Credentials { pass, .. }) = &mut self.modal {
                    *pass = v;
                }
            }
            Message::CredSave(v) => {
                if let Some(Modal::Credentials { save, .. }) = &mut self.modal {
                    *save = v;
                }
            }
            Message::CredSubmit => {
                if let Some(Modal::Credentials { id, key, user, pass, save, .. }) = self.modal.take() {
                    self.busy = Some(id.clone());
                    self.cred_prompted = Some((id.clone(), Some(Instant::now())));
                    let (username, password, key_password) =
                        if key { (None, None, Some(pass)) } else { (Some(user), Some(pass), None) };
                    return Task::perform(
                        async move {
                            bridge::simple(Request::SetCredentials { id: id.clone(), username, password, key_password, save })
                            .await?;
                            bridge::simple(Request::Connect { id }).await
                        },
                        |r| Message::Done(r, ""),
                    );
                }
            }
            Message::CloseModal => self.modal = None,

            Message::InstallService => {
                self.installing = true;
                return Task::perform(bridge::blocking(crate::service::install), Message::ServiceInstalled);
            }
            Message::ServiceInstalled(r) => {
                self.installing = false;
                match r {
                    Ok(()) => {
                        self.toast("Service installed", Tone::Success);
                        return hello();
                    }
                    Err(e) => self.toast(e, Tone::Danger),
                }
            }

            Message::Tray(cmd) => match cmd {
                crate::tray::Cmd::Toggle(id) => return self.update_inner(Message::Toggle(id)),
                crate::tray::Cmd::DisconnectAll => {
                    for st in self.status.values_mut().filter(|s| s.state.is_active()) {
                        st.state = TunnelState::Disconnecting;
                    }
                    return Task::perform(bridge::simple(Request::DisconnectAll), |r| Message::Done(r, ""));
                }
                crate::tray::Cmd::Open => return self.open_window(),
                crate::tray::Cmd::Quit => return iced::exit(),
                crate::tray::Cmd::Update => {
                    let open = self.open_window();
                    return Task::batch([open, self.update_inner(Message::StartUpdate)]);
                }
            },
            Message::WindowOpened => {}
            Message::WindowClosed(id) => {
                if self.window == Some(id) {
                    self.window = None;
                    self.modal = None;
                    if self.tray.is_none() || !self.prefs.close_to_tray {
                        return iced::exit();
                    }
                }
            }
            Message::Autostart(v) => match crate::autostart::set(v) {
                Ok(()) => self.autostart = v,
                Err(e) => self.toast(format!("Could not change start-at-login: {e}"), Tone::Danger),
            },
            Message::CloseToTray(v) => {
                self.prefs.close_to_tray = v;
                self.prefs.save();
            }
            Message::AutoUpdate(v) => {
                self.prefs.auto_update = v;
                self.prefs.save();
            }
            Message::CheckUpdates => {
                use crate::updater::State;
                if !matches!(self.update, State::Checking | State::Downloading(_) | State::Installing) {
                    self.update = State::Checking;
                    return crate::updater::check(Duration::ZERO, true);
                }
            }
            Message::UpdateTick => {
                use crate::updater::State;
                if matches!(self.update, State::Idle | State::UpToDate | State::Failed(_)) {
                    self.update = State::Checking;
                    return crate::updater::check(Duration::ZERO, false);
                }
            }
            Message::UpdateChecked(r, manual) => {
                use crate::updater::State;
                self.update = match r {
                    Ok(Some(u)) => State::Available(u),
                    Ok(None) => {
                        if manual {
                            self.toast("Wireman is up to date", Tone::Success);
                        }
                        State::UpToDate
                    }
                    Err(e) => {
                        if manual {
                            self.toast(format!("Could not check for updates: {e}"), Tone::Danger);
                            State::Failed(e)
                        } else {
                            // Offline etc.: stay quiet and try again at the next check.
                            State::Idle
                        }
                    }
                };
            }
            Message::StartUpdate => {
                use crate::updater::State;
                if let State::Available(u) = &self.update {
                    if u.asset.is_none() || !crate::updater::can_self_install() {
                        crate::updater::open_url(&u.notes_url);
                    } else {
                        let u = u.clone();
                        self.update = State::Downloading(None);
                        return crate::updater::install(u, self.window.is_none());
                    }
                }
            }
            Message::UpdateProgress(p) => {
                use crate::updater::State;
                self.update = if p == Some(100) { State::Installing } else { State::Downloading(p) };
            }
            Message::UpdateFinished(r) => match r {
                // The installer (or a relaunch helper) starts the new version.
                Ok(()) => return iced::exit(),
                Err(e) => {
                    self.toast(format!("Update failed: {e}"), Tone::Danger);
                    self.update = crate::updater::State::Failed(e);
                }
            },
            Message::OpenUrl(u) => crate::updater::open_url(&u),
            Message::Focus(f) => {
                self.focused = f;
                if f {
                    return self.refresh_status();
                }
            }
            #[cfg(feature = "dev")]
            Message::DevSelectIndex(i) => {
                if let Some(p) = self.profiles.get(i) {
                    return self.select(p.id.clone());
                }
            }
            #[cfg(feature = "dev")]
            Message::DevConnectSelected => {
                if let Some(id) = self.selected.clone() {
                    return self.update_inner(Message::Toggle(id));
                }
            }
            #[cfg(feature = "dev")]
            Message::DevExit => return iced::exit(),
            Message::DismissToast => {
                if self.toast.as_ref().is_some_and(|t| t.2.elapsed() > Duration::from_secs(4)) {
                    self.toast = None;
                }
            }
        }
        Task::none()
    }

    /// Apply a status poll.
    fn on_status(&mut self, r: Result<Vec<TunnelStatus>, Error>) -> Task<Message> {
        let list = match r {
            Ok(l) => l,
            Err(e) => return self.daemon_error(e),
        };
        let now = Instant::now();
        let mut open = None;
        self.status.clear();
        for mut s in list {
            // A poll the daemon answered before it handled our connect /
            // disconnect still shows the old state: keep showing progress.
            if let Some((id, connecting)) = &self.op
                && *id == s.id
            {
                let stale = if *connecting {
                    matches!(s.state, TunnelState::Disconnected | TunnelState::Failed)
                } else {
                    s.state.is_active() && s.state != TunnelState::Disconnecting
                };
                if stale {
                    s.state = if *connecting { TunnelState::Connecting } else { TunnelState::Disconnecting };
                }
            }
            // throughput (EWMA over polls)
            let e = self.rates.entry(s.id.clone()).or_insert((s.rx_bytes, s.tx_bytes, now, 0.0, 0.0));
            let dt = now.duration_since(e.2).as_secs_f64();
            if dt >= 0.5 {
                let rx = s.rx_bytes.saturating_sub(e.0) as f64 / dt;
                let tx = s.tx_bytes.saturating_sub(e.1) as f64 / dt;
                *e = (s.rx_bytes, s.tx_bytes, now, e.3 * 0.4 + rx * 0.6, e.4 * 0.4 + tx * 0.6);
            }
            if s.state == TunnelState::NeedsCredentials
                && self.modal.is_none()
                && match &self.cred_prompted {
                    Some((id, None)) => *id != s.id,
                    // The daemon had time to try what was entered, and it failed.
                    Some((id, Some(at))) => *id != s.id || (s.error.is_some() && at.elapsed() > Duration::from_millis(1500)),
                    None => true,
                }
            {
                self.cred_prompted = Some((s.id.clone(), None));
                let name = self.profiles.iter().find(|p| p.id == s.id).map(|p| p.name.clone()).unwrap_or_default();
                let key = s.credential_prompt.as_deref() == Some("Private Key");
                self.modal = Some(Modal::Credentials { id: s.id.clone(), name, key, user: String::new(), pass: String::new(), save: true, error: s.error.clone() });
                if self.window.is_none() {
                    open = Some(self.open_window());
                }
            }
            self.status.insert(s.id.clone(), s);
        }
        self.rates.retain(|id, _| self.status.get(id).is_some_and(|s| s.state.is_active()));
        if self.busy.as_ref().is_some_and(|b| {
            !matches!(self.state_of(b), TunnelState::Connecting | TunnelState::Disconnecting)
        }) {
            self.busy = None;
        }
        // Status covers every profile: a mismatch means profiles were added
        // or removed elsewhere (wiremanctl, another window): reload the list.
        let changed = self.status.len() != self.profiles.len()
            || self.profiles.iter().any(|p| !self.status.contains_key(&p.id));
        let open = open.unwrap_or_else(Task::none);
        if changed { Task::batch([open, refresh_profiles()]) } else { open }
    }

    /// Poll the daemon's status unless a poll is already in flight (then
    /// one more follows it). Polls never pile up behind a slow daemon.
    fn refresh_status(&mut self) -> Task<Message> {
        if self.status_pending {
            self.status_again = true;
            return Task::none();
        }
        self.status_pending = true;
        refresh_status()
    }

    /// Show a connect / disconnect as started right away.
    fn begin_op(&mut self, id: &ProfileId, connecting: bool) {
        self.busy = Some(id.clone());
        self.op = Some((id.clone(), connecting));
        let state = if connecting { TunnelState::Connecting } else { TunnelState::Disconnecting };
        if let Some(st) = self.status.get_mut(id) {
            st.state = state;
            st.error = None;
        }
    }

    fn with_draft(&mut self, f: impl FnOnce(&mut Draft)) {
        if let Some(d) = &mut self.draft {
            f(d);
            d.error = None;
        }
    }

    fn daemon_error(&mut self, e: Error) -> Task<Message> {
        match e {
            Error::Unavailable(m) => {
                self.daemon = Daemon::Down(m);
                self.status.clear();
            }
            Error::Other(m) => self.toast(m, Tone::Danger),
        }
        Task::none()
    }
}

// ---------------------------------------------------------------- tasks

fn hello() -> Task<Message> {
    Task::perform(bridge::call(Request::Hello { version: wireman_core::ipc::PROTOCOL_VERSION }), Message::Hello)
}

fn refresh_profiles() -> Task<Message> {
    Task::perform(
        async {
            match bridge::call(Request::ListProfiles).await? {
                Response::Profiles { profiles } => Ok(profiles),
                r => Err(Error::Other(format!("unexpected reply {r:?}"))),
            }
        },
        Message::Profiles,
    )
}

fn refresh_status() -> Task<Message> {
    Task::perform(
        async {
            match bridge::call(Request::Status).await? {
                Response::Status { tunnels } => Ok(tunnels),
                r => Err(Error::Other(format!("unexpected reply {r:?}"))),
            }
        },
        Message::Status,
    )
}

fn load_profile(id: ProfileId) -> Task<Message> {
    Task::perform(
        async move {
            match bridge::call(Request::GetProfile { id }).await {
                Ok(Response::Profile { profile }) => Ok(profile),
                Ok(r) => Err(format!("unexpected reply {r:?}")),
                Err(e) => Err(e.to_string()),
            }
        },
        Message::ProfileLoaded,
    )
}

fn load_settings() -> Task<Message> {
    Task::perform(
        async {
            match bridge::call(Request::GetSettings).await {
                Ok(Response::Settings { settings }) => Ok(settings),
                Ok(r) => Err(format!("unexpected reply {r:?}")),
                Err(e) => Err(e.to_string()),
            }
        },
        Message::SettingsLoaded,
    )
}

fn load_logs(id: Option<ProfileId>) -> Task<Message> {
    Task::perform(
        async move {
            match bridge::call(Request::Logs { id, max: 300 }).await {
                Ok(Response::Logs { lines }) => Ok(lines),
                Ok(r) => Err(format!("unexpected reply {r:?}")),
                Err(e) => Err(e.to_string()),
            }
        },
        Message::Logs,
    )
}

async fn save_all(profiles: Vec<Profile>) -> Result<Vec<ProfileId>, String> {
    if profiles.is_empty() {
        return Err("No VPN configuration found".into());
    }
    let mut ids = Vec::new();
    for p in profiles {
        let name = p.name.clone();
        match bridge::call(Request::SaveProfile { profile: p }).await {
            Ok(Response::Saved { id }) => ids.push(id),
            Ok(r) => return Err(format!("unexpected reply {r:?}")),
            Err(e) => return Err(format!("{name}: {e}")),
        }
    }
    Ok(ids)
}

async fn import_paths(paths: Vec<PathBuf>) -> Result<Vec<ProfileId>, String> {
    // File reads and QR-code decoding are blocking: keep them off the executor.
    let all = bridge::blocking(move || {
        let mut all = Vec::new();
        for p in &paths {
            let mut v = wireman_core::import::import_path(p).map_err(|e| {
                format!("{}: {e}", p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default())
            })?;
            all.append(&mut v);
        }
        Ok::<_, String>(all)
    })
    .await?;
    save_all(all).await
}

async fn import_text(name: String, text: String) -> Result<Vec<ProfileId>, String> {
    let mut v = wireman_core::import::import_text(&text)?;
    if !name.is_empty()
        && let Some(p) = v.first_mut() {
            p.name = name;
        }
    save_all(v).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg_profile() -> Profile {
        let text = NEW_TEMPLATE
            .replace("{key}", &keys::generate_private_key())
            .replace("PublicKey = \n", &format!("PublicKey = {}\n", keys::public_key(&keys::generate_private_key()).unwrap()));
        let (cfg, _) = wgconf::parse(&text).unwrap();
        Profile::new("Test", ProfileKind::WireGuard(cfg))
    }

    #[test]
    fn unchanged_draft_is_clean() {
        let d = Draft::new(wg_profile());
        assert!(!d.dirty());
        assert_eq!(d.build().unwrap(), d.original);
    }

    #[test]
    fn draft_validates_inputs() {
        let mut d = Draft::new(wg_profile());
        d.mtu = "70000".into();
        assert!(d.build().is_err());
        d.mtu = "1380".into();
        d.dns = "1.1.1.1, nope".into();
        assert!(d.build().unwrap_err().contains("nope"));
        d.dns = "1.1.1.1, 9.9.9.9".into();
        d.kill_switch = Tri::On;
        d.bypass = text_editor::Content::with_text("netflix.com\n10.0.0.0/8");
        d.bypass_enabled = true;
        let p = d.build().unwrap();
        assert_eq!(p.options.mtu, Some(1380));
        assert_eq!(p.options.kill_switch, Some(true));
        assert_eq!(p.options.dns_override.as_ref().unwrap().len(), 2);
        assert_eq!(p.options.bypass.domains, vec!["netflix.com"]);
        assert!(d.dirty());
    }

    #[test]
    fn settings_draft_roundtrip() {
        let sd = SettingsDraft::new(Settings::default());
        assert!(!sd.dirty());
        let mut sd = sd;
        sd.refresh = "abc".into();
        assert!(sd.build().is_err());
    }
}
