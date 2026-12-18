//! All rendering. Plain functions of `&App` -> Element.

use iced::widget::{
    Column, Space, button, center, column, container, opaque, pick_list, row, scrollable, space, stack, text, text_editor,
    text_input, toggler,
};
use iced::{Alignment, Element, Font, Length, Theme, font};
use wireman_core::ipc::{TunnelState, TunnelStatus};
use wireman_core::{ProfileKind, Protocol, keys};

use crate::app::{App, Daemon, Message, Modal, Page, SettingKey, Tab, TextKey, Tri};
use crate::prefs::ThemePref;
use crate::theme::{self as th, Colors, Tone, c};

type El<'a> = Element<'a, Message>;

/// Right gutter so content never sits under the scrollbar.
const PAD_R: iced::Padding = iced::Padding { top: 0.0, right: 14.0, bottom: 0.0, left: 0.0 };

pub const INTER: Font = Font::with_name("Inter");
/// A concrete monospace face per platform; the generic family resolves to
/// oddly spaced fallbacks on some systems (seen on Windows).
#[cfg(windows)]
const MONO: Font = Font::with_name("Consolas");
#[cfg(target_os = "macos")]
const MONO: Font = Font::with_name("Menlo");
#[cfg(all(unix, not(target_os = "macos")))]
const MONO: Font = Font::with_name("DejaVu Sans Mono");
const SEMIBOLD: Font = Font { weight: font::Weight::Semibold, ..INTER };
const BOLD: Font = Font { weight: font::Weight::Bold, ..INTER };

fn muted<'a>(s: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(s).size(13).style(|t: &Theme| text::Style { color: Some(c(t).muted) })
}

fn label<'a>(s: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(s).size(14).font(SEMIBOLD)
}

fn heading<'a>(s: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(s).size(22).font(BOLD)
}

fn hr<'a>() -> El<'a> {
    container(Space::new().height(1).width(Length::Fill))
        .style(|t: &Theme| container::Style { background: Some(c(t).border.into()), ..Default::default() })
        .into()
}

fn state_color(s: TunnelState) -> fn(&Colors) -> iced::Color {
    match s {
        TunnelState::Connected => |k| k.success,
        TunnelState::Connecting | TunnelState::Reconnecting | TunnelState::Disconnecting => |k| k.warning,
        TunnelState::NeedsCredentials => |k| k.warning,
        TunnelState::Failed => |k| k.danger,
        TunnelState::Disconnected => |k| k.muted,
    }
}

fn dot<'a>(s: TunnelState, size: f32) -> El<'a> {
    container(Space::new().width(size).height(size)).style(th::dot(state_color(s))).into()
}

fn badge<'a>(p: Protocol) -> El<'a> {
    let t = match p {
        Protocol::WireGuard => "WG",
        Protocol::OpenVpn => "OVPN",
    };
    container(text(t).size(10).font(BOLD))
        .padding([2, 7])
        .style(th::pill(|k| k.accent, |k| k.accent_soft))
        .into()
}

pub fn view(app: &App, _window: iced::window::Id) -> El<'_> {
    let body: El = match &app.daemon {
        Daemon::Down(err) => service_missing(app, err),
        Daemon::Unknown => center(muted("Connecting to Wireman service…")).style(th::page).into(),
        Daemon::Up { .. } => row![sidebar(app), main_area(app)].into(),
    };

    let mut layers: Vec<El> = vec![body];
    if let Some((msg, tone, _)) = &app.toast {
        let tone = *tone;
        layers.push(
            container(
                container(text(msg.as_str()).size(13))
                    .padding([10, 16])
                    .max_width(520)
                    .style(th::banner(tone)),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_bottom(Length::Fill)
            .padding(20)
            .into(),
        );
    }
    if let Some(m) = &app.modal {
        layers.push(opaque(center(modal(m)).style(th::modal_backdrop)));
    }
    stack(layers).into()
}

// ---------------------------------------------------------------- sidebar

fn sidebar(app: &App) -> El<'_> {
    let brand = row![
        // Same gradient as the app icon (assets/icons); text keeps the binary free of image code.
        container(text("W").size(15).font(BOLD).style(|_: &Theme| text::Style { color: Some(iced::Color::WHITE) }))
            .center(28)
            .style(|_: &Theme| container::Style {
                background: Some(
                    iced::gradient::Linear::new(iced::Radians(2.356))
                        .add_stop(0.0, iced::color!(0x6e8bff))
                        .add_stop(1.0, iced::color!(0x3b4bdb))
                        .into(),
                ),
                border: iced::border::rounded(8),
                ..Default::default()
            }),
        text("Wireman").size(17).font(BOLD),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut list = Column::new().spacing(2);
    if app.profiles.is_empty() {
        list = list.push(container(muted("No tunnels yet")).padding([8, 10]));
    }
    for p in &app.profiles {
        let st = app.state_of(&p.id);
        let selected = app.page == Page::Tunnel && app.selected.as_deref() == Some(&p.id);
        let sub = if st == TunnelState::Disconnected {
            p.endpoint.clone().unwrap_or_else(|| p.protocol.to_string())
        } else {
            st.label().to_string()
        };
        let item = row![
            dot(st, 9.0),
            column![
                text(p.name.as_str()).size(14).font(SEMIBOLD).wrapping(text::Wrapping::None),
                muted(sub).size(12).wrapping(text::Wrapping::None),
            ]
            .spacing(1)
            .width(Length::Fill)
            .clip(true),
            badge(p.protocol),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        list = list.push(
            button(item).padding([8, 10]).width(Length::Fill).style(th::sidebar_item(selected)).on_press(Message::Select(p.id.clone())),
        );
    }

    let actions = column![
        button(row![text("+").size(16).font(BOLD), text("Import tunnel").size(14)].spacing(8).align_y(Alignment::Center))
            .padding([9, 12])
            .width(Length::Fill)
            .style(th::btn_primary)
            .on_press(Message::ImportFile),
        row![
            button(text("New / Paste").size(13).width(Length::Fill).center())
                .padding([7, 8])
                .width(Length::Fill)
                .style(th::btn_secondary)
                .on_press(Message::OpenCreate),
            button(text("Settings").size(13).width(Length::Fill).center())
                .padding([7, 8])
                .width(Length::Fill)
                .style(th::sidebar_item(app.page == Page::Settings))
                .on_press(Message::ShowSettings),
        ]
        .spacing(6),
    ]
    .spacing(8);

    container(
        column![
            brand,
            Space::new().height(14),
            muted("TUNNELS").size(11).font(SEMIBOLD),
            scrollable(list).height(Length::Fill).style(th::scroll),
            actions,
        ]
        .spacing(8),
    )
    .padding(16)
    .width(260)
    .height(Length::Fill)
    .style(th::sidebar)
    .into()
}

// ---------------------------------------------------------------- main area

fn main_area(app: &App) -> El<'_> {
    let content: El = match app.page {
        Page::Settings => settings_page(app),
        Page::Tunnel => match &app.draft {
            Some(_) => tunnel_page(app),
            None if app.profiles.is_empty() => empty_state(),
            None => center(muted("Loading…")).into(),
        },
    };
    let mut col = Column::new().spacing(14);
    if !app.privileged() {
        col = col.push(
            container(
                row![
                    column![
                        text("Administrator access required").size(14).font(SEMIBOLD),
                        text("Install the Wireman system service to connect tunnels.").size(12),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(text(if app.installing { "Installing…" } else { "Install service" }).size(13))
                        .padding([8, 14])
                        .style(th::btn_primary)
                        .on_press_maybe((!app.installing).then_some(Message::InstallService)),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(12)
            .width(Length::Fill)
            .style(th::banner(Tone::Warning)),
        );
    }
    if let Some(b) = update_banner(app) {
        col = col.push(b);
    }
    col = col.push(content);
    container(col).padding(24).width(Length::Fill).height(Length::Fill).style(th::page).into()
}

/// "Update available" banner (also shows download / install progress).
fn update_banner(app: &App) -> Option<El<'_>> {
    use crate::updater::State;
    let (title, detail, action): (String, String, Option<(&str, Message)>) = match &app.update {
        State::Available(u) => (
            format!("Wireman {} is available", u.version),
            format!("You have {}.", wireman_core::update::CURRENT_VERSION),
            Some((if u.asset.is_some() && crate::updater::can_self_install() { "Update now" } else { "Download" }, Message::StartUpdate)),
        ),
        State::Downloading(p) => (
            "Downloading update…".into(),
            p.map(|p| format!("{p}%")).unwrap_or_default(),
            None,
        ),
        State::Installing => ("Installing update…".into(), "Confirm the system prompt; Wireman restarts when done.".into(), None),
        _ => return None,
    };
    let notes = match &app.update {
        State::Available(u) => Some(
            button(text("Release notes").size(13))
                .padding([8, 12])
                .style(th::btn_ghost)
                .on_press(Message::OpenUrl(u.notes_url.clone())),
        ),
        _ => None,
    };
    let mut r = row![column![text(title).size(14).font(SEMIBOLD), text(detail).size(12)].spacing(2).width(Length::Fill)]
        .spacing(8)
        .align_y(Alignment::Center);
    if let Some(n) = notes {
        r = r.push(n);
    }
    if let Some((label, msg)) = action {
        r = r.push(button(text(label).size(13)).padding([8, 14]).style(th::btn_primary).on_press(msg));
    }
    Some(container(r).padding(12).width(Length::Fill).style(th::banner(Tone::Success)).into())
}

fn empty_state<'a>() -> El<'a> {
    center(
        column![
            text("No tunnels yet").size(24).font(BOLD),
            muted("Import a WireGuard or OpenVPN configuration to get started.").size(14),
            muted("Supports .conf, .ovpn, wg-easy backups, .zip bundles, Tunnelblick, NetworkManager and QR codes. You can also drop files onto this window.").size(12).center().width(420),
            Space::new().height(8),
            row![
                button(text("Import from file").size(14)).padding([10, 18]).style(th::btn_primary).on_press(Message::ImportFile),
                button(text("Create or paste").size(14)).padding([10, 18]).style(th::btn_secondary).on_press(Message::OpenCreate),
            ]
            .spacing(10),
        ]
        .spacing(8)
        .align_x(Alignment::Center),
    )
    .into()
}

fn tabs(app: &App) -> El<'_> {
    let mut items = vec![(Tab::Overview, "Overview"), (Tab::Bypass, "Bypass"), (Tab::Configuration, "Configuration")];
    if app.prefs.advanced {
        items.push((Tab::Logs, "Logs"));
    }
    container(
        row(items.into_iter().map(|(t, l)| {
            button(text(l).size(13).width(Length::Fill).center())
                .padding([8, 10])
                .width(Length::Fill)
                .style(th::tab(app.tab == t))
                .on_press(Message::SetTab(t))
                .into()
        }))
        .spacing(4),
    )
    .padding(4)
    .width(Length::Fill)
    .style(|t: &Theme| container::Style {
        background: Some(c(t).card_hover.into()),
        border: iced::border::rounded(10),
        ..Default::default()
    })
    .into()
}

fn tunnel_page(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let p = &d.original;
    let identity = column![
        row![heading(p.name.as_str()).wrapping(text::Wrapping::None), badge(p.protocol())].spacing(10).align_y(Alignment::Center),
        muted(p.source.as_deref().map(|s| format!("Imported from {s}")).unwrap_or_else(|| p.protocol().to_string())).size(12),
    ]
    .spacing(2);

    let body: El = match app.tab {
        Tab::Overview => overview(app),
        Tab::Bypass => bypass_tab(app),
        Tab::Configuration => config_tab(app),
        Tab::Logs => logs_tab(app),
    };
    column![identity, tabs(app), body].spacing(14).height(Length::Fill).into()
}

fn overview(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let p = &d.original;
    let st = app.selected_status();
    let state = st.map(|s| s.state).unwrap_or(TunnelState::Disconnected);
    let connected = state.is_active();
    let busy = app.busy.as_deref() == Some(&p.id);
    let can_connect = app.privileged();

    let headline = text(state.label()).size(30).font(BOLD).style(move |t: &Theme| text::Style {
        color: Some(match state {
            TunnelState::Connected => c(t).success,
            TunnelState::Failed => c(t).danger,
            TunnelState::Disconnected => c(t).text,
            _ => c(t).warning,
        }),
    });
    let endpoint = p.summary().endpoint.unwrap_or_default();
    let sub: String = match st {
        Some(s) if s.state == TunnelState::Failed => s.error.clone().unwrap_or_else(|| "Connection failed".into()),
        Some(s) if s.state == TunnelState::Connected => format!(
            "Up {}  ·  {}",
            fmt_duration(s.connected_since.map(|t| now().saturating_sub(t)).unwrap_or(0)),
            s.endpoint.clone().unwrap_or(endpoint)
        ),
        _ if !can_connect => "Install the system service to connect.".into(),
        _ if state == TunnelState::Disconnected => format!("Ready to connect  ·  {endpoint}"),
        _ => endpoint,
    };

    let btn_label = match (connected, busy) {
        (_, true) if state == TunnelState::Disconnecting => "Disconnecting…",
        (false, true) => "Connecting…",
        (true, _) => "Disconnect",
        (false, false) if !can_connect => "Setup required",
        (false, false) => "Connect",
    };
    let enabled = connected || (!busy && can_connect);
    let btn = button(text(btn_label).size(15).font(SEMIBOLD).width(Length::Fill).center())
        .padding([12, 0])
        .width(176)
        .style(th::btn_connect(connected))
        .on_press_maybe(enabled.then(|| Message::Toggle(p.id.clone())));

    let hero = container(
        row![
            row![dot(state, 14.0), column![headline, muted(sub).size(13)].spacing(2)].spacing(14).align_y(Alignment::Center).width(Length::Fill),
            btn,
        ]
        .align_y(Alignment::Center)
        .spacing(16),
    )
    .padding(22)
    .width(Length::Fill)
    .style(th::card);

    let mut col = column![hero].spacing(14);
    if connected {
        let rate = app.rates.get(&p.id);
        let mut stats = row![
            stat("Download", st.map(|s| fmt_bytes(s.rx_bytes)).unwrap_or("—".into()), rate.map(|r| format!("{}/s", fmt_bytes(r.3 as u64)))),
            stat("Upload", st.map(|s| fmt_bytes(s.tx_bytes)).unwrap_or("—".into()), rate.map(|r| format!("{}/s", fmt_bytes(r.4 as u64)))),
        ]
        .spacing(12);
        if app.prefs.advanced {
            stats = stats.push(stat(
                if p.protocol() == Protocol::WireGuard { "Last handshake" } else { "Interface" },
                match (p.protocol(), st) {
                    (Protocol::WireGuard, Some(TunnelStatus { last_handshake: Some(h), .. })) => {
                        format!("{} ago", fmt_duration(now().saturating_sub(*h)))
                    }
                    (Protocol::OpenVpn, Some(s)) => s.interface.clone().unwrap_or("—".into()),
                    _ => "—".into(),
                },
                None,
            ));
            stats = stats.push(stat("Bypass routes", st.map(|s| s.bypass_routes.to_string()).unwrap_or("—".into()), None));
        }
        col = col.push(stats);
    }
    col = col.push(details_card(app));
    scrollable(col.padding(PAD_R)).style(th::scroll).height(Length::Fill).into()
}

fn stat<'a>(title: &'a str, value: String, extra: Option<String>) -> El<'a> {
    let mut col = column![muted(title).size(12), text(value).size(20).font(SEMIBOLD)].spacing(4);
    if let Some(e) = extra {
        col = col.push(muted(e).size(12));
    }
    container(col).padding(16).width(Length::Fill).style(th::card).into()
}

fn kv<'a>(k: &'a str, v: String) -> El<'a> {
    row![muted(k).width(150), text(v).size(13).font(MONO)].spacing(8).into()
}

fn details_card(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let st = app.selected_status();
    let adv = app.prefs.advanced;
    let mut col = Column::new().spacing(10).push(label("Details"));
    match &d.original.kind {
        ProfileKind::WireGuard(wg) => {
            if let Some(e) = wg.peers.iter().find_map(|p| p.endpoint.clone()) {
                col = col.push(kv("Server", e));
            }
            col = col.push(kv("Protocol", "WireGuard".into()));
            col = col.push(kv("Addresses", list(&wg.interface.addresses)));
            if adv {
                if let Some(pk) = keys::public_key(&wg.interface.private_key) {
                    col = col.push(kv("Public key", pk));
                }
                if !wg.interface.dns.is_empty() {
                    col = col.push(kv("DNS", list(&wg.interface.dns)));
                }
                for peer in &wg.peers {
                    col = col.push(hr());
                    col = col.push(kv("Peer", peer.name.clone().unwrap_or_else(|| short_key(&peer.public_key))));
                    if let Some(e) = &peer.endpoint {
                        col = col.push(kv("Endpoint", e.clone()));
                    }
                    col = col.push(kv("Allowed IPs", list(&peer.allowed_ips)));
                }
            }
        }
        ProfileKind::OpenVpn(o) => {
            if let Some(r) = o.remotes.first() {
                col = col.push(kv("Server", r.to_string()));
            }
            col = col.push(kv("Protocol", "OpenVPN".into()));
            col = col.push(kv(
                "Authentication",
                if o.needs_credentials || o.username.is_some() { "Username & password".into() } else { "Certificate".into() },
            ));
            if let Some(u) = &o.username {
                col = col.push(kv("Username", u.clone()));
            }
            if adv {
                for r in o.remotes.iter().skip(1) {
                    col = col.push(kv("Fallback server", r.to_string()));
                }
            }
        }
    }
    if let Some(s) = st.filter(|s| s.state.is_active()) {
        col = col.push(hr());
        if let Some(i) = &s.interface {
            col = col.push(kv("Interface", i.clone()));
        }
        if !s.addresses.is_empty() {
            col = col.push(kv("Tunnel address", s.addresses.join(", ")));
        }
    }
    container(col).padding(18).width(Length::Fill).style(th::card).into()
}

fn bypass_tab(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let global = app
        .settings
        .as_ref()
        .filter(|s| s.s.bypass.enabled)
        .map(|s| s.s.bypass.domains.len() + s.s.bypass.networks.len());
    let state_line = if d.bypass_enabled {
        "On — listed destinations use your regular connection."
    } else {
        "Off — saved entries won't apply."
    };
    let card = container(
        column![
            setting_row(
                "Bypass websites and networks",
                state_line,
                toggler(d.bypass_enabled).on_toggle(Message::BypassEnabled).size(20).style(th::toggle).into(),
            ),
            hr(),
            label("Websites and networks"),
            muted("One per line: domain names (netflix.com), URLs, IP addresses or CIDR ranges (192.168.10.0/24)."),
            text_editor(&d.bypass)
                .placeholder("example.com\nbank.example.org\n203.0.113.0/24")
                .on_action(Message::BypassEdit)
                .height(180)
                .padding(10)
                .font(MONO)
                .size(13)
                .style(th::editor),
            muted(match global {
                Some(n) if n > 0 => format!("{n} global bypass entries from Settings also apply."),
                _ => "Global bypass entries can be added in Settings and apply to every tunnel.".into(),
            })
            .size(12),
        ]
        .spacing(12),
    )
    .padding(20)
    .style(th::card);
    column![scrollable(container(card).padding(PAD_R)).style(th::scroll).height(Length::Fill), save_bar(app)]
        .spacing(12)
        .height(Length::Fill)
        .into()
}

fn save_bar(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let dirty = d.dirty();
    let mut r = row![].spacing(10).align_y(Alignment::Center);
    r = r.push(match &d.error {
        Some(e) => text(e.as_str()).size(13).style(|t: &Theme| text::Style { color: Some(c(t).danger) }),
        None if dirty => muted("Unsaved changes — they apply on the next connect.").size(12),
        None => muted("No unsaved changes").size(12),
    });
    r = r.push(space::horizontal());
    r = r.push(button(text("Revert").size(13)).padding([8, 14]).style(th::btn_ghost).on_press_maybe(dirty.then_some(Message::RevertDraft)));
    r = r.push(button(text("Save changes").size(13)).padding([8, 16]).style(th::btn_primary).on_press_maybe(dirty.then_some(Message::SaveDraft)));
    r.into()
}

fn setting_row<'a>(title: &'a str, desc: &'a str, control: El<'a>) -> El<'a> {
    let mut text_col = column![label(title)].spacing(3).width(Length::Fill);
    if !desc.is_empty() {
        text_col = text_col.push(muted(desc));
    }
    row![text_col, container(control).height(Length::Shrink).align_y(Alignment::Center)]
        .spacing(16)
        .align_y(Alignment::Center)
        .into()
}

/// Selector for an inheritable option, with a hint showing the effective global value.
fn tri_picker<'a>(value: Tri, global: Option<bool>, on: fn(Tri) -> Message) -> El<'a> {
    let mut col = column![pick_list(Tri::ALL, Some(value), on).text_size(13).padding([7, 10]).width(176).style(th::picker)]
        .spacing(4)
        .width(176)
        .align_x(Alignment::End);
    if let (Tri::Inherit, Some(g)) = (value, global) {
        col = col.push(muted(if g { "Global: On" } else { "Global: Off" }).size(12));
    }
    col.into()
}

fn config_tab(app: &App) -> El<'_> {
    let d = app.draft.as_ref().unwrap();
    let is_ovpn = d.original.protocol() == Protocol::OpenVpn;
    let adv = app.prefs.advanced;

    let mut general = column![
        label("General"),
        row![muted("Name").width(150), text_input("Tunnel name", &d.name).on_input(Message::Name).padding(8).size(14).style(th::input)]
            .align_y(Alignment::Center),
        hr(),
        setting_row("Connect automatically", "Bring this tunnel up when the computer starts.", toggler(d.auto_connect).on_toggle(Message::AutoConnect).size(20).style(th::toggle).into()),
        setting_row("Reconnect on failure", "Automatically re-establish the tunnel if it drops.", toggler(d.auto_reconnect).on_toggle(Message::AutoReconnect).size(20).style(th::toggle).into()),
        setting_row("Kill switch", "Block internet traffic outside the VPN while connected.", tri_picker(d.kill_switch, app.settings.as_ref().map(|s| s.s.kill_switch), Message::KillSwitch)),
        setting_row("Local network access", "Reach printers and other devices on your LAN while connected.", tri_picker(d.allow_lan, app.settings.as_ref().map(|s| s.s.allow_lan), Message::AllowLan)),
    ]
    .spacing(12);

    if adv {
        general = general.push(hr()).push(label("Advanced")).push(
            row![muted("DNS override").width(150), text_input("Use servers from config", &d.dns).on_input(Message::Dns).padding(8).size(13).style(th::input)]
                .align_y(Alignment::Center),
        );
        general = general.push(
            row![muted("MTU").width(150), text_input("Automatic", &d.mtu).on_input(Message::Mtu).padding(8).size(13).width(140).style(th::input)]
                .align_y(Alignment::Center),
        );
        if is_ovpn {
            general = general.push(muted("Extra OpenVPN directives (one per line, appended at connect)")).push(
                text_editor(&d.ovpn_extra).on_action(Message::ExtraEdit).height(80).padding(8).font(MONO).size(12).style(th::editor),
            );
        }
    }

    let mut col = column![container(general).padding(20).style(th::card)].spacing(14);
    if adv {
        col = col.push(
            container(
                column![
                    row![
                        label(if is_ovpn { "OpenVPN configuration" } else { "WireGuard configuration" }),
                        space::horizontal(),
                        button(text("Export…").size(12)).padding([5, 10]).style(th::btn_ghost).on_press(Message::Export),
                    ]
                    .align_y(Alignment::Center),
                    text_editor(&d.config).on_action(Message::ConfigEdit).height(320).padding(10).font(MONO).size(12).style(th::editor),
                    muted("Hooks such as PostUp/up scripts are kept but never run unless an administrator enables scripts for the service.").size(12),
                ]
                .spacing(10),
            )
            .padding(20)
            .style(th::card),
        );
    } else {
        col = col.push(muted("Turn on “Show advanced options” in Settings to edit DNS, MTU and the raw configuration."));
    }
    col = col.push(
        row![
            button(text("Export…").size(13)).padding([8, 14]).style(th::btn_secondary).on_press(Message::Export),
            space::horizontal(),
            button(text("Delete tunnel").size(13)).padding([8, 14]).style(th::btn_danger_ghost).on_press(Message::Delete),
        ]
        .align_y(Alignment::Center),
    );
    column![scrollable(col.padding(PAD_R)).style(th::scroll).height(Length::Fill), save_bar(app)].spacing(12).height(Length::Fill).into()
}

fn logs_tab(app: &App) -> El<'_> {
    let lines = if app.logs.is_empty() { "No log output yet.".to_string() } else { app.logs.join("\n") };
    container(
        column![
            row![label("Logs"), space::horizontal(), button(text("Refresh").size(12)).padding([5, 10]).style(th::btn_ghost).on_press(Message::RefreshLogs)]
                .align_y(Alignment::Center),
            scrollable(text(lines).size(12).font(MONO)).anchor_bottom().height(Length::Fill).width(Length::Fill).style(th::scroll),
        ]
        .spacing(10),
    )
    .padding(18)
    .height(Length::Fill)
    .style(th::card)
    .into()
}

// ---------------------------------------------------------------- settings

fn settings_page(app: &App) -> El<'_> {
    let Some(sd) = &app.settings else {
        return center(muted("Loading settings…")).into();
    };
    let s = &sd.s;
    let tog = |v: bool, k: SettingKey| -> El { toggler(v).on_toggle(move |b| Message::SetBool(k, b)).size(20).style(th::toggle).into() };

    let general = column![
        label("Connection"),
        setting_row("Kill switch", "Block all traffic outside the VPN while any tunnel is connected.", tog(s.kill_switch, SettingKey::KillSwitch)),
        setting_row("Allow local network", "Keep printers, NAS and other LAN devices reachable.", tog(s.allow_lan, SettingKey::AllowLan)),
        setting_row("Reconnect automatically", "Re-establish tunnels after network changes or failures.", tog(s.auto_reconnect, SettingKey::AutoReconnect)),
        setting_row("Allow multiple tunnels", "Connecting a tunnel normally disconnects the others.", tog(s.allow_multiple, SettingKey::AllowMultiple)),
    ]
    .spacing(14);

    let bypass = column![
        setting_row("Bypass websites for all tunnels", "These sites and networks always use your regular connection.", tog(s.bypass.enabled, SettingKey::BypassEnabled)),
        text_editor(&sd.bypass)
            .placeholder("netflix.com\nmybank.com\n192.168.50.0/24")
            .on_action(Message::SettingsBypassEdit)
            .height(150)
            .padding(10)
            .font(MONO)
            .size(13)
            .style(th::editor),
    ]
    .spacing(12);

    let appearance = column![
        column![label("App"), muted("These preferences apply immediately.").size(12)].spacing(2),
        setting_row("Theme", "", pick_list(ThemePref::ALL, Some(app.prefs.theme), Message::ThemePref).text_size(13).style(th::picker).into()),
        setting_row("Keep running in the system tray", "Closing the window keeps Wireman in the menu bar / tray for quick connect.", toggler(app.prefs.close_to_tray).on_toggle(Message::CloseToTray).size(20).style(th::toggle).into()),
        setting_row("Start at login", "Launch quietly into the system tray when you log in.", toggler(app.autostart).on_toggle(Message::Autostart).size(20).style(th::toggle).into()),
        setting_row("Show advanced options", "DNS, MTU, raw configuration editing, logs and service tuning.", toggler(app.prefs.advanced).on_toggle(Message::Advanced).size(20).style(th::toggle).into()),
    ]
    .spacing(14);

    let update_status = {
        use crate::updater::State;
        match &app.update {
            State::Idle => String::new(),
            State::Checking => "Checking…".into(),
            State::UpToDate => "You have the latest version.".into(),
            State::Available(u) => format!("Version {} is available.", u.version),
            State::Downloading(_) | State::Installing => "Updating…".into(),
            State::Failed(e) => format!("Last check failed: {e}"),
        }
    };
    let checking = matches!(app.update, crate::updater::State::Checking | crate::updater::State::Downloading(_) | crate::updater::State::Installing);
    let updates = column![
        column![label("Updates"), muted(format!("Wireman {}", wireman_core::update::CURRENT_VERSION)).size(12)].spacing(2),
        setting_row("Check for updates automatically", "Looks for a new release at startup and once a day. Updates are signed and verified before installing.", toggler(app.prefs.auto_update).on_toggle(Message::AutoUpdate).size(20).style(th::toggle).into()),
        row![
            muted(update_status).size(12).width(Length::Fill),
            button(text("Check now").size(13)).padding([8, 14]).style(th::btn_secondary).on_press_maybe((!checking).then_some(Message::CheckUpdates)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    ]
    .spacing(14);

    let mut col = column![
        heading("Settings"),
        container(general).padding(20).style(th::card),
        container(bypass).padding(20).style(th::card),
        container(appearance).padding(20).style(th::card),
        container(updates).padding(20).style(th::card),
    ]
    .spacing(14);

    if app.prefs.advanced {
        let field = |name: &'static str, ph: &'static str, v: &str, k: TextKey| -> El {
            row![muted(name).width(200), text_input(ph, v).on_input(move |x| Message::SetText(k, x)).padding(8).size(13).style(th::input)]
                .align_y(Alignment::Center)
                .into()
        };
        let adv = column![
            label("Advanced"),
            field("Bypass refresh (seconds)", "300", &sd.refresh, TextKey::Refresh),
            field("Handshake timeout (seconds)", "180", &sd.handshake, TextKey::Handshake),
            field("Fallback DNS servers", "Keep system DNS", &sd.dns, TextKey::Dns),
            row![
                muted("Service log level").width(200),
                pick_list(["error", "warn", "info", "debug"], Some(s.log_level.as_str()).filter(|l| ["error", "warn", "info", "debug"].contains(l)), |l: &str| {
                    Message::SetText(TextKey::LogLevel, l.to_string())
                })
                .text_size(13)
                .style(th::picker)
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(12);
        col = col.push(container(adv).padding(20).style(th::card));
    }

    if let Daemon::Up { version, platform, caps } = &app.daemon {
        let about = column![
            label("About"),
            kv("Service", format!("{version} on {platform}")),
            kv("WireGuard backend", caps.wireguard_backend.clone()),
            kv("OpenVPN", caps.openvpn.clone().unwrap_or_else(|| "not found — install OpenVPN to use .ovpn profiles".into())),
            kv("App", env!("CARGO_PKG_VERSION").to_string()),
        ]
        .spacing(8);
        col = col.push(container(about).padding(20).style(th::card));
    }

    let dirty = sd.dirty();
    let mut bar = row![].spacing(10).align_y(Alignment::Center);
    bar = bar.push(match &sd.error {
        Some(e) => text(e.as_str()).size(13).style(|t: &Theme| text::Style { color: Some(c(t).danger) }),
        None if dirty => muted("Unsaved changes").size(12),
        None => muted("No unsaved changes").size(12),
    });
    bar = bar
        .push(space::horizontal())
        .push(button(text("Revert").size(13)).padding([8, 14]).style(th::btn_ghost).on_press_maybe(dirty.then_some(Message::RevertSettings)))
        .push(button(text("Save settings").size(13)).padding([8, 16]).style(th::btn_primary).on_press_maybe(dirty.then_some(Message::SaveSettings)));

    column![scrollable(col.padding(PAD_R)).style(th::scroll).height(Length::Fill), bar]
        .spacing(12)
        .height(Length::Fill)
        .into()
}

// ---------------------------------------------------------------- service missing

fn service_missing<'a>(app: &'a App, err: &'a str) -> El<'a> {
    let install_cmd = if cfg!(windows) { "wireman-daemon.exe install   (as Administrator)" } else { "sudo wireman-daemon install" };
    center(
        container(
            column![
                text("Wireman service isn't running").size(22).font(BOLD),
                muted("Wireman uses a small background service to create VPN tunnels with the required system permissions. Tunnels keep running even when this window is closed."),
                Space::new().height(6),
                button(text(if app.installing { "Installing…" } else { "Install service" }).size(14))
                    .padding([10, 18])
                    .style(th::btn_primary)
                    .on_press_maybe((!app.installing).then_some(Message::InstallService)),
                muted("Or from a terminal:").size(12),
                container(text(install_cmd).size(12).font(MONO)).padding([8, 12]).style(th::card),
                muted(format!("Details: {err}")).size(11),
            ]
            .spacing(10),
        )
        .padding(28)
        .max_width(520)
        .style(th::card),
    )
    .style(th::page)
    .into()
}

// ---------------------------------------------------------------- modals

fn modal(m: &Modal) -> El<'_> {
    let inner: El = match m {
        Modal::Create { name, content, error } => column![
            heading("New tunnel"),
            muted("Paste a configuration, or complete the WireGuard template."),
            column![
                label("Name (optional)").size(13),
                text_input("e.g. Home, Work, Stockholm", name).on_input(Message::CreateName).padding(8).size(14).style(th::input),
            ]
            .spacing(6),
            column![
                label("Configuration").size(13),
                muted("The template needs the server's public key and endpoint. A fresh private key was generated for you.").size(12),
                text_editor(content).on_action(Message::CreateEdit).height(240).padding(10).font(MONO).size(12).style(th::editor),
                error_text(error.as_deref()),
            ]
            .spacing(6),
            row![
                button(text("Paste from clipboard").size(13)).padding([8, 14]).style(th::btn_ghost).on_press(Message::CreatePaste),
                space::horizontal(),
                button(text("Cancel").size(13)).padding([8, 14]).style(th::btn_secondary).on_press(Message::CloseModal),
                button(text("Add tunnel").size(13)).padding([8, 16]).style(th::btn_primary).on_press(Message::CreateSubmit),
            ]
            .spacing(8),
        ]
        .spacing(12)
        .into(),
        Modal::Credentials { name, key: true, pass, save, error, .. } => column![
            heading("Private key passphrase"),
            muted(format!("“{name}” has an encrypted private key. Enter its passphrase to connect.")),
            text_input("Passphrase", pass).on_input(Message::CredPass).on_submit(Message::CredSubmit).secure(true).padding(10).size(14).style(th::input),
            row![toggler(*save).on_toggle(Message::CredSave).style(th::toggle), muted("Remember passphrase")].spacing(8).align_y(Alignment::Center),
            error_text(error.as_deref()),
            row![
                space::horizontal(),
                button(text("Cancel").size(13)).padding([8, 14]).style(th::btn_secondary).on_press(Message::CloseModal),
                button(text("Connect").size(13)).padding([8, 16]).style(th::btn_primary).on_press_maybe((!pass.is_empty()).then_some(Message::CredSubmit)),
            ]
            .spacing(8),
        ]
        .spacing(12)
        .into(),
        Modal::Credentials { name, user, pass, save, error, .. } => column![
            heading("Sign in"),
            muted(format!("“{name}” requires a username and password.")),
            text_input("Username", user).on_input(Message::CredUser).padding(10).size(14).style(th::input),
            text_input("Password", pass).on_input(Message::CredPass).on_submit(Message::CredSubmit).secure(true).padding(10).size(14).style(th::input),
            row![toggler(*save).on_toggle(Message::CredSave).style(th::toggle), muted("Remember credentials")].spacing(8).align_y(Alignment::Center),
            error_text(error.as_deref()),
            row![
                space::horizontal(),
                button(text("Cancel").size(13)).padding([8, 14]).style(th::btn_secondary).on_press(Message::CloseModal),
                button(text("Connect").size(13)).padding([8, 16]).style(th::btn_primary).on_press_maybe((!user.is_empty()).then_some(Message::CredSubmit)),
            ]
            .spacing(8),
        ]
        .spacing(12)
        .into(),
        Modal::ConfirmDelete { name, .. } => column![
            heading("Delete tunnel?"),
            muted(format!("“{name}” will be disconnected and removed. This cannot be undone.")),
            row![
                space::horizontal(),
                button(text("Cancel").size(13)).padding([8, 14]).style(th::btn_secondary).on_press(Message::CloseModal),
                button(text("Delete").size(13)).padding([8, 16]).style(|t: &Theme, s| {
                    let mut st = th::btn_primary(t, s);
                    st.background = Some(c(t).danger.into());
                    st
                })
                .on_press(Message::ConfirmDelete),
            ]
            .spacing(8),
        ]
        .spacing(14)
        .into(),
    };
    container(inner).padding(24).max_width(560).style(th::modal).into()
}

fn error_text(e: Option<&str>) -> El<'_> {
    match e {
        Some(e) => text(e).size(13).style(|t: &Theme| text::Style { color: Some(c(t).danger) }).into(),
        None => Space::new().into(),
    }
}

// ---------------------------------------------------------------- formatting

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn fmt_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

pub fn fmt_duration(s: u64) -> String {
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {}s", s / 60, s % 60),
        3600..86400 => format!("{}h {}m", s / 3600, (s % 3600) / 60),
        _ => format!("{}d {}h", s / 86400, (s % 86400) / 3600),
    }
}

fn list<T: ToString>(v: &[T]) -> String {
    if v.is_empty() { "—".into() } else { v.iter().map(T::to_string).collect::<Vec<_>>().join(", ") }
}

fn short_key(k: &str) -> String {
    if k.len() > 12 { format!("{}…", &k[..12]) } else { k.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KB");
        assert_eq!(fmt_duration(59), "59s");
        assert_eq!(fmt_duration(3661), "1h 1m");
    }
}
