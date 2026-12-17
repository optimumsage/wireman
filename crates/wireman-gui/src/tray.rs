//! System tray / menu bar icon with a quick-connect menu.
//!
//! macOS / Windows: native tray via `tray-icon` (created on the UI thread once
//! the event loop runs). Linux: StatusNotifierItem over D-Bus (ksni backend),
//! no GTK required.

use std::sync::{Mutex, OnceLock};

use iced::futures::channel::mpsc;
use iced::futures::{Stream, StreamExt, stream};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wireman_core::ProfileId;

#[derive(Debug, Clone)]
pub enum Cmd {
    Toggle(ProfileId),
    DisconnectAll,
    Open,
    Quit,
    /// Install the available update.
    Update,
}

/// One entry of the tray menu.
#[derive(Clone, PartialEq)]
pub struct Entry {
    pub id: ProfileId,
    pub name: String,
    pub active: bool,
    pub connected: bool,
}

/// Command channel. Created on first use by either side, so the iced
/// subscription (built at startup) and the tray (created later, lazily on the
/// UI thread) always share the same channel.
struct Chan {
    tx: mpsc::UnboundedSender<Cmd>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<Cmd>>>,
}

fn chan() -> &'static Chan {
    static CHAN: OnceLock<Chan> = OnceLock::new();
    CHAN.get_or_init(|| {
        let (tx, rx) = mpsc::unbounded();
        Chan { tx, rx: Mutex::new(Some(rx)) }
    })
}

pub struct Tray {
    icon: TrayIcon,
    /// What the menu currently shows, to rebuild only on change.
    shown: Option<(Vec<Entry>, bool, Option<String>)>,
}

impl Tray {
    /// Create the tray. Returns `None` when the platform has no tray host.
    pub fn new() -> Option<Self> {
        let tx = chan().tx.clone();
        let menu_tx = tx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
            let id = e.id().0.as_str();
            let cmd = match id {
                "open" => Cmd::Open,
                "quit" => Cmd::Quit,
                "update" => Cmd::Update,
                "disconnect_all" => Cmd::DisconnectAll,
                other => match other.strip_prefix("toggle:") {
                    Some(p) => Cmd::Toggle(p.to_string()),
                    None => return,
                },
            };
            let _ = menu_tx.unbounded_send(cmd);
        })));
        // Left click opens the window on Windows/Linux (macOS shows the menu).
        if !cfg!(target_os = "macos") {
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    let _ = tx.unbounded_send(Cmd::Open);
                }
            }));
        }

        let builder = TrayIconBuilder::new().with_tooltip("Wireman");
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(icon(false));
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(icon(false));
        let icon = builder
            .with_menu(Box::new(Menu::new()))
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .build();
        match icon {
            Ok(icon) => {
                eprintln!("wireman: tray icon created");
                Some(Self { icon, shown: None })
            }
            Err(e) => {
                eprintln!("wireman: tray unavailable: {e}");
                None
            }
        }
    }

    /// Refresh icon, tooltip and menu if anything changed.
    pub fn update(&mut self, entries: Vec<Entry>, service_up: bool, update: Option<String>) {
        let key = (entries, service_up, update);
        if self.shown.as_ref() == Some(&key) {
            return;
        }
        let (entries, service_up, update) = &key;
        let connected: Vec<&Entry> = entries.iter().filter(|e| e.connected).collect();
        let any_active = entries.iter().any(|e| e.active);

        let menu = Menu::new();
        let status = if !service_up {
            "Service not running".to_string()
        } else if connected.is_empty() {
            if any_active { "Connecting…".into() } else { "Not connected".into() }
        } else {
            format!("Connected: {}", connected.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(", "))
        };
        let _ = menu.append(&MenuItem::with_id("status", &status, false, None));
        let _ = menu.append(&PredefinedMenuItem::separator());
        if entries.is_empty() && *service_up {
            let _ = menu.append(&MenuItem::with_id("none", "No tunnels", false, None));
        }
        for e in entries {
            let _ = menu.append(&CheckMenuItem::with_id(format!("toggle:{}", e.id), &e.name, *service_up, e.active, None));
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id("disconnect_all", "Disconnect all", any_active, None));
        let _ = menu.append(&MenuItem::with_id("open", "Open Wireman", true, None));
        if let Some(v) = update {
            let _ = menu.append(&MenuItem::with_id("update", format!("Update to {v}…"), true, None));
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id("quit", "Quit", true, None));

        self.icon.set_menu(Some(Box::new(menu)));
        #[cfg(target_os = "macos")]
        let _ = self.icon.set_icon_templated(Some(icon(!connected.is_empty())));
        #[cfg(not(target_os = "macos"))]
        let _ = self.icon.set_icon(Some(icon(!connected.is_empty())));
        let _ = self.icon.set_tooltip(Some(format!("Wireman — {status}")));
        self.shown = Some(key);
    }
}

/// Stream of tray commands for an iced subscription.
pub fn events() -> impl Stream<Item = Cmd> {
    match chan().rx.lock().unwrap().take() {
        Some(rx) => rx.left_stream(),
        None => stream::pending().right_stream(),
    }
}

/// Tray icons, pre-rendered from assets/icons (tools/icons/generate.py) as
/// raw 44x44 RGBA so no image decoder ships in the app. On macOS the menu bar
/// gets monochrome template images that the system tints for light/dark.
#[cfg(target_os = "macos")]
const ICONS: [&[u8]; 2] = [
    include_bytes!("../../../assets/icons/rgba/tray-template-idle-44.rgba"),
    include_bytes!("../../../assets/icons/rgba/tray-template-connected-44.rgba"),
];
#[cfg(not(target_os = "macos"))]
const ICONS: [&[u8]; 2] = [
    include_bytes!("../../../assets/icons/rgba/tray-idle-44.rgba"),
    include_bytes!("../../../assets/icons/rgba/tray-connected-44.rgba"),
];
const ICON_PX: u32 = 44;

fn icon(connected: bool) -> Icon {
    Icon::from_rgba(ICONS[connected as usize].to_vec(), ICON_PX, ICON_PX).expect("valid icon")
}

/// Window / taskbar icon (128x128 RGBA).
pub const WINDOW_ICON: &[u8] = include_bytes!("../../../assets/icons/rgba/window-128.rgba");

#[cfg(test)]
mod tests {
    #[test]
    fn icons_have_expected_size() {
        for i in super::ICONS {
            assert_eq!(i.len() as u32, super::ICON_PX * super::ICON_PX * 4);
        }
        assert_eq!(super::WINDOW_ICON.len(), 128 * 128 * 4);
    }
}
