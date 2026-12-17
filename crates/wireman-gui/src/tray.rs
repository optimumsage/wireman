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
    shown: Option<(Vec<Entry>, bool)>,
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

        let icon = TrayIconBuilder::new()
            .with_tooltip("Wireman")
            .with_icon(icon(false))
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
    pub fn update(&mut self, entries: Vec<Entry>, service_up: bool) {
        let key = (entries, service_up);
        if self.shown.as_ref() == Some(&key) {
            return;
        }
        let (entries, service_up) = &key;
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
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id("quit", "Quit", true, None));

        self.icon.set_menu(Some(Box::new(menu)));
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

fn icon(connected: bool) -> Icon {
    let (px, n) = icon_rgba(connected);
    Icon::from_rgba(px, n, n).expect("valid icon")
}

fn icon_rgba(connected: bool) -> (Vec<u8>, u32) {
    use crate::logo::{ACCENT, Badge, MUTED, rgba};
    const N: u32 = 44;
    let px = if connected { rgba(N, ACCENT, Badge::Connected) } else { rgba(N, MUTED, Badge::None) };
    (px, N)
}

#[cfg(all(test, feature = "dev"))]
mod tests {
    #[test]
    fn dump_icons() {
        if let Ok(dir) = std::env::var("WIREMAN_ICON_DIR") {
            for c in [false, true] {
                let (px, n) = super::icon_rgba(c);
                let img = image::RgbaImage::from_raw(n, n, px).unwrap();
                let img = image::imageops::resize(&img, n * 6, n * 6, image::imageops::FilterType::Nearest);
                img.save(format!("{dir}/tray-{c}.png")).unwrap();
            }
        }
    }
}
