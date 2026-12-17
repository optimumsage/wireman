// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod autostart;
mod bridge;
mod logo;
#[cfg(feature = "dev")]
mod devshot;
mod prefs;
mod service;
mod theme;
mod tray;
mod view;

use iced::{Size, window};

fn main() -> iced::Result {
    iced::daemon(app::App::boot, app::App::update, view::view)
        .title(|_: &app::App, _| "Wireman".to_string())
        .theme(|a: &app::App, _| a.theme())
        .subscription(app::App::subscription)
        .font(include_bytes!("../fonts/Inter-Regular.ttf").as_slice())
        .font(include_bytes!("../fonts/Inter-SemiBold.ttf").as_slice())
        .font(include_bytes!("../fonts/Inter-Bold.ttf").as_slice())
        .default_font(view::INTER)
        .antialiasing(true)
        .run()
}

pub fn window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(960.0, 640.0),
        min_size: Some(Size::new(760.0, 520.0)),
        icon: icon(),
        exit_on_close_request: true,
        ..Default::default()
    }
}

fn icon() -> Option<window::Icon> {
    window::icon::from_rgba(logo::rgba(128, logo::ACCENT, logo::Badge::None), 128, 128).ok()
}
