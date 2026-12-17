//! Developer-only screenshot automation (feature `dev`).
//! `WIREMAN_SHOT=out.png WIREMAN_SHOT_STEPS=settings,advanced wireman`
//! applies the steps, captures the window and exits.

use iced::{Task, window};

use crate::app::{Message, Tab};

pub fn steps() -> Vec<Message> {
    let Ok(s) = std::env::var("WIREMAN_SHOT_STEPS") else { return vec![] };
    s.split(',')
        .filter_map(|st| {
            Some(match st.trim() {
                "settings" => Message::ShowSettings,
                "advanced" => Message::Advanced(true),
                "basic" => Message::Advanced(false),
                "create" => Message::OpenCreate,
                "dark" => Message::ThemePref(crate::prefs::ThemePref::Dark),
                "light" => Message::ThemePref(crate::prefs::ThemePref::Light),
                "connect" => Message::DevConnectSelected,
                "tab:bypass" => Message::SetTab(Tab::Bypass),
                "tab:config" => Message::SetTab(Tab::Configuration),
                "tab:logs" => Message::SetTab(Tab::Logs),
                "tab:overview" => Message::SetTab(Tab::Overview),
                // Pretend a release is available (exercises the banner and settings UI).
                "fakeupdate" => Message::UpdateChecked(
                    Ok(Some(wireman_core::update::Update {
                        version: "9.9.9".into(),
                        notes_url: wireman_core::update::RELEASES_URL.into(),
                        asset: None,
                    })),
                    false,
                ),
                other if other.starts_with("select:") => Message::DevSelectIndex(other[7..].parse().ok()?),
                _ => return None,
            })
        })
        .collect()
}

pub fn capture(id: Option<window::Id>) -> Task<Message> {
    let Ok(path) = std::env::var("WIREMAN_SHOT") else { return Task::none() };
    // Let a fresh frame be drawn first: text editors hold weak buffer handles
    // that a re-layout (from the message that triggered us) invalidates.
    Task::future(async { std::thread::sleep(std::time::Duration::from_millis(400)) })
        .then(move |_| match id {
            Some(id) => window::screenshot(id),
            None => Task::none(),
        })
        .map(move |shot| {
        let img = image::RgbaImage::from_raw(shot.size.width, shot.size.height, shot.rgba.to_vec());
        if let Some(img) = img {
            let _ = img.save(&path);
        }
        Message::DevExit
    })
}
