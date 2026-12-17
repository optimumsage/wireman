//! Visual design: a small set of colours and style functions. Everything is
//! derived from the active light/dark mode so both themes stay consistent.

use iced::widget::{button, container, pick_list, scrollable, text_editor, text_input, toggler};
use iced::{Background, Border, Color, Shadow, Theme, Vector, border, color};

pub struct Colors {
    pub bg: Color,
    pub sidebar: Color,
    pub card: Color,
    pub card_hover: Color,
    pub border: Color,
    pub text: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub success: Color,
    pub success_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub input: Color,
}

pub const DARK: Colors = Colors {
    bg: color!(0x0f1115),
    sidebar: color!(0x14171c),
    card: color!(0x1a1e25),
    card_hover: color!(0x222731),
    border: color!(0x2a303a),
    text: color!(0xe8eaee),
    muted: color!(0x8b93a1),
    accent: color!(0x6c8cff),
    accent_soft: color!(0x6c8cff, 0.16),
    success: color!(0x3dd68c),
    success_soft: color!(0x3dd68c, 0.14),
    danger: color!(0xf2555a),
    danger_soft: color!(0xf2555a, 0.14),
    warning: color!(0xf5b544),
    warning_soft: color!(0xf5b544, 0.14),
    input: color!(0x12151a),
};

pub const LIGHT: Colors = Colors {
    bg: color!(0xf5f6f8),
    sidebar: color!(0xffffff),
    card: color!(0xffffff),
    card_hover: color!(0xf0f2f5),
    border: color!(0xe2e5ea),
    text: color!(0x14171c),
    muted: color!(0x6b7280),
    accent: color!(0x3f63f2),
    accent_soft: color!(0x3f63f2, 0.10),
    success: color!(0x16a865),
    success_soft: color!(0x16a865, 0.10),
    danger: color!(0xdc3a40),
    danger_soft: color!(0xdc3a40, 0.10),
    warning: color!(0xc98a12),
    warning_soft: color!(0xc98a12, 0.12),
    input: color!(0xfafbfc),
};

pub fn c(theme: &Theme) -> &'static Colors {
    if theme.extended_palette().is_dark { &DARK } else { &LIGHT }
}

pub fn make(dark: bool) -> Theme {
    let k = if dark { &DARK } else { &LIGHT };
    Theme::custom(
        if dark { "Wireman Dark" } else { "Wireman Light" },
        iced::theme::Palette {
            background: k.bg,
            text: k.text,
            primary: k.accent,
            success: k.success,
            warning: k.warning,
            danger: k.danger,
        },
    )
}

pub const RADIUS: f32 = 10.0;

// ---------------------------------------------------------------- containers

pub fn sidebar(t: &Theme) -> container::Style {
    let k = c(t);
    container::Style {
        background: Some(k.sidebar.into()),
        border: Border { color: k.border, width: 0.0, radius: 0.0.into() },
        ..Default::default()
    }
}

pub fn page(t: &Theme) -> container::Style {
    container::Style { background: Some(c(t).bg.into()), ..Default::default() }
}

pub fn card(t: &Theme) -> container::Style {
    let k = c(t);
    container::Style {
        background: Some(k.card.into()),
        border: Border { color: k.border, width: 1.0, radius: RADIUS.into() },
        shadow: Shadow { color: Color::from_rgba(0.0, 0.0, 0.0, 0.04), offset: Vector::new(0.0, 1.0), blur_radius: 2.0 },
        ..Default::default()
    }
}

pub fn modal_backdrop(_t: &Theme) -> container::Style {
    container::Style { background: Some(Color::from_rgba(0.0, 0.0, 0.0, 0.45).into()), ..Default::default() }
}

pub fn modal(t: &Theme) -> container::Style {
    let k = c(t);
    container::Style {
        background: Some(k.card.into()),
        border: Border { color: k.border, width: 1.0, radius: 14.0.into() },
        shadow: Shadow { color: Color::from_rgba(0.0, 0.0, 0.0, 0.35), offset: Vector::new(0.0, 12.0), blur_radius: 32.0 },
        ..Default::default()
    }
}

pub fn pill(fg: fn(&Colors) -> Color, bg: fn(&Colors) -> Color) -> impl Fn(&Theme) -> container::Style {
    move |t| {
        let k = c(t);
        container::Style {
            text_color: Some(fg(k)),
            background: Some(bg(k).into()),
            border: border::rounded(999),
            ..Default::default()
        }
    }
}

pub fn banner(kind: Tone) -> impl Fn(&Theme) -> container::Style {
    move |t| {
        let k = c(t);
        let (fg, bg) = kind.colors(k);
        container::Style {
            text_color: Some(fg),
            background: Some(bg.into()),
            border: Border { color: fg.scale_alpha(0.35), width: 1.0, radius: RADIUS.into() },
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Success,
    Warning,
    Danger,
}

impl Tone {
    pub fn colors(self, k: &Colors) -> (Color, Color) {
        match self {
            Tone::Success => (k.success, k.success_soft),
            Tone::Warning => (k.warning, k.warning_soft),
            Tone::Danger => (k.danger, k.danger_soft),
        }
    }
}

pub fn dot(color: fn(&Colors) -> Color) -> impl Fn(&Theme) -> container::Style {
    move |t| container::Style {
        background: Some(color(c(t)).into()),
        border: border::rounded(999),
        ..Default::default()
    }
}

// ---------------------------------------------------------------- buttons

fn btn_base(bg: Option<Color>, fg: Color, border_c: Color) -> button::Style {
    button::Style {
        background: bg.map(Background::Color),
        text_color: fg,
        border: Border { color: border_c, width: if border_c.a > 0.0 { 1.0 } else { 0.0 }, radius: 8.0.into() },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn btn_primary(t: &Theme, s: button::Status) -> button::Style {
    let k = c(t);
    let bg = match s {
        button::Status::Hovered => lighten(k.accent, 0.08),
        button::Status::Pressed => darken(k.accent, 0.08),
        button::Status::Disabled => return btn_base(Some(k.card_hover), k.muted, k.border),
        button::Status::Active => k.accent,
    };
    btn_base(Some(bg), Color::WHITE, Color::TRANSPARENT)
}

pub fn btn_secondary(t: &Theme, s: button::Status) -> button::Style {
    let k = c(t);
    let bg = match s {
        button::Status::Hovered | button::Status::Pressed => k.card_hover,
        _ => k.card,
    };
    let fg = if matches!(s, button::Status::Disabled) { k.muted } else { k.text };
    btn_base(Some(bg), fg, k.border)
}

pub fn btn_ghost(t: &Theme, s: button::Status) -> button::Style {
    let k = c(t);
    let bg = match s {
        button::Status::Hovered | button::Status::Pressed => Some(k.card_hover),
        _ => None,
    };
    btn_base(bg, if matches!(s, button::Status::Disabled) { k.muted } else { k.text }, Color::TRANSPARENT)
}

pub fn btn_danger_ghost(t: &Theme, s: button::Status) -> button::Style {
    let k = c(t);
    let bg = match s {
        button::Status::Hovered | button::Status::Pressed => Some(k.danger_soft),
        _ => None,
    };
    btn_base(bg, k.danger, Color::TRANSPARENT)
}

/// The big connect / disconnect button.
pub fn btn_connect(connected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |t, s| {
        let k = c(t);
        let dark = t.extended_palette().is_dark;
        let mut st = if connected {
            let bg = match s {
                button::Status::Hovered | button::Status::Pressed => k.danger_soft,
                _ => k.card,
            };
            btn_base(Some(bg), k.danger, k.danger.scale_alpha(0.5))
        } else if matches!(s, button::Status::Disabled) {
            btn_base(Some(k.card_hover), k.muted, k.border)
        } else {
            // Dark theme: mint with deep-green text; light theme: deeper green with white text.
            let (base, fg) = if dark { (k.success, color!(0x08291a)) } else { (color!(0x087f50), Color::WHITE) };
            let bg = match s {
                button::Status::Hovered => lighten(base, 0.05),
                button::Status::Pressed => darken(base, 0.06),
                _ => base,
            };
            btn_base(Some(bg), fg, Color::TRANSPARENT)
        };
        st.border.radius = 12.0.into();
        st
    }
}

pub fn sidebar_item(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |t, s| {
        let k = c(t);
        let bg = if selected {
            Some(k.accent_soft)
        } else {
            match s {
                button::Status::Hovered | button::Status::Pressed => Some(k.card_hover),
                _ => None,
            }
        };
        let mut st = btn_base(bg, k.text, Color::TRANSPARENT);
        st.border.radius = 8.0.into();
        st
    }
}

pub fn tab(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |t, s| {
        let k = c(t);
        let bg = if active {
            Some(k.card)
        } else if matches!(s, button::Status::Hovered) {
            Some(k.card_hover)
        } else {
            None
        };
        let mut st = btn_base(bg, if active { k.text } else { k.muted }, if active { k.border } else { Color::TRANSPARENT });
        st.border.radius = 7.0.into();
        st
    }
}

// ---------------------------------------------------------------- inputs

pub fn input(t: &Theme, s: text_input::Status) -> text_input::Style {
    let k = c(t);
    let focused = matches!(s, text_input::Status::Focused { .. });
    text_input::Style {
        background: k.input.into(),
        border: Border { color: if focused { k.accent } else { k.border }, width: 1.0, radius: 8.0.into() },
        icon: k.muted,
        placeholder: k.muted.scale_alpha(0.8),
        value: k.text,
        selection: k.accent.scale_alpha(0.3),
    }
}

pub fn editor(t: &Theme, s: text_editor::Status) -> text_editor::Style {
    let k = c(t);
    let focused = matches!(s, text_editor::Status::Focused { .. });
    text_editor::Style {
        background: k.input.into(),
        border: Border { color: if focused { k.accent } else { k.border }, width: 1.0, radius: 8.0.into() },
        placeholder: k.muted.scale_alpha(0.8),
        value: k.text,
        selection: k.accent.scale_alpha(0.3),
    }
}

pub fn toggle(t: &Theme, s: toggler::Status) -> toggler::Style {
    let mut st = toggler::default(t, s);
    let k = c(t);
    let on = matches!(s, toggler::Status::Active { is_toggled: true } | toggler::Status::Hovered { is_toggled: true });
    st.background = if on { k.accent.into() } else { k.muted.scale_alpha(0.45).into() };
    st.foreground = Color::WHITE.into();
    st
}

pub fn picker(t: &Theme, s: pick_list::Status) -> pick_list::Style {
    let k = c(t);
    let hovered = matches!(s, pick_list::Status::Hovered | pick_list::Status::Opened { .. });
    pick_list::Style {
        text_color: k.text,
        placeholder_color: k.muted,
        handle_color: k.muted,
        background: k.input.into(),
        border: Border { color: if hovered { k.accent } else { k.border }, width: 1.0, radius: 8.0.into() },
    }
}

pub fn scroll(t: &Theme, s: scrollable::Status) -> scrollable::Style {
    let mut st = scrollable::default(t, s);
    let k = c(t);
    for rail in [&mut st.vertical_rail, &mut st.horizontal_rail] {
        rail.background = None;
        rail.border = Border::default();
        rail.scroller.background = k.border.into();
        rail.scroller.border = border::rounded(4);
    }
    st
}

// ---------------------------------------------------------------- helpers

fn lighten(c: Color, a: f32) -> Color {
    Color { r: (c.r + a).min(1.0), g: (c.g + a).min(1.0), b: (c.b + a).min(1.0), a: c.a }
}

fn darken(c: Color, a: f32) -> Color {
    Color { r: (c.r - a).max(0.0), g: (c.g - a).max(0.0), b: (c.b - a).max(0.0), a: c.a }
}
