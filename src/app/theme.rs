//! Silvroute appearance tokens. System mode uses Iced's platform theme.
use iced::{Color, Theme, theme::Palette, widget::container};
use std::sync::OnceLock;

pub(super) fn light() -> Theme {
    static THEME: OnceLock<Theme> = OnceLock::new();
    THEME
        .get_or_init(|| {
            Theme::custom(
                "Silvroute Light",
                Palette {
                    background: Color::from_rgb8(245, 247, 250),
                    text: Color::from_rgb8(23, 32, 51),
                    primary: Color::from_rgb8(37, 99, 235),
                    success: Color::from_rgb8(25, 122, 81),
                    warning: Color::from_rgb8(154, 98, 12),
                    danger: Color::from_rgb8(185, 42, 42),
                },
            )
        })
        .clone()
}

pub(super) fn dark() -> Theme {
    static THEME: OnceLock<Theme> = OnceLock::new();
    THEME
        .get_or_init(|| {
            Theme::custom(
                "Silvroute Dark",
                Palette {
                    background: Color::from_rgb8(16, 20, 28),
                    text: Color::from_rgb8(237, 242, 250),
                    primary: Color::from_rgb8(139, 185, 255),
                    success: Color::from_rgb8(103, 203, 160),
                    warning: Color::from_rgb8(225, 178, 91),
                    danger: Color::from_rgb8(244, 123, 123),
                },
            )
        })
        .clone()
}

pub(super) fn card(theme: &Theme) -> container::Style {
    let mut style = container::bordered_box(theme);
    style.border.radius = 12.0.into();
    style
}
