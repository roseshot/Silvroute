use crate::app::ThemeChoice;
use crate::app::view::card;
use crate::app::{App, Message};
use iced::widget::{button, column, pick_list, text};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn settings_page(&self) -> Element<'_, Message> {
        let editable = self.editable();
        #[cfg(windows)]
        let startup_controls = column![
            text("Startup").size(22),
            button(if self.login_registered {
                "Disable launch on login"
            } else {
                "Launch on login"
            })
            .on_press_maybe(editable.then_some(Message::StartOnLogin(!self.login_registered))),
            button(if self.proxies.start_minimized {
                "Show window on login"
            } else {
                "Hide to tray on login"
            })
            .on_press_maybe(
                editable.then_some(Message::StartMinimized(!self.proxies.start_minimized))
            ),
            button(if self.proxies.start_proxy_on_login {
                "Do not connect on login"
            } else {
                "Connect on login"
            })
            .on_press_maybe(editable.then_some(Message::StartProxyOnLogin(
                !self.proxies.start_proxy_on_login
            ))),
        ]
        .spacing(8);
        #[cfg(not(windows))]
        let startup_controls = column![
            button(if self.proxies.start_proxy_on_login {
                "Do not connect with --startup"
            } else {
                "Connect with --startup"
            })
            .on_press_maybe(editable.then_some(Message::StartProxyOnLogin(
                !self.proxies.start_proxy_on_login
            ))),
            text("Use your desktop's startup launcher to run silvroute --startup.").size(13),
        ]
        .spacing(8);

        #[cfg(windows)]
        let platform_controls = column![
            button("Open Windows proxy settings").on_press(Message::ProxySettings),
            text("Automatic system proxy is opt-in. Original Windows LAN settings are restored when the local service stops.").size(14),
        ]
        .spacing(8);
        #[cfg(not(windows))]
        let platform_controls = text(
            "Automatic system proxy and tray integration are not implemented on this platform.",
        )
        .size(14);

        column![
            card(column![
                text("Appearance").size(20),
                pick_list(ThemeChoice::ALL, Some(self.theme), Message::Theme),
                text("Appearance follows the system by default. Changes apply to this session.").size(13),
            ].spacing(10)),
            card(column![text("Startup and desktop").size(20), startup_controls, platform_controls].spacing(10)),
            card(column![
                text("Configuration").size(20),
                button("Save configuration").on_press_maybe(editable.then_some(Message::SaveProfile)),
                button("Load configuration").on_press_maybe(editable.then_some(Message::LoadProfile)),
                button("Delete saved configuration").on_press_maybe(editable.then_some(Message::DeleteProfile)),
                text("Save once to enable auto-save. Server records and local credentials are authenticated-encrypted; keep the account key and configuration private.").size(13),
            ].spacing(10)),
            card(column![
                text("Application").size(20),
                button("Hide to tray").on_press_maybe((self.has_tray() && !self.quitting).then_some(Message::Hide)),
                button("Quit").on_press(Message::Quit),
                text(concat!("Silvroute ", env!("CARGO_PKG_VERSION"), " · Iced / tiny-skia")).size(13),
            ].spacing(10)),
        ].spacing(14).width(Fill).into()
    }
}
