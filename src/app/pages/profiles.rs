use crate::app::view::card;
use crate::app::{App, Message, Status};
use crate::config::{METHODS, Secret};
use iced::widget::{button, column, pick_list, row, text, text_input};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn profiles_page(&self) -> Element<'_, Message> {
        let editable = self.editable();
        let mut name = text_input("Proxy name", &self.name);
        let mut address = text_input("example.org:8388", &self.profile.address);
        let mut password = text_input("Password or key", &self.profile.password.0).secure(true);
        let mut share = text_input("ss://...", &self.share_url.0).secure(true);
        if editable {
            name = name.on_input(Message::Name);
            address = address.on_input(Message::Address);
            password = password.on_input(|value| Message::Password(Secret(value)));
            share = share.on_input(|value| Message::ShareUrl(Secret(value)));
        }

        let import = button("Import URI").on_press_maybe(editable.then_some(Message::Import));
        let method: Element<'_, Message> = if editable {
            pick_list(METHODS, Some(self.profile.method), Message::Method).into()
        } else {
            text(self.profile.method).into()
        };

        let selectable =
            editable || (self.status == Status::Running && self.pending_switch.is_none());
        let mut proxy_rows = column![].spacing(6);
        for proxy in &self.proxies.proxies {
            let selected = Some(proxy.id) == self.proxies.selected;
            let label = if self.pending_switch == Some(proxy.id) {
                "Switching"
            } else if selected {
                "Selected"
            } else {
                "Select"
            };
            proxy_rows = proxy_rows.push(
                row![
                    button(label).on_press_maybe(
                        (selectable && !selected).then_some(Message::SelectProxy(proxy.id))
                    ),
                    column![text(&proxy.name), text(&proxy.profile.address).size(13)].width(Fill),
                    text(proxy.profile.method).size(12),
                    text(self.latency.get(&proxy.id).map_or("—", String::as_str)).size(12),
                    button("Tunnel test")
                        .on_press_maybe(editable.then_some(Message::TestProxy(proxy.id))),
                ]
                .spacing(8),
            );
        }
        let has_selected = editable && self.proxies.selected.is_some();

        if self.proxies.proxies.is_empty() {
            proxy_rows = proxy_rows
                .push(text("No profiles yet. Import an SS URI or add one below.").size(14));
        }
        let subscriptions = column![
            text("Subscriptions").size(20),
            text_input("HTTPS subscription URL", &self.subscription_url.0)
                .secure(true)
                .on_input_maybe(
                    editable.then_some(|value| Message::SubscriptionUrl(Secret(value)))
                ),
            row![
                button("Import subscription")
                    .on_press_maybe(editable.then_some(Message::FetchSubscription)),
                button("Refresh selected").on_press_maybe(
                    (editable
                        && self
                            .proxies
                            .active()
                            .is_some_and(|p| p.subscription.is_some()))
                    .then_some(Message::RefreshSubscription)
                ),
            ]
            .spacing(8),
            text(
                if self.maintenance == Some(crate::app::Maintenance::Subscription) {
                    "Downloading..."
                } else {
                    "Import or refresh profiles while disconnected."
                }
            )
            .size(13),
        ]
        .spacing(10);
        let list = column![
            text("Connection profiles").size(20),
            proxy_rows,
            text("Tunnel tests require disconnection; one maintenance operation at a time.")
                .size(13),
            row![
                button("Duplicate").on_press_maybe(has_selected.then_some(Message::DuplicateProxy)),
                button("Copy URL").on_press_maybe(has_selected.then_some(Message::Export)),
                button("Remove").on_press_maybe(has_selected.then_some(Message::RemoveProxy)),
                button("Up").on_press_maybe(has_selected.then_some(Message::MoveProxy(true))),
                button("Down").on_press_maybe(has_selected.then_some(Message::MoveProxy(false))),
            ]
            .spacing(8),
        ]
        .spacing(12);
        let plugin_status = match &self.profile.plugin {
            Some(plugin) if plugin.executable.is_some() => format!(
                "Client plugin: {} (locally configured; non-TUN only)",
                plugin.name
            ),
            Some(plugin) => format!(
                "Client plugin: {} (authorize in config.toml; non-TUN only)",
                plugin.name
            ),
            None => "Client plugin: none".into(),
        };
        let editor = column![
            row![share, import].spacing(8),
            text("Profile editor").size(22),
            name,
            text("Server address"),
            address,
            text("Password / AEAD-2022 key"),
            password,
            text("Encryption method"),
            method,
            text(plugin_status).size(13),
            row![
                button("New draft").on_press_maybe(editable.then_some(Message::NewDraft)),
                button("Add").on_press_maybe(editable.then_some(Message::AddProxy)),
                button("Apply edits").on_press_maybe(has_selected.then_some(Message::UpdateProxy)),
            ]
            .spacing(8),
        ]
        .spacing(10);
        column![card(list), card(editor), card(subscriptions)]
            .spacing(14)
            .width(Fill)
            .into()
    }
}
