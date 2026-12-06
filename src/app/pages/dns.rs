use crate::app::view::card;
use crate::app::{App, Message};
use iced::widget::{button, column, text, text_input};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn dns_page(&self) -> Element<'_, Message> {
        let editable = self.editable();
        let dns_controls = column![
            text("Loopback DNS listener").size(22),
            button(if self.proxies.dns.enabled {
                "Disable loopback DNS"
            } else {
                "Enable loopback DNS"
            })
            .on_press_maybe(editable.then_some(Message::DnsEnabled(!self.proxies.dns.enabled))),
            text(format!("Loopback port: {}", self.proxies.dns.port)),
            text("TUN always intercepts captured TCP/UDP port 53 using the same DNS policy.").size(13),
            text("Direct DNS EDNS Client Subnet"),
            text_input("Default (no ECS override)", &self.direct_ecs)
                .on_input_maybe(editable.then_some(Message::DirectEcs)),
            text("Proxy DNS EDNS Client Subnet"),
            text_input("Default (no ECS override)", &self.proxy_ecs)
                .on_input_maybe(editable.then_some(Message::ProxyEcs)),
            button("Apply client subnets").on_press_maybe(editable.then_some(Message::ApplyEcs)),
            text("IPv4 or IPv6 CIDR. Each resolver receives only its configured subnet. Blank sends no ECS.")
                .size(13),
            text("Configure upstream DNS endpoints in config.toml. Only automatic TUN mode configures system DNS.")
                .size(13),
        ]
        .spacing(8);

        column![
            card(
                column![
                    text("Upstream resolvers").size(20),
                    text(format!("Direct DNS: {}", self.proxies.dns.direct)),
                    text(format!("Proxy DNS: {}", self.proxies.dns.remote)),
                ]
                .spacing(10)
            ),
            card(dns_controls),
        ]
        .spacing(14)
        .width(Fill)
        .into()
    }
}
