use crate::app::view::card;
use crate::app::{App, Message};
use crate::config::Secret;
use iced::widget::{button, column, row, text, text_input};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn network_page(&self) -> Element<'_, Message> {
        let editable = self.editable();
        let socks = text_input("1080", &self.proxies.socks_port)
            .on_input_maybe(editable.then_some(Message::SocksPort));
        let http = text_input("1081", &self.proxies.http_port)
            .on_input_maybe(editable.then_some(Message::HttpPort));
        #[cfg(windows)]
        let system_proxy = button(if self.proxies.system_proxy {
            "Disable automatic system proxy"
        } else {
            "Enable automatic system proxy"
        })
        .on_press_maybe(editable.then_some(Message::SystemProxy(!self.proxies.system_proxy)));
        #[cfg(not(windows))]
        let system_proxy =
            text("Optional loopback proxies can be configured in individual applications.")
                .size(14);

        let tun_controls = column![
            text("System tunnel").size(22),
            text_input("Automatic egress (optional interface override)", &self.proxies.tun.outbound_interface)
                .on_input_maybe(editable.then_some(Message::TunOutboundInterface)),
            button(if self.proxies.tun.enabled {
                "Disable system tunnel"
            } else {
                "Enable system tunnel"
            })
            .on_press_maybe(editable.then_some(Message::TunEnabled(!self.proxies.tun.enabled))),
            button(if self.proxies.tun.automatic {
                "Use manual system routes"
            } else {
                "Use automatic routes and DNS"
            })
            .on_press_maybe(
                (editable && cfg!(any(windows, target_os = "linux", target_os = "macos")))
                    .then_some(Message::TunAutomatic(!self.proxies.tun.automatic)),
            ),
            button(if self.proxies.tun.ipv6 {
                "Disable IPv6"
            } else {
                "Enable IPv6"
            })
            .on_press_maybe(editable.then_some(Message::TunIpv6(!self.proxies.tun.ipv6))),
            text("Automatic mode generates virtual addresses for each connection. IPv6 requires MTU >= 1280 and physical IPv6 egress. Manual mode requires explicit addresses and routes in configuration.").size(13),
            text("Requires administrator/root privileges. Automatic mode supports Windows, Linux and macOS; Linux requires iproute2 and systemd-resolved. Windows requires a trusted wintun.dll beside the executable. Route capture alone is not a kill switch.").size(13),
        ]
        .spacing(8);

        #[cfg(target_os = "linux")]
        let tun_controls = tun_controls
            .push(
                button(if self.proxies.tun.kill_switch {
                    "Disable Kill Switch"
                } else {
                    "Enable Kill Switch"
                })
                .on_press_maybe(
                    (editable && self.proxies.tun.enabled && self.proxies.tun.automatic)
                        .then_some(Message::TunKillSwitch(!self.proxies.tun.kill_switch)),
                ),
            )
            .push(text("Linux nftables: blocks ordinary non-tunnel output during connection and recovery. A crash can leave the filter installed; see recovery instructions.").size(13));

        let local = column![
            text("Optional loopback proxies").size(22),
            button(if self.proxies.local_proxy {
                "Disable HTTP/SOCKS5 listeners"
            } else {
                "Enable HTTP/SOCKS5 listeners"
            })
            .on_press_maybe(editable.then_some(Message::LocalProxy(!self.proxies.local_proxy))),
            text("The system tunnel does not need these ports.").size(13),
            row![
                column![text("SOCKS5 (TCP / UDP)"), socks].spacing(6),
                column![text("HTTP (TCP)"), http].spacing(6),
            ]
            .spacing(12),
            text("Use equal ports for mixed HTTP/SOCKS5. Listeners bind to 127.0.0.1 only."),
            text("Local proxy authentication (HTTP and SOCKS5)"),
            text_input("Username (optional)", &self.local_username)
                .on_input_maybe(editable.then_some(Message::LocalUsername)),
            text_input("Password (optional)", &self.local_password.0)
                .secure(true)
                .on_input_maybe(editable.then_some(|value| Message::LocalPassword(Secret(value)))),
            button("Apply local authentication")
                .on_press_maybe(editable.then_some(Message::ApplyLocalAuth)),
            text("Blank username and password disable authentication. SOCKS5 UDP uses a private relay port returned by UDP ASSOCIATE. Proxy clients must supply credentials themselves.").size(13),
            system_proxy,
        ].spacing(10);
        column![card(tun_controls), card(local)]
            .spacing(14)
            .width(Fill)
            .into()
    }
}
