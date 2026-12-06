//! Connection-first dashboard. All numbers originate in the current worker.
use crate::app::view::card;
use crate::app::{App, Message, Page, Status};
use iced::widget::{Space, button, column, container, row, text};
use iced::{Element, Fill, alignment};

fn metric<'a>(
    title: &'static str,
    rate: f64,
    total: u64,
    samples: impl Iterator<Item = &'a f64> + Clone,
) -> Element<'a, Message> {
    let peak = samples.clone().copied().fold(1.0_f64, f64::max);
    let mut bars = row![]
        .spacing(2)
        .align_y(alignment::Vertical::Bottom)
        .height(44);
    for sample in samples {
        let height = (sample / peak * 42.0).clamp(1.0, 42.0) as f32;
        bars = bars.push(container(Space::new()).height(height).width(Fill).style(
            |theme: &iced::Theme| container::Style {
                background: Some(theme.palette().primary.into()),
                ..Default::default()
            },
        ));
    }
    card(
        column![
            text(title).size(14),
            text(format!("{}/s", crate::traffic::units(rate))).size(27),
            bars,
            text(format!("Total: {}", crate::traffic::units(total as f64))).size(12),
        ]
        .spacing(8),
    )
    .into()
}

fn detail<'a>(label: &'static str, value: String) -> Element<'a, Message> {
    row![
        text(label).size(13).width(145),
        text(value).size(14).width(Fill)
    ]
    .spacing(8)
    .into()
}

impl App {
    pub(in crate::app) fn overview(&self) -> Element<'_, Message> {
        let action = if self.worker.is_some() {
            button("Disconnect")
                .style(button::secondary)
                .on_press_maybe((self.status != Status::Stopping).then_some(Message::Stop))
        } else if self.proxies.selected.is_none() {
            button("Add a profile").on_press(Message::Navigate(Page::Profiles))
        } else {
            button("Connect").on_press_maybe(self.editable().then_some(Message::Start))
        };
        let displayed = self
            .pending_switch
            .and_then(|id| self.proxies.get(id))
            .or_else(|| self.proxies.active());
        let (profile, address) = displayed.map_or(
            (
                "No profile selected",
                "Import or add a Shadowsocks connection",
            ),
            |proxy| (proxy.name.as_str(), proxy.profile.address.as_str()),
        );
        let session = self.session.as_ref();
        let uptime = session.map_or_else(
            || "—".into(),
            |info| {
                let elapsed = info.started.elapsed().as_secs();
                format!(
                    "{:02}:{:02}:{:02}",
                    elapsed / 3600,
                    elapsed / 60 % 60,
                    elapsed % 60
                )
            },
        );
        let tunnel = session.and_then(|info| info.tunnel.as_ref());
        let protection = if !cfg!(target_os = "linux") {
            "Unavailable on this platform"
        } else if !self.proxies.tun.kill_switch {
            "Off"
        } else if session.is_some_and(|info| info.protected) {
            "Active"
        } else {
            match self.status {
                Status::Idle => "Configured; inactive",
                #[cfg(target_os = "linux")]
                Status::Blocked => "Retained after failure",
                _ => "Configured; connection changing",
            }
        };
        let none = || "—".into();
        let hero = column![
            text(self.status_label())
                .size(30)
                .style(move |theme: &iced::Theme| {
                    iced::widget::text::Style {
                        color: Some(match self.status {
                            Status::Running => theme.palette().success,
                            Status::Starting => theme.palette().primary,
                            Status::Reconnecting => theme.palette().warning,
                            #[cfg(target_os = "linux")]
                            Status::Blocked => theme.palette().danger,
                            _ => theme.palette().text,
                        }),
                    }
                }),
            text(if self.status == Status::Running {
                "Local ingress ready. Remote reachability is not verified."
            } else {
                "System network connection"
            })
            .size(14),
            text(uptime).size(22),
            action.padding([12, 28]).width(220),
        ]
        .align_x(alignment::Horizontal::Center)
        .width(Fill)
        .spacing(12);
        column![
            card(hero),
            card(
                row![
                    column![
                        text(if self.pending_switch.is_some() {
                            "Switching to"
                        } else {
                            "Selected profile"
                        })
                        .size(12),
                        text(profile).size(20),
                        text(address).size(13)
                    ]
                    .spacing(5)
                    .width(Fill),
                    button("Manage")
                        .style(button::secondary)
                        .on_press(Message::Navigate(Page::Profiles)),
                ]
                .align_y(alignment::Vertical::Center)
            ),
            text("Proxy transport · current generation").size(14),
            row![
                metric(
                    "Download",
                    self.traffic.rx_rate,
                    self.traffic.rx,
                    self.traffic.history.iter().map(|sample| &sample.1)
                ),
                metric(
                    "Upload",
                    self.traffic.tx_rate,
                    self.traffic.tx,
                    self.traffic.history.iter().map(|sample| &sample.0)
                ),
            ]
            .spacing(12),
            card(
                column![
                    text("Connection details").size(20),
                    detail(
                        "TUN interface",
                        tunnel.and_then(|t| t.name.clone()).unwrap_or_else(none)
                    ),
                    detail("IPv4", tunnel.map_or_else(none, |t| t.ipv4.clone())),
                    detail(
                        "IPv6",
                        tunnel.and_then(|t| t.ipv6.clone()).unwrap_or_else(none)
                    ),
                    detail(
                        "Physical interface",
                        tunnel.map_or_else(none, |t| t.egress.clone())
                    ),
                    detail("MTU", tunnel.map_or_else(none, |t| t.mtu.to_string())),
                    detail(
                        "DNS peer",
                        tunnel.and_then(|t| t.dns_peer.clone()).unwrap_or_else(none)
                    ),
                    detail("Kill Switch", protection.into()),
                ]
                .spacing(10)
            ),
        ]
        .spacing(14)
        .width(Fill)
        .into()
    }
}
