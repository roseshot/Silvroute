use crate::app::view::card;
use crate::app::{App, Message, Status};
use crate::service::Worker;
use iced::widget::{button, column, pick_list, row, text, text_input};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn routing_page(&self) -> Element<'_, Message> {
        let editable = self.editable();
        let default_route: Element<'_, Message> = if editable {
            pick_list(
                [
                    crate::routing::DefaultRoute::Proxy,
                    crate::routing::DefaultRoute::Direct,
                ],
                Some(self.proxies.routing.default),
                Message::DefaultRoute,
            )
            .into()
        } else {
            text(format!("Default route: {}", self.proxies.routing.default)).into()
        };
        let database: Element<'_, Message> = if editable {
            pick_list(
                crate::geoip::Database::ALL,
                Some(self.proxies.routing.geoip_database),
                Message::GeoipDatabase,
            )
            .into()
        } else {
            text(format!(
                "GeoIP database: {}",
                self.proxies.routing.geoip_database
            ))
            .into()
        };
        let routing_controls = column![
            text("Routing policy").size(22),
            row![
                button(if self.proxies.routing.enabled {
                    "Disable routing"
                } else {
                    "Enable routing"
                })
                .on_press_maybe(
                    editable.then_some(Message::RoutingEnabled(!self.proxies.routing.enabled))
                ),
                button("Update routing databases")
                    .on_press_maybe(editable.then_some(Message::UpdateRules)),
            ]
            .spacing(8),
            default_route,
            button(if self.proxies.routing.direct_geoip {
                "Direct domain GeoIP: on (CN)"
            } else {
                "Direct domain GeoIP: off"
            })
            .on_press_maybe(
                editable.then_some(Message::DirectGeoip(!self.proxies.routing.direct_geoip))
            ),
            database,
            text("Direct DNS first; CN IP direct, other public IP proxy.").size(13),
            text("MMDB: resources/geoip.mmdb (local file).").size(13),
            text("Direct GeoSite categories"),
            text_input("geosite:cn", &self.direct_rules)
                .on_input_maybe(editable.then_some(Message::DirectRules)),
            text("Proxy GeoSite categories"),
            text_input("geosite:geolocation-!cn", &self.proxy_rules)
                .on_input_maybe(editable.then_some(Message::ProxyRules)),
            button("Apply categories").on_press_maybe(editable.then_some(Message::ApplyRules)),
        ]
        .spacing(10);
        column![
            card(routing_controls),
            card(
                column![
                    text("Routing diagnostics").size(20),
                    text(
                        self.worker
                            .as_ref()
                            .and_then(Worker::route_summary)
                            .unwrap_or_else(|| "Route diagnostics inactive".into())
                    )
                    .size(14),
                    text(
                        self.worker
                            .as_ref()
                            .and_then(Worker::learning_summary)
                            .unwrap_or_else(|| "Learner inactive".into())
                    )
                    .size(14),
                    button("Reset learning history").on_press_maybe(
                        (self.status == Status::Running
                            && self.pending_switch.is_none()
                            && self.proxies.routing.adaptive.enabled)
                            .then_some(Message::ResetLearning)
                    ),
                ]
                .spacing(10)
            )
        ]
        .spacing(14)
        .width(Fill)
        .into()
    }
}
