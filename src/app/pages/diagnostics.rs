use crate::app::view::card;
use crate::app::{App, Message, Status};
use crate::service::Worker;
use iced::widget::{button, column, text};
use iced::{Element, Fill};

impl App {
    pub(in crate::app) fn diagnostics_page(&self) -> Element<'_, Message> {
        let diagnostics = column![
            text(
                self.worker
                    .as_ref()
                    .and_then(Worker::route_summary)
                    .unwrap_or_else(|| "Route diagnostics inactive".into())
            )
            .size(13),
            text(
                self.worker
                    .as_ref()
                    .and_then(Worker::learning_summary)
                    .unwrap_or_else(|| "Learner inactive".into())
            )
            .size(13),
            button("Reset learning history").on_press_maybe(
                (self.status == Status::Running
                    && self.pending_switch.is_none()
                    && self.proxies.routing.adaptive.enabled)
                    .then_some(Message::ResetLearning)
            ),
        ]
        .spacing(4);

        #[cfg(windows)]
        let diagnostics = diagnostics.push(text(self.memory.summary()).size(13));
        #[cfg(not(windows))]
        let diagnostics = diagnostics.push(
            text("Network changes are monitored; learned direct promotion remains disabled.")
                .size(13),
        );

        let mut events = column![text("Recent notices").size(20)].spacing(8);
        if self.events.is_empty() {
            events = events.push(text("No events in this session.").size(14));
        }
        for notice in self.events.iter().rev() {
            events = events.push(text(notice).size(13));
        }
        column![
            card(
                column![
                    text("Transport counters").size(20),
                    text(self.traffic.summary()).size(14)
                ]
                .spacing(10)
            ),
            card(column![text("Routing and runtime").size(20), diagnostics].spacing(10)),
            card(events),
        ]
        .spacing(14)
        .width(Fill)
        .into()
    }
}
