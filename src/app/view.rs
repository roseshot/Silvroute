//! Native desktop shell. Each page owns its own content and scroll region.

use super::{App, Message, Page, Status};
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Element, Fill};

pub(super) fn card<'a>(
    content: impl Into<Element<'a, Message>>,
) -> iced::widget::Container<'a, Message> {
    container(content)
        .style(super::theme::card)
        .padding(18)
        .width(Fill)
}

impl App {
    pub(super) fn status_label(&self) -> &'static str {
        match self.status {
            Status::Idle if self.quitting => "Quitting",
            Status::Idle => match self.maintenance {
                Some(super::Maintenance::Subscription) => "Synchronizing subscription",
                Some(super::Maintenance::Rules) => "Updating routing databases",
                Some(super::Maintenance::Probe(_)) => "Testing profile",
                None => "Disconnected",
            },
            Status::Starting => "Connecting",
            Status::Reconnecting if self.pending_switch.is_some() => "Switching profile",
            Status::Reconnecting => "Reconnecting",
            #[cfg(target_os = "linux")]
            Status::Blocked => "Connection failed — protection retained",
            Status::Running if self.proxies.tun.enabled => "System tunnel active",
            Status::Running => "Local proxy active",
            Status::Stopping => "Disconnecting",
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let mut nav = column![
            text("Silvroute").size(27),
            text("SYSTEM NETWORK CLIENT").size(11)
        ]
        .spacing(12);
        for page in Page::ALL {
            let style: fn(&iced::Theme, button::Status) -> button::Style = if self.page == page {
                button::primary
            } else {
                button::subtle
            };
            nav = nav.push(
                button(text(page.title()).size(15))
                    .padding([10, 12])
                    .width(Fill)
                    .style(style)
                    .on_press(Message::Navigate(page)),
            );
        }
        let sidebar = container(
            nav.push(iced::widget::Space::new().height(Fill))
                .push(text(concat!("v", env!("CARGO_PKG_VERSION"))).size(12)),
        )
        .style(container::rounded_box)
        .padding(16)
        .width(190)
        .height(Fill);

        let page = match self.page {
            Page::Overview => self.overview(),
            Page::Profiles => self.profiles_page(),
            Page::Routing => self.routing_page(),
            Page::Dns => self.dns_page(),
            Page::Network => self.network_page(),
            Page::Diagnostics => self.diagnostics_page(),
            Page::Settings => self.settings_page(),
        };
        let header = row![
            column![
                text(self.page.title()).size(28),
                text(self.page.description()).size(14),
            ]
            .spacing(5)
            .width(Fill),
            text(self.status_label())
                .size(13)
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
        ]
        .align_y(iced::alignment::Vertical::Center);
        let notice = if self.notice.is_empty() {
            "Ready."
        } else {
            self.notice.as_str()
        };
        let body = column![
            header,
            scrollable(page).width(Fill).height(Fill),
            container(text(notice).size(13))
                .padding(10)
                .width(Fill)
                .style(container::rounded_box),
        ]
        .padding(22)
        .spacing(16)
        .width(Fill)
        .height(Fill);
        container(row![sidebar, body].spacing(4))
            .width(Fill)
            .height(Fill)
            .padding(8)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_and_appearance_do_not_change_connection_configuration() {
        let mut app = App::default();
        let selected = app.proxies.selected;
        let _ = app.update(Message::Navigate(Page::Network));
        let _ = app.update(Message::Theme(super::super::ThemeChoice::Dark));
        assert_eq!(app.page, Page::Network);
        assert!(app.theme().is_some());
        assert_eq!(app.proxies.selected, selected);
        assert!(app.worker.is_none());
    }

    #[test]
    fn every_page_can_build_a_disconnected_view() {
        let mut app = App::default();
        for page in Page::ALL {
            app.page = page;
            let _ = app.view();
        }
    }
}
