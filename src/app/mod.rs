//! Iced state and messages. Network work never runs on the GUI thread.

use std::time::Duration;

use iced::{Subscription, Task, window};

use crate::config::{Profile, Secret};
use crate::proxy::ProxyList;
use crate::service::{Event, Worker};

mod message;
mod navigation;
mod pages;
mod theme;
mod update;
mod view;

pub use message::Message;
use navigation::{Page, ThemeChoice};

#[derive(Default, PartialEq, Eq)]
enum Status {
    #[default]
    Idle,
    Starting,
    Running,
    Reconnecting,
    #[cfg(target_os = "linux")]
    Blocked,
    Stopping,
}

/// Exclusive disconnected network maintenance. Never overlaps a service generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Maintenance {
    Subscription,
    Rules,
    Probe(u64),
}

#[derive(Default)]
pub struct App {
    page: Page,
    theme: ThemeChoice,
    session: Option<crate::service::ConnectionInfo>,
    events: std::collections::VecDeque<String>,
    profile: Profile,
    name: String,
    proxies: ProxyList,
    local_username: String,
    local_password: Secret,
    pending_switch: Option<u64>,
    auto_save: bool,
    share_url: Secret,
    latency: std::collections::HashMap<u64, String>,
    probe_generation: u64,
    subscription_url: Secret,
    maintenance: Option<Maintenance>,
    direct_rules: String,
    proxy_rules: String,
    direct_ecs: String,
    proxy_ecs: String,
    worker: Option<Worker>,
    traffic: crate::traffic::Traffic,
    #[cfg(windows)]
    memory: crate::memory::Memory,
    #[cfg(windows)]
    login_registered: bool,
    #[cfg(windows)]
    recovery_failed: bool,
    startup_pending: bool,
    status: Status,
    notice: String,
    window: Option<window::Id>,
    quitting: bool,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
}

impl App {
    pub fn new() -> Self {
        let mut app = Self::default();
        match crate::storage::load() {
            Ok(Some(list)) => {
                app.proxies = list;
                app.auto_save = true;
                app.sync_draft();
                app.notice = "Configuration loaded.".into();
            }
            Ok(None) => {}
            Err(error) => app.notice = error,
        }
        #[cfg(windows)]
        if let Err(error) = crate::system_proxy::recover() {
            app.notice = error;
            app.recovery_failed = true;
        }
        app.startup_pending = std::env::args_os().any(|arg| arg == "--startup");
        #[cfg(windows)]
        {
            match crate::startup::enabled() {
                Ok(enabled) => app.login_registered = enabled,
                Err(error) => app.notice = error,
            }
        }
        app
    }

    fn editable(&self) -> bool {
        self.worker.is_none() && !self.quitting && self.maintenance.is_none()
    }

    fn finish_maintenance(&mut self) -> Task<Message> {
        self.maintenance = None;
        if self.quitting {
            self.close_window()
        } else {
            Task::none()
        }
    }

    fn sync_draft(&mut self) {
        self.local_username
            .clone_from(&self.proxies.local_auth.username);
        self.local_password = self.proxies.local_auth.password.clone();
        self.direct_rules = self.proxies.routing.direct.join(", ");
        self.proxy_rules = self.proxies.routing.proxy.join(", ");
        self.direct_ecs = self.proxies.dns.direct_ecs.clone();
        self.proxy_ecs = self.proxies.dns.proxy_ecs.clone();
        if let Some(proxy) = self.proxies.active() {
            self.name = proxy.name.clone();
            self.profile = proxy.profile.clone();
        } else {
            self.name.clear();
            self.profile = Profile::default();
        }
    }

    fn changed(&mut self, notice: &str) {
        self.notice = notice.into();
        self.invalidate_probes();
        if self.auto_save
            && let Err(error) = crate::storage::save(&self.proxies)
        {
            self.notice = format!("{notice} Auto-save failed: {error}");
        }
    }

    fn invalidate_probes(&mut self) {
        // A deleted node ID can be reused; discard results from earlier list snapshots.
        self.probe_generation = self.probe_generation.wrapping_add(1);
        self.latency.clear();
    }

    fn start_selected(&mut self) {
        let result = self
            .proxies
            .active()
            .ok_or_else(|| "Add or select a proxy first.".to_owned())
            .and_then(|proxy| self.proxies.build(&proxy.profile))
            .and_then(|mut config| {
                #[cfg(windows)]
                let port = if self.proxies.system_proxy {
                    Some(crate::config::parse_port(&self.proxies.http_port, "HTTP")?)
                } else {
                    None
                };
                #[cfg(not(windows))]
                let port = None;
                self.proxies.dns.apply(
                    &mut config,
                    crate::config::parse_port(&self.proxies.socks_port, "SOCKS5")?,
                    crate::config::parse_port(&self.proxies.http_port, "HTTP")?,
                )?;
                Worker::start(
                    config,
                    self.proxies.local_auth.clone(),
                    self.proxies.dns.clone(),
                    self.proxies.routing.clone(),
                    port,
                    self.proxies.tun.clone(),
                )
            });
        match result {
            Ok(worker) => {
                self.worker = Some(worker);
                self.status = Status::Starting;
            }
            Err(error) => self.notice = error,
        }
    }

    pub fn theme(&self) -> Option<iced::Theme> {
        self.theme.resolve()
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let previous = self.notice.clone();
        let task = self.update_inner(message);
        if self.notice != previous && !self.notice.is_empty() {
            if self.events.len() == 64 {
                self.events.pop_front();
            }
            self.events.push_back(self.notice.clone());
        }
        task
    }

    pub fn subscription(&self) -> Subscription<Message> {
        // Poll worker and platform tray promptly, but sample counters at 1 Hz.
        // On Unix a disconnected, idle window needs no periodic worker poll.
        let events = [
            window::open_events().map(Message::Opened),
            window::close_requests().map(Message::CloseRequested),
        ];
        let mut subscriptions = Vec::from(events);
        if cfg!(windows) || self.worker.is_some() {
            subscriptions
                .push(iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick));
        }
        Subscription::batch(subscriptions)
    }

    fn has_tray(&self) -> bool {
        #[cfg(windows)]
        {
            self.tray.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn tick(&mut self) -> Task<Message> {
        while let Some(event) = self.worker.as_ref().and_then(Worker::poll) {
            match event {
                Event::Ready(flow, info) if self.status == Status::Starting => {
                    self.session = Some(info);
                    self.traffic.attach(flow);
                    self.status = Status::Running;
                    self.notice = if self.proxies.tun.enabled {
                        "System tunnel ready. Remote connectivity is not verified.".into()
                    } else {
                        "Local proxy ready. Remote connectivity is not verified.".into()
                    };
                }
                Event::Ready(..) => {}
                Event::Reconnecting(reason)
                    if matches!(self.status, Status::Running | Status::Reconnecting) =>
                {
                    self.session = None;
                    self.traffic.detach();
                    self.status = Status::Reconnecting;
                    self.notice = reason;
                }
                Event::Reconnecting(_) => {}
                #[cfg(target_os = "linux")]
                Event::Blocked(reason) => {
                    if self.status != Status::Stopping {
                        self.session = None;
                        self.traffic.detach();
                        self.status = Status::Blocked;
                        self.notice = format!(
                            "{reason} Disconnect to release the Kill Switch; inspect firewall if cleanup fails."
                        );
                    }
                }
                Event::Reconnected(flow, info)
                    if matches!(self.status, Status::Running | Status::Reconnecting) =>
                {
                    self.session = Some(info);
                    self.status = Status::Running;
                    self.traffic.attach(flow);
                    self.notice =
                        "Network or profile changed. Connections re-established on demand.".into();
                }
                Event::Reconnected(..) => {}
                Event::Switched(id, result) => {
                    if self.status == Status::Running && self.pending_switch == Some(id) {
                        self.pending_switch = None;
                        match result {
                            Ok(()) => {
                                self.proxies.selected = Some(id);
                                self.sync_draft();
                                self.changed(
                                    "Proxy switched. Existing connections must reconnect.",
                                );
                            }
                            Err(error) => self.notice = error,
                        }
                    }
                }
                Event::LearningReset(cleared) => {
                    if self.status == Status::Running {
                        self.notice = if cleared {
                            "Learning history cleared; existing connections retained.".into()
                        } else {
                            "Unable to reset learning history.".into()
                        };
                    }
                }
                Event::Finished(result) => {
                    self.session = None;
                    self.traffic.detach();
                    self.worker = None;
                    self.status = Status::Idle;
                    self.pending_switch = None;
                    self.notice = result.err().unwrap_or_else(|| "Disconnected.".into());
                    if self.quitting {
                        return self.close_window();
                    }
                }
            }
        }

        self.traffic.sample();
        #[cfg(windows)]
        self.memory.sample();

        #[cfg(windows)]
        if let Some(action) = self.tray.as_ref().and_then(crate::tray::Tray::poll) {
            match action {
                crate::tray::Action::Show if !self.quitting => {
                    if let Some(id) = self.window {
                        return window::set_mode(id, window::Mode::Windowed);
                    }
                }
                crate::tray::Action::Show => {}
                crate::tray::Action::Quit => return self.quit(),
            }
        }

        Task::none()
    }

    fn stop(&mut self) {
        if let Some(worker) = &mut self.worker {
            worker.stop();
            self.session = None;
            self.status = Status::Stopping;
        }
    }

    fn quit(&mut self) -> Task<Message> {
        self.quitting = true;
        self.pending_switch = None;
        if self.worker.is_some() {
            self.stop();
            Task::none()
        } else if self.maintenance.is_some() {
            self.notice = "Finishing the current maintenance operation before quitting.".into();
            Task::none()
        } else {
            self.close_window()
        }
    }

    fn close_window(&self) -> Task<Message> {
        self.window.map(window::close).unwrap_or_else(iced::exit)
    }
}
