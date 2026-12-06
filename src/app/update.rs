//! Application actions and effects.
use super::*;

impl App {
    pub(super) fn update_inner(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(page) => self.page = page,
            Message::Theme(theme) => self.theme = theme,
            Message::Name(value) if self.worker.is_none() => self.name = value,
            Message::NewDraft if self.worker.is_none() => {
                self.name.clear();
                self.profile = Profile::default();
                self.notice = "Enter a new proxy, then select Add.".into();
            }
            Message::SelectProxy(id)
                if !self.quitting
                    && self.proxies.get(id).is_some()
                    && self.proxies.selected != Some(id) =>
            {
                if self.worker.is_none() {
                    self.proxies.selected = Some(id);
                    self.sync_draft();
                    self.changed("Proxy selected.");
                } else if self.status == Status::Running
                    && self.pending_switch.is_none()
                    && let (Some(worker), Some(proxy)) = (&self.worker, self.proxies.get(id))
                {
                    let result = self
                        .proxies
                        .build(&proxy.profile)
                        .and_then(|config| worker.switch(id, config));
                    match result {
                        Ok(()) => {
                            self.pending_switch = Some(id);
                            self.session = None;
                            self.traffic.detach();
                            self.status = Status::Reconnecting;
                            self.notice = "Switching proxy...".into();
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::AddProxy if self.worker.is_none() => {
                match self.proxies.add(&self.name, &self.profile) {
                    Ok(()) => {
                        self.sync_draft();
                        self.changed("Proxy added.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::UpdateProxy if self.worker.is_none() => {
                match self.proxies.update(&self.name, &self.profile) {
                    Ok(()) => {
                        self.sync_draft();
                        self.changed("Proxy updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::RemoveProxy if self.worker.is_none() => {
                self.proxies.remove_selected();
                self.sync_draft();
                self.changed("Proxy removed.");
            }
            Message::DuplicateProxy if self.worker.is_none() => {
                if let Some(proxy) = self.proxies.active() {
                    let name = format!("{} copy", proxy.name);
                    let profile = proxy.profile.clone();
                    match self.proxies.add(&name, &profile) {
                        Ok(()) => {
                            self.sync_draft();
                            self.changed("Proxy duplicated.");
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::MoveProxy(up) if self.worker.is_none() => {
                self.proxies.move_selected(up);
                self.changed("Proxy order updated.");
            }
            Message::Address(value) if self.worker.is_none() => self.profile.address = value,
            Message::Password(value) if self.worker.is_none() => self.profile.password = value,
            Message::Method(value) if self.worker.is_none() => self.profile.method = value,
            Message::SocksPort(value) if self.worker.is_none() => self.proxies.socks_port = value,
            Message::HttpPort(value) if self.worker.is_none() => self.proxies.http_port = value,
            Message::LocalUsername(value) if self.worker.is_none() => self.local_username = value,
            Message::LocalPassword(value) if self.worker.is_none() => self.local_password = value,
            Message::ApplyLocalAuth if self.worker.is_none() => {
                let auth = crate::config::LocalAuth {
                    username: self.local_username.clone(),
                    password: self.local_password.clone(),
                };
                match auth.validate() {
                    Ok(()) => {
                        self.proxies.local_auth = auth;
                        self.changed("Local proxy authentication updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::ShareUrl(value) if self.worker.is_none() => self.share_url = value,
            Message::Import if self.worker.is_none() => {
                match self.proxies.import(&self.share_url.0) {
                    Ok(count) => {
                        zeroize::Zeroize::zeroize(&mut self.share_url.0);
                        self.sync_draft();
                        self.changed(&format!("Imported {count} proxy(s)."));
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::SaveProfile if self.worker.is_none() => {
                match crate::storage::save(&self.proxies) {
                    Ok(()) => {
                        self.auto_save = true;
                        self.notice = "Configuration saved. Auto-save enabled.".into();
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::LoadProfile if self.worker.is_none() => {
                self.notice = match crate::storage::load() {
                    Ok(Some(list)) => {
                        self.invalidate_probes();
                        self.proxies = list;
                        self.auto_save = true;
                        self.sync_draft();
                        "Configuration loaded.".into()
                    }
                    Ok(None) => "No config.toml found beside the executable.".into(),
                    Err(error) => error,
                };
            }
            Message::DeleteProfile if self.worker.is_none() => {
                self.notice = match crate::storage::delete() {
                    Ok(()) => {
                        self.auto_save = false;
                        "Saved configuration deleted. Auto-save disabled.".into()
                    }
                    Err(error) => error,
                };
            }
            Message::Export => {
                if let Some(proxy) = self.proxies.active() {
                    match proxy.profile.export_url() {
                        Ok(url) => {
                            self.notice = "Share URL copied. It contains credentials.".into();
                            return iced::clipboard::write(url);
                        }
                        Err(error) => self.notice = error,
                    }
                }
            }
            Message::TestProxy(id) => {
                if let Some(proxy) = self.proxies.get(id) {
                    let profile = proxy.profile.clone();
                    let generation = self.probe_generation;
                    self.latency.insert(id, "Testing".into());
                    return Task::perform(crate::probe::latency(profile), move |result| {
                        Message::LatencyResult(id, generation, result)
                    });
                }
            }
            Message::LatencyResult(id, generation, result) => {
                if generation == self.probe_generation
                    && self.proxies.get(id).is_some()
                    && self.latency.contains_key(&id)
                {
                    self.latency.insert(
                        id,
                        result.map_or_else(|| "Unavailable".into(), |ms| format!("{ms} ms")),
                    );
                }
            }
            Message::SubscriptionUrl(url) => self.subscription_url = url,
            Message::RefreshSubscription if self.worker.is_none() && !self.downloading => {
                if let Some(source) = self.proxies.active().and_then(|p| p.subscription.as_ref()) {
                    self.subscription_url = source.clone();
                    return self.update(Message::FetchSubscription);
                }
            }
            Message::FetchSubscription if self.worker.is_none() && !self.downloading => {
                self.downloading = true;
                let url = Secret(self.subscription_url.0.trim().to_owned());
                let source = url.clone();
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || crate::downloads::subscription(&url.0))
                            .await
                            .map_err(|_| "Subscription download failed.".to_owned())?
                    },
                    move |result| Message::SubscriptionResult(source.clone(), result),
                );
            }
            Message::SubscriptionResult(source, result) => {
                self.downloading = false;
                self.notice = match result
                    .and_then(|urls| self.proxies.sync_subscription(&source.0, &urls.0))
                {
                    Ok(count) => {
                        zeroize::Zeroize::zeroize(&mut self.subscription_url.0);
                        self.sync_draft();
                        self.changed(&format!("Synchronized {count} subscription proxies."));
                        return Task::none();
                    }
                    Err(error) => error,
                };
            }
            Message::UpdateRules if self.worker.is_none() && !self.downloading => {
                self.downloading = true;
                let include_geoip = self.proxies.routing.direct_geoip;
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            crate::downloads::update_rules(include_geoip)
                        })
                        .await
                        .map_err(|_| "Routing update failed.".to_owned())?
                    },
                    Message::RulesUpdated,
                );
            }
            Message::RulesUpdated(result) => {
                self.downloading = false;
                self.notice = result
                    .map(|()| "Routing databases updated.".into())
                    .unwrap_or_else(|error| error);
            }
            #[cfg(windows)]
            Message::StartOnLogin(enabled) if self.worker.is_none() => {
                self.notice = match crate::startup::set_enabled(enabled) {
                    Ok(()) => {
                        self.login_registered = enabled;
                        "Windows startup registration updated.".into()
                    }
                    Err(error) => error,
                };
            }
            #[cfg(windows)]
            Message::StartMinimized(enabled) if self.worker.is_none() => {
                self.proxies.start_minimized = enabled;
                self.changed("Startup window setting updated.");
            }
            Message::StartProxyOnLogin(enabled) if self.worker.is_none() => {
                self.proxies.start_proxy_on_login = enabled;
                self.changed("Startup proxy setting updated.");
            }
            #[cfg(windows)]
            Message::SystemProxy(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.system_proxy = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("System proxy setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::RoutingEnabled(enabled) if self.worker.is_none() => {
                self.proxies.routing.enabled = enabled;
                self.changed("Routing setting updated.");
            }
            Message::DirectGeoip(enabled) if self.worker.is_none() => {
                self.proxies.routing.direct_geoip = enabled;
                self.changed(
                    "Direct domain GeoIP option updated. Update routing databases if needed.",
                );
            }
            Message::TunOutboundInterface(value) if self.worker.is_none() => {
                self.proxies.tun.outbound_interface = value;
            }
            Message::LocalProxy(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.local_proxy = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Optional loopback proxy setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunEnabled(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.enabled = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("TUN setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunAutomatic(automatic) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.automatic = automatic;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Automatic TUN capture setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            #[cfg(target_os = "linux")]
            Message::TunKillSwitch(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.kill_switch = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Kill Switch setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::TunIpv6(ipv6) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.tun.ipv6 = ipv6;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("TUN IPv6 setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DnsEnabled(enabled) if self.worker.is_none() => {
                let mut staged = self.proxies.clone();
                staged.dns.enabled = enabled;
                match staged.validate() {
                    Ok(()) => {
                        self.proxies = staged;
                        self.changed("Loopback DNS listener setting updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DirectEcs(value) if self.worker.is_none() => self.direct_ecs = value,
            Message::ProxyEcs(value) if self.worker.is_none() => self.proxy_ecs = value,
            Message::ApplyEcs if self.worker.is_none() => {
                let mut settings = self.proxies.dns.clone();
                settings.direct_ecs = self.direct_ecs.trim().to_owned();
                settings.proxy_ecs = self.proxy_ecs.trim().to_owned();
                match settings.ecs() {
                    Ok(_) => {
                        self.direct_ecs = settings.direct_ecs.clone();
                        self.proxy_ecs = settings.proxy_ecs.clone();
                        self.proxies.dns = settings;
                        self.changed("DNS client subnets updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DirectRules(value) if self.worker.is_none() => self.direct_rules = value,
            Message::ProxyRules(value) if self.worker.is_none() => self.proxy_rules = value,
            Message::ApplyRules if self.worker.is_none() && !self.downloading => {
                let mut policy = self.proxies.routing.clone();
                policy.direct = crate::routing::parse_selectors(&self.direct_rules);
                policy.proxy = crate::routing::parse_selectors(&self.proxy_rules);
                match policy.validate() {
                    Ok(()) => {
                        self.proxies.routing = policy;
                        self.changed("Routing categories updated.");
                    }
                    Err(error) => self.notice = error,
                }
            }
            Message::DefaultRoute(route) if self.worker.is_none() => {
                self.proxies.routing.default = route;
                self.changed("Default route updated.");
            }
            Message::Start if self.worker.is_none() && !self.quitting => {
                if self.downloading {
                    return Task::none();
                }
                if let Err(error) = self.proxies.validate() {
                    self.notice = error;
                    return Task::none();
                }
                self.changed("Connection configuration validated.");
                self.start_selected();
            }
            Message::ResetLearning
                if self.status == Status::Running && self.pending_switch.is_none() =>
            {
                if let Some(worker) = &self.worker {
                    self.notice = match worker.reset_learning() {
                        Ok(()) => "Learning reset requested.".into(),
                        Err(error) => error,
                    };
                }
            }
            Message::Stop => {
                self.pending_switch = None;
                self.stop();
            }
            Message::Opened(id) => {
                self.window = Some(id);
                #[cfg(windows)]
                if self.tray.is_none() {
                    match crate::tray::Tray::new() {
                        Ok(tray) => self.tray = Some(tray),
                        Err(_) => {
                            self.notice = "Tray unavailable. Closing the window will quit.".into();
                        }
                    }
                }
                if std::mem::take(&mut self.startup_pending) {
                    #[cfg(windows)]
                    let recovered = !self.recovery_failed;
                    #[cfg(not(windows))]
                    let recovered = true;
                    if self.proxies.start_proxy_on_login
                        && self.auto_save
                        && recovered
                        && self.proxies.selected.is_some()
                    {
                        self.start_selected();
                    }
                    #[cfg(windows)]
                    if self.proxies.start_minimized && self.has_tray() && recovered {
                        return window::set_mode(id, window::Mode::Hidden);
                    }
                }
            }
            Message::CloseRequested(id) => {
                self.window = Some(id);
                return if self.has_tray() {
                    window::set_mode(id, window::Mode::Hidden)
                } else {
                    self.quit()
                };
            }
            Message::Hide => {
                if self.has_tray()
                    && let Some(id) = self.window
                {
                    return window::set_mode(id, window::Mode::Hidden);
                }
            }
            Message::Quit => return self.quit(),
            #[cfg(windows)]
            Message::ProxySettings => {
                if std::process::Command::new("explorer.exe")
                    .arg("ms-settings:network-proxy")
                    .spawn()
                    .is_err()
                {
                    self.notice = "Unable to open Windows proxy settings.".into();
                }
            }
            Message::Tick => return self.tick(),
            _ => {}
        }
        Task::none()
    }
}
