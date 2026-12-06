//! Navigation and appearance are presentation state, independent of the worker.

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum Page {
    #[default]
    Overview,
    Profiles,
    Routing,
    Dns,
    Network,
    Diagnostics,
    Settings,
}

impl Page {
    pub(super) const ALL: [Self; 7] = [
        Self::Overview,
        Self::Profiles,
        Self::Routing,
        Self::Dns,
        Self::Network,
        Self::Diagnostics,
        Self::Settings,
    ];

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Profiles => "Profiles",
            Self::Routing => "Routing",
            Self::Dns => "DNS",
            Self::Network => "Network",
            Self::Diagnostics => "Diagnostics",
            Self::Settings => "Settings",
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Overview => "Connection, current profile and live transport activity.",
            Self::Profiles => "Manage connection profiles and subscriptions.",
            Self::Routing => "Choose how destinations are routed.",
            Self::Dns => "Resolver policy and local DNS listeners.",
            Self::Network => "System tunnel, interfaces and traffic protection.",
            Self::Diagnostics => "Runtime details, counters and recent notices.",
            Self::Settings => "Appearance, startup and configuration files.",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeChoice {
    pub(super) const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub(super) fn resolve(self) -> Option<iced::Theme> {
        match self {
            Self::System => None,
            Self::Light => Some(super::theme::light()),
            Self::Dark => Some(super::theme::dark()),
        }
    }
}

impl std::fmt::Display for ThemeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_and_theme_have_explicit_defaults() {
        assert_eq!(Page::default(), Page::Overview);
        assert_eq!(Page::ALL.len(), 7);
        assert!(ThemeChoice::default().resolve().is_none());
        assert_ne!(
            ThemeChoice::Light.resolve().unwrap().palette().background,
            ThemeChoice::Dark.resolve().unwrap().palette().background
        );
    }
}
