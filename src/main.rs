#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod adaptive;
mod app;
mod config;
mod dns;
mod dns_engine;
mod downloads;
mod generation;
mod geoip;
mod inbound;
#[cfg(windows)]
mod instance;
mod intelligence;
#[cfg(target_os = "linux")]
mod kill_switch;
#[cfg(windows)]
mod memory;
mod network;
mod observe;
mod outbound;
mod probe;
mod proxy;
mod resources;
mod route_policy;
mod route_stats;
mod routing;
mod routing_engine;
mod service;
#[cfg(windows)]
mod startup;
mod storage;
#[cfg(windows)]
mod system_proxy;
mod traffic;
#[cfg(windows)]
mod tray;
mod tun_ingress;
#[cfg(target_os = "macos")]
mod tun_macos;
#[cfg(target_os = "linux")]
mod tun_system;
#[cfg(windows)]
mod tun_windows;

fn main() -> iced::Result {
    // Explicit operator-only database maintenance; no automatic download.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| {
        arg == "--install-asn-mmdb" || arg == "--rollback-asn-mmdb"
    }) {
        let result = resources::root().and_then(|root| match args.as_slice() {
            [command, source, digest] if command == "--install-asn-mmdb" => {
                geoip::install_asn_database(
                    &root,
                    std::path::Path::new(source),
                    digest.to_str().ok_or("Invalid SHA-256.")?,
                )
            }
            [command, digest] if command == "--rollback-asn-mmdb" => {
                geoip::rollback_asn_database(
                    &root,
                    digest.to_str().ok_or("Invalid SHA-256.")?,
                )
            }
            _ => Err("Usage: --install-asn-mmdb FILE SHA256 | --rollback-asn-mmdb SHA256".into()),
        });
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return Ok(());
    }
    #[cfg(windows)]
    let Some(_instance) = instance::acquire() else {
        return Ok(());
    };

    iced::application(app::App::new, app::App::update, app::App::view)
        .title("shadowTUN")
        .subscription(app::App::subscription)
        .theme(app::App::theme)
        .window(iced::window::Settings {
            size: iced::Size::new(960.0, 720.0),
            min_size: Some(iced::Size::new(800.0, 560.0)),
            ..Default::default()
        })
        .exit_on_close_request(false)
        .centered()
        .run()
}
