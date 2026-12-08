# shadowTUN

**Shadow TCP/UDP Network Client**

A TUN-first, cross-platform Shadowsocks desktop client written in Rust.

shadowTUN combines native system tunneling, explicit and adaptive split routing,
independent DNS policy and optional local proxies with an
[Iced](https://github.com/iced-rs/iced) desktop interface. Encrypted transport
uses the unmodified official [Shadowsocks-Rust](https://github.com/shadowsocks/shadowsocks-rust)
libraries.

**V1 is in development.** shadowTUN is client-only: it connects to independently
operated Shadowsocks endpoints. It does not implement or distribute servers or
server deployment tools.

[Downloads](https://github.com/roseshot/shadowTUN/releases) ·
[Getting started](#getting-started) · [Protocol support](#protocol-support) ·
[Documentation](#documentation) · [Roadmap](ROADMAP.md)

## Features

- **System tunnel:** automatic IPv4 TUN capture, opt-in IPv6, physical egress selection, generation-owned routes and DNS, and network-change recovery.
- **Encrypted transport:** standard AEAD and AEAD-2022 through official public APIs; no external `sslocal` process.
- **Routing:** GeoSite domain rules, optional Direct-domain GeoIP CN filtering (DAT, MMDB or both), explicit Direct/Proxy selection and experimental adaptive TCP routing.
- **DNS:** independent Direct and Proxy resolvers and ECS, CNAME validation, TTL-aware caching and same-source retries. Captured TUN port 53 uses the shared DNS relay even when the optional loopback DNS listener is disabled.
- **Local proxies:** optional HTTP/CONNECT and SOCKS5 TCP/UDP with loopback-only binding and optional authentication.
- **Profiles:** manual configuration, batch SIP002 imports, HTTPS SIP008 subscriptions, export and encrypted connectivity tests for non-plugin profiles.
- **Desktop:** seven native GUI pages, appearance settings, traffic and route diagnostics and portable TOML configuration.
- **Output protection:** optional Linux nftables Kill Switch across connection and recovery generations.

## Platform support

The matrix describes client code implementation, not completed release certification.

| Capability | Windows x64 | Linux x64 / ARM64 | macOS ARM64 |
| --- | --- | --- | --- |
| Native GUI | Yes | X11 / XWayland | Yes |
| Automatic IPv4 TUN | Wintun | /dev/net/tun | utun |
| Opt-in IPv6 TUN | Implemented | Implemented | Implemented |
| Route and DNS ownership | Implemented | systemd-resolved | Dynamic Store |
| Local proxies, routing, DNS, subscriptions | Shared | Shared | Shared |
| Network-change recovery | Implemented | Best effort | Best effort |
| Learned Direct promotion | When authorized | Disabled | Disabled |
| Automatic system proxy, tray, login registration | Yes | Not implemented | Not implemented |
| Process memory diagnostics | Yes | Not implemented | Not implemented |
| Kill Switch | Not implemented | Opt-in | Not implemented |
| Client transport plugins | Initial, non-TUN only | Initial, non-TUN only | Initial, non-TUN only |

Real desktop DNS behavior, privileged Windows/macOS TUN and IPv6 operation,
and plugin interoperability still require acceptance testing. Native Wayland
and signed/notarized macOS application bundles are not currently provided.

## Protocol support

| Specification | Client capability | Status |
| --- | --- | --- |
| SIP002 | Share URL import and export | Implemented; cannot represent UDP plugin mode |
| SIP003 | TCP client transport plugin | Initial implementation |
| SIP003u | UDP / TCP+UDP client transport plugin extension | Initial implementation; interoperability pending |
| SIP004 | AEAD TCP/UDP transport | Implemented through upstream |
| SIP008 | HTTPS subscription import and refresh | Version 1; provider IDs are not persistent local identities |
| SIP022 | AEAD-2022 TCP/UDP transport | Implemented through upstream |
| SIP023 | Client EIH identity headers | Upstream capability; dedicated interoperability verification pending |

Supported encryption methods:

| AEAD | AEAD-2022 |
| --- | --- |
| `aes-128-gcm` | `2022-blake3-aes-128-gcm` |
| `aes-256-gcm` | `2022-blake3-aes-256-gcm` |
| `chacha20-ietf-poly1305` | `2022-blake3-chacha20-poly1305` |

Implementation status does not establish full conformance across every
method, plugin and ingress.

## Getting started

### Obtain the client

Use [GitHub Releases](https://github.com/roseshot/shadowTUN/releases) when a
reviewed release is available, or [build from source](#build-from-source).
The release workflow prepares portable client archives:

| Platform | Archive |
| --- | --- |
| Windows x64 | `shadowtun-windows-x64.zip` |
| Linux x64 | `shadowtun-linux-x64.tar.gz` |
| Linux ARM64 | `shadowtun-linux-arm64.tar.gz` |
| macOS ARM64 | `shadowtun-macos-arm64.tar.gz` |

Verify the archive using the release's `SHA256SUMS.txt` and extract it to a
writable directory. macOS packages are portable executables, not app bundles.

### Connect with the system tunnel (default)

1. Prepare the platform's TUN requirements: administrator/root privileges; on Windows, place a trusted official signed x64 `wintun.dll` beside the executable (not bundled); on Linux, install iproute2 and coreutils, with a working `/dev/net/tun` and systemd-resolved used by the system resolver.
2. Open **Profiles**, add a Shadowsocks profile with its endpoint, password or key and encryption method, or import an `ss://` URL.
3. In **Network**, keep automatic system tunneling enabled. Enable IPv6 only when needed and supported by the physical egress; MTU must be at least 1280.
4. In **Overview**, choose **Connect**. No application proxy configuration or local HTTP/SOCKS5 port is required.
5. Choose **Disconnect** to release the owned tunnel, routes and DNS state.

Manual TUN mode is available for operator-owned addressing and routes.
See [TUN requirements](docs/networking.md#tun-ingress).

### Use an application proxy instead

While disconnected, disable the system tunnel and enable optional loopback
proxies in **Network**. Default endpoints:

| Protocol | Endpoint |
| --- | --- |
| SOCKS5 TCP/UDP | `127.0.0.1:1080` |
| HTTP / CONNECT | `127.0.0.1:1081` |

After connecting, configure applications to use the selected endpoint.
Windows automatic system proxy management is optional.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
curl --proxy http://127.0.0.1:1081 https://example.com
```

Local readiness does not prove remote connectivity or credential validity.

## Configuration

The executable, release archives and runtime resource names use `shadowtun` or
`shadowTUN`. The portable configuration schema is unchanged. Before replacing
an older build, follow the [upgrade safety notes](docs/configuration.md#upgrading-from-silvroute).

shadowTUN stores its single application configuration in `config.toml` beside
the executable. Copy [config.example.toml](config.example.toml) or select
**Settings → Save configuration** to enable auto-save. Stop the worker before
editing configuration or refreshing resources.

```text
shadowTUN/
  shadowtun.exe or shadowtun
  config.toml
  resources/
```

**Passwords, PSKs, local credentials, subscription URLs and plugin options are
stored in plaintext.** Keep the configuration private. The client does not
migrate earlier vault formats or silently overwrite unreadable configuration.

See the [configuration and desktop guide](docs/configuration.md) for subscription
behavior, authentication, desktop controls and settings.

### Client transport plugins

Initial SIP003/SIP003u support requires an explicitly authorized local client
plugin in **non-TUN mode**, with Kill Switch disabled and a numeric server IP.
Importing SIP002 or SIP008 metadata never authorizes executing a program.
Install a trusted plugin separately and approve its absolute executable path
in `config.toml`.

See [plugin configuration and limitations](docs/configuration.md#client-transport-plugins-initial-support).
Plugin-aware node probes, end-to-end interoperability and TUN-safe plugin
egress remain unfinished.

## Routing and security boundaries

- Routing selects Direct or Proxy before DNS resolution; no cross-source DNS fallback is used.
- GeoIP CN filtering applies to eligible Direct-domain targets, not arbitrary IP-only destinations. Downloaded DAT routing databases are verified and activated atomically. Optional local MMDB files are independently validated.
- Adaptive routing is experimental and opt-in; unknown destinations remain proxied unless explicitly authorized for Direct exploration.
- TUN capture is not a universal leak-prevention guarantee. More-specific routes, OS DNS selection and application-controlled DNS can behave independently.
- Linux Kill Switch is optional and may leave its owned nftables table installed after a crash. Follow the [recovery instructions](docs/networking.md#linux-kill-switch-opt-in).
- External plugins have their own network behavior. Their egress binding, DNS policy and firewall marking cannot currently be guaranteed; TUN use is therefore rejected.

## Build from source

Install Git and the exact Rust version in [upstream/rust-toolchain.txt](upstream/rust-toolchain.txt).
Use Visual Studio C++ Build Tools (MSVC) on Windows, a native C toolchain and
fontconfig/XKB/X11 development libraries on Linux, or Xcode Command Line Tools
on macOS.

```sh
# Install the currently pinned toolchain; see upstream/rust-toolchain.txt.
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy

# Windows x64
cargo +1.100.1 build --locked --release --target x86_64-pc-windows-msvc

# Linux / macOS, using the native target
cargo +1.100.1 build --locked --release
```

Output: `target/x86_64-pc-windows-msvc/release/shadowtun.exe` on Windows;
`target/release/shadowtun` on Linux/macOS.

Python 3 is required for validation and packaging scripts, not ordinary
client builds. See the [development and release guide](docs/development.md).

## Documentation

| Document | Contents |
| --- | --- |
| [Configuration and desktop guide](docs/configuration.md) | Profiles, portable settings, plugins, local authentication, subscriptions and desktop integration |
| [Networking guide](docs/networking.md) | TUN, IPv6, routing, DNS, adaptive learning, ICMP, MTU and Kill Switch |
| [Development and releases](docs/development.md) | Architecture, build requirements, CI, dependency policy and client-only releases |
| [Roadmap](ROADMAP.md) | V1 invariants, scope and acceptance criteria |
| [Example configuration](config.example.toml) | Current TOML schema and defaults |
| [Routing resources](resources/README.md) | GeoSite and GeoIP database requirements |
| [Performance validation](docs/memory-validation.md) | Opt-in memory and performance diagnostics |
| [Contributing](CONTRIBUTING.md) | Development conventions and project scope |

## Development status

[Platform Validation](.github/workflows/platform-validation.yml) checks Rust
formatting, Clippy, tests and native linking for four target architectures.
[Security maintenance](.github/workflows/security-maintenance.yml) and
client acceptance tests are separate from release approval. A green CI run
does not establish complete desktop or protocol coverage.

[Release Packaging](.github/workflows/release-packaging.yml) uploads only
client archives directly to an incomplete GitHub draft release, verifies
them and generates checksums. It never publishes automatically. GitHub
Actions artifact storage is prohibited.

## License

[AGPL-3.0-only](LICENSE). Upstream components retain their respective licenses.
Preserve all required copyright and license notices when distributing binaries.
