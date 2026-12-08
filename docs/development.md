# Development and releases

[Back to shadowTUN](../README.md) · [Contributing](../CONTRIBUTING.md) · [Roadmap](../ROADMAP.md)

shadowTUN is client-only. Use the unmodified official upstream peer only as a disposable client test fixture.

## Build

Git and the pinned Rust toolchain are required on all platforms. Python 3 is needed for validation fixtures and release packaging, not ordinary client builds. On Windows 10/11 use MSVC and Visual Studio Build Tools with the Desktop development with C++ workload.

    cargo build --locked --release --target x86_64-pc-windows-msvc

The executable is produced at:

    target/x86_64-pc-windows-msvc/release/shadowtun.exe

On Linux install a native C toolchain and the desktop development libraries (fontconfig, XKB including libxkbcommon-x11, and X11; see Platform Validation). On macOS install Xcode Command Line Tools. Use the native target on either platform:

    cargo build --locked --release

The native executable is `target/release/shadowtun`. Keep the executable in a writable portable directory alongside its configuration and resources.

The MSVC C runtime is configured for static linking. Tokio and the GUI renderer are linked into the application; they do not require a separately installed runtime. Verify native DLL dependencies with dumpbin /DEPENDENTS and test the release on a clean Windows VM before distribution.

shadowTUN V1 depends directly on the unmodified official Shadowsocks git revision selected in Cargo.toml and Cargo.lock. No patches, source overrides, separate fork, compatibility layer or source preparation are used for client builds. shadowTUN owns the service generation, inbound listeners, route decisions, DNS/ECS, candidate resolution, provenance and passive observation; it explicitly invokes official public transport and session APIs. Candidate tags can be validated via Platform Validation's upstream_tag input; a weekly run checks the latest official stable release. Promote a tested candidate by updating both Cargo dependency revisions and the reviewed application lockfile together. Validation and release workflows use scripts/fetch-official-source.py to check out the exact pinned client dependency and obtain its license. Client interoperability tests use an unmodified official peer from that source only as a fixture. Selected-version CI and release builds use the pinned Rust toolchain; candidate checks use current stable.

The [Platform Validation workflow](../.github/workflows/platform-validation.yml) checks formatting, runs Clippy and tests, and verifies standalone executable linking in the debug profile. The Windows job uses x86_64-pc-windows-msvc, while Linux x64/ARM64 and macOS ARM64 jobs compile and test the same application natively. Linux exercises the loopback regression under Xvfb; macOS currently checks native linking and shared tests. Optimized Windows release compilation also runs on main for functional loopback validation. Each platform verifies the official commit against Cargo.toml and Cargo.lock (or the resolved candidate commit for isolated candidate checks); no Actions artifacts are used. The tests exercise configuration replacement, resource generation activation, and the worker lifecycle with ephemeral loopback listeners. The worker test does not modify Windows proxy or DNS settings or require a remote Shadowsocks server. The existing optimized-client loopback integration regression separately counts Direct DNS, Proxy DNS relay, and standalone-server hostname DNS. It verifies named SOCKS5 TCP/UDP, HTTP CONNECT and ordinary HTTP origin forwarding (including Host rewriting, proxy credential removal and hop-by-hop header handling) under explicit/default rules, independent ECS settings, shared and separate proxy ports with authentication enabled or disabled, rejected missing/wrong credentials and closed UDP control connections, and server-stop isolation (Direct continues, Proxy fails without fallback). The client DNS relay does not impose fixed TCP connection or UDP query admission quotas. Functional regression tests verify concurrent TCP connections and independent Direct and Proxy UDP DNS, preserving source isolation and normal connection reuse. The official test peer is not an independent test target or a release artifact. The fixture uses only loopback and reserved synthetic names. The committed client Cargo.lock is required for selected-version validation and tagged builds.

## Releases

Version tags matching `v*` trigger the [Release Packaging workflow](../.github/workflows/release-packaging.yml). After selected-version client validation succeeds, the workflow creates an explicitly incomplete draft GitHub Release. Each platform builds and uploads only shadowTUN client assets directly to that draft; a final job checks the exact asset set, archive contents, PE/ELF/Mach-O architectures and license files before generating checksums and marking the draft complete. It never publishes automatically. The completed draft contains:

- `shadowtun-windows-x64.zip` (portable Windows x64 client with licenses and example configuration; extract it to a writable directory before running `shadowtun.exe`).
- `shadowtun-linux-x64.tar.gz`, `shadowtun-linux-arm64.tar.gz` and `shadowtun-macos-arm64.tar.gz` (native desktop clients with licenses and example configuration; Linux packages are native glibc builds, and the macOS package is a portable executable, not a signed/notarized app bundle).
- `SHA256SUMS.txt` (checksums of all four client archives).

GitHub Actions artifact storage is prohibited. Independent jobs enforce the exact official Git revision and committed Cargo.lock; a candidate tag must resolve to the same commit in every candidate job. The draft remains unpublished if packaging or verification fails. No server binaries, server deployment files or separately packaged upstream source archives are published. The exact upstream source is available at the official revision pinned in Cargo.toml and Cargo.lock at the release tag; users obtain servers independently from the upstream project. Review client binaries and all third-party license materials before publishing. The committed application Cargo.lock is enforced, as is the official lockfile for the disposable test peer. Selected validation and packaging use the exact Rust version in upstream/rust-toolchain.txt; candidate validation may use current stable.

Published downloads will be available under [Releases](https://github.com/roseshot/shadowTUN/releases).

## Architecture

- src/app/: Iced message-driven UI and lifecycle state.
- src/config.rs: validation and translation into upstream service configuration.
- src/service.rs and src/generation.rs: dedicated Tokio runtime, listener readiness, cancellation, and lifecycle events.
- src/tray.rs: native Windows tray integration.
- src/proxy.rs: proxy identity, selection, ordering, and batch import.
- src/storage.rs: executable-relative TOML configuration persistence and validation.
- src/routing.rs: protobuf geodata decoding and native ACL compilation.
- src/downloads.rs: bounded HTTPS downloads, subscription decoding, and checksum verification.
- src/system_proxy.rs: recoverable WinINet LAN proxy lease.
- src/startup.rs: opt-in Windows logon registration.
- src/instance.rs: session-scoped application instance guard.
- src/traffic.rs: shared upstream traffic counters and rate sampling.
- src/memory.rs: Windows process memory diagnostics.
- src/probe.rs: bounded encrypted tunnel connectivity timing.
- src/dns.rs and src/dns_engine/: independent DNS configuration, transport, relay, ECS, CNAME validation, cache and provenance.
- src/routing_engine.rs and src/route_policy.rs: native route selection, typed plans and feedback.
- src/outbound/: explicit Direct/Proxy transport, TCP tunnel and HTTP pools over public upstream APIs.
- src/observe/: passive TLS, HTTP Host and QUIC Initial observation.
- src/resources.rs: atomic geodata generation activation.

The UI owns the active worker and allows configuration edits while disconnected. A dedicated runtime isolates networking from the GUI, and shutdown disposes of the runtime before another worker can start. Local listeners are loopback-only by design.

## Dependency maintenance

Dependabot checks Cargo and GitHub Actions dependencies every Tuesday at 05:00 UTC, grouping routine updates by ecosystem. All Dependabot updates are eligible for automatic squash merging once the required Validate Windows x64 check passes and the branch is up to date. See the [dependency maintenance policy](../.github/dependency-policy.md) for repository settings and rulesets.

## Memory and learner diagnostics

The GUI samples the current process once per second. Private committed bytes, working set and peak working set are reported separately. Around 32 MB of private committed memory is a soft design reference, not a runtime or release limit. The private peak is the maximum sampled value, not the OS lifetime peak. The learner display reports only calls reaching adaptive routing and accepted feedback callbacks, not global ACL/UDP route totals or verified application successes. Counters are aggregate, in-memory and reset per service generation. No hostname or payload is logged.

Use [the Windows memory test procedure](memory-validation.md) to compare repeatable samples and investigate sustained growth. Windows client memory, decision-latency and paired TCP throughput diagnostics run only on explicit manual Platform Validation dispatch with memory_baseline enabled (default false). They reuse the release executable and official test peer. Normal pushes, pull requests, scheduled checks and release validation do not run performance diagnostics. The job summary distinguishes successful, failed and skipped diagnostic phases; measurements and failures remain diagnostic and do not impose a performance threshold on releases.

## Development

    cargo fmt --package shadowtun
    cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
    cargo test --target x86_64-pc-windows-msvc --all-targets
    cargo build --target x86_64-pc-windows-msvc

Use English for source code, comments, documentation, and commit messages. Comments should explain invariants, ownership, safety constraints, and non-obvious decisions rather than restating the code. Never log passwords, keys, or share URLs.

## License

shadowTUN is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only). See [LICENSE](../LICENSE). Upstream projects retain their respective licenses; their copyright and license notices must be preserved when distributing binaries.
