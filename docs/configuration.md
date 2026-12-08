# Configuration and desktop guide

[Back to shadowTUN](../README.md) · [Networking](networking.md) · [Roadmap](../ROADMAP.md)

This guide describes the current client configuration and desktop behavior. Features still undergoing validation are identified in the README and roadmap.

## Connection modes

New configurations default to automatic TUN with optional local HTTP/SOCKS5
listeners disabled. Use Profiles to add or import a node, Network to choose
ingress, and Overview to Connect or Disconnect. At least one ingress must be
enabled. Use Apply edits to commit changes while disconnected. Switching nodes
while connected rebuilds the service generation; existing connections must
reconnect. The Windows system proxy lease, if enabled, is preserved across a
switch.

For local-proxy mode, disable TUN, enable loopback listeners and configure
applications to use their ports. Windows can optionally manage its system
proxy; on Linux/macOS configure and restore application or desktop settings
manually. Quit stops the service; closing the window hides it to the Windows
tray when available, otherwise it quits. Local listener readiness does not
establish remote connectivity.

See the [quick start](../README.md#getting-started) and the
[networking guide](networking.md) for platform requirements.

## Configuration

The only application configuration is config.toml beside the executable. Copy [config.example.toml](../config.example.toml) or select **Save configuration** in the UI to create it and enable auto-save. Existing configuration is loaded at startup. **Delete saved configuration** removes the file and disables auto-save without clearing the in-memory list. Unapplied editor changes are discarded when changing selection. Manual edits require loading the configuration again or restarting the application.

```text
shadowTUN/
  shadowtun.exe (Windows) or shadowtun (Linux/macOS)
  config.toml
  resources/
    geosite.dat
```

Use the complete [example configuration](../config.example.toml) as the source of truth for the current schema, including the required local proxy flag and TUN section.

IDs are unique within the list and selection is independent of order. All proxies share the local ports. An empty list omits selected. Invalid selections, duplicate IDs, unknown fields and missing required settings are rejected. V1 uses only the current configuration schema; there is no migration or legacy configuration support. Passwords, subscription URLs, local proxy credentials and server information are stored in plain text. Keep config.toml private. There is no application-level encryption, tokenization or key storage. Earlier vault-format files are not supported; back them up before switching versions and recreate the configuration from known server details. Saving will not silently overwrite an unreadable or unsupported document. Explicit deletion permits a fresh save. Saves replace the file atomically and may reformat or remove comments. The executable directory must be writable.

## Client transport plugins (initial support)

SIP003 plugin metadata from SIP002 URLs and SIP008 subscriptions is retained,
but importing a node never authorizes executing a program. shadowTUN delegates
client plugin startup and transport selection to the unmodified official
Shadowsocks-Rust client balancer. No server plugin, server deployment, plugin
downloader or bundled plugin is provided.

For initial support, disable TUN and its Kill Switch, enable the local proxy
listeners, and use a numeric Shadowsocks server address. Save the profile,
then edit its plugin table in config.toml while shadowTUN is stopped. For example:

```toml
[proxies.plugin]
name = "example-plugin"
options = "plugin-specific-options"
mode = "tcp_and_udp"
executable = "/absolute/path/to/trusted-client-plugin"
```

The table belongs to the preceding [[proxies]] entry. On Windows use an absolute
path to a trusted .exe. Use tcp_only for SIP003; udp_only or tcp_and_udp selects
the upstream SIP003u transport mode. The plugin must itself support and be
configured for those transports. Other transport families use ordinary encrypted
Shadowsocks. SIP002 cannot encode UDP plugin mode; exporting such profiles is
rejected instead of silently losing settings. Subscription refresh discards
local executable authorization; reauthorize after reviewing the refreshed node.

Plugins are separate trusted local processes with their own networking and DNS
behavior. Generic SIP003 does not guarantee the worker's interface binding,
socket marks or DNS policy. TUN and Kill Switch configurations reject plugin
nodes. Do not run untrusted plugin executables or options, particularly with
elevated privileges. Standalone node probes reject plugin profiles rather than
bypassing the plugin. The normal non-plugin path is unchanged. End-to-end TCP/UDP
plugin interoperability, readiness/failure handling and TUN-safe egress remain
acceptance work.

## Node tools

Use **Tunnel test** to measure the time for a Shadowsocks TCP connection and HTTP response from detectportal.firefox.com. It tests the chosen node directly while disconnected, without using routing ACLs. The HTTP endpoint is not TLS-authenticated; this is a connectivity check, not a security guarantee. **Copy URL** exports credentials to the clipboard. HTTPS subscription import accepts plain or Base64-encoded Shadowsocks URL lists and SIP008 version 1 JSON; it synchronizes nodes belonging to the same HTTPS source without changing manually managed nodes. Select a managed node and use **Refresh selected** to fetch its source again. Unchanged connection profiles retain their local IDs; removed nodes disappear. SIP008 remarks and SIP002 fragments are imported as node names. Provider IDs are validated for uniqueness but are not used as local identity keys. Plugin metadata is imported without executable authorization. An invalid or empty response does not replace the list. Manually editing or duplicating a managed node makes it independent. The source URL may contain credentials and is saved in the same plaintext configuration. Stop the local service before testing a node, importing subscriptions or updating resources. These maintenance operations are mutually exclusive. Configuration editing and connection startup are disabled until the operation finishes; quitting waits for completion so resource activation and subscription synchronization are not interrupted by a normal exit.

## Local HTTP/SOCKS5 listeners and authentication

Set the SOCKS5 and HTTP ports to the same value for a single mixed TCP listener; different values retain the separate HTTP listener. The shadowTUN-owned mixed TCP listener dispatches SOCKS5 and HTTP directly, with an optional dedicated HTTP listener when ports differ. Both bind to loopback. SOCKS5 UDP relay endpoints are allocated by UDP ASSOCIATE, not exposed as a shared unauthenticated UDP listener.

Configure the same optional local username/password for HTTP Basic and SOCKS5 RFC 1929 under Local listeners. Apply while stopped, then save the configuration. The credentials are independent of the remote Shadowsocks password and are not included in exported node URLs. In TOML:

```toml
[proxy.local_auth]
username = ""
password = ""
```

Both empty disables authentication. Both populated requires authentication for both protocols, including HTTP on the SOCKS port. SOCKS5 UDP, authenticated or not, uses an independent loopback relay socket allocated after successful UDP ASSOCIATE. The reply supplies its dynamically allocated BND.PORT. RFC 1928 all-zero client addresses and ports are accepted; an unknown port is pinned to the first well-formed UDP datagram from the TCP peer's IP. A declared nonzero source port is enforced from the start. The private relay and its forwarding associations are released when the TCP control connection closes, including during an in-flight destination lookup. Destination route pins follow the association idle lifetime without a fixed destination-count quota or forced eviction of active pins. SOCKS5 UDP does not cryptographically authenticate individual datagrams: a local process that discovers a private relay port could race the first datagram when the source port is unknown. Credentials are stored in plaintext alongside the existing configuration; Basic and RFC 1929 are not encryption. Automatic Windows proxy settings only configure the endpoint; each application must support and supply proxy credentials.

## Windows system proxy

Automatic system proxy is disabled by default. Enable it before starting the local service. The current user's WinINet LAN proxy is changed only after local listeners are constructed, and the original flags and server are restored on shutdown. Existing bypass exclusions and the PAC URL are left unchanged; PAC and automatic detection are inactive while shadowTUN owns the proxy. A global mutex prevents competing shadowTUN instances from acquiring the same lease. A durable per-user registry recovery record (not application configuration) is flushed before modifying Windows settings. Restart shadowTUN after an unexpected exit to recover the original settings, provided the current settings still match the values shadowTUN applied. External changes are not overwritten. If recovery reports an error, inspect Windows proxy settings before continuing. This is not WinHTTP, VPN, TUN, or a system-wide kill switch.

## Startup and traffic

Use **Launch on login** to register the current executable with the current user's Windows Run key. The registration is an operating-system setting, not a second application configuration. A different executable copy's registration is not overwritten. If the executable is moved, disable the previous registration before moving it. **Hide to tray on login** and **Start proxy on login** are opt-in settings in config.toml and apply only to launches with the startup flag. Save the configuration before signing out. Automatic proxy startup is skipped after a recovery error or without a valid saved selection.

The traffic display uses the upstream shared transport counters. It shows upload and download rates and per-generation cumulative bytes. Starting, switching nodes or detecting a network change resets the counters. These are transport-level values, not application payload, per-destination usage, or total system traffic.

## Application instance

Only one shadowTUN instance may run per interactive Windows session. A second launch displays a native message directing the user to the existing tray instance. The mutex is held for the GUI lifetime and is released by Windows after process termination. This does not replace the separate system proxy recovery lock.

## Desktop interface

shadowTUN uses native Iced with the tiny-skia software renderer. The seven-page desktop shell separates Overview, Profiles, Routing, DNS, Network, Diagnostics and Settings. Overview presents the generation's actual bound tunnel address plan, device MTU and physical interface; manual IPv6 configuration is explicitly unverified. Transport counters are sampled at one second intervals and retain at most 60 rate samples. They measure proxy transport, not all host traffic. The session notice history is bounded to 64 entries and is not persisted. System, Light and Dark appearance choices apply to the current GUI session. Connecting remains independent of page navigation and appearance changes. No WebView or GPU backend is added.

## Upgrading from Silvroute

This pre-release rename changes the executable, release assets, Windows startup
registration, TUN interfaces and Linux output protection table. Stop and quit
all older client instances before installing shadowTUN. The configuration schema
is unchanged; retain your private config.toml and resources in the writable
portable directory. Remove an old Windows logon registration through the old
client before moving or deleting its executable. If the old client crashed,
restore its proxy settings using that client before upgrading; shadowTUN also
checks the legacy recovery record before acquiring a new system proxy lease.
On Linux, an existing `inet silvroute_guard` table is not adopted or deleted
by the renamed client. After confirming the old worker is stopped, inspect it
and follow the old client's recovery instructions before connecting. Never flush
unrelated firewall rules. Update your desktop launchers, automation, test
commands and environment variables to the new names.
