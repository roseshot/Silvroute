# Networking guide

[Back to shadowTUN](../README.md) · [Configuration](configuration.md) · [Roadmap](../ROADMAP.md)

This guide records client-side network behavior, platform requirements, limitations and acceptance procedures.

## TUN ingress

New configurations enable the automatic system tunnel by default. Choose a
Shadowsocks profile and Connect; Disconnect releases the generation. No local
HTTP/SOCKS5 listener is needed. To run a local proxy, explicitly enable
`[proxy].local_proxy`; optionally disable the system tunnel. The selected
configuration must have at least one of these two ingress types. The V1 TOML
schema requires both the local_proxy flag and the tun section. The virtual interface is owned by the same generation as HTTP,
SOCKS5 and DNS. TCP and UDP IP flows enter the native routing engine and
unmodified official Shadowsocks transport directly, without an internal
SOCKS hop or a second policy engine. Captured TCP/UDP port 53 queries always
use the generation's DNS relay, configured Direct/Proxy resolvers, ECS and
provenance state, even when the separate loopback DNS listener is disabled.
The original packet's destination is retained as the response source; it
does not select an arbitrary upstream resolver. The loopback listener toggle
only controls binding of its local TCP/UDP port. Other DNS transports (such
as DoH or DoT) remain ordinary routed traffic.

The generation's synthetic IPv4 DNS peer is the single configured resolver for both
A and AAAA queries. No separate IPv6 DNS configuration is required.
Windows owns IPv6 addresses through IP Helper and waits for preferred DAD
state; macOS owns the utun IPv6 address and temporary service state.
Closing the generation removes owned routes and addresses. Existing
more-specific routes and policy routes can still bypass capture; this is
not a kill switch. For the existing elevated Windows/macOS lease fixtures,
set SHADOWTUN_TEST_IPV6=1 on a disposable VM with native IPv6 egress.

Opt in to `[tun].ipv6 = true` to accept native IPv6 TCP/UDP packets with
MTU at least 1280. Automatic mode generates a fresh random /30 from
198.18.0.0/15 and, with IPv6 enabled, a random locally assigned ULA /64
(40-bit global ID). The two usable IPv4 hosts and IPv6 ::1/::2 are the
client and peer. The address plan is generation-owned, never persisted,
and shared by the interface, DNS, ICMP and route lease. Before creating
an interface, existing non-default routes to candidate endpoints cause a
bounded retry (up to eight candidates); route lookup errors fail connection.
This is endpoint conflict detection, not an exhaustive overlapping-subnet
or concurrent-route-change guarantee. IPv6 installs add-only ::/1 and
8000::/1 capture routes.
The selected physical interface must support both IPv4 and IPv6 bound route
lookups; otherwise connection fails without falling back to IPv4-only mode.
Manual mode requires an explicit IPv4 address and, when IPv6 is enabled,
an explicit ULA /64 host ::1 or ::2 in ipv6_address, with operator-owned
IPv6 interface addresses and routes. IPv6 UDP uses the same pinned
routing policy and preserves native IPv6 endpoints; mapped IPv4 replies are
accepted only for IPv4 pins. DNS reply limits account for the actual IP
header (20 bytes for IPv4, 40 for IPv6) and UDP header. Oversized UDP replies
are dropped rather than fragmented. IPv6 extension headers, jumbograms,
link-local scoped endpoints and packets with a zero UDP checksum are not
supported. IPv6 multicast and unspecified endpoints are excluded.

Leave `outbound_interface` empty in automatic mode. Before installing
capture routes, shadowTUN selects the same IPv4 egress for two route lookups
and checks interface-bound routing. An ambiguous or unavailable route fails
connection rather than silently choosing another interface. Set an explicit
physical interface override when needed (required in manual mode).
Administrator/root privileges are required. Windows requires
an official signed x64 `wintun.dll` installed beside the executable; it is not
bundled. Linux uses /dev/net/tun; macOS uses an utun device. Automatic
interface addresses are generated on every connection. Manual mode leaves system routes and
DNS settings operator-owned. Route selected IPv4 destinations into the interface
using the OS route manager and remove those routes before stopping or switching.

On Linux, the default `[tun].automatic = true` enables automatic IPv4 capture and
systemd-resolved per-link DNS. Requires root, iproute2, coreutils timeout and a
running systemd-resolved instance used by the system resolver. Leave name empty,
omit address and ipv6_address, retain prefix 30 and MTU at least 576. The kernel allocates a fresh
nonpersistent shadowtun interface. Two /1 routes capture ordinary IPv4 traffic
without replacing the physical default; existing more-specific routes take
precedence. The client verifies physical-interface-bound route lookups before
and after installation, and configures the new link's DNS server as the generated IPv4 peer
with the route-only root domain. No resolv.conf edit or other link mutation.
Failure, stop, reconnect and process exit close the device, removing its
routes and per-link resolver settings. A node switch rebuilds the interface;
direct system access can resume during that interval. Other resolver links with
more-specific or equal routing domains may still receive queries. Automatic
mode does not cover application-controlled DNS, policy routing or a
kill switch.

Windows automatic mode uses the same unnamed default IPv4 configuration.
A generation-specific Wintun alias and GUID are generated; its IPv4/IPv6
interface metric is set to 1 and its DNS server to the synthetic IPv4 peer.
Native IP Helper adds two active-store on-link /1 routes, identified by the
adapter LUID. Bound physical egress is checked before and after capture.
The route lease deletes only successfully added entries on failure or stop,
and the fresh adapter is closed with its generation. No physical route or
other adapter DNS configuration is replaced. Windows DNS selection may still
use other adapters or policies; this is not an exclusive resolver guarantee.
The driver must be installed as described above.

macOS automatic mode uses a kernel-allocated utun and the same synthetic
IPv4 peer. It adds two on-link /1 routes using the system route tool and
checks scoped physical route lookups before and after acquisition. A unique
temporary SystemConfiguration Dynamic Store session publishes IPv4 and DNS
service dictionaries without changing persistent preferences or global DNS.
The session removes its temporary keys when closed; the utun descriptor owns
its routes. Readiness requires the synthetic resolver to appear in scutil
--dns. Resolver visibility does not establish exclusive DNS selection.
No automatic fallback to manual mode.

Local ICMP Echo uses the native smoltcp 0.14 IP/ICMP wire representations,
including IPv4 header and ICMP checksums and IPv6 pseudo-header checksums.
The generation's synthetic IPv4 peer answers Echo Requests from its
assigned client address. With IPv6 ingress enabled, the generated IPv6
peer answers Echo Requests from the assigned IPv6 client address. These replies indicate only
local tunnel ingress health, not remote reachability.

Direct ICMP Echo uses kernel ICMP datagram sockets on Linux and raw ICMP
sockets on Windows/macOS, bound to the selected physical interface before
sending. Windows uses IP_UNICAST_IF/IPV6_UNICAST_IF, macOS uses
IP_BOUND_IF/IPV6_BOUND_IF. Raw sockets use randomized wire identifiers and
sequences, with no external ping process or unbound fallback. Numeric targets use the shared
non-TCP routing policy, including conservative DNS provenance. Proxy targets
are never sent via this path. Native smoltcp verifies the reply's checksum,
identifier, sequence, payload and address family; the kernel socket's actual
remote source must match the target. The original TUN identifier is restored
only after a matching reply. A three-second deadline and bounded control
queue keep ping requests from blocking TCP/UDP; overload drops ICMP requests.
IPv6 requires the virtual address described above (automatic or manual).
The reconstructed packet has a local hop limit, not the remote TTL. Linux
CI exercises the kernel ping socket in an isolated namespace using loopback,
not a public internet endpoint. Windows/macOS have packet correlation
tests and an opt-in elevated kernel loopback test. Set
SHADOWTUN_ICMP_TEST_INTERFACE to the actual loopback interface name
(macOS lo0; Windows name accepted by if_nametoindex), then run
`cargo test --locked --bin shadowtun tun_ingress::icmp::direct::tests::privileged_raw_echo_uses_bound_kernel_socket -- --ignored --exact --nocapture`
with administrator/root privileges. On Linux the isolated namespace test
enables ping sockets only for its own effective group; production never
changes ping_group_range. Linux installations must already permit ping
sockets for the client process.

Ingress and egress enforce the actual generation TUN MTU. For oversized
valid packets addressed from the designated virtual client, the local
gateway reports IPv4 Fragmentation Needed (DF set) or IPv6 Packet Too Big
with the actual local link MTU. Errors quote the original packet and are
bounded to 576/1280 bytes, respectively (or the smaller IPv4 interface MTU).
Invalid packets, other ICMP errors, unsupported fragments and ambiguous
addresses are dropped, not answered. This is local MTU feedback, not
end-to-end remote PMTUD. Remote transport errors and oversized inbound UDP
responses do not establish a trustworthy remote path MTU; no fabricated
remote error or Direct fallback is emitted.
Standard Shadowsocks cannot carry raw ICMP. The netstack adapter continues
to serve TCP/UDP, without blanket ICMP auto-replies.

System proxy mode and TUN mode are mutually exclusive. The optional local
listeners may coexist with TUN without enabling system proxy. This is an
OpenVPN-like client experience over Shadowsocks TCP/UDP, not a raw IP
tunneling protocol or an OpenVPN server-compatible client. Other non-TCP/UDP traffic,
fragmentation, zero-length UDP responses (the IP stack currently omits them),
Windows driver packaging remains outside this stage.
Linux CI exercises IPv4 and dual-stack route ownership in disposable network namespaces
and unit-tests the per-link DNS command sequence. Desktop systemd-resolved
integration and privileged Windows/macOS device operation still require
interactive validation. Windows CI checks native route construction and
transaction rollback without changing runner routes. For the real Windows
lease test, use an elevated disposable VM with an absolute path to a trusted
official x64 Wintun DLL:

```powershell
$env:SHADOWTUN_DISPOSABLE_WINDOWS_VM = "1"
$env:SHADOWTUN_WINTUN_DLL = "C:\path\to\wintun.dll"
cargo test --locked --bin shadowtun tun_windows::tests::privileged_windows_capture_lease -- --ignored --exact --nocapture
```

The privileged test modifies the VM's active routes and must not run on a
normal desktop or CI host. It checks repeated acquisition and cleanup, not
end-to-end system resolver preference. On an elevated disposable macOS VM,
the analogous test checks route acquisition, resolver publication and cleanup:

```sh
sudo env SHADOWTUN_DISPOSABLE_MACOS_VM=1 "$(command -v cargo)" test --locked --bin shadowtun tun_macos::tests::privileged_macos_capture_lease -- --ignored --exact --nocapture
```

Build and run only inside a disposable VM with a working physical IPv4 route.
Ordinary macOS CI tests the dictionary and route parsing without modifying
system settings.

## Linux Kill Switch (opt-in)

Set `[tun].kill_switch = true` with automatic TUN enabled, or enable it in the
Linux desktop controls. Requires root/CAP_NET_ADMIN, nftables, and a kernel
supporting inet output base chains. Windows and macOS reject this option.
Before connection starts, shadowTUN atomically creates its own
`inet shadowtun_guard` table with a default-drop local output chain. It never
flushes other tables. Ordinary IPv4 and IPv6 output is permitted only over
loopback, the current owned TUN index with its existing `shadowtun*` interface-name
prefix, or sockets carrying the worker's random
nonzero firewall mark. Official transport, native DNS/bootstrap and Direct
ICMP use that mark; this preserves explicit Direct routing, not a proxy-only
policy. Narrow DHCPv4/v6 and IPv6 neighbor discovery/router solicitation
exceptions allow network configuration. Neither established connections nor
a UID-wide exception bypasses the filter.

The filter outlives each generation. The permitted TUN index is cleared
before runtime shutdown and installed only after the next generation binds.
Exhausted reconnect or other terminal failure keeps the filter active until
Disconnect/Quit; no automatic unprotected fallback. Normal disconnect
removes the owned table after transport shutdown. A crash, SIGKILL, failed
cleanup, or ambiguous nft command outcome may leave the table installed.
An existing table prevents acquiring another guard. After confirming that
no shadowTUN worker is running, inspect and remove **only** the owned table:

    sudo nft list table inet shadowtun_guard
    sudo nft delete table inet shadowtun_guard

This is local IP output protection in the client's network namespace, not a
system-wide security boundary against privileged processes, packet sockets,
other namespaces, forwarded traffic or administrator firewall changes.
Existing firewall rules may independently block permitted traffic; rules or
policy routing that rewrite/reuse the mark can interfere with protection.
Loopback traffic and the listed network-control exceptions remain permitted.
The test runs in a disposable namespace; real desktop firewall coexistence
and Windows/macOS protection remain separate acceptance work.

## GeoSite routing

General IP-only GeoIP remains outside the initial TUN data-plane scope. The opt-in
`[routing].direct_geoip = true` option is a narrow exception for explicit Direct
domain targets in SOCKS5 TCP/UDP and HTTP. It queries only the configured Direct
DNS endpoint, prefers a public CN candidate from the selected GeoIP database, otherwise sends a
public numeric candidate through the proxy without remote DNS. Invalid or empty
answers fail rather than switching resolver. Explicit Proxy, unknown domains
and IP-only destinations retain their original policy. DNS relay still selects
a source by domain rule and does not authorize subsequent IP-only requests.
Ordinary explicit Direct domain targets also use bounded CNAME-aware Direct DNS resolution when routing is enabled, even with direct_geoip disabled. With GeoIP off, local unicast candidates remain eligible for direct access; a Proxy alias permits only public numeric candidates. With GeoIP on, only public candidates are eligible and the CN gate remains. Direct TCP can retry eligible numerical addresses before payload; UDP pins the first address for the association. Candidate resolution, ordinary local DNS and the local side of DNS relay share UDP-first transport with same-endpoint TCP fallback after truncation or transport/correlation failure. Both local and remote relay validate the upstream transaction ID and question before returning a response. Valid negative responses and rejected alias chains do not trigger another query. Ordinary direct resolution and candidate resolution share CNAME-chain validation: index answer owners once, follow only reachable records, reject actual cycles and conflicts without a fixed hop limit, and retain the shortest TTL of duplicate addresses and traversed aliases. Unrelated answer records cannot become dial targets. Candidate resolution distinguishes NXDOMAIN, server failures, malformed answers, empty responses and policy-filtered addresses; a usable family remains eligible if the other fails. The candidate cache limits retained inactive results, not concurrent queries. Every in-flight key remains registered so concurrent requests for the same name, resolver and policy share a single resolution even under cache pressure. Waiting for the shared result has no independent admission deadline. Inactive results are reclaimed on subsequent lookups; cache pressure never denies resolution. Unmatched domain targets under Default Direct also use CNAME-aware resolution, but are not subject to the explicit-domain GeoIP CN gate. Numeric IP targets and initially proxied names do not enter this path. A validated CNAME chain participates in outbound splitting: any explicit Proxy alias takes precedence over CN membership, including across A/AAAA answers. A Direct alias does not override the enabled GeoIP gate or authorize an originally proxied domain to use Direct DNS. Adaptive direct candidate resolution also honors a Proxy alias by using the already resolved numeric proxy target. DNS relay records Proxy alias restrictions on reachable IPs, never authorizes direct from an IP hint. No new query is issued for an alias. GeoIP is not DNS authentication. The option defaults off, requires the selected GeoIP database files
with a non-inverted CN category when routing is enabled, and does not change
protocols or general IP ACL rules.

Download the upstream [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
GeoSite database into the resources directory beside the executable, as described in
[resources/README.md](../resources/README.md). Select **Update routing databases** to download the database
over HTTPS, verify its upstream SHA-256 checksum and atomically activate a new resource generation.
The compact GeoIP database is downloaded from [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) only when the Direct domain GeoIP option is enabled. Each asset and checksum are pinned to its own upstream release before the resource set is activated. Only CN membership is retained as merged, sorted IPv4 `u32` and IPv6 `u128` intervals; PRIVATE does not grant Direct access.

The routing table in config.toml controls split routing. Edit direct and proxy categories in the UI,
then select **Apply categories** before starting. Categories are case-insensitive; positive GeoSite
attribute selectors such as geosite:steam@cn are supported. Domain rules support substring, suffix,
exact matching and compatible regular expressions. The compiler streams GeoSite categories, decodes domains only for selected categories, and retains only selected rules. The database limit is 64 MiB and individual encoded categories are limited to 8 MiB; oversized inputs fail explicitly. Download validation decodes one category at a time. Missing or invalid referenced GeoSite data
prevents startup. Disabled routing retains proxy-all behavior. Explicit proxy domain rules take
precedence over direct domain rules; unmatched domains use the default without a local DNS lookup
for classification. Stop the service and reload the configuration before applying manual edits.
This is not system-wide routing or DNS leak prevention.

See [ROADMAP.md](../ROADMAP.md) for implementation scope and release criteria.

## DNS relay

The `[dns]` direct endpoint configures local name resolution for direct connections and server bootstrap even when the optional relay is disabled. Enable the optional loopback DNS listener before starting the service if it is needed. Captured TUN DNS is independent of that toggle. The optional native loopback DNS listener uses the same routing engine, Direct resolver and official transport context as the other inbounds. Proxy DNS uses the official encrypted UDP association transport and retries TCP only at the same configured remote resolver. Queries use exactly one resolver selected before sending the query; response-based joint lookup and cross-resolver fallback are disabled. Without an ACL, queries use the proxied resolver except for upstream server bootstrap lookups. The example endpoints are explicit, configurable IP:port values; use resolvers appropriate to your network and trust preferences.

Direct DNS and Proxy DNS have independent optional EDNS Client Subnet (ECS) overrides in the GUI and TOML: `direct_ecs` and `proxy_ecs`. Leave either empty to send no ECS option and retain that resolver's default behavior; enter an IPv4 or IPv6 CIDR (for example `192.0.2.0/24` or `2001:db8::/56`) to send the specified subnet instead. Host bits are masked, scope prefix is zero, and UDP/TCP retries retain the selected source's override. Apply while stopped; the next start uses the saved settings. Direct ECS also applies to local named-target and bootstrap lookups. Proxy ECS applies to requests sent through the proxy to the configured remote DNS relay resolver, not to the Shadowsocks server's independent hostname resolution. ECS can disclose the configured network prefix to upstream DNS servers; it does not alter the source IP or routing decision. No automatic subnet detection is performed.

The default listener is 127.0.0.1:1053 (TCP and UDP). Point a DNS-capable application at this listener explicitly. Windows adapter DNS settings are not changed, and ordinary application DNS requests may still use system DNS. This is not system-wide interception or DNS leak prevention. REJECT routing is not implemented.

QUIC v1/v2 client Initial observation uses rustls's existing public Initial key derivation and packet protection implementation. It is enabled in shadowTUN’s existing rustls build and reports aggregate Direct/Proxy Initial packet counts, visible SNI and named-target mismatches in route diagnostics. It does not authenticate the peer, recover any session/application keys, inspect encrypted application traffic, train TCP models, or change UDP routing. Only the first Initial in a client datagram is inspected; a complete ClientHello may span multiple CRYPTO frames within that packet. Cross-packet CRYPTO reassembly, packet-number reconstruction and ECH inner names are not supported. Retransmitted Initials may be counted again. No destination history or payload is retained for this diagnostic, and original datagrams are forwarded unchanged.

## Adaptive routing (experimental)

Adaptive routing is implemented entirely in shadowTUN. The official Shadowsocks packages remain unmodified and the wire protocol is unchanged. The native routing engine always selects the egress before issuing a DNS query or invoking a transport connector, even when adaptive learning is disabled.
Enable routing with a proxy default and set `[routing.adaptive]` `enabled = true` in config.toml.
Existing explicit domain ACL rules take precedence over learned decisions. The optional Direct-domain GeoIP policy is independent of learning.
By default unknown destinations remain proxied. `allow_direct_unknown = true` explicitly permits
occasional direct attempts on otherwise unmatched destinations; this may disclose the destination
and client address. The route is selected before DNS. An adaptive direct attempt queries only
`dns.direct`. A bounded cache coalesces concurrent queries for the same hostname and resolver,
retains all eligible distinct A/AAAA candidates and honors their minimum DNS TTL, including
CNAME TTLs. There is no separate global DNS query-count limit. Unsuccessful lookups receive a
three-second retry suppression interval, not an authoritative negative DNS cache. Numeric
candidates are attempted in selected order using official transport and normal network
connection outcomes, without a separate aggregate or per-candidate shadowTUN deadline.
Application data is sent only after a connection is selected.
A missing candidate or failed dial returns an error, never an automatic cross-egress DNS fallback.
Typed DNS failures pause direct exploration for five or thirty seconds without training the
TCP model as a dial failure. A proxy attempt preserves the domain for
resolution on the Shadowsocks server. DNS responses remain untrusted;
there is no joint lookup or cross-resolver comparison. Do not enable exploration if direct access
is not acceptable. The learner uses separate direct/proxy logistic models with AdaGrad, exact canonical host/port history (2048 LRU entries), bounded fractional Bayesian transport-reward evidence, and direct-dial EWMA latency. Weights and optimizer arrays total 64 KiB when allocated. If direct exploration is not authorized (including unknown network identity), only aggregate feedback counters are maintained; no model or destination history is allocated. Authorized learning allocates its state lazily on the first eligible observation, not at idle or on a cold decision. Unknown targets initially use proxy; exploration requires at least two observed two-way proxy exchanges, with one probe per 10 seconds globally and per 60 seconds per target. Direct promotion requires at least eight effective direct observations and a conservative reward score, not a calibrated application-success probability. Dial failures cool down for two minutes. The learner ages all model/history state in 30-minute epochs measured from generation creation or the last reset/rollover. On the next learning activity after expiry, the old model and history are released without allocating a replacement. DNS failure, direct dial and tunnel feedback carry the epoch captured before route selection or connection establishment; stale feedback cannot train the new model or change its cooldowns. Aggregate diagnostic counts survive automatic aging but not manual reset. It does not infer proxy RTT or verified TLS/application success. Passive TLS ClientHello SNI and the first cleartext HTTP/1.x Host in SOCKS5 or HTTP CONNECT tunnels are inspected only after connection
establishment, for feedback. The parser handles TCP segmentation and fragmented TLS records,
uses the ClientHello field-length limits rather than an arbitrary byte or record count,
releases the handshake buffer when finished, and ignores ECH, oversized and unsupported messages. The HTTP observer reads an origin-form request and waits for complete, unambiguous headers; it retains only the Host value, not paths, other header values or bodies. A valid SNI or Host mismatch suppresses learned direct routing for five minutes even without a server reply; matching metadata is not an extra reward. Neither hint authorizes direct access, rewrites a target, or participates in first-connection routing. The aggregate learner reports host mismatches. Numeric targets and names ineligible for learning use the original TCP forwarding path without a metadata observer; routing policy and aggregate route counters are unchanged. Retained history and recency keys share canonical hostname storage, and fixed-size feature extraction uses stack storage rather than allocating a vector per decision. A connection that began before a manual learning reset or automatic aging boundary cannot train the new model, even if the connection establishment completed afterward. No MITM, TLS termination,
certificate installation, application payload logging, destination rewriting, or request replay.
Adaptive selection is restricted to TCP; UDP uses rule/default decisions pinned per association and destination (idle destination pins expire using the existing association timeout; active pins are not evicted by a destination count).
Models and DNS caches are reset when the service stops, when the proxy node changes, and when a sustained local network fingerprint changes. The fingerprint is sampled every five seconds with two consecutive matching changed samples required. Windows uses adapter network IDs, addresses, gateways, DNS and metrics. Linux/macOS use operational interface addresses, masks and indices; Linux additionally fingerprints default routes from procfs without volatile counters. The owned TUN interface is excluded. No external probes are sent. Linux/macOS continue to disable learned Direct promotion; the detector is not an authenticated network identity. Only one generation is retained. Unknown adapter identity disables learned direct access; explicit rules remain unchanged. Rebuilding the worker closes existing TCP/UDP connections and resets traffic counters; clients must reconnect. The system proxy lease stays active during reconstruction. After a detected network change, the worker releases its old runtime and retries connection at 1, 2, 4, 8, 15 and 15 second intervals, rediscovering egress and allocating a new address plan. Disconnect cancels the recovery timer. After six failed attempts, the worker stops and restores the system proxy lease. Initial connection failures and unrelated listener failures remain terminal. macOS detection does not yet include gateway-only or DNS-only changes; Linux DNS-only changes are not detected. Without the optional Linux Kill Switch, the interval between TUN generations is unprotected. The fingerprint is best-effort, not an authenticated network identity. The optional DNS relay selects one resolver before the
query, using explicit domain rules, bootstrap handling and the default route (proxy for unmatched
names in adaptive mode). Cryptographic DNS validation and per-network persistent learning
are not implemented.
DNS relay provenance retains live IP observations according to answer TTL (with the existing 300-second advisory lifetime ceiling), without dropping new observations at a fixed entry count. An expiration index removes stale records on access and update. Remote or ambiguous shared-IP observations may tighten routing to proxy, but never authorize direct access or rewrite a destination. Missing/expired observations use configured policy; explicit IP rules take precedence. This is not proof of DNS-to-flow identity. No claim of DNS hijack protection is made.

## Native inbound architecture

The application owns `src/inbound/`: loopback binding, mixed protocol dispatch, HTTP semantics, SOCKS5 negotiation, local credentials and UDP association lifetime. Hyper handles HTTP framing and the official SOCKS codecs are reused. A shadowTUN-owned generation initializes the public Shadowsocks context and balancers, binds every listener before readiness, and runs them on one Tokio runtime. The native routing engine selects the egress and target before TCP or UDP transport is invoked. TCP CONNECT uses the official encryption-aware copy primitive with a native server-first handshake and passive SNI/Host feedback. Initial client EOF sends the destination handshake and preserves reverse-direction traffic; both SOCKS5 and HTTP CONNECT exercise this half-close behavior in the loopback regression. Ordinary HTTP and HTTPS use separate native Hyper connection pools and the official TLS stream wrapper. Each request selects its route before consulting the pool. A cached connection is reusable only for the same original destination, selected egress and resolved targets; an unsent-request retry retains that same route plan. UDP ASSOCIATE owns one private relay and two explicit egress association managers, with native destination pins; the official managers retain AEAD-2022 session and packet handling. DNS relay is native. No extra process, IPC, local forwarding hop, fork, patch, migration or compatibility implementation is used.

HTTP Basic authentication scheme matching is case-insensitive and the challenge includes a realm. Proxy credentials and hop-by-hop headers are removed before origin forwarding, and absolute-form authority determines Host. SOCKS5 supports CONNECT and UDP ASSOCIATE, not BIND or GSSAPI; FRAG reassembly and HTTP CONNECT-UDP/MASQUE are not implemented. This is a documented protocol subset, not a claim of complete RFC conformance. Performance and memory must be remeasured after the frontend change. UDP now owns a socket and receive buffer per live control association rather than sharing a listener across unauthenticated clients; this is a deliberate resource-lifetime tradeoff for RFC semantics, not an extra forwarding hop.

### GeoIP database formats

The existing `geoip-only-cn-private.dat` reader remains the default. Select `geoip_database = "mmdb"` to use a separately installed MaxMind-format country/city file (`resources/geoip.mmdb`) or `"both"` to require agreement with DAT. The `direct_geoip` toggle continues to control whether the domain-scoped CN gate is active. A missing or invalid selected file prevents startup. MMDB is read into bounded owned memory and structurally verified at generation creation; missing records or lookup errors do not match CN. There is no implicit fallback or permissive union. DAT updates continue to operate independently; see [routing resources](../resources/README.md). The routing scope, CNAME restrictions, public-address checks and Direct/Proxy DNS isolation are unchanged.
