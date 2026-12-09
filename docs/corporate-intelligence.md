# Corporate infrastructure attribution

An optional local policy treats reviewed corporate operators, hosting prefixes,
exclusive CDN aliases and authoritative DNS providers as CN-linked irrespective
of physical location. Corporate control is transitive. This is separate from
the TCP transport learner and does not infer government ownership.

## Enable

With routing enabled and the default route set to Proxy, install
`resources/corporate-intelligence.json` next to the executable, then reconnect.
Its presence explicitly opts in to Direct for verified matches; explicit
GeoSite rules and existing proxy provenance take precedence. Without the file,
the previous routing behavior is unchanged. The TCP learner is not used in
corporate mode.

```json
{
  "bundled_seeds": true,
  "domains": [],
  "cnames": [],
  "nameservers": [],
  "prefixes": [],
  "asn_prefixes": {},
  "asns": [],
  "infer_root_from_subdomain": true,
  "active_dns": true
}
```

The optional `bundled_seeds` flag loads the source-referenced snapshot in
[`data/corporate-seeds.json`](../data/corporate-seeds.json). It covers a limited
set of Tencent/WeChat, Alibaba Cloud DNS and Volcano Engine CDN/DNS resources,
plus Tencent's documented public cloud ranges including Singapore and the US.
It is not a complete ASN table or a global corpus. The default is false,
preserving existing local policies. To revoke a bundled entry before the
next release, disable the bundle and supply reviewed local seeds instead.
The snapshot is part of the executable and is updated only by replacing the
executable; no remote policy is downloaded automatically.

Populate additional seeds only from independently reviewed evidence. Prefixes are canonical
IPv4/IPv6 CIDRs. `asn_prefixes` maps an ASN to reviewed eligible prefixes;
never automatically trust all its announcements or transit routes. A
nameserver suffix must identify an actual provider, not a public suffix or
a generic shared naming service. All seeds are trusted local policy inputs.

## GeoIP and ASN

Use the selected installed GeoIP country data (DAT, Country/City MMDB or
agreement mode) for public CN addresses. A separate optional local
`resources/geoip-asn.mmdb` supplies IP-to-ASN lookup (e.g. GeoLite2-ASN).
Country/City and DAT databases alone do not contain ASN records.
The ASN database is supplied locally, structurally checked, and loaded on
reconnect; no automatic download or external lookup is performed.
Only reviewed `asns` or bundled ASN entries qualify, including AS132203
when bundled seeds are enabled. When ASN MMDB is available the bundled
static prefix snapshot is disabled. Explicit local prefixes and legacy
`asn_prefixes` remain overrides. Without ASN MMDB the bundled prefix
snapshot is a fallback. Reconnect rebuilds learned indexes from current data.

For an operator-supplied ASN database and a SHA-256 digest obtained from a
trusted source:

```sh
shadowtun --install-asn-mmdb /path/to/GeoLite2-ASN.mmdb SHA256
shadowtun --rollback-asn-mmdb PREVIOUS_SHA256
```

On Windows use shadowtun.exe. Run one maintenance process at a time. The
installer checks the digest, size, ASN metadata and database structure before
atomic activation, keeping the previous validated database as
`geoip-asn.mmdb.previous`. Rollback validates the previous digest and structure
again. Reconnect to load the new database. No automatic provider discovery,
network download, credential handling or remote update is enabled.

## Runtime pipeline

1. Explicit ACL first. Known corporate domain/prefix/alias matches bypass ML
   and investigation. An unknown name uses Proxy DNS.
2. Inspect correlated, reachable A/AAAA/CNAME answers. Record only public
   nonzero-TTL candidates; a proxy alias prevents promotion. All eligible
   addresses matching verified prefixes or an exclusive alias can authorize
   the next DNS query. A mixed response cannot authorize by prefix alone.
   A and AAAA evidence is retained independently: a change or refresh in one
   family cannot erase or extend the other family's evidence. A verified
   family can classify the domain, but each actual named candidate must
   still pass its own authorization gate.
3. If enabled, queue unknown names for active NS discovery only. The bounded
   single worker deduplicates 64 pending names and spaces queries by at least
   two seconds. It queries NS via the existing Proxy DNS transport, optionally
   using a covering SOA on a NODATA answer to find the containing zone. No
   Direct comparison or extra queries for already verified resources.
4. An optional eight-feature logistic model ranks pending investigations.
   It never grants Direct, creates verified seeds or treats unknowns as
   negative ground truth. Without a trained model queue scores are neutral.
5. Verified NS evidence grants the next DNS query Direct. NS evidence has
   independent freshness, so an ordinary A/AAAA refresh cannot extend it.
   A direct named connection still requires public candidates, independently
   verified domain/NS evidence, a current verified alias for that address
   family, or a verified candidate prefix. Proxy alias and numeric provenance
   constraints remain intact. Initial answers retain their original source.
   Independently verified numeric IPs do not require a unique DNS name, but
   any live Proxy DNS/ACL provenance remains authoritative. Later Direct DNS
   observations cannot extend the earlier Proxy provenance deadline.
   Unverified shared IPs remain subject to conservative ambiguity checks.

## Resource-first lookup indexes

The runtime groups observed bindings by exact IP or the CNAME's registrable
root (using the same ICANN + PRIVATE PSL as the requested domain):

* `IP | CnameRoot -> {verified, domains: Domain -> (A time, AAAA time)}`
* `Registrable root -> default Direct/Proxy + contrary subdomains`
* Per-member authorization timestamps (A, AAAA, independent NS)

A verified key can serve any number of domains. A domain must have its own
validated DNS answer pointing to the key; merely sharing an unverified IP
with a corporate domain does not verify that IP or authorize another name.
For IP-based promotion, all addresses of at least one observed answer family
must be verified; an exclusive verified CNAME may authorize that family
instead. ACL and DNS provenance constraints are unchanged.

For example, `sg.edge.example.net` and `us.edge.example.net` share the
`example.net` CNAME key. A seed for `edge.example.net` does not verify the
entire `example.net` root: only original observed aliases under the verified
suffix authorize their respective members. Other aliases under the same
root require independent evidence. A seed covering the entire root can
verify any observed alias under it. Raw aliases remain in the journal;
restart rebuilds the grouped index without a migration. A CDN node change
within the same root does not create another infrastructure key. Freshness
and inactivity retention remain per requested domain.

Root grouping uses the full ICANN and PRIVATE Public Suffix List,
[pinned upstream revision](https://github.com/publicsuffix/list/tree/46320cb23b6d1c992705ca025e47ff1ec3e2e3a5).
For example, api.example.co.uk groups under example.co.uk; alice.github.io
and bob.github.io remain separate. Unknown suffixes keep exact-name scope.

An observed root takes precedence. Otherwise positive observed subdomains
establish a provisional root default. Only observed subdomains with the
opposite direction become exceptions. Each observed member retains its
own freshness timestamps; a sibling's refresh cannot extend them.
A directly observed verified root can authorize unseen subdomains.
Setting infer_root_from_subdomain=true also allows a verified subdomain
to authorize unseen siblings. This is opt-in (default false) because it
can disclose an unseen name via Direct DNS. Explicit ACL and trusted seeds
retain precedence; actual connection addresses remain separately gated.
A negative or unknown observed subdomain overrides inherited Direct.

The hot lookup uses PSL suffix matching and root/member hash lookups,
without IP lookup or ML. Updating a member rebuilds its group's projection.
At 30 days evidence becomes stale without deletion. Historical events stay in the journal until the domain reaches the
90-day inactivity limit; reconnect rebuilds policy from current databases.

The current journal format remains compatible, and the latest per-domain
observation is retained for ML triage and replay. The reverse index and policy
projection are in memory, not an independently persisted database. Shared
domain names use reference-counted strings, but total memory still grows with
the number of observed resource/domain edges.

## Association-first DNS selection

Explicit ACL remains authoritative. Verified domain and CNAME seed scopes
select Direct DNS immediately, including queries for CDN node names. Learned
IP/CNAME associations with positive projected evidence select Direct DNS
before network resolution; retained exact stale associations also prefer
Direct DNS to refresh evidence until the inactivity deadline. Stale evidence
does not grant Direct transport. If the new DNS answer no longer verifies
the binding, its projection is updated and subsequent requests use Proxy DNS
unless independent evidence remains. Fresh root inheritance follows the
existing opt-in setting; stale evidence never expands to unseen siblings.
A genuinely unknown name still starts with Proxy DNS. No dual-resolver
comparison or automatic cross-source retry is introduced.

A correlated NXDOMAIN, explicit Proxy CNAME or non-public candidate suspends
the affected domain's learned policy and creates a retained exception even
when the root or static seed would otherwise authorize it. A confirmed
NODATA response with a covering SOA removes only the requested address-family
binding, preserving independent evidence. Temporary failures (including
SERVFAIL and malformed responses) are not negative attribution evidence.
New validated observations can clear a suspension; explicit ACL remains
higher priority. Stale NS-only associations can request revalidation even
when the application DNS used Direct. A failed NS investigation does not
replace previous evidence and has a five-minute in-memory retry delay.

## Persistent knowledge and retention

Evidence freshness and visit retention are independent. At 30 days evidence
becomes stale, not deleted. A stale dynamic authorization cannot alone authorize Direct transport.
Previously verified, retained exact associations prefer Direct DNS for
revalidation; unknown or revoked associations use Proxy DNS. An access-only
event never refreshes evidence freshness.

After 90 days with no application DNS request or named connection for a
learned FQDN, its observations, access records, root member/exception and
IP/CNAME reverse-index edges are removed. Other members of a shared resource
remain. Empty learned groups are removed; reviewed ASN, GeoIP and static
domain/CNAME/prefix seeds are never aged out by this policy. A numeric
connection cannot identify which of several domains was visited and does
not refresh their retention. Internal DNS/NS investigations do not count.

The journal `resources/corporate-attribution.jsonl` retains all observation
history for active names. New access-only records have the format
`{"domain":"example.com","last_access_at":1796774400}`. The stored access
time is rounded UP to the next UTC hour and written at most once per hour
per learned name. This avoids writing every packet or deleting too early
after restart; the retention threshold may be reached up to an hour after
the exact visit time. Existing journals are read without migration; their
latest observed DNS time is used as the initial last-access estimate.

Cleanup runs on startup, hourly while the relay is running, and before
reviving a known expired name. It atomically rewrites the journal omitting
all events for expired names, and removes their in-memory indexes only
after the replacement succeeds. Hourly sweep scheduling adds up to one
more hour of delay during normal operation. A new access after expiry
starts learning again. This is normal file removal, not forensic erasure.

The journal contains sensitive domains, is created with restrictive Unix
permissions, and must be protected and used by a single writer. Durable
writes and cleanup run on the blocking pool; lookup contention fails
closed. A torn final journal record is recovered atomically: complete records remain
in the history, and learned authorization is suspended until revalidated.
Corruption in a complete record still fails startup. Failed durable writes
suspend domain authorization for the current process; reconnect after
repairing storage. An entirely unwritten record cannot be recovered from
disk. The journal is still replayed in full; it is not a transactional indexed
database. Active history can grow until its domain ages out. Disk errors can
prevent cleanup and are reported; startup cleanup errors fail startup.

## Offline corporate graph and model

`python3 scripts/build-corporate-intelligence.py reviewed.json corporate-intelligence.json`

Input format (fictional fixture, not a production seed list):

```json
{
  "entities": [
    {"id":"parent","jurisdiction":"CN","source":"registry document"},
    {"id":"subsidiary","jurisdiction":"SG","source":"registry document"}
  ],
  "control": [
    {"parent":"parent","child":"subsidiary","source":"control disclosure"}
  ],
  "resources": [
    {"entity":"subsidiary","kind":"domains","value":"service.example","source":"operator disclosure"},
    {"entity":"subsidiary","kind":"asn_prefixes","asn":64512,"value":"192.0.2.0/24","source":"reviewed hosting allocation"}
  ],
  "active_dns": true
}
```

The builder traverses verified control edges, including overseas subsidiaries,
and emits deterministic domain, hosting, CDN and NS seeds. It accepts optional
`training` rows with `domain`, `aliases`, `ips`, binary reviewed `label`,
`group` (organization) and `source`. The eight features are normalized
length, label count, digit ratio, .cn suffix, alias count, IP count, IPv6
fraction and .cn alias presence. Groups are weighted equally. The builder
requires both classes and at least four groups, but a separate organization-
held-out evaluation and calibration are required before any broader use.
The output is created exclusively (no silent policy overwrite).

For explicit public research targets, run

`python3 scripts/collect-corporate-rdap.py review.jsonl AS132203 example.com`

The collector uses HTTPS IANA RDAP bootstrap registries (RFC 9224), limits
requests, retains source URLs and never writes trusted seeds. Review the output
before constructing the corporate graph. Do not feed it private user DNS logs.

Registry/RDAP/ASN ingestion must be reviewed offline; an IP allocation or
an ASN origin alone does not establish every tenant's legal operator. No
complete global production registry corpus or calibrated weights are bundled. The
runtime makes no RDAP/HTTP requests and cannot see a hidden origin. Its
active capability is DNS NS discovery; future sources need independent
verification and an explicitly authorized privacy-preserving transport.

## Validation

`cargo test intelligence::tests` exercises prefix matching, cache freshness,
restart, independent address-family freshness, starter seeds, stale refresh,
mixed candidates, NS evidence, seed revocation, reverse resource groups,
shared IP isolation, independent proxy deadlines, persisted DNS revocation,
NS retry suppression, torn-tail recovery and materialized Direct DNS policy.
The GeoIP tests also cover ASN installation, checksum rejection and rollback.
A complete production corpus, calibrated ML weights, disk-backed hot cache,
long-duration and large-scale performance measurements are still required
before enabling this feature by default.
`python3 scripts/test_corporate_intelligence.py` exercises control traversal
and the training feature pipeline. Test fixtures are not production attribution.
