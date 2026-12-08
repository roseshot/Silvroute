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
  "domains": [],
  "cnames": [],
  "nameservers": [],
  "prefixes": [],
  "asn_prefixes": {},
  "active_dns": true
}
```

Populate only from independently reviewed evidence. Prefixes are canonical
IPv4/IPv6 CIDRs. `asn_prefixes` maps an ASN to reviewed eligible prefixes;
never automatically trust all its announcements or transit routes. A
nameserver suffix must identify an actual provider, not a public suffix or
a generic shared naming service. All seeds are trusted local policy inputs.

## Runtime pipeline

1. Explicit ACL first. Known corporate domain/prefix/alias matches bypass ML
   and investigation. An unknown name uses Proxy DNS.
2. Inspect correlated, reachable A/AAAA/CNAME answers. Record only public
   nonzero-TTL candidates; a proxy alias prevents promotion. All eligible
   addresses matching verified prefixes or an exclusive alias can authorize
   the next DNS query. A mixed response cannot authorize by prefix alone.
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

## Persistent knowledge

Observations append to `resources/corporate-attribution.jsonl` only when
evidence changes, a stale record refreshes or a completed investigation adds
evidence. At 30 days evidence becomes stale, not deleted. Unknown results
(including unresolved NS attempts) are cached for 30 days. A stale dynamic
authorization cannot by itself authorize Direct: ordinary Proxy DNS can
revalidate prefix/CNAME matches and a new NS investigation can refresh NS
evidence. Permanent seed matches remain independent of the freshness clock.
Removing seed evidence revokes dependent authorization on reconnect.
Historical events remain. No raw per-query stream is saved.

The journal contains sensitive domain and infrastructure history, is created
with restrictive Unix permissions, and must be protected and used by a single
writer. Current durable appends are synchronous; large deployments need a
bounded persistence worker and audited recovery/compaction. A corrupt
journal fails startup rather than silently discarding history.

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
global production registry corpus or calibrated weights are bundled. The
runtime makes no RDAP/HTTP requests and cannot see a hidden origin. Its
active capability is DNS NS discovery; future sources need independent
verification and an explicitly authorized privacy-preserving transport.

## Validation

`cargo test intelligence::tests` exercises prefix matching, cache freshness,
restart, stale refresh, mixed candidates, NS evidence and seed revocation.
`python3 scripts/test_corporate_intelligence.py` exercises control traversal
and the training feature pipeline. Test fixtures are not production attribution.
