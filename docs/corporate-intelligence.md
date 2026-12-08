# Corporate infrastructure attribution (initial implementation)

This optional local feature treats an operator-reviewed corporate domain, hosting
prefix or exclusive CDN alias as CN-linked irrespective of physical location.
The classifier is intentionally separate from transport-success learning.

## Enable

With routing enabled and the default route set to Proxy, install
`resources/corporate-intelligence.json` next to the executable, then reconnect.
Its presence opts in to Direct for verified matches (explicit GeoSite rules and
existing DNS provenance take precedence). Without the file, existing behavior
is unchanged.

```json
{
  "domains": [],
  "cnames": [],
  "prefixes": [],
  "asn_prefixes": {}
}
```

Populate domain and exclusive CDN suffixes only from independently verified
corporate or infrastructure evidence. Prefixes are canonical IPv4/IPv6 CIDRs.
`asn_prefixes` maps an ASN (decimal string) to **reviewed, eligible prefixes**
rather than automatically trusting all its announcements; the runtime compiles
these into local ranges. Do not include unrelated tenants, transit-only routes,
or broad shared networks unless the actual hosting relationship meets policy.
No production attribution data is bundled. The seed file is an explicit
trusted local policy input, not a downloaded or ML-generated list.

## DNS and cache lifecycle

Unknown names use Proxy DNS. A correlated, reachable A/AAAA answer with a
verified exclusive alias or all verified addresses can authorize Direct DNS
on the next query. The initial answer retains its original provenance.
A mixed response records positive attribution but does not authorize Direct
by prefix alone. A direct named connection must use public candidates and
either a verified domain seed or a verified candidate prefix; an alias-only
observation cannot authorize unrelated shared numeric IPs. Existing proxy
provenance still wins for numeric flows, including the initial connection.
No extra DNS source is queried for comparison.

Classification observations are appended to `resources/corporate-attribution.jsonl`
only when evidence changes or a stale observation is refreshed. At 30 days the
observation becomes stale, not deleted. Stale dynamic observations cannot alone
authorize Direct; the next normal Proxy DNS answer revalidates them. Permanent
domain and prefix seeds are versioned by local file replacement, not the 30-day
clock. Removing an alias or prefix from the seed file invalidates dependent
learned authorizations on reconnect. No raw per-query log is produced; the
journal still contains sensitive domain and infrastructure history. Protect it,
use a single writer, and remove it only by explicit operator choice.

The initial implementation uses synchronous durable journal appends on changes;
large deployments need a bounded persistence worker and recovery/compaction
design that preserves audit history. It does not crawl corporate registries,
query external RDAP/NS databases, discover new ASNs automatically or infer
corporate ownership from ML. These require validated data, a privacy-preserving
worker and calibration before they may influence routing. Unknowns remain Proxy
in this opt-in mode; transport feedback is not corporate evidence.

## Tests

`cargo test intelligence::tests` covers prefix matching, suffix boundaries,
30-day staleness, persistent restart, refresh, mixed answers and revoked seeds.
These are unit fixtures, not real Tencent/WeChat measurements.
