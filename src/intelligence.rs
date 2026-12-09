//! Local opt-in corporate attribution. A DNS observation is evidence about
//! infrastructure, not proof of a domain's legal owner.
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const FRESH_SECS: u64 = 30 * 24 * 60 * 60;
const RETENTION_SECS: u64 = 90 * 24 * 60 * 60;
const ACCESS_BUCKET_SECS: u64 = 60 * 60;
const MAX_LEARNED_DOMAINS: usize = 65_536;
const NS_RETRY_SECS: u64 = 5 * 60;
const MAX_ANSWER_IPS: usize = 64;
const MAX_ANSWER_ALIASES: usize = 32;
const SEEDS: &str = "corporate-intelligence.json";
const JOURNAL: &str = "corporate-attribution.jsonl";

/// Trusted, operator-reviewed inputs. ASN entries contain vetted prefixes,
/// not arbitrary routes announced by a transit network.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Seeds {
    domains: Vec<String>,
    cnames: Vec<String>,
    prefixes: Vec<String>,
    asn_prefixes: BTreeMap<u32, Vec<String>>,
    nameservers: Vec<String>,
    active_dns: bool,
    model: Option<Model>,
    bundled_seeds: bool,
    asns: Vec<u32>,
    infer_root_from_subdomain: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedPack {
    version: u32,
    reviewed_at: String,
    groups: Vec<SeedGroup>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SeedGroup {
    provider: String,
    source: String,
    domains: Vec<String>,
    cnames: Vec<String>,
    nameservers: Vec<String>,
    prefixes: Vec<String>,
    asns: Vec<u32>,
}

impl Seeds {
    fn include_bundled(&mut self, has_asn: bool) -> Result<(), String> {
        if !self.bundled_seeds {
            return Ok(());
        }
        let pack: SeedPack = serde_json::from_str(include_str!("../data/corporate-seeds.json"))
            .map_err(|_| "Invalid bundled corporate seed pack.")?;
        if pack.version != 1 || pack.reviewed_at.is_empty() || pack.groups.is_empty() {
            return Err("Unsupported bundled corporate seed pack.".into());
        }
        for group in pack.groups {
            if group.provider.is_empty() || !group.source.starts_with("https://") {
                return Err("Missing bundled corporate seed evidence.".into());
            }
            self.domains.extend(group.domains);
            self.cnames.extend(group.cnames);
            self.nameservers.extend(group.nameservers);
            self.asns.extend(group.asns);
            if !has_asn {
                self.prefixes.extend(group.prefixes);
            }
        }
        Ok(())
    }
}

// A small offline-trained logistic model prioritizes investigations only.
// No model score is evidence of legal ownership or Direct authorization.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Model {
    weights: [f32; 8],
    bias: f32,
}

impl Model {
    fn valid(&self) -> bool {
        self.bias.is_finite() && self.weights.iter().all(|w| w.is_finite())
    }

    fn score(&self, domain: &str, aliases: &[String], ips: &[IpAddr]) -> f32 {
        let len = domain.len().max(1) as f32;
        let n = ips.len().max(1) as f32;
        let x = [
            len / 253.0,
            (domain.split('.').count() as f32 / 10.0).min(1.0),
            domain.bytes().filter(u8::is_ascii_digit).count() as f32 / len,
            f32::from(u8::from(domain.ends_with(".cn"))),
            (aliases.len() as f32 / 8.0).min(1.0),
            (ips.len() as f32 / 8.0).min(1.0),
            ips.iter().filter(|ip| ip.is_ipv6()).count() as f32 / n,
            f32::from(u8::from(aliases.iter().any(|a| a.ends_with(".cn")))),
        ];
        let z = self
            .weights
            .iter()
            .zip(x)
            .fold(self.bias, |sum, (w, x)| sum + w * x);
        1.0 / (1.0 + (-z.clamp(-16.0, 16.0)).exp())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Classification {
    CnLinked,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Observation {
    classification: Classification,
    ips: Vec<IpAddr>,
    aliases: Vec<String>,
    verified_at: u64,
    #[serde(default)]
    nameservers: Vec<String>,
    #[serde(default)]
    ns_checked_at: Option<u64>,
    #[serde(default)]
    other_family: Option<DnsEvidence>,
    // A definitive contrary DNS answer suspends even inherited seed policy.
    #[serde(default)]
    blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DnsEvidence {
    ips: Vec<IpAddr>,
    aliases: Vec<String>,
    verified_at: u64,
}

impl Observation {
    fn fresh(&self, now: u64) -> bool {
        now.checked_sub(self.verified_at)
            .is_some_and(|age| age < FRESH_SECS)
    }

    fn families(&self) -> impl Iterator<Item = (&[IpAddr], &[String], u64)> {
        let primary = (
            self.ips.as_slice(),
            self.aliases.as_slice(),
            self.verified_at,
        );
        let other = self.other_family.iter().map(|other| {
            (
                other.ips.as_slice(),
                other.aliases.as_slice(),
                other.verified_at,
            )
        });
        std::iter::once(primary).chain(other)
    }

    fn dns_evidence(&self) -> DnsEvidence {
        DnsEvidence {
            ips: self.ips.clone(),
            aliases: self.aliases.clone(),
            verified_at: self.verified_at,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Event {
    domain: String,
    observation: Observation,
}

// Legacy observation lines are unchanged. Small access-only records track
// activity independently of evidence freshness and investigation results.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum JournalEntry {
    Observation(Event),
    Access { domain: String, last_access_at: u64 },
}

impl JournalEntry {
    fn domain(&self) -> &str {
        match self {
            Self::Observation(event) => &event.domain,
            Self::Access { domain, .. } => domain,
        }
    }
}

fn read_entry(line: &str) -> Result<JournalEntry, String> {
    let entry: JournalEntry = serde_json::from_str(line)
        .map_err(|_| "Invalid corporate attribution journal; preserve it for recovery.")?;
    if host(entry.domain()).as_deref() != Some(entry.domain()) {
        return Err("Invalid corporate attribution journal domain.".into());
    }
    Ok(entry)
}

fn expired_access(last: u64, time: u64) -> bool {
    time.checked_sub(last)
        .is_some_and(|age| age >= RETENTION_SECS)
}

// Round upward, not downward: crash/restart must never delete a domain
// before 90 full days of inactivity. At most one durable touch per hour.
fn access_bucket(time: u64) -> u64 {
    time.saturating_add(ACCESS_BUCKET_SECS - 1) / ACCESS_BUCKET_SECS * ACCESS_BUCKET_SECS
}

fn append_entry(path: &Path, entry: &impl Serialize) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&bytes)?;
    file.sync_data()
}

// The resource key is independently verified against the current seed set.
// Merely observing a corporate domain at an IP cannot verify that IP.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum InfrastructureKey {
    Ip(IpAddr),
    CnameRoot(String),
}

impl InfrastructureKey {
    fn cname(alias: &str) -> Self {
        Self::CnameRoot(root_domain(alias).to_owned())
    }

    fn from_answer<'a>(
        ips: &'a [IpAddr],
        aliases: &'a [String],
    ) -> impl Iterator<Item = Self> + 'a {
        ips.iter()
            .copied()
            .map(Self::Ip)
            .chain(aliases.iter().map(|alias| Self::cname(alias)))
    }
}

type FamilyTimes = [Option<u64>; 2];
type PolicyTimes = [Option<u64>; 3];

// Full ICANN + PRIVATE PSL; an unknown suffix never grants inherited routing.
struct PublicSuffixes {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

impl PublicSuffixes {
    fn load() -> Self {
        let mut list = Self {
            exact: HashSet::new(),
            wildcard: HashSet::new(),
            exception: HashSet::new(),
        };
        for line in include_str!("../data/public_suffix_list.dat").lines() {
            let rule = line.trim();
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }
            let (target, rule) = if let Some(rule) = rule.strip_prefix('!') {
                (&mut list.exception, rule)
            } else if let Some(rule) = rule.strip_prefix("*.") {
                (&mut list.wildcard, rule)
            } else {
                (&mut list.exact, rule)
            };
            if rule.is_ascii() {
                target.insert(rule.to_ascii_lowercase());
            } else if let Ok(name) = hickory_resolver::proto::rr::Name::from_utf8(rule) {
                target.insert(name.to_ascii().trim_end_matches('.').to_ascii_lowercase());
            }
        }
        list
    }

    fn root<'a>(&self, domain: &'a str) -> &'a str {
        let mut previous: usize = 0;
        let mut root = domain;
        let mut found = false;
        // Iterate longest suffix to shortest. The first matching exception
        // wins; wildcard rules include the preceding label.
        for start in std::iter::once(0).chain(domain.match_indices('.').map(|(i, _)| i + 1)) {
            let suffix = &domain[start..];
            if self.exception.contains(suffix) {
                return suffix;
            }
            if !found {
                if start > 0 && self.wildcard.contains(suffix) {
                    // The public suffix includes the label just before start.
                    let before = &domain[..previous.saturating_sub(1)];
                    let registrable = before.rfind('.').map_or(0, |i| i + 1);
                    root = &domain[registrable..];
                    found = true;
                } else if self.exact.contains(suffix) {
                    root = &domain[previous..];
                    found = true;
                }
            }
            previous = start;
        }
        root
    }
}

fn root_domain(domain: &str) -> &str {
    static PSL: OnceLock<PublicSuffixes> = OnceLock::new();
    PSL.get_or_init(PublicSuffixes::load).root(domain)
}

fn fresh_policy(times: &PolicyTimes, time: u64) -> bool {
    times.iter().flatten().any(|&verified| {
        time.checked_sub(verified)
            .is_some_and(|age| age < FRESH_SECS)
    })
}

// Root policy and explicit contrary subdomains. Per-host timestamps remain
// evidence, so a sibling's refresh can never extend another observed host.
#[derive(Default)]
struct RootPolicy {
    default: PolicyTimes,
    members: HashMap<Arc<str>, PolicyTimes>,
    exceptions: HashSet<Arc<str>>,
}

impl RootPolicy {
    fn rebuild(&mut self, root: &str) {
        self.default = if let Some(times) = self.members.get(root) {
            *times
        } else {
            let mut times = [None; 3];
            for member in self.members.values() {
                for (slot, value) in times.iter_mut().zip(member) {
                    *slot = (*slot).max(*value);
                }
            }
            times
        };
        let direct = self.default.iter().any(Option::is_some);
        self.exceptions.clear();
        for (domain, times) in &self.members {
            if times.iter().any(Option::is_some) != direct {
                self.exceptions.insert(domain.clone());
            }
        }
    }

    fn direct_at(&self, root: &str, domain: &str, time: u64, infer: bool) -> bool {
        if let Some(times) = self.members.get(domain) {
            let direct = self.default.iter().any(Option::is_some);
            return (direct != self.exceptions.contains(domain)) && fresh_policy(times, time);
        }
        (infer || self.members.contains_key(root)) && fresh_policy(&self.default, time)
    }
}

fn family_index(ips: &[IpAddr]) -> usize {
    usize::from(ips.first().is_some_and(IpAddr::is_ipv6))
}

struct ResourceDomains {
    // A CNAME root is verified only if the entire root is covered by seeds.
    verified: bool,
    domains: HashMap<Arc<str>, FamilyTimes>,
}

// Inverted resource index plus a materialized, constant-time DNS decision
// index. The original per-domain observations are retained for ML and journal
// compatibility. Names are shared across indexes, not copied for each edge.
#[derive(Default)]
struct History {
    infrastructure: HashMap<InfrastructureKey, ResourceDomains>,
    roots: HashMap<Arc<str>, RootPolicy>,
    observations: HashMap<Arc<str>, Observation>,
    last_access: HashMap<Arc<str>, u64>,
    ns_retry_after: HashMap<Arc<str>, u64>,
}

impl History {
    fn remove(&mut self, domain: &str) {
        let root = root_domain(domain);
        if let Some(group) = self.roots.get_mut(root) {
            group.members.remove(domain);
            if group.members.is_empty() {
                self.roots.remove(root);
            } else {
                group.rebuild(root);
            }
        }
        if let Some(old) = self.observations.remove(domain) {
            for (ips, aliases, _) in old.families() {
                for key in InfrastructureKey::from_answer(ips, aliases) {
                    let empty = self.infrastructure.get_mut(&key).is_some_and(|group| {
                        group.domains.remove(domain);
                        group.domains.is_empty()
                    });
                    if empty {
                        self.infrastructure.remove(&key);
                    }
                }
            }
        }
    }

    fn family_authorized(
        &self,
        domain: &str,
        ips: &[IpAddr],
        aliases: &[String],
        time: u64,
        alias_verified: impl Fn(&str) -> bool,
    ) -> bool {
        let family = family_index(ips);
        let observed = |key: &InfrastructureKey, scoped: bool| {
            self.infrastructure.get(key).is_some_and(|group| {
                (group.verified || scoped)
                    && group
                        .domains
                        .get(domain)
                        .is_some_and(|edge| edge[family] == Some(time))
            })
        };
        aliases
            .iter()
            .any(|alias| observed(&InfrastructureKey::cname(alias), alias_verified(alias)))
            || (!ips.is_empty()
                && ips
                    .iter()
                    .all(|&ip| observed(&InfrastructureKey::Ip(ip), false)))
    }

    fn direct_at(&self, domain: &str, time: u64, infer: bool) -> bool {
        let root = root_domain(domain);
        self.roots
            .get(root)
            .is_some_and(|group| group.direct_at(root, domain, time, infer))
    }
}

#[derive(Default)]
struct Prefixes {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> T) {
    ranges.sort_unstable();
    let mut used = 0;
    for i in 0..ranges.len() {
        let (start, end) = ranges[i];
        if used > 0 && start <= next(ranges[used - 1].1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(end);
        } else {
            ranges[used] = (start, end);
            used += 1;
        }
    }
    ranges.truncate(used);
}

fn contains<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= value);
    i > 0 && value <= ranges[i - 1].1
}

impl Prefixes {
    fn add(&mut self, value: &str) -> Result<(), String> {
        let invalid = || "Invalid corporate IP prefix.".to_owned();
        let (ip, length) = value.split_once('/').ok_or_else(invalid)?;
        let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
        let length: u32 = length.parse().map_err(|_| invalid())?;
        match ip {
            IpAddr::V4(ip) if (1..=32).contains(&length) => {
                let mask = u32::MAX << (32 - length);
                let start = u32::from(ip) & mask;
                if start != u32::from(ip) {
                    return Err(invalid());
                }
                self.v4.push((start, start | !mask));
            }
            IpAddr::V6(ip) if (1..=128).contains(&length) => {
                let mask = u128::MAX << (128 - length);
                let start = u128::from(ip) & mask;
                if start != u128::from(ip) {
                    return Err(invalid());
                }
                self.v6.push((start, start | !mask));
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    fn finish(&mut self) {
        merge(&mut self.v4, |end| end.saturating_add(1));
        merge(&mut self.v6, |end| end.saturating_add(1));
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains(&self.v6, u128::from(ip)),
        }
    }
}

fn host(value: &str) -> Option<String> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.len() > 253 || value.parse::<IpAddr>().is_ok() || !value.contains('.') {
        return None;
    }
    if !value.split('.').all(|part| {
        !part.is_empty()
            && part.len() <= 63
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn suffix_matches(values: &HashSet<String>, name: &str) -> bool {
    let Some(name) = host(name) else {
        return false;
    };
    if values.contains(&name) {
        return true;
    }
    name.match_indices('.')
        .any(|(i, _)| values.contains(&name[i + 1..]))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

pub(crate) struct Intelligence {
    domains: HashSet<String>,
    cnames: HashSet<String>,
    nameservers: HashSet<String>,
    active_dns: bool,
    model: Option<Model>,
    prefixes: Prefixes,
    geoip: crate::geoip::CorporateLookup,
    asns: HashSet<u32>,
    infer_root_from_subdomain: bool,
    history: Mutex<History>,
    storage_failed: AtomicBool,
    journal: PathBuf,
}

impl Intelligence {
    #[cfg(test)]
    pub(crate) fn open(root: &Path) -> Result<Option<Self>, String> {
        Self::open_at(root, crate::geoip::Database::default(), None, 0)
    }

    pub(crate) fn open_with_geoip(
        root: &Path,
        database: crate::geoip::Database,
        existing: Option<Arc<crate::geoip::Membership>>,
    ) -> Result<Option<Self>, String> {
        Self::open_at(root, database, existing, now())
    }

    fn open_at(
        root: &Path,
        database: crate::geoip::Database,
        existing: Option<Arc<crate::geoip::Membership>>,
        time: u64,
    ) -> Result<Option<Self>, String> {
        let file = match File::open(root.join(SEEDS)) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("Unable to read corporate seed file.".into()),
        };
        let mut bytes = Vec::new();
        file.take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Unable to read corporate seed file.")?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err("Corporate seed file exceeds its size limit.".into());
        }
        let mut seeds: Seeds =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid corporate seed file.")?;
        let geoip = crate::geoip::CorporateLookup::open(root, database, existing)?;
        seeds.include_bundled(geoip.has_asn())?;
        if seeds.asns.contains(&0) {
            return Err("Invalid verified ASN.".into());
        }
        if seeds.model.as_ref().is_some_and(|model| !model.valid()) {
            return Err("Invalid corporate ML model.".into());
        }
        let names = |values: Vec<String>| -> Result<HashSet<String>, String> {
            values
                .into_iter()
                .map(|value| {
                    host(&value).ok_or_else(|| "Invalid corporate domain suffix.".to_owned())
                })
                .collect()
        };
        let mut prefixes = Prefixes::default();
        for prefix in seeds
            .prefixes
            .iter()
            .chain(seeds.asn_prefixes.values().flatten())
        {
            prefixes.add(prefix)?;
        }
        prefixes.finish();
        let journal = root.join(JOURNAL);
        let mut history = HashMap::new();
        let mut access: HashMap<String, u64> = HashMap::new();
        let mut complete_bytes = 0_u64;
        let mut torn_tail = false;
        match File::open(&journal) {
            Ok(file) => {
                let mut reader = BufReader::new(file);
                let mut bytes = Vec::new();
                loop {
                    bytes.clear();
                    let count = reader
                        .read_until(b'\n', &mut bytes)
                        .map_err(|_| "Unable to read corporate attribution journal.")?;
                    if count == 0 {
                        break;
                    }
                    if bytes.last() != Some(&b'\n') {
                        torn_tail = true;
                        break;
                    }
                    complete_bytes += count as u64;
                    let line = std::str::from_utf8(&bytes)
                        .map_err(|_| "Invalid UTF-8 in corporate journal.")?;
                    match read_entry(line)? {
                        JournalEntry::Observation(event) => {
                            let last = access.entry(event.domain.clone()).or_default();
                            *last = (*last).max(event.observation.verified_at);
                            history.insert(event.domain, event.observation);
                        }
                        JournalEntry::Access {
                            domain,
                            last_access_at,
                        } => {
                            let last = access.entry(domain).or_default();
                            *last = (*last).max(last_access_at);
                        }
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("Unable to read corporate attribution journal.".into()),
        }
        if torn_tail {
            // Only complete records survive a torn append. Preserve their
            // history, but invalidate every learned authorization because the
            // incomplete record may have been a revocation.
            Self::recover_torn_tail(&journal, complete_bytes, &mut history)?;
            eprintln!("Recovered incomplete corporate journal tail; revalidation required.");
        }
        let mut intel = Self {
            domains: names(seeds.domains)?,
            cnames: names(seeds.cnames)?,
            nameservers: names(seeds.nameservers)?,
            active_dns: seeds.active_dns,
            model: seeds.model,
            prefixes,
            geoip,
            asns: seeds.asns.into_iter().collect(),
            infer_root_from_subdomain: seeds.infer_root_from_subdomain,
            history: Mutex::new(History::default()),
            storage_failed: AtomicBool::new(false),
            journal,
        };
        // Parse the pinned PSL before entering the network runtime.
        let _ = root_domain("example.com");
        let mut indexes = History::default();
        for (domain, observation) in history {
            let last = access.remove(&domain).unwrap_or(observation.verified_at);
            indexes.last_access.insert(Arc::from(domain.as_str()), last);
            intel.install_observation(
                &mut indexes,
                Event {
                    domain,
                    observation,
                },
            );
        }
        intel.prune_locked(&mut indexes, time)?;
        intel.history = Mutex::new(indexes);
        Ok(Some(intel))
    }

    fn recover_torn_tail(
        journal: &Path,
        complete_bytes: u64,
        history: &mut HashMap<String, Observation>,
    ) -> Result<(), String> {
        let parent = journal.parent().ok_or("Invalid journal location.")?;
        let mut replacement = tempfile::NamedTempFile::new_in(parent)
            .map_err(|_| "Unable to stage corporate journal recovery.")?;
        let file = File::open(journal).map_err(|_| "Unable to open corporate journal.")?;
        let copied = std::io::copy(&mut file.take(complete_bytes), &mut replacement)
            .map_err(|_| "Unable to copy complete corporate journal records.")?;
        if copied != complete_bytes {
            return Err("Corporate journal changed during recovery.".into());
        }
        for (domain, observation) in history.iter_mut() {
            observation.blocked = true;
            observation.classification = Classification::Unknown;
            observation.ips.clear();
            observation.aliases.clear();
            observation.other_family = None;
            observation.nameservers.clear();
            observation.ns_checked_at = None;
            // Do not refresh either the evidence or the access timestamp.
            let event = Event {
                domain: domain.clone(),
                observation: observation.clone(),
            };
            serde_json::to_writer(&mut replacement, &event)
                .map_err(|_| "Unable to write corporate recovery record.")?;
            replacement
                .write_all(b"\n")
                .map_err(|_| "Unable to write corporate recovery record.")?;
        }
        replacement
            .as_file()
            .sync_all()
            .map_err(|_| "Unable to sync corporate journal recovery.")?;
        replacement
            .persist(journal)
            .map_err(|_| "Unable to replace recovered corporate journal.")?;
        Ok(())
    }

    fn install_observation(&self, history: &mut History, event: Event) {
        let domain: Arc<str> = event.domain.into();
        history.remove(&domain);
        let observation = event.observation;
        let last = history.last_access.entry(domain.clone()).or_default();
        *last = (*last).max(observation.verified_at);
        for (ips, aliases, verified_at) in observation.families() {
            let family = family_index(ips);
            for key in InfrastructureKey::from_answer(ips, aliases) {
                let group = history
                    .infrastructure
                    .entry(key.clone())
                    .or_insert_with(|| {
                        let verified = match &key {
                            InfrastructureKey::Ip(ip) => self.ip_matches(*ip),
                            InfrastructureKey::CnameRoot(root) => {
                                suffix_matches(&self.cnames, root)
                            }
                        };
                        ResourceDomains {
                            verified,
                            domains: HashMap::new(),
                        }
                    });
                group.domains.entry(domain.clone()).or_default()[family] = Some(verified_at);
            }
        }
        let mut timestamps = [None; 3];
        for (ips, aliases, verified_at) in observation.families() {
            if !observation.blocked
                && history.family_authorized(&domain, ips, aliases, verified_at, |alias| {
                    suffix_matches(&self.cnames, alias)
                })
            {
                timestamps[family_index(ips)] = Some(verified_at);
            }
        }
        if let Some(checked_at) = observation.ns_checked_at
            && self.verified_ns(&observation, checked_at)
        {
            timestamps[2] = Some(checked_at);
        }
        let root = root_domain(&domain);
        let group = history.roots.entry(Arc::from(root)).or_default();
        group.members.insert(domain.clone(), timestamps);
        group.rebuild(root);
        history.observations.insert(domain, observation);
    }

    // Prune all events of each expired name, not just its latest observation.
    // The replacement is atomic; never discard the in-memory entry until
    // the new journal is durable. Shared resources and static seeds survive.
    fn prune_locked(&self, history: &mut History, time: u64) -> Result<usize, String> {
        let expired: HashSet<_> = history
            .last_access
            .iter()
            .filter(|(_, last)| expired_access(**last, time))
            .map(|(domain, _)| domain.clone())
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        let parent = self.journal.parent().ok_or("Invalid journal location.")?;
        let mut replacement = tempfile::NamedTempFile::new_in(parent)
            .map_err(|_| "Unable to stage corporate journal cleanup.")?;
        let file = File::open(&self.journal).map_err(|_| "Unable to open corporate journal.")?;
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|_| "Unable to read corporate journal during cleanup.")?;
            let entry = read_entry(&line)?;
            if !expired.contains(entry.domain()) {
                replacement
                    .write_all(line.as_bytes())
                    .and_then(|()| replacement.write_all(b"\n"))
                    .map_err(|_| "Unable to write corporate journal cleanup.")?;
            }
        }
        replacement
            .as_file()
            .sync_all()
            .map_err(|_| "Unable to sync corporate journal cleanup.")?;
        replacement
            .persist(&self.journal)
            .map_err(|_| "Unable to replace corporate journal.")?;
        for domain in &expired {
            history.remove(domain);
            history.last_access.remove(domain);
            history.ns_retry_after.remove(domain);
        }
        Ok(expired.len())
    }

    pub(crate) fn prune(&self) {
        if self.storage_failed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut history) = self.history.lock()
            && let Err(error) = self.prune_locked(&mut history, now())
        {
            eprintln!("{error}");
        }
    }

    pub(crate) fn access_due(&self, domain: &str) -> bool {
        if self.storage_failed.load(Ordering::Acquire) {
            return false;
        }
        let Some(domain) = host(domain) else {
            return false;
        };
        let Ok(history) = self.history.try_lock() else {
            return true;
        };
        history
            .last_access
            .get(domain.as_str())
            .is_some_and(|&last| last < access_bucket(now()))
    }

    fn touch_at(&self, domain: &str, time: u64) {
        let Some(domain) = host(domain) else {
            return;
        };
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let Some(&last) = history.last_access.get(domain.as_str()) else {
            return;
        };
        if expired_access(last, time) {
            // A new visit after the retention deadline must start from
            // scratch. Do not revive the expired historical journal.
            if let Err(error) = self.prune_locked(&mut history, time) {
                eprintln!("{error}");
            }
            return;
        }
        let bucket = access_bucket(time);
        if last >= bucket {
            return;
        }
        let event = JournalEntry::Access {
            domain: domain.clone(),
            last_access_at: bucket,
        };
        if append_entry(&self.journal, &event).is_ok() {
            history.last_access.insert(Arc::from(domain), bucket);
        } else {
            self.storage_failed.store(true, Ordering::Release);
            eprintln!("Unable to persist corporate access time; domain authorization suspended.");
        }
    }

    pub(crate) fn touch(&self, domain: &str) {
        self.touch_at(domain, now());
    }

    pub(crate) fn domain_seed(&self, domain: &str) -> bool {
        suffix_matches(&self.domains, domain)
    }

    pub(crate) fn ip_matches(&self, ip: IpAddr) -> bool {
        crate::dns_engine::candidates::public_candidate(ip)
            && (self.geoip.country_cn(ip)
                || self
                    .geoip
                    .asn(ip)
                    .is_some_and(|asn| self.asns.contains(&asn))
                || self.prefixes.matches(ip))
    }

    pub(crate) fn verified_alias(&self, aliases: &[String]) -> bool {
        aliases
            .iter()
            .any(|alias| suffix_matches(&self.cnames, alias))
    }

    fn evidence_matches(&self, ips: &[IpAddr], aliases: &[String], all: bool) -> bool {
        self.verified_alias(aliases)
            || (!ips.is_empty()
                && if all {
                    ips.iter().all(|&ip| self.ip_matches(ip))
                } else {
                    ips.iter().any(|&ip| self.ip_matches(ip))
                })
    }

    fn passive_matches(&self, entry: &Observation, time: u64, all: bool) -> bool {
        !entry.blocked
            && ((entry.fresh(time) && self.evidence_matches(&entry.ips, &entry.aliases, all))
                || entry.other_family.as_ref().is_some_and(|other| {
                    time.checked_sub(other.verified_at)
                        .is_some_and(|age| age < FRESH_SECS)
                        && self.evidence_matches(&other.ips, &other.aliases, all)
                }))
    }

    fn verified_ns(&self, entry: &Observation, time: u64) -> bool {
        !entry.blocked
            && entry
                .ns_checked_at
                .and_then(|checked| time.checked_sub(checked))
                .is_some_and(|age| age < FRESH_SECS)
            && entry
                .nameservers
                .iter()
                .any(|ns| suffix_matches(&self.nameservers, ns))
    }

    pub(crate) fn domain_independent_direct(&self, domain: &str) -> bool {
        let Some(domain) = host(domain) else {
            return false;
        };
        if self.storage_failed.load(Ordering::Acquire) {
            return false;
        }
        self.history.try_lock().ok().is_some_and(|history| {
            let entry = history.observations.get(domain.as_str());
            !entry.is_some_and(|entry| entry.blocked)
                && (self.domain_seed(&domain)
                    || entry.is_some_and(|entry| self.verified_ns(entry, now())))
        })
    }

    fn domain_direct_at(&self, domain: &str, time: u64) -> bool {
        let Some(domain) = host(domain) else {
            return false;
        };
        if self.storage_failed.load(Ordering::Acquire) {
            return false;
        }
        let Ok(history) = self.history.try_lock() else {
            return false;
        };
        if history
            .observations
            .get(domain.as_str())
            .is_some_and(|entry| entry.blocked)
        {
            return false;
        }
        self.domain_seed(&domain)
            || ((history.observations.contains_key(domain.as_str())
                || history.observations.len() < MAX_LEARNED_DOMAINS)
                && history.direct_at(&domain, time, self.infer_root_from_subdomain))
    }

    pub(crate) fn domain_direct(&self, domain: &str) -> bool {
        self.domain_direct_at(domain, now())
    }

    // DNS selection and transport authorization are distinct. A retained,
    // previously verified exact binding may refresh through Direct DNS, but
    // stale evidence alone never authorizes a Direct connection.
    fn dns_direct_at(&self, domain: &str, time: u64) -> bool {
        let Some(domain) = host(domain) else {
            return false;
        };
        if self.storage_failed.load(Ordering::Acquire) {
            return false;
        }
        let Ok(history) = self.history.try_lock() else {
            return false;
        };
        if history
            .observations
            .get(domain.as_str())
            .is_some_and(|entry| entry.blocked)
        {
            return false;
        }
        if self.domain_seed(&domain) || suffix_matches(&self.cnames, &domain) {
            return true;
        }
        if let Some(&last) = history.last_access.get(domain.as_str()) {
            if expired_access(last, time) {
                return false;
            }
            let root = root_domain(&domain);
            if let Some(times) = history
                .roots
                .get(root)
                .and_then(|group| group.members.get(domain.as_str()))
            {
                // Unknown/contrary observations have no verified timestamp.
                // Only current seed/GeoIP-supported associations are projected.
                return times.iter().flatten().any(|&verified| verified <= time);
            }
            return false;
        }
        // An unseen sibling still requires a fresh root policy and the
        // configured inheritance setting; stale siblings cannot authorize it.
        history.observations.len() < MAX_LEARNED_DOMAINS
            && history.direct_at(&domain, time, self.infer_root_from_subdomain)
    }

    pub(crate) fn dns_direct(&self, domain: &str) -> bool {
        self.dns_direct_at(domain, now())
    }

    fn observe_at(&self, domain: &str, aliases: &[String], ips: &[IpAddr], time: u64) {
        let Some(domain) = host(domain) else {
            return;
        };
        if self.storage_failed.load(Ordering::Acquire)
            || ips.is_empty()
            || ips.iter().any(|ip| ip.is_ipv4() != ips[0].is_ipv4())
        {
            return;
        }
        let mut ips = ips.to_vec();
        ips.sort_unstable();
        ips.dedup();
        let mut aliases: Vec<_> = aliases.iter().filter_map(|alias| host(alias)).collect();
        aliases.sort_unstable();
        aliases.dedup();
        if ips.len() > MAX_ANSWER_IPS || aliases.len() > MAX_ANSWER_ALIASES {
            self.revoke_at(&domain, None, time);
            return;
        }
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        if history
            .last_access
            .get(domain.as_str())
            .is_some_and(|&last| expired_access(last, time))
            && let Err(error) = self.prune_locked(&mut history, time)
        {
            eprintln!("{error}");
            return;
        }
        let old = history.observations.get(domain.as_str());
        // Verified seeds need no positive per-host learning unless clearing
        // an existing exception.
        if old.is_none()
            && (self.domain_seed(&domain) || history.observations.len() >= MAX_LEARNED_DOMAINS)
        {
            return;
        }
        let same_family = |addresses: &[IpAddr]| {
            addresses
                .first()
                .is_some_and(|ip| ip.is_ipv4() == ips[0].is_ipv4())
        };
        if let Some(old) = old {
            let unchanged = if same_family(&old.ips) {
                old.fresh(time) && old.ips == ips && old.aliases == aliases
            } else {
                old.other_family.as_ref().is_some_and(|other| {
                    same_family(&other.ips)
                        && time
                            .checked_sub(other.verified_at)
                            .is_some_and(|age| age < FRESH_SECS)
                        && other.ips == ips
                        && other.aliases == aliases
                })
            };
            if unchanged && !old.blocked {
                return;
            }
        }
        let other_family = old.and_then(|old| {
            if same_family(&old.ips) {
                old.other_family.clone()
            } else {
                Some(old.dns_evidence())
            }
        });
        let (nameservers, ns_checked_at) = old.map_or((Vec::new(), None), |old| {
            (old.nameservers.clone(), old.ns_checked_at)
        });
        let mut observation = Observation {
            classification: Classification::Unknown,
            ips,
            aliases,
            verified_at: time,
            nameservers,
            ns_checked_at,
            other_family,
            blocked: false,
        };
        if self.passive_matches(&observation, time, false) || self.verified_ns(&observation, time) {
            observation.classification = Classification::CnLinked;
        }
        self.persist(
            &mut history,
            Event {
                domain,
                observation,
            },
        );
    }

    // NXDOMAIN, a policy-conflicting CNAME or non-public address revokes
    // the entire dynamic binding. Confirmed NODATA only revokes its family.
    fn revoke_at(&self, domain: &str, ipv6: Option<bool>, time: u64) {
        if self.storage_failed.load(Ordering::Acquire) {
            return;
        }
        let Some(domain) = host(domain) else {
            return;
        };
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let old = history.observations.get(domain.as_str());
        let mut observation = if let Some(old) = old {
            old.clone()
        } else {
            if ipv6.is_some()
                || !(self.domain_seed(&domain)
                    || suffix_matches(&self.cnames, &domain)
                    || history.direct_at(&domain, time, self.infer_root_from_subdomain))
            {
                return;
            }
            if history.observations.len() >= MAX_LEARNED_DOMAINS {
                // Cannot safely store a required contrary exception. Suspend
                // domain authorization rather than ignore the revocation.
                self.storage_failed.store(true, Ordering::Release);
                eprintln!("Corporate learning capacity reached; domain authorization suspended.");
                return;
            }
            Observation {
                classification: Classification::Unknown,
                ips: Vec::new(),
                aliases: Vec::new(),
                verified_at: time,
                nameservers: Vec::new(),
                ns_checked_at: None,
                other_family: None,
                blocked: false,
            }
        };
        if let Some(ipv6) = ipv6 {
            let primary = observation
                .ips
                .first()
                .is_some_and(|ip| ip.is_ipv6() == ipv6);
            let secondary = observation.other_family.as_ref().is_some_and(|other| {
                other.ips.first().is_some_and(|ip| ip.is_ipv6() == ipv6)
            });
            if primary {
                if let Some(other) = observation.other_family.take() {
                    observation.ips = other.ips;
                    observation.aliases = other.aliases;
                    observation.verified_at = other.verified_at;
                } else {
                    observation.ips.clear();
                    observation.aliases.clear();
                    observation.verified_at = time;
                }
            } else if secondary {
                observation.other_family = None;
            } else {
                return;
            }
        } else {
            if observation.blocked {
                return;
            }
            observation.ips.clear();
            observation.aliases.clear();
            observation.other_family = None;
            observation.nameservers.clear();
            observation.ns_checked_at = None;
            observation.verified_at = time;
            observation.blocked = true;
        }
        observation.classification = if self.passive_matches(&observation, time, false)
            || self.verified_ns(&observation, time)
        {
            Classification::CnLinked
        } else {
            Classification::Unknown
        };
        self.persist(
            &mut history,
            Event {
                domain,
                observation,
            },
        );
    }

    pub(crate) fn revoke(&self, domain: &str, ipv6: Option<bool>) {
        self.revoke_at(domain, ipv6, now());
    }

    // Only unknown, currently observed names need active investigation. A model
    // ranks the queue; it never changes a classification or enters the fast path.
    pub(crate) fn probe_score(&self, domain: &str) -> Option<f32> {
        if self.storage_failed.load(Ordering::Acquire)
            || !self.active_dns
            || self.nameservers.is_empty()
            || self.domain_seed(domain)
        {
            return None;
        }
        let domain = host(domain)?;
        let history = self.history.try_lock().ok()?;
        let entry = history.observations.get(domain.as_str())?;
        let time = now();
        if history
            .ns_retry_after
            .get(domain.as_str())
            .is_some_and(|&retry| retry > time)
            || entry.blocked
            || entry.ips.is_empty()
            || !entry.fresh(time)
            || self.passive_matches(entry, time, false)
            || entry
                .ns_checked_at
                .and_then(|checked| time.checked_sub(checked))
                .is_some_and(|age| age < FRESH_SECS)
        {
            return None;
        }
        Some(self.model.as_ref().map_or(0.5, |model| {
            model.score(&domain, &entry.aliases, &entry.ips)
        }))
    }

    pub(crate) fn ns_failed(&self, domain: &str) {
        if let Some(domain) = host(domain)
            && let Ok(mut history) = self.history.lock()
            && history.observations.contains_key(domain.as_str())
        {
            history.ns_retry_after.insert(
                Arc::from(domain.as_str()),
                now().saturating_add(NS_RETRY_SECS),
            );
        }
    }

    pub(crate) fn observe_ns(&self, domain: &str, nameservers: &[String]) {
        if self.storage_failed.load(Ordering::Acquire) {
            return;
        }
        let Some(domain) = host(domain) else {
            return;
        };
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let Some(mut observation) = history.observations.get(domain.as_str()).cloned() else {
            return;
        };
        if observation.blocked || observation.ips.is_empty() {
            return;
        }
        observation.nameservers = nameservers.iter().filter_map(|ns| host(ns)).collect();
        observation.nameservers.sort_unstable();
        observation.nameservers.dedup();
        if observation.nameservers.len() > MAX_ANSWER_ALIASES {
            return;
        }
        let time = now();
        history.ns_retry_after.remove(domain.as_str());
        observation.ns_checked_at = Some(time);
        observation.classification = if self.verified_ns(&observation, time)
            || self.passive_matches(&observation, time, false)
        {
            Classification::CnLinked
        } else {
            Classification::Unknown
        };
        self.persist(
            &mut history,
            Event {
                domain,
                observation,
            },
        );
    }

    fn persist(&self, history: &mut History, event: Event) {
        if self.storage_failed.load(Ordering::Acquire) {
            return;
        }
        if append_entry(&self.journal, &event).is_ok() {
            self.install_observation(history, event);
        } else {
            // Removing a failed member alone could re-enable its inherited
            // root policy. Suspend all domain learning until storage recovery.
            self.storage_failed.store(true, Ordering::Release);
            eprintln!("Unable to persist corporate attribution; domain authorization suspended.");
        }
    }

    pub(crate) fn observe(&self, domain: &str, aliases: &[String], ips: &[IpAddr]) {
        self.observe_at(domain, aliases, ips, now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_seed_pack_is_explicit_and_geography_independent() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), "{}").unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_seed("wechat.com"));
        assert!(!intel.ip_matches("101.32.110.128".parse().unwrap()));
        std::fs::write(dir.path().join(SEEDS), r#"{"bundled_seeds":true}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(intel.domain_seed("api.wechat.com"));
        assert!(intel.ip_matches("101.32.110.128".parse().unwrap()));
        assert!(intel.ip_matches("170.106.1.1".parse().unwrap()));
        assert!(!intel.ip_matches("8.8.8.8".parse().unwrap()));
        assert!(intel.verified_alias(&["edge.cdn.dnsv1.com".into()]));
        assert!(!intel.verified_alias(&["cdn.dnsv1.com.example".into()]));
    }

    #[test]
    fn address_families_keep_independent_freshness_and_history() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"prefixes":["8.8.8.0/24"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let domain = "dual.example";
        let ipv4 = ["8.8.8.42".parse().unwrap()];
        let ipv6 = ["2606:4700::1".parse().unwrap()];
        intel.observe_at(domain, &[], &ipv4, 10);
        intel.observe_at(domain, &[], &ipv6, 20);
        assert!(intel.domain_direct_at(domain, 21));
        intel.observe_at(domain, &[], &ipv4, 30);
        intel.observe_at(domain, &[], &ipv6, 40);
        assert!(!intel.domain_direct_at(domain, 10 + FRESH_SECS));
        assert_eq!(
            std::fs::read_to_string(dir.path().join(JOURNAL))
                .unwrap()
                .lines()
                .count(),
            2
        );
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct_at(domain, 10 + FRESH_SECS));
        intel.observe_at(domain, &[], &ipv4, 10 + FRESH_SECS);
        assert!(intel.domain_direct_at(domain, 11 + FRESH_SECS));
        intel.observe_at(domain, &[], &["9.9.9.9".parse().unwrap()], 12 + FRESH_SECS);
        assert!(!intel.domain_direct_at(domain, 13 + FRESH_SECS));
    }

    #[test]
    fn reverse_resource_groups_project_each_observed_domain() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"prefixes":["8.8.8.0/24"],"cnames":["edge.example"]}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "8.8.8.42".parse().unwrap();
        let other = "9.9.9.9".parse().unwrap();
        let alias = "sg.edge.example".to_owned();
        intel.observe_at("one.example", std::slice::from_ref(&alias), &[ip], 10);
        intel.observe_at("two.example", std::slice::from_ref(&alias), &[ip], 20);
        intel.observe_at("shared.example", &[], &[other], 20);
        {
            let history = intel.history.lock().unwrap();
            let group = &history.infrastructure[&InfrastructureKey::Ip(ip)];
            assert!(group.verified);
            assert_eq!(group.domains.len(), 2);
            assert_eq!(group.domains["one.example"][0], Some(10));
            assert_eq!(group.domains["two.example"][0], Some(20));
            let group = &history.infrastructure[&InfrastructureKey::cname(&alias)];
            assert_eq!(group.domains.len(), 2);
        }
        assert!(intel.domain_direct_at("one.example", 21));
        assert!(intel.domain_direct_at("two.example", 21));
        assert!(!intel.domain_direct_at("unseen.example", 21));
        assert!(!intel.domain_direct_at("shared.example", 21));
        assert!(!intel.domain_direct_at("one.example", 10 + FRESH_SECS));
        assert!(intel.domain_direct_at("two.example", 10 + FRESH_SECS));
        assert_eq!(
            intel.history.lock().unwrap().infrastructure[&InfrastructureKey::Ip(ip)]
                .domains
                .len(),
            2
        );
        // A changed binding revokes only that domain, not other users of the key.
        intel.observe_at("one.example", &[], &[other], 30);
        assert!(!intel.domain_direct_at("one.example", 31));
        assert!(intel.domain_direct_at("two.example", 31));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct_at("one.example", 31));
        assert!(intel.domain_direct_at("two.example", 31));
        assert_eq!(
            intel.history.lock().unwrap().infrastructure[&InfrastructureKey::Ip(ip)]
                .domains
                .len(),
            1
        );
        drop(intel);
        // Removing the seed invalidates the projected policy, not the history.
        std::fs::write(dir.path().join(SEEDS), "{}").unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct_at("two.example", 31));
        assert_eq!(
            intel.history.lock().unwrap().infrastructure[&InfrastructureKey::Ip(ip)]
                .domains
                .len(),
            1
        );
    }

    #[test]
    fn verified_name_does_not_promote_unverified_shared_ip() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"domains":["corp.example"],"cnames":["edge.example"]}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "9.9.9.9".parse().unwrap();
        intel.observe_at("corp.example", &[], &[ip], 10);
        intel.observe_at("cdn.example", &["sg.edge.example".into()], &[ip], 10);
        intel.observe_at("unrelated.example", &[], &[ip], 11);
        assert!(intel.domain_direct_at("corp.example", 12));
        assert!(intel.domain_direct_at("cdn.example", 12));
        assert!(!intel.domain_direct_at("unrelated.example", 12));
        let history = intel.history.lock().unwrap();
        assert!(!history.infrastructure[&InfrastructureKey::Ip(ip)].verified);
        let group = &history.infrastructure[&InfrastructureKey::Ip(ip)];
        assert_eq!(group.domains.len(), 2);
    }

    #[test]
    fn cname_root_groups_preserve_verified_alias_scope() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"cnames":["edge.example.net"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "9.9.9.9".parse().unwrap();
        for (domain, alias, time) in [
            ("api.example.com", "sg.edge.example.net", 10),
            ("media.example.org", "us.edge.example.net", 20),
            ("other.example.org", "other.example.net", 20),
        ] {
            intel.observe_at(domain, &[alias.into()], &[ip], time);
        }
        let key = InfrastructureKey::CnameRoot("example.net".into());
        {
            let history = intel.history.lock().unwrap();
            assert_eq!(history.infrastructure.len(), 2);
            assert_eq!(history.infrastructure[&key].domains.len(), 3);
            assert!(!history.infrastructure[&key].verified);
        }
        assert!(intel.domain_direct_at("api.example.com", 21));
        assert!(intel.domain_direct_at("media.example.org", 21));
        assert!(!intel.domain_direct_at("other.example.org", 21));
        intel.observe_at(
            "api.example.com",
            &["de.edge.example.net".into()],
            &[ip],
            30,
        );
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(intel.domain_direct_at("api.example.com", 31));
        assert!(!intel.domain_direct_at("other.example.org", 31));
        let mut history = intel.history.lock().unwrap();
        assert_eq!(history.infrastructure[&key].domains.len(), 3);
        assert_eq!(
            intel
                .prune_locked(&mut history, 20 + RETENTION_SECS)
                .unwrap(),
            2
        );
        assert_eq!(history.infrastructure[&key].domains.len(), 1);
    }

    #[test]
    fn public_suffixes_keep_registration_boundaries() {
        assert_eq!(root_domain("api.example.co.uk"), "example.co.uk");
        assert_eq!(root_domain("api.alice.github.io"), "alice.github.io");
        assert_ne!(
            InfrastructureKey::cname("sg.alice.github.io"),
            InfrastructureKey::cname("sg.bob.github.io")
        );
        assert_eq!(root_domain("api.bob.github.io"), "bob.github.io");
        assert_eq!(root_domain("a.b.ck"), "a.b.ck");
        assert_eq!(root_domain("a.www.ck"), "www.ck");
        assert_eq!(root_domain("a.b.unknownsuffix"), "a.b.unknownsuffix");
    }

    #[test]
    fn root_policy_with_subdomain_exceptions_and_independent_freshness() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"prefixes":["8.8.8.0/24"],"infer_root_from_subdomain":true}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "8.8.8.42".parse().unwrap();
        let other = "9.9.9.9".parse().unwrap();
        intel.observe_at("api.example.com", &[], &[ip], 10);
        assert!(intel.domain_direct_at("new.example.com", 11));
        intel.observe_at("foreign.example.com", &[], &[other], 12);
        assert!(!intel.domain_direct_at("foreign.example.com", 13));
        assert!(intel.domain_direct_at("api.example.com", 13));
        intel.observe_at("media.example.com", &[], &[ip], 20);
        assert!(!intel.domain_direct_at("api.example.com", 10 + FRESH_SECS));
        assert!(intel.domain_direct_at("media.example.com", 10 + FRESH_SECS));
        // A directly observed root takes priority over inferred defaults.
        intel.observe_at("example.com", &[], &[other], 30);
        assert!(!intel.domain_direct_at("new.example.com", 31));
        assert!(intel.domain_direct_at("media.example.com", 31));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct_at("foreign.example.com", 31));
        assert!(intel.domain_direct_at("media.example.com", 31));
        assert!(!intel.domain_direct_at("unrelated.com", 31));
    }

    #[test]
    fn failed_durable_revocation_disables_domain_policy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"prefixes":["8.8.8.0/24"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let domain = "api.example.com";
        intel.observe_at(domain, &[], &["8.8.8.42".parse().unwrap()], 10);
        assert!(intel.dns_direct_at(domain, 11));
        std::fs::remove_file(dir.path().join(JOURNAL)).unwrap();
        std::fs::create_dir(dir.path().join(JOURNAL)).unwrap();
        intel.revoke_at(domain, None, 12);
        assert!(intel.storage_failed.load(Ordering::Acquire));
        assert!(!intel.dns_direct_at(domain, 13));
        assert!(!intel.domain_direct_at(domain, 13));
    }

    #[test]
    fn torn_tail_preserves_complete_history_but_suspends_learned_authority() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"prefixes":["8.8.8.0/24"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "8.8.8.42".parse().unwrap();
        let domain = "api.example.com";
        intel.observe_at(domain, &[], &[ip], 10);
        assert!(intel.dns_direct_at(domain, 11));
        drop(intel);
        OpenOptions::new()
            .append(true)
            .open(dir.path().join(JOURNAL))
            .unwrap()
            .write_all(b"{\"domain\":\"api.example.com\",")
            .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.dns_direct_at(domain, 11));
        let log = std::fs::read_to_string(dir.path().join(JOURNAL)).unwrap();
        assert_eq!(log.lines().count(), 2);
        assert!(log.lines().all(|line| read_entry(line).is_ok()));
        assert!(log.contains("8.8.8.42"));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.dns_direct_at(domain, 11));
        intel.observe_at(domain, &[], &[ip], 12);
        assert!(intel.dns_direct_at(domain, 13));
    }

    #[test]
    fn definitive_dns_revocation_survives_restart_and_clears_on_new_evidence() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"prefixes":["8.8.8.0/24","2606:4700::/32"],"infer_root_from_subdomain":true,"domains":["seed.example.com"]}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let domain = "api.example.com";
        let ipv4 = "8.8.8.42".parse().unwrap();
        let ipv6 = "2606:4700::42".parse().unwrap();
        intel.observe_at(domain, &[], &[ipv4], 10);
        intel.observe_at(domain, &[], &[ipv6], 11);
        intel.revoke_at(domain, Some(true), 12);
        assert!(intel.dns_direct_at(domain, 13));
        intel.revoke_at(domain, None, 14);
        assert!(!intel.dns_direct_at(domain, 15));
        assert!(!intel.domain_direct_at(domain, 15));
        intel.revoke_at("seed.example.com", None, 16);
        assert!(!intel.dns_direct_at("seed.example.com", 17));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.dns_direct_at(domain, 18));
        assert!(!intel.dns_direct_at("seed.example.com", 18));
        intel.observe_at(domain, &[], &[ipv4], 19);
        intel.observe_at("seed.example.com", &[], &[ipv4], 19);
        assert!(intel.dns_direct_at(domain, 20));
        assert!(intel.dns_direct_at("seed.example.com", 20));
    }

    #[test]
    fn retained_chain_prefers_direct_dns_without_stale_transport_permission() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"cnames":["edge.example.net"],"infer_root_from_subdomain":true}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "9.9.9.9".parse().unwrap();
        let domain = "api.example.com";
        let alias = "sg.edge.example.net";
        assert!(intel.dns_direct_at(alias, 10));
        assert!(!intel.dns_direct_at("other.example.net", 10));
        assert!(!intel.dns_direct_at(domain, 10));
        intel.observe_at(domain, &[alias.into()], &[ip], 10);
        assert!(intel.dns_direct_at(domain, 11));
        assert!(intel.domain_direct_at(domain, 11));
        assert!(intel.dns_direct_at("new.example.com", 11));
        let stale = 10 + FRESH_SECS;
        assert!(intel.dns_direct_at(domain, stale));
        assert!(!intel.domain_direct_at(domain, stale));
        assert!(!intel.dns_direct_at("new.example.com", stale));
        assert!(!intel.dns_direct_at(domain, 10 + RETENTION_SECS));
        intel.observe_at(domain, &["us.edge.example.net".into()], &[ip], stale);
        assert!(intel.domain_direct_at(domain, stale + 1));
        intel.observe_at(domain, &["unverified.example.net".into()], &[ip], stale + 2);
        assert!(!intel.dns_direct_at(domain, stale + 3));
        assert!(!intel.domain_direct_at(domain, stale + 3));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.dns_direct_at(domain, stale + 3));
    }

    #[test]
    fn retention_prunes_all_expired_events_but_keeps_shared_resources() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"prefixes":["8.8.8.0/24"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "8.8.8.42".parse().unwrap();
        let day = 24 * 60 * 60;
        intel.observe_at("old.example.com", &[], &[ip], day);
        intel.observe_at("old.example.com", &[], &[ip], 31 * day);
        intel.observe_at("active.example.com", &[], &[ip], day);
        // Access refreshes retention, not the 30-day evidence timestamp.
        intel.touch_at("active.example.com", 89 * day);
        assert!(!intel.domain_direct_at("active.example.com", 89 * day));
        {
            let mut history = intel.history.lock().unwrap();
            assert_eq!(intel.prune_locked(&mut history, 121 * day - 1).unwrap(), 0);
            assert_eq!(intel.prune_locked(&mut history, 121 * day).unwrap(), 1);
            assert!(!history.observations.contains_key("old.example.com"));
            assert!(!history.last_access.contains_key("old.example.com"));
            let group = &history.infrastructure[&InfrastructureKey::Ip(ip)];
            assert_eq!(group.domains.len(), 1);
            assert!(group.domains.contains_key("active.example.com"));
        }
        let log = std::fs::read_to_string(dir.path().join(JOURNAL)).unwrap();
        assert!(!log.contains("old.example.com"));
        assert!(log.contains("active.example.com"));
        drop(intel);
        let intel = Intelligence::open_at(
            dir.path(),
            crate::geoip::Database::default(),
            None,
            179 * day,
        )
        .unwrap()
        .unwrap();
        assert!(intel.history.lock().unwrap().observations.is_empty());
        assert!(
            std::fs::read_to_string(dir.path().join(JOURNAL))
                .unwrap()
                .is_empty()
        );
        assert!(intel.ip_matches(ip));
    }

    #[test]
    fn access_bucket_never_expires_a_recent_visit_early() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), "{}").unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ip = "8.8.8.42".parse().unwrap();
        let domain = "example.com";
        intel.observe_at(domain, &[], &[ip], 1);
        intel.touch_at(domain, 2);
        intel.touch_at(domain, 3);
        let log = std::fs::read_to_string(dir.path().join(JOURNAL)).unwrap();
        assert_eq!(log.lines().count(), 2);
        assert!(log.contains("last_access_at"));
        drop(intel);
        let intel = Intelligence::open_at(
            dir.path(),
            crate::geoip::Database::default(),
            None,
            RETENTION_SECS + 3,
        )
        .unwrap()
        .unwrap();
        assert!(
            intel
                .history
                .lock()
                .unwrap()
                .last_access
                .contains_key(domain)
        );
        intel.touch_at(domain, RETENTION_SECS + ACCESS_BUCKET_SECS);
        assert!(
            !intel
                .history
                .lock()
                .unwrap()
                .last_access
                .contains_key(domain)
        );
        assert!(
            std::fs::read_to_string(dir.path().join(JOURNAL))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn opt_in_and_verified_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Intelligence::open(dir.path()).unwrap().is_none());
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"domains":["corp.example"],"cnames":["edge.example"],"asn_prefixes":{"64512":["8.8.8.0/24","2606:4700::/32"]}}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(intel.domain_seed("API.CORP.EXAMPLE."));
        assert!(!intel.domain_seed("notcorp.example"));
        assert!(intel.ip_matches("8.8.8.42".parse().unwrap()));
        assert!(!intel.ip_matches("8.8.9.42".parse().unwrap()));
        assert!(intel.ip_matches("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn first_dns_then_fresh_stale_restart_and_revalidation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SEEDS), r#"{"prefixes":["8.8.8.0/24"]}"#).unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let domain = "api.example";
        let ips = ["8.8.8.42".parse().unwrap()];
        assert!(!intel.domain_direct_at(domain, 10));
        intel.observe_at(domain, &[], &ips, 10);
        assert!(intel.domain_direct_at(domain, 11));
        assert!(intel.domain_direct_at(domain, 10 + FRESH_SECS - 1));
        assert!(!intel.domain_direct_at(domain, 10 + FRESH_SECS));
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(
            intel
                .history
                .lock()
                .unwrap()
                .observations
                .contains_key(domain)
        );
        assert!(!intel.domain_direct_at(domain, 10 + FRESH_SECS));
        intel.observe_at(domain, &[], &ips, 10 + FRESH_SECS);
        assert!(intel.domain_direct_at(domain, 11 + FRESH_SECS));
        assert_eq!(
            std::fs::read_to_string(dir.path().join(JOURNAL))
                .unwrap()
                .lines()
                .count(),
            2
        );
        intel.observe_at(domain, &[], &["9.9.9.9".parse().unwrap()], 12 + FRESH_SECS);
        assert!(!intel.domain_direct_at(domain, 13 + FRESH_SECS));
    }

    #[test]
    fn ns_evidence_and_negative_results_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"active_dns":true,"nameservers":["ns.example"]}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        let ips = ["9.9.9.9".parse().unwrap()];
        intel.observe("api.example", &[], &ips);
        assert_eq!(intel.probe_score("api.example"), Some(0.5));
        intel.ns_failed("api.example");
        assert!(intel.probe_score("api.example").is_none());
        intel.observe_ns("api.example", &["a.ns.example".into()]);
        assert!(intel.domain_direct("api.example"));
        assert!(intel.domain_independent_direct("api.example"));
        intel.ns_failed("api.example");
        assert!(intel.domain_independent_direct("api.example"));
        assert_eq!(
            intel.history.lock().unwrap().observations["api.example"].classification,
            Classification::CnLinked
        );
        assert!(intel.probe_score("api.example").is_none());
        assert!(!intel.ip_matches(ips[0]));
        intel.observe("other.example", &[], &ips);
        intel.observe_ns("other.example", &[]);
        assert!(!intel.domain_direct("other.example"));
        assert!(intel.probe_score("other.example").is_none());
        drop(intel);
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(intel.domain_direct("api.example"));
        assert!(intel.probe_score("other.example").is_none());
        drop(intel);
        std::fs::write(dir.path().join(SEEDS), "{}").unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct("api.example"));
    }

    #[test]
    fn shared_or_mixed_candidates_do_not_authorize_direct() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(SEEDS),
            r#"{"prefixes":["8.8.8.0/24"],"cnames":["edge.example"]}"#,
        )
        .unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        intel.observe_at(
            "mixed.example",
            &[],
            &["8.8.8.42".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            10,
        );
        assert!(!intel.domain_direct_at("mixed.example", 11));
        intel.observe_at(
            "cdn.example",
            &["a.edge.example".into()],
            &["9.9.9.9".parse().unwrap()],
            10,
        );
        assert!(intel.domain_direct_at("cdn.example", 11));
        assert!(!intel.ip_matches("9.9.9.9".parse().unwrap()));
        drop(intel);
        std::fs::write(dir.path().join(SEEDS), "{}").unwrap();
        let intel = Intelligence::open(dir.path()).unwrap().unwrap();
        assert!(!intel.domain_direct_at("cdn.example", 11));
    }
}
