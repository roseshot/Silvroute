//! Local opt-in corporate attribution. A DNS observation is evidence about
//! infrastructure, not proof of a domain's legal owner.
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const FRESH_SECS: u64 = 30 * 24 * 60 * 60;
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
}

impl Observation {
    fn fresh(&self, now: u64) -> bool {
        now.checked_sub(self.verified_at)
            .is_some_and(|age| age < FRESH_SECS)
    }
}

#[derive(Serialize, Deserialize)]
struct Event {
    domain: String,
    observation: Observation,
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
    history: Mutex<HashMap<String, Observation>>,
    journal: PathBuf,
}

impl Intelligence {
    pub(crate) fn open(root: &Path) -> Result<Option<Self>, String> {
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
        let seeds: Seeds =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid corporate seed file.")?;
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
        match File::open(&journal) {
            Ok(file) => {
                for line in BufReader::new(file).lines() {
                    let line = line.map_err(|_| "Unable to read corporate attribution journal.")?;
                    let event: Event = serde_json::from_str(&line).map_err(
                        |_| "Invalid corporate attribution journal; preserve it for recovery.",
                    )?;
                    if host(&event.domain).as_deref() != Some(event.domain.as_str()) {
                        return Err("Invalid corporate attribution journal domain.".into());
                    }
                    history.insert(event.domain, event.observation);
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("Unable to read corporate attribution journal.".into()),
        }
        Ok(Some(Self {
            domains: names(seeds.domains)?,
            cnames: names(seeds.cnames)?,
            nameservers: names(seeds.nameservers)?,
            active_dns: seeds.active_dns,
            model: seeds.model,
            prefixes,
            history: Mutex::new(history),
            journal,
        }))
    }

    pub(crate) fn domain_seed(&self, domain: &str) -> bool {
        suffix_matches(&self.domains, domain)
    }

    pub(crate) fn ip_matches(&self, ip: IpAddr) -> bool {
        crate::dns_engine::candidates::public_candidate(ip) && self.prefixes.matches(ip)
    }

    pub(crate) fn verified_alias(&self, aliases: &[String]) -> bool {
        aliases
            .iter()
            .any(|alias| suffix_matches(&self.cnames, alias))
    }

    fn verified_ns(&self, entry: &Observation, time: u64) -> bool {
        entry
            .ns_checked_at
            .and_then(|checked| time.checked_sub(checked))
            .is_some_and(|age| age < FRESH_SECS)
            && entry
                .nameservers
                .iter()
                .any(|ns| suffix_matches(&self.nameservers, ns))
    }

    pub(crate) fn domain_independent_direct(&self, domain: &str) -> bool {
        if self.domain_seed(domain) {
            return true;
        }
        let Some(domain) = host(domain) else {
            return false;
        };
        self.history.lock().ok().is_some_and(|history| {
            history
                .get(&domain)
                .is_some_and(|entry| self.verified_ns(entry, now()))
        })
    }

    fn domain_direct_at(&self, domain: &str, time: u64) -> bool {
        if self.domain_seed(domain) {
            return true;
        }
        let Some(domain) = host(domain) else {
            return false;
        };
        let Ok(history) = self.history.lock() else {
            return false;
        };
        history.get(&domain).is_some_and(|entry| {
            self.verified_ns(entry, time)
                || (entry.fresh(time)
                    && entry.classification == Classification::CnLinked
                    && (self.verified_alias(&entry.aliases)
                        || (!entry.ips.is_empty()
                            && entry.ips.iter().all(|&ip| self.ip_matches(ip)))))
        })
    }

    pub(crate) fn domain_direct(&self, domain: &str) -> bool {
        self.domain_direct_at(domain, now())
    }

    fn observe_at(&self, domain: &str, aliases: &[String], ips: &[IpAddr], time: u64) {
        let Some(domain) = host(domain) else {
            return;
        };
        // Permanent seed matches need no per-domain learning or journal write.
        if self.domain_seed(&domain) || ips.is_empty() {
            return;
        }
        let mut ips = ips.to_vec();
        ips.sort_unstable();
        ips.dedup();
        let mut aliases: Vec<_> = aliases.iter().filter_map(|alias| host(alias)).collect();
        aliases.sort_unstable();
        aliases.dedup();
        let passive_match =
            self.verified_alias(&aliases) || ips.iter().any(|&ip| self.ip_matches(ip));
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let classification = if passive_match
            || history
                .get(&domain)
                .is_some_and(|old| self.verified_ns(old, time))
        {
            Classification::CnLinked
        } else {
            Classification::Unknown
        };
        if history.get(&domain).is_some_and(|old| {
            old.fresh(time)
                && old.classification == classification
                && old.ips == ips
                && old.aliases == aliases
        }) {
            return;
        }
        let (nameservers, ns_checked_at) = history.get(&domain).map_or((Vec::new(), None), |old| {
            (old.nameservers.clone(), old.ns_checked_at)
        });
        let observation = Observation {
            classification,
            ips,
            aliases,
            verified_at: time,
            nameservers,
            ns_checked_at,
        };
        self.persist(
            &mut history,
            Event {
                domain,
                observation,
            },
        );
    }

    // Only unknown, currently observed names need active investigation. A model
    // ranks the queue; it never changes a classification or enters the fast path.
    pub(crate) fn probe_score(&self, domain: &str) -> Option<f32> {
        if !self.active_dns || self.nameservers.is_empty() || self.domain_seed(domain) {
            return None;
        }
        let domain = host(domain)?;
        let history = self.history.lock().ok()?;
        let entry = history.get(&domain)?;
        let time = now();
        if !entry.fresh(time)
            || self.verified_alias(&entry.aliases)
            || entry.ips.iter().any(|&ip| self.ip_matches(ip))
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

    pub(crate) fn observe_ns(&self, domain: &str, nameservers: &[String]) {
        let Some(domain) = host(domain) else {
            return;
        };
        let Ok(mut history) = self.history.lock() else {
            return;
        };
        let Some(mut observation) = history.get(&domain).cloned() else {
            return;
        };
        observation.nameservers = nameservers.iter().filter_map(|ns| host(ns)).collect();
        observation.nameservers.sort_unstable();
        observation.nameservers.dedup();
        let time = now();
        observation.ns_checked_at = Some(time);
        observation.classification = if self.verified_ns(&observation, time)
            || self.verified_alias(&observation.aliases)
            || observation.ips.iter().any(|&ip| self.ip_matches(ip))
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

    fn persist(&self, history: &mut HashMap<String, Observation>, event: Event) {
        // No expiry deletion and no raw-query stream: append only when evidence
        // changes or a stale record is refreshed. Fail closed on storage error.
        let written = (|| -> std::io::Result<()> {
            let mut bytes = serde_json::to_vec(&event).map_err(std::io::Error::other)?;
            bytes.push(b'\n');
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&self.journal)?;
            file.write_all(&bytes)?;
            file.sync_data()
        })();
        if written.is_ok() {
            history.insert(event.domain, event.observation);
        } else {
            history.remove(&event.domain);
            eprintln!("Unable to persist corporate attribution; learned authorization withheld.");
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
        assert!(intel.history.lock().unwrap().contains_key(domain));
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
        intel.observe_ns("api.example", &["a.ns.example".into()]);
        assert!(intel.domain_direct("api.example"));
        assert!(intel.domain_independent_direct("api.example"));
        assert_eq!(
            intel.history.lock().unwrap()["api.example"].classification,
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
