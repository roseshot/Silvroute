//! Optional CN IP membership for explicitly direct domain destinations.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crate::route_policy::{AdaptiveRouter, CandidateCacheEvent, DnsFailure, RouteDecision};
use maxminddb::{Reader, geoip2};
use prost::Message;
use shadowsocks::relay::Address;

use crate::route_stats::RouteStats;

/// Database format is selected explicitly; old configurations retain DAT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Database {
    #[default]
    Dat,
    Mmdb,
    Both,
}

impl Database {
    pub const ALL: [Self; 3] = [Self::Dat, Self::Mmdb, Self::Both];

    pub(crate) fn uses_dat(self) -> bool {
        matches!(self, Self::Dat | Self::Both)
    }

    fn uses_mmdb(self) -> bool {
        matches!(self, Self::Mmdb | Self::Both)
    }
}

impl std::fmt::Display for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Dat => "DAT",
            Self::Mmdb => "MMDB",
            Self::Both => "DAT + MMDB (agreement)",
        })
    }
}

const MAX_MMDB_SIZE: u64 = 64 * 1024 * 1024;
const MMDB_NAME: &str = "geoip.mmdb";

struct Mmdb(Reader<Vec<u8>>);

impl Mmdb {
    fn decode(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_MMDB_SIZE {
            return Err("MMDB database exceeds its size limit.".into());
        }
        let reader = Reader::from_source(bytes).map_err(|_| "Invalid MMDB database.")?;
        // Accept MaxMind-style country and city databases, not ASN-only data.
        let kind = &reader.metadata().database_type;
        if !(kind.ends_with("-Country") || kind.ends_with("-City")) {
            return Err("MMDB must contain country or city geolocation records.".into());
        }
        reader
            .verify()
            .map_err(|_| "MMDB database failed structural verification.")?;
        Ok(Self(reader))
    }

    fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|_| "Missing or unreadable resources/geoip.mmdb.")?;
        let mut bytes = Vec::new();
        file.take(MAX_MMDB_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Unable to read MMDB database.")?;
        Self::decode(bytes)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        // Missing records, malformed fields and lookup errors cannot authorize Direct.
        self.0
            .lookup(ip)
            .ok()
            .and_then(|result| result.decode::<geoip2::Country<'_>>().ok().flatten())
            .and_then(|record| record.country.iso_code)
            == Some("CN")
    }
}

pub(crate) struct Membership {
    dat: Option<China>,
    mmdb: Option<Mmdb>,
}

impl Membership {
    fn open(root: &Path, database: Database) -> Result<Self, String> {
        let dat = if database.uses_dat() {
            let directory = crate::resources::active(root)?;
            let file = File::open(directory.join("geoip-only-cn-private.dat")).map_err(
                |_| "Missing geoip-only-cn-private.dat. Update routing databases first.",
            )?;
            Some(China::decode(BufReader::new(file))?)
        } else {
            None
        };
        // Locally supplied MMDB stays outside the downloaded DAT generations.
        let mmdb = if database.uses_mmdb() {
            Some(Mmdb::open(&root.join(MMDB_NAME))?)
        } else {
            None
        };
        Ok(Self { dat, mmdb })
    }

    fn matches(&self, ip: IpAddr) -> bool {
        // Agreement mode is deliberately an intersection, never a permissive union.
        (self.dat.is_some() || self.mmdb.is_some())
            && self.dat.as_ref().is_none_or(|dat| dat.matches(ip))
            && self.mmdb.as_ref().is_none_or(|mmdb| mmdb.matches(ip))
    }
}

const ASN_NAME: &str = "geoip-asn.mmdb";

#[derive(serde::Deserialize)]
struct AsnRecord {
    autonomous_system_number: Option<u32>,
}

struct AsnDb(Reader<Vec<u8>>);

impl AsnDb {
    fn decode(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_MMDB_SIZE {
            return Err("ASN MMDB exceeds its size limit.".into());
        }
        let reader = Reader::from_source(bytes).map_err(|_| "Invalid ASN MMDB.")?;
        if !reader.metadata().database_type.ends_with("-ASN") {
            return Err("ASN MMDB must contain ASN records.".into());
        }
        reader
            .verify()
            .map_err(|_| "ASN MMDB failed structural verification.")?;
        Ok(Self(reader))
    }

    fn open(path: &Path) -> Result<Option<Self>, String> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("Unable to open ASN MMDB.".into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_MMDB_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Unable to read ASN MMDB.")?;
        Self::decode(bytes).map(Some)
    }

    fn lookup(&self, ip: IpAddr) -> Option<u32> {
        self.0
            .lookup(ip)
            .ok()?
            .decode::<AsnRecord>()
            .ok()??
            .autonomous_system_number
            .filter(|asn| *asn != 0)
    }
}

fn read_asn_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|_| "Unable to open ASN MMDB.")?;
    let mut bytes = Vec::new();
    file.take(MAX_MMDB_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Unable to read ASN MMDB.")?;
    if bytes.len() as u64 > MAX_MMDB_SIZE {
        return Err("ASN MMDB exceeds its size limit.".into());
    }
    Ok(bytes)
}

fn atomic_database_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid ASN database path.")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| "Unable to stage ASN database.")?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|_| "Unable to persist staged ASN database.")?;
    staged
        .persist(path)
        .map_err(|_| "Unable to activate ASN database.")?;
    Ok(())
}

/// Validate a locally supplied database and a digest obtained from a trusted
/// source. Never download from a guessed provider or send client domains.
pub(crate) fn install_asn_database(
    root: &Path,
    source: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    let bytes = read_asn_bytes(source)?;
    if !crate::downloads::sha256_hex(&bytes).eq_ignore_ascii_case(expected_sha256) {
        return Err("ASN database SHA-256 mismatch.".into());
    }
    AsnDb::decode(bytes.clone())?;
    std::fs::create_dir_all(root).map_err(|_| "Unable to create resources directory.")?;
    let active = root.join(ASN_NAME);
    if active.is_file() {
        let previous = read_asn_bytes(&active)?;
        AsnDb::decode(previous.clone())?;
        atomic_database_write(&root.join("geoip-asn.mmdb.previous"), &previous)?;
        eprintln!(
            "Previous ASN SHA-256: {}",
            crate::downloads::sha256_hex(&previous)
        );
    }
    atomic_database_write(&active, &bytes)?;
    eprintln!("ASN database activated; reconnect to load it.");
    Ok(())
}

pub(crate) fn rollback_asn_database(root: &Path, expected_sha256: &str) -> Result<(), String> {
    install_asn_database(root, &root.join("geoip-asn.mmdb.previous"), expected_sha256)
}

/// Use the configured country data and a separate optional ASN MMDB. A
/// country-only or DAT database cannot answer autonomous-system queries.
pub(crate) struct CorporateLookup {
    country: Option<Arc<Membership>>,
    asn: Option<AsnDb>,
}

impl CorporateLookup {
    pub(crate) fn open(
        root: &Path,
        database: Database,
        existing: Option<Arc<Membership>>,
    ) -> Result<Self, String> {
        let country = if existing.is_some() {
            existing
        } else {
            let dat = !database.uses_dat()
                || crate::resources::active(root)?
                    .join("geoip-only-cn-private.dat")
                    .is_file();
            let mmdb = !database.uses_mmdb() || root.join(MMDB_NAME).is_file();
            if dat && mmdb {
                Some(Arc::new(Membership::open(root, database)?))
            } else {
                None
            }
        };
        Ok(Self {
            country,
            asn: AsnDb::open(&root.join(ASN_NAME))?,
        })
    }

    pub(crate) fn has_asn(&self) -> bool {
        self.asn.is_some()
    }

    pub(crate) fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.asn.as_ref()?.lookup(ip)
    }

    pub(crate) fn country_cn(&self, ip: IpAddr) -> bool {
        self.country.as_ref().is_some_and(|db| db.matches(ip))
    }
}

#[derive(Clone, PartialEq, Message)]
struct Header {
    #[prost(string, tag = "1")]
    code: String,
}

#[derive(Clone, PartialEq, Message)]
struct Entry {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    inverse_match: bool,
}

#[derive(Clone, PartialEq, Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Default)]
struct China {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn range(address: u128, prefix: u32, bits: u32) -> Result<(u128, u128), String> {
    if prefix > bits {
        return Err("Invalid GeoIP prefix.".into());
    }
    let host_bits = bits - prefix;
    let host_mask = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let first = address & !host_mask;
    Ok((first, first | host_mask))
}

fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, successor: impl Fn(T) -> T) {
    ranges.sort_unstable();
    let mut used = 0usize;
    for index in 0..ranges.len() {
        let (first, last) = ranges[index];
        if used > 0 && first <= successor(ranges[used - 1].1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(last);
        } else {
            ranges[used] = (first, last);
            used += 1;
        }
    }
    ranges.truncate(used);
    ranges.shrink_to_fit();
}

fn contains<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let index = ranges.partition_point(|&(first, _)| first <= address);
    index > 0 && address <= ranges[index - 1].1
}

impl China {
    fn decode(input: impl std::io::Read) -> Result<Self, String> {
        let mut china = Self::default();
        let mut found = false;
        crate::routing::visit_entries(input, |bytes| {
            let header = Header::decode(bytes).map_err(|_| "Invalid GeoIP category.")?;
            if found || !header.code.eq_ignore_ascii_case("CN") {
                return Ok(());
            }
            let entry = Entry::decode(bytes).map_err(|_| "Invalid CN GeoIP category.")?;
            if entry.inverse_match || entry.cidr.is_empty() || entry.cidr.len() > 100_000 {
                return Err("Unsupported or oversized CN GeoIP category.".into());
            }
            for cidr in entry.cidr {
                match cidr.ip.len() {
                    4 => {
                        let ip = u32::from_be_bytes(cidr.ip.try_into().unwrap());
                        let (first, last) = range(u128::from(ip), cidr.prefix, 32)?;
                        china.v4.push((first as u32, last as u32));
                    }
                    16 => {
                        let ip = u128::from_be_bytes(cidr.ip.try_into().unwrap());
                        china.v6.push(range(ip, cidr.prefix, 128)?);
                    }
                    _ => return Err("Invalid GeoIP address length.".into()),
                }
            }
            found = true;
            Ok(())
        })?;
        if !found {
            return Err("GeoIP database has no CN category.".into());
        }
        merge(&mut china.v4, |last| last.saturating_add(1));
        merge(&mut china.v6, |last| last.saturating_add(1));
        Ok(china)
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains(&self.v6, u128::from(ip)),
        }
    }
}

pub fn validate_data(bytes: &[u8]) -> Result<(), String> {
    China::decode(bytes).map(|_| ())
}

struct Policy {
    intelligence: Option<crate::intelligence::Intelligence>,
    china: Option<Arc<Membership>>,
    dns: Option<SocketAddr>,
    inner: Option<Arc<dyn AdaptiveRouter>>,
    stats: Arc<RouteStats>,
}

impl AdaptiveRouter for Policy {
    fn adaptive_enabled(&self) -> bool {
        self.intelligence.is_none() && self.inner.is_some()
    }

    fn observes_tunnel(&self, address: &Address) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.observes_tunnel(address))
    }

    fn bypass(&self, address: &Address) -> Option<bool> {
        self.inner.as_ref()?.bypass(address)
    }

    fn direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.inner.as_ref()?.direct_dns_endpoint()
    }

    fn explicit_direct_dns_endpoint(&self) -> Option<SocketAddr> {
        self.dns
    }

    fn explicit_direct_allows_local(&self) -> bool {
        self.china.is_none()
    }

    fn explicit_direct_ip_bypassed(&self, ip: IpAddr) -> bool {
        self.china.as_ref().is_none_or(|china| china.matches(ip))
    }

    fn corporate_enabled(&self) -> bool {
        self.intelligence.is_some()
    }

    fn corporate_domain_direct(&self, host: &str) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.domain_direct(host))
    }

    fn corporate_dns_direct(&self, host: &str) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.dns_direct(host))
    }

    fn corporate_access_due(&self, host: &str) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.access_due(host))
    }

    fn observe_corporate_access(&self, host: &str) {
        if let Some(intel) = &self.intelligence {
            intel.touch(host);
        }
    }

    fn prune_corporate_history(&self) {
        if let Some(intel) = &self.intelligence {
            intel.prune();
        }
    }

    fn corporate_ip_direct(&self, ip: IpAddr) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.ip_matches(ip))
    }

    fn corporate_alias_direct(&self, aliases: &[String]) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.verified_alias(aliases))
    }

    fn corporate_independent_direct(&self, host: &str) -> bool {
        self.intelligence
            .as_ref()
            .is_some_and(|intel| intel.domain_independent_direct(host))
    }

    fn corporate_probe_score(&self, host: &str) -> Option<f32> {
        self.intelligence.as_ref()?.probe_score(host)
    }

    fn corporate_ns_failed(&self, host: &str) {
        if let Some(intel) = &self.intelligence {
            intel.ns_failed(host);
        }
    }

    fn observe_corporate_ns(&self, host: &str, nameservers: &[String]) {
        if let Some(intel) = &self.intelligence {
            intel.observe_ns(host, nameservers);
        }
    }

    fn observe_corporate_dns(&self, host: &str, aliases: &[String], ips: &[IpAddr]) {
        if let Some(intel) = &self.intelligence {
            intel.observe(host, aliases, ips);
        }
    }

    fn revoke_corporate_dns(&self, host: &str, ipv6: Option<bool>) {
        if let Some(intel) = &self.intelligence {
            intel.revoke(host, ipv6);
        }
    }

    fn observe_route(&self, decision: RouteDecision) {
        self.stats.route(decision);
    }

    fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
        self.stats.cache(event);
    }

    fn observe_dns_source(&self, proxy: bool) {
        self.stats.dns_source(proxy);
    }

    fn observe_candidate_rejection(&self) {
        self.stats.reject();
    }

    fn observe_quic_initial(&self, address: &Address, direct: bool, host: Option<&str>) {
        let mismatch = match (address, host) {
            (Address::DomainNameAddress(target, _), Some(host)) => {
                !target.trim_end_matches('.').eq_ignore_ascii_case(host)
            }
            _ => false,
        };
        self.stats.quic_initial(direct, host.is_some(), mismatch);
    }

    fn learning_epoch(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.learning_epoch())
    }

    fn reset_learning(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.reset_learning())
    }

    fn observe_tunnel(
        &self,
        address: &Address,
        direct: bool,
        host: Option<&str>,
        up: u64,
        down: u64,
        epoch: u64,
    ) {
        if let Some(inner) = &self.inner {
            inner.observe_tunnel(address, direct, host, up, down, epoch);
        }
    }

    fn observe_dns_failure(&self, address: &Address, failure: DnsFailure, epoch: u64) {
        if let Some(inner) = &self.inner {
            inner.observe_dns_failure(address, failure, epoch);
        }
    }

    fn observe_direct_dial(
        &self,
        address: &Address,
        connected: bool,
        elapsed: std::time::Duration,
        epoch: u64,
    ) {
        if let Some(inner) = &self.inner {
            inner.observe_direct_dial(address, connected, elapsed, epoch);
        }
    }
}

pub fn wrap(
    dns: Option<SocketAddr>,
    inner: Option<Arc<dyn AdaptiveRouter>>,
    use_geoip: bool,
    database: Database,
    stats: Arc<RouteStats>,
    corporate: bool,
) -> Result<Arc<dyn AdaptiveRouter>, String> {
    let china = if use_geoip {
        Some(Arc::new(Membership::open(
            &crate::resources::root()?,
            database,
        )?))
    } else {
        None
    };
    let intelligence = if corporate {
        crate::intelligence::Intelligence::open_with_geoip(
            &crate::resources::root()?,
            database,
            china.clone(),
        )?
    } else {
        None
    };
    Ok(Arc::new(Policy {
        intelligence,
        china,
        dns,
        inner,
        stats,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct List {
        #[prost(message, repeated, tag = "1")]
        entry: Vec<Entry>,
    }

    // A synthetic MMDB with one 24-bit IPv4 node and two country records.
    // No third-party geolocation database or network access is needed.
    fn mmdb_fixture(ip_version: u8) -> Vec<u8> {
        mmdb_fixture_kind(ip_version, false)
    }

    fn mmdb_fixture_kind(ip_version: u8, asn: bool) -> Vec<u8> {
        fn string(out: &mut Vec<u8>, value: &str) {
            assert!(value.len() < 29);
            out.push(0x40 | value.len() as u8);
            out.extend_from_slice(value.as_bytes());
        }
        fn country(code: &str) -> Vec<u8> {
            let mut out = vec![0xe1];
            string(&mut out, "country");
            out.push(0xe1);
            string(&mut out, "iso_code");
            string(&mut out, code);
            out
        }

        fn autonomous_system(number: u32) -> Vec<u8> {
            let mut out = vec![0xe1];
            string(&mut out, "autonomous_system_number");
            out.push(0xc4);
            out.extend_from_slice(&number.to_be_bytes());
            out
        }
        let (cn, us) = if asn {
            (autonomous_system(132203), autonomous_system(15169))
        } else {
            (country("CN"), country("US"))
        };
        let mut bytes = vec![0, 0, 17, 0, 0, (17 + cn.len()) as u8];
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend(cn);
        bytes.extend(us);
        bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        bytes.push(0xe9);
        for (key, value) in [
            ("binary_format_major_version", 2),
            ("binary_format_minor_version", 0),
            ("ip_version", ip_version),
            ("record_size", 24),
        ] {
            string(&mut bytes, key);
            bytes.extend_from_slice(&[0xa1, value]);
        }
        string(&mut bytes, "node_count");
        bytes.extend_from_slice(&[0xc1, 1]);
        string(&mut bytes, "build_epoch");
        bytes.extend_from_slice(&[1, 2, 1]);
        string(&mut bytes, "database_type");
        string(
            &mut bytes,
            if asn {
                "GeoLite2-ASN"
            } else {
                "GeoLite2-Country"
            },
        );
        string(&mut bytes, "languages");
        bytes.extend_from_slice(&[1, 4]);
        string(&mut bytes, "en");
        string(&mut bytes, "description");
        bytes.push(0xe1);
        string(&mut bytes, "en");
        string(&mut bytes, "Synthetic country fixture");
        bytes
    }

    #[test]
    fn asn_database_install_verifies_before_replacement_and_supports_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let source = root.join("candidate.mmdb");
        let first = mmdb_fixture_kind(4, true);
        let second = mmdb_fixture_kind(6, true);
        let first_digest = crate::downloads::sha256_hex(&first);
        let second_digest = crate::downloads::sha256_hex(&second);
        std::fs::write(&source, &first).unwrap();
        install_asn_database(root, &source, &first_digest).unwrap();
        std::fs::write(&source, &second).unwrap();
        assert!(install_asn_database(root, &source, &first_digest).is_err());
        assert_eq!(std::fs::read(root.join(ASN_NAME)).unwrap(), first);
        install_asn_database(root, &source, &second_digest).unwrap();
        assert_eq!(std::fs::read(root.join(ASN_NAME)).unwrap(), second);
        rollback_asn_database(root, &first_digest).unwrap();
        assert_eq!(std::fs::read(root.join(ASN_NAME)).unwrap(), first);
    }

    #[test]
    fn asn_lookup_is_separate_from_country() {
        let db = AsnDb::decode(mmdb_fixture_kind(4, true)).unwrap();
        assert_eq!(db.lookup("1.2.3.4".parse().unwrap()), Some(132203));
        assert_eq!(db.lookup("192.0.2.1".parse().unwrap()), Some(15169));
        assert!(AsnDb::decode(mmdb_fixture(4)).is_err());
        assert!(Mmdb::decode(mmdb_fixture_kind(4, true)).is_err());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(ASN_NAME), mmdb_fixture_kind(4, true)).unwrap();
        std::fs::write(
            dir.path().join("corporate-intelligence.json"),
            r#"{"asns":[132203]}"#,
        )
        .unwrap();
        let intel =
            crate::intelligence::Intelligence::open_with_geoip(dir.path(), Database::Dat, None)
                .unwrap()
                .unwrap();
        assert!(intel.ip_matches("1.2.3.4".parse().unwrap()));
        assert!(!intel.ip_matches("200.1.1.1".parse().unwrap()));
    }

    #[test]
    fn mmdb_country_lookup_and_invalid_database() {
        let mmdb = Mmdb::decode(mmdb_fixture(4)).unwrap();
        assert!(mmdb.matches("1.2.3.4".parse().unwrap()));
        assert!(!mmdb.matches("192.0.2.1".parse().unwrap()));
        assert!(!mmdb.matches("2001:db8::1".parse().unwrap()));
        assert!(Mmdb::decode(b"not an MMDB".to_vec()).is_err());
        let ipv6 = Mmdb::decode(mmdb_fixture(6)).unwrap();
        assert!(ipv6.matches("2001:db8::1".parse().unwrap()));
        assert!(!ipv6.matches("c000::1".parse().unwrap()));
    }

    #[test]
    fn both_dat_and_mmdb_must_authorize_direct() {
        let dat = China {
            v4: vec![(0x01000000, 0x01ffffff), (0xc0000200, 0xc00002ff)],
            v6: Vec::new(),
        };
        let membership = Membership {
            dat: Some(dat),
            mmdb: Some(Mmdb::decode(mmdb_fixture(4)).unwrap()),
        };
        assert!(membership.matches("1.2.3.4".parse().unwrap()));
        assert!(!membership.matches("2.2.3.4".parse().unwrap()));
        assert!(!membership.matches("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn mmdb_only_loads_independently_of_dat_resources() {
        let root = tempfile::tempdir().unwrap();
        assert!(Membership::open(root.path(), Database::Mmdb).is_err());
        std::fs::write(root.path().join(MMDB_NAME), mmdb_fixture(4)).unwrap();
        assert!(Membership::open(root.path(), Database::Mmdb).is_ok());
        assert!(Membership::open(root.path(), Database::Dat).is_err());
        assert!(Membership::open(root.path(), Database::Both).is_err());
        let staged = crate::resources::stage(root.path()).unwrap();
        crate::resources::write(staged.path(), "geosite.dat", b"fixture").unwrap();
        crate::resources::activate(root.path(), staged).unwrap();
        assert!(Membership::open(root.path(), Database::Mmdb).is_ok());
    }

    #[test]
    fn cn_only_ipv4_ipv6_membership() {
        let list = List {
            entry: vec![Entry {
                code: "CN".into(),
                cidr: vec![
                    Cidr {
                        ip: vec![1, 2, 0, 0],
                        prefix: 16,
                    },
                    Cidr {
                        ip: "2400:3200::"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec(),
                        prefix: 32,
                    },
                ],
                inverse_match: false,
            }],
        };
        let china = China::decode(list.encode_to_vec().as_slice()).unwrap();
        assert!(china.matches("1.2.3.4".parse().unwrap()));
        assert!(!china.matches("1.3.0.0".parse().unwrap()));
        assert!(china.matches("2400:3200::1".parse().unwrap()));
        assert!(!china.matches("2400:3201::1".parse().unwrap()));
    }

    #[test]
    fn compact_ranges_merge_and_match_at_address_boundaries() {
        let mut v4 = vec![(u32::MAX, u32::MAX), (4, 7), (0, 3), (6, 9)];
        merge(&mut v4, |last| last.saturating_add(1));
        assert_eq!(v4, vec![(0, 9), (u32::MAX, u32::MAX)]);
        for value in [0, 3, 4, 9, u32::MAX] {
            assert!(contains(&v4, value));
        }
        for value in [10, u32::MAX - 1] {
            assert!(!contains(&v4, value));
        }
        assert!(!contains::<u32>(&[], 0));

        let mut v6 = vec![(u128::MAX, u128::MAX), (0, 1), (2, 3)];
        merge(&mut v6, |last| last.saturating_add(1));
        assert_eq!(v6, vec![(0, 3), (u128::MAX, u128::MAX)]);
        assert!(contains(&v6, u128::MAX));
        assert!(!contains(&v6, 4));
        assert_eq!(range(1, 0, 32).unwrap(), (0, u128::from(u32::MAX)));
        assert_eq!(range(1, 0, 128).unwrap(), (0, u128::MAX));
        assert_eq!(range(u128::MAX, 128, 128).unwrap(), (u128::MAX, u128::MAX));
        assert!(range(1, 129, 128).is_err());
    }

    #[test]
    fn rejects_invalid_prefix_missing_cn_and_inverse() {
        for (code, prefix, inverse_match) in
            [("US", 24, false), ("CN", 33, false), ("CN", 24, true)]
        {
            let list = List {
                entry: vec![Entry {
                    code: code.into(),
                    cidr: vec![Cidr {
                        ip: vec![1, 2, 3, 0],
                        prefix,
                    }],
                    inverse_match,
                }],
            };
            assert!(China::decode(list.encode_to_vec().as_slice()).is_err());
        }
    }
}
