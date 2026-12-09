//! Generation-owned routing engine. It selects one DNS source and egress before dialing.
use crate::{
    dns_engine::{
        DnsEcs,
        candidates::{self, CandidateCache},
        provenance::Provenance,
    },
    observe,
    route_policy::{
        AdaptiveRouter, CandidateCacheEvent, DecisionReason, DnsFailure, RouteDecision,
    },
};
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::RecordType,
};
use shadowsocks::{net::ConnectOpts, relay::Address};
use shadowsocks_service::acl::AccessControl;
use std::{net::SocketAddr, sync::Arc, time::Instant};
use tokio::sync::Mutex;

pub(crate) struct RoutePlan {
    pub(crate) decision: RouteDecision,
    pub(crate) targets: Vec<Address>,
    pub(crate) epoch: u64,
}

pub(crate) struct Engine {
    acl: Option<Arc<AccessControl>>,
    router: Option<Arc<dyn AdaptiveRouter>>,
    ecs: DnsEcs,
    ipv6_first: bool,
    candidates: CandidateCache,
    provenance: Mutex<Provenance>,
    corporate_io: Mutex<()>,
}

impl Engine {
    pub(crate) fn new(
        acl: Option<Arc<AccessControl>>,
        router: Option<Arc<dyn AdaptiveRouter>>,
        ecs: DnsEcs,
        ipv6_first: bool,
    ) -> Self {
        Self {
            acl,
            router,
            ecs,
            ipv6_first,
            candidates: CandidateCache::default(),
            provenance: Mutex::new(Provenance::default()),
            corporate_io: Mutex::new(()),
        }
    }

    pub(crate) fn ipv6_first(&self) -> bool {
        self.ipv6_first
    }
    pub(crate) fn dns_ecs(&self) -> DnsEcs {
        self.ecs
    }
    pub(crate) fn explicit_proxy_rule(&self, target: &Address) -> Option<bool> {
        // The current shadowTUN policy compiles domain-only GeoSite rules.
        // IP-only GeoIP / IP ACLs are deliberately outside the V1 scope.
        match target {
            Address::DomainNameAddress(host, _) => {
                self.acl.as_ref()?.check_host_in_proxy_list(host)
            }
            Address::SocketAddress(_) => None,
        }
    }
    pub(crate) fn adaptive_router(&self) -> Option<&Arc<dyn AdaptiveRouter>> {
        self.router
            .as_ref()
            .filter(|router| router.adaptive_enabled())
    }
    pub(crate) fn tunnel_observer(&self, target: &Address) -> Option<Arc<dyn AdaptiveRouter>> {
        self.adaptive_router()
            .filter(|router| router.observes_tunnel(target))
            .cloned()
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.router
            .as_ref()
            .map_or(0, |router| router.learning_epoch())
    }
    pub(crate) fn observe_route(&self, decision: RouteDecision) {
        if let Some(router) = &self.router {
            router.observe_route(decision);
        }
    }
    pub(crate) fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
        if let Some(router) = &self.router {
            router.observe_candidate_cache(event);
        }
    }
    pub(crate) fn observe_dns_source(&self, proxy: bool) {
        if let Some(router) = &self.router {
            router.observe_dns_source(proxy);
        }
    }
    pub(crate) fn observe_dns_failure(
        &self,
        target: &Address,
        failure: DnsFailure,
        epoch: u64,
        adaptive: bool,
    ) {
        if let Some(router) = &self.router {
            router.observe_candidate_rejection();
            if adaptive {
                router.observe_dns_failure(target, failure, epoch);
            }
        }
    }
    pub(crate) fn observe_direct_dial(
        &self,
        target: &Address,
        connected: bool,
        elapsed: std::time::Duration,
        epoch: u64,
    ) {
        if let Some(router) = &self.router {
            router.observe_direct_dial(target, connected, elapsed, epoch);
        }
    }
    pub(crate) fn observe_quic(&self, target: &Address, direct: bool, data: &[u8]) {
        if let Some(router) = &self.router
            && let Some(observation) = observe::quic_initial::inspect(data)
        {
            router.observe_quic_initial(target, direct, observation.host.as_deref());
        }
    }
    pub(crate) fn default_decision(&self) -> RouteDecision {
        RouteDecision::from_proxy(
            self.adaptive_router().is_some()
                || self
                    .acl
                    .as_ref()
                    .is_none_or(|acl| acl.is_default_in_proxy_list()),
            DecisionReason::Default,
        )
    }
    pub(crate) async fn decide(&self, target: &Address, tcp: bool) -> RouteDecision {
        if let Address::DomainNameAddress(host, _) = target {
            self.record_corporate_access(host).await;
        }
        if let Some(proxy) = self.explicit_proxy_rule(target) {
            return RouteDecision::from_proxy(proxy, DecisionReason::ExplicitRule);
        }
        if let Address::SocketAddress(socket) = target {
            let verified = self.router.as_ref().is_some_and(|router| {
                router.corporate_enabled() && router.corporate_ip_direct(socket.ip())
            });
            let mut provenance = self.provenance.lock().await;
            let now = Instant::now();
            let proxy = if verified {
                provenance.requires_proxy_for_verified(socket.ip(), now)
            } else {
                provenance.requires_proxy(socket.ip(), now)
            };
            if proxy {
                return RouteDecision::from_proxy(true, DecisionReason::DnsHistory);
            }
            if verified {
                return RouteDecision::from_proxy(false, DecisionReason::Corporate);
            }
        }
        if let Some(router) = &self.router
            && router.corporate_enabled()
        {
            let direct = match target {
                Address::DomainNameAddress(host, _) => router.corporate_domain_direct(host),
                Address::SocketAddress(socket) => router.corporate_ip_direct(socket.ip()),
            };
            // A transport success predictor cannot establish corporate ownership.
            return if direct {
                RouteDecision::from_proxy(false, DecisionReason::Corporate)
            } else {
                self.default_decision()
            };
        }
        if tcp
            && let Some(direct) = self
                .adaptive_router()
                .and_then(|router| router.bypass(target))
        {
            return RouteDecision::from_proxy(!direct, DecisionReason::Adaptive);
        }
        self.default_decision()
    }
    /// DNS relay never consults the TCP learner. Bootstrap is selected separately.
    pub(crate) fn dns_proxy(&self, host: &str) -> bool {
        self.explicit_proxy_rule(&Address::DomainNameAddress(
            host.trim_end_matches('.').to_ascii_lowercase(),
            0,
        ))
        .unwrap_or_else(|| {
            if self
                .router
                .as_ref()
                .is_some_and(|router| router.corporate_dns_direct(host))
            {
                false
            } else {
                !self.default_decision().is_direct()
            }
        })
    }
    pub(crate) fn corporate_alias_direct(&self, aliases: &[String]) -> bool {
        self.router
            .as_ref()
            .is_some_and(|router| router.corporate_alias_direct(aliases))
    }

    pub(crate) fn corporate_probe_score(&self, host: &str) -> Option<f32> {
        if self
            .explicit_proxy_rule(&Address::DomainNameAddress(
                host.trim_end_matches('.').to_ascii_lowercase(),
                0,
            ))
            .is_some()
        {
            return None;
        }
        self.router.as_ref()?.corporate_probe_score(host)
    }

    // Called only on actual application requests, not internal policy
    // lookups, CNAME inspection or active intelligence queries.
    pub(crate) async fn record_corporate_access(&self, host: &str) {
        if let Some(router) = &self.router
            && router.corporate_access_due(host)
        {
            let _guard = self.corporate_io.lock().await;
            if router.corporate_access_due(host) {
                let router = router.clone();
                let host = host.to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    router.observe_corporate_access(&host);
                })
                .await;
            }
        }
    }

    pub(crate) async fn prune_corporate_history(&self) {
        if let Some(router) = &self.router
            && router.corporate_enabled()
        {
            let _guard = self.corporate_io.lock().await;
            let router = router.clone();
            let _ = tokio::task::spawn_blocking(move || {
                router.prune_corporate_history();
            })
            .await;
        }
    }

    pub(crate) async fn observe_corporate_ns_result(
        &self,
        host: &str,
        nameservers: Option<Vec<String>>,
    ) {
        if let Some(router) = &self.router {
            let _guard = self.corporate_io.lock().await;
            let router = router.clone();
            let host = host.to_owned();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(nameservers) = nameservers {
                    router.observe_corporate_ns(&host, &nameservers);
                } else {
                    router.corporate_ns_failed(&host);
                }
            })
            .await;
        }
    }

    async fn revoke_corporate_dns(&self, host: &str, ipv6: Option<bool>) {
        if let Some(router) = &self.router
            && router.corporate_enabled()
        {
            let _guard = self.corporate_io.lock().await;
            let router = router.clone();
            let host = host.to_owned();
            let _ = tokio::task::spawn_blocking(move || {
                router.revoke_corporate_dns(&host, ipv6);
            })
            .await;
        }
    }

    pub(crate) async fn record_dns(&self, query: &Query, response: &Message, proxy: bool) {
        let host = query.name().to_ascii();
        let eligible = self
            .router
            .as_ref()
            .is_some_and(|router| router.corporate_enabled())
            && self
                .explicit_proxy_rule(&Address::DomainNameAddress(
                    host.trim_end_matches('.').to_ascii_lowercase(),
                    0,
                ))
                .is_none();
        let chain = match candidates::validated_answer(response, query, response.metadata.id) {
            Ok(chain) => chain,
            Err(DnsFailure::NameNotFound) => {
                if eligible {
                    self.revoke_corporate_dns(&host, None).await;
                }
                return;
            }
            Err(_) => return,
        };
        let alias_proxy = chain.proxy_alias(self);
        let nonpublic = chain
            .addresses
            .iter()
            .any(|(ip, _)| !candidates::public_candidate(*ip));
        let proxy = proxy || alias_proxy || (eligible && nonpublic);
        {
            let now = Instant::now();
            let mut cache = self.provenance.lock().await;
            for &(ip, ttl) in &chain.addresses {
                cache.observe(ip, query.name(), proxy, ttl, now);
            }
        }
        if !eligible {
            return;
        }
        if alias_proxy || nonpublic {
            self.revoke_corporate_dns(&host, None).await;
            return;
        }
        if chain.confirmed_nodata(response, query) {
            self.revoke_corporate_dns(&host, Some(query.query_type() == RecordType::AAAA))
                .await;
            return;
        }
        if let Some(router) = &self.router
            && !chain.addresses.is_empty()
            && chain.addresses.iter().all(|(_, ttl)| *ttl != 0)
        {
            let aliases: Vec<_> = chain.aliases.iter().map(|name| name.to_ascii()).collect();
            let ips: Vec<_> = chain.addresses.iter().map(|(ip, _)| *ip).collect();
            let router = router.clone();
            let _guard = self.corporate_io.lock().await;
            let _ = tokio::task::spawn_blocking(move || {
                router.observe_corporate_dns(&host, &aliases, &ips);
            })
            .await;
        }
    }

    /// An original domain is retained for observation; only the plan's targets are dialed.
    pub(crate) async fn plan(
        &self,
        target: &Address,
        tcp: bool,
        opts: &ConnectOpts,
    ) -> Result<RoutePlan, DnsFailure> {
        let epoch = self.epoch();
        let mut decision = self.decide(target, tcp).await;
        let mut targets = vec![target.clone()];
        if decision.is_direct() && matches!(target, Address::DomainNameAddress(..)) {
            let adaptive = decision.reason == DecisionReason::Adaptive;
            let explicit = decision.reason == DecisionReason::ExplicitRule;
            let corporate = decision.reason == DecisionReason::Corporate;
            let endpoint = if adaptive {
                self.adaptive_router()
                    .and_then(|router| router.direct_dns_endpoint())
            } else {
                self.router
                    .as_ref()
                    .and_then(|router| router.explicit_direct_dns_endpoint())
            };
            let geo_gate = !adaptive
                && explicit
                && self
                    .router
                    .as_ref()
                    .is_some_and(|router| !router.explicit_direct_allows_local());
            let allow_local = !adaptive && !geo_gate && !corporate;
            let result = match endpoint {
                Some(endpoint) => {
                    self.candidates
                        .select_at(self, target, opts, endpoint, allow_local)
                        .await
                }
                None => Err(DnsFailure::Unavailable),
            };
            let resolved = match result {
                Ok(result) => result,
                Err(failure) => {
                    if corporate
                        && matches!(
                            failure,
                            DnsFailure::NameNotFound | DnsFailure::PolicyFiltered
                        )
                        && let Address::DomainNameAddress(host, _) = target
                    {
                        self.revoke_corporate_dns(host, None).await;
                    }
                    self.observe_dns_failure(target, failure, epoch, adaptive);
                    return Err(failure);
                }
            };
            let direct: Vec<SocketAddr> = if resolved.proxy_alias {
                Vec::new()
            } else {
                resolved
                    .addresses
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        (!geo_gate
                            || self.router.as_ref().is_some_and(|router| {
                                router.explicit_direct_ip_bypassed(candidate.ip())
                            }))
                            && (!corporate
                                || self.router.as_ref().is_some_and(|router| {
                                    let seed = match target {
                                        Address::DomainNameAddress(host, _) => {
                                            router.corporate_independent_direct(host)
                                        }
                                        _ => false,
                                    };
                                    seed || router.corporate_ip_direct(candidate.ip())
                                        || resolved.corporate_alias_ips.contains(&candidate.ip())
                                }))
                    })
                    .collect()
            };
            if resolved.proxy_alias || direct.is_empty() {
                if corporate && let Address::DomainNameAddress(host, _) = target {
                    self.revoke_corporate_dns(host, None).await;
                }
                let candidate = *resolved.addresses.first().ok_or(DnsFailure::NoAnswer)?;
                decision = RouteDecision::from_proxy(
                    true,
                    if resolved.proxy_alias {
                        DecisionReason::Cname
                    } else if corporate {
                        DecisionReason::Corporate
                    } else {
                        DecisionReason::GeoIp
                    },
                );
                targets = vec![Address::SocketAddress(candidate)];
            } else {
                if geo_gate {
                    decision = RouteDecision::from_proxy(false, DecisionReason::GeoIp);
                }
                targets = direct.into_iter().map(Address::SocketAddress).collect();
            }
        }
        self.observe_route(decision);
        Ok(RoutePlan {
            decision,
            targets,
            epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_policy::Route;
    use std::{
        io::Write,
        net::IpAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use hickory_resolver::proto::rr::RecordType;
    use tokio::net::UdpSocket;

    fn acl(rules: &str) -> Arc<AccessControl> {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(rules.as_bytes()).unwrap();
        Arc::new(AccessControl::load_from_file(file.path()).unwrap())
    }

    struct CorporateFixture(crate::intelligence::Intelligence);

    impl AdaptiveRouter for CorporateFixture {
        fn adaptive_enabled(&self) -> bool {
            false
        }

        fn bypass(&self, _: &Address) -> Option<bool> {
            panic!("verified corporate routing must bypass transport ML")
        }

        fn corporate_enabled(&self) -> bool {
            true
        }

        fn corporate_domain_direct(&self, host: &str) -> bool {
            self.0.domain_direct(host)
        }

        fn corporate_dns_direct(&self, host: &str) -> bool {
            self.0.dns_direct(host)
        }

        fn corporate_ip_direct(&self, ip: IpAddr) -> bool {
            self.0.ip_matches(ip)
        }

        fn observe_corporate_dns(&self, host: &str, aliases: &[String], ips: &[IpAddr]) {
            self.0.observe(host, aliases, ips);
        }

        fn revoke_corporate_dns(&self, host: &str, ipv6: Option<bool>) {
            self.0.revoke(host, ipv6);
        }
    }

    #[tokio::test]
    async fn first_proxy_dns_learns_next_query_without_rewriting_provenance() {
        use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, rdata::A};

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("corporate-intelligence.json"),
            r#"{"prefixes":["8.8.8.0/24"],"cnames":["edge.example.net"]}"#,
        )
        .unwrap();
        let intel = crate::intelligence::Intelligence::open(dir.path())
            .unwrap()
            .unwrap();
        let engine = Engine::new(
            None,
            Some(Arc::new(CorporateFixture(intel))),
            DnsEcs::default(),
            false,
        );
        let name = Name::from_ascii("api.example.").unwrap();
        let mut query = Query::new();
        query.set_name(name.clone());
        query.set_query_class(DNSClass::IN);
        query.set_query_type(RecordType::A);
        let mut response = Message::response(42, hickory_resolver::proto::op::OpCode::Query);
        response.add_query(query.clone());
        response.add_answer(Record::from_rdata(name, 60, RData::A(A::new(8, 8, 8, 42))));
        assert!(!engine.dns_proxy("sg.edge.example.net."));
        assert!(engine.dns_proxy("other.example.net."));
        assert!(engine.dns_proxy("api.example."));
        engine.record_dns(&query, &response, true).await;
        assert!(!engine.dns_proxy("api.example."));
        let target = Address::SocketAddress("8.8.8.42:443".parse().unwrap());
        assert_eq!(
            engine.decide(&target, true).await.reason,
            DecisionReason::DnsHistory
        );
        // Temporary DNS errors do not revoke a verified association.
        let mut failure = Message::response(42, hickory_resolver::proto::op::OpCode::Query);
        failure.add_query(query.clone());
        failure.metadata.response_code = hickory_resolver::proto::op::ResponseCode::ServFail;
        engine.record_dns(&query, &failure, false).await;
        assert!(!engine.dns_proxy("api.example."));
        // A correlated NXDOMAIN suspends the association.
        failure.metadata.response_code = hickory_resolver::proto::op::ResponseCode::NXDomain;
        engine.record_dns(&query, &failure, false).await;
        assert!(engine.dns_proxy("api.example."));
    }

    #[tokio::test]
    async fn named_proxy_preserves_original_target_and_never_resolves_locally() {
        let engine = Engine::new(
            Some(acl("[bypass_all]\n[proxy_list]\n||proxy.invalid\n")),
            None,
            DnsEcs::default(),
            false,
        );
        let target = Address::DomainNameAddress("proxy.invalid".into(), 443);
        let plan = engine
            .plan(&target, true, &ConnectOpts::default())
            .await
            .unwrap();
        assert_eq!(plan.decision.route, Route::Proxy);
        assert_eq!(plan.decision.reason, DecisionReason::ExplicitRule);
        assert_eq!(plan.targets, vec![target]);
        assert!(engine.dns_proxy("proxy.invalid."));
    }

    #[tokio::test]
    async fn default_proxy_and_dns_provenance_do_not_authorize_direct() {
        let target = Address::SocketAddress("1.2.3.4:443".parse().unwrap());
        let engine = Engine::new(None, None, DnsEcs::default(), false);
        assert_eq!(engine.decide(&target, true).await.route, Route::Proxy);
        let engine = Engine::new(Some(acl("[bypass_all]\n")), None, DnsEcs::default(), false);
        let ip = "1.2.3.4".parse().unwrap();
        let name = hickory_resolver::proto::rr::Name::from_ascii("proxy.invalid.").unwrap();
        engine
            .provenance
            .lock()
            .await
            .observe(ip, &name, true, 60, Instant::now());
        let decision = engine.decide(&target, false).await;
        assert_eq!(decision.route, Route::Proxy);
        assert_eq!(decision.reason, DecisionReason::DnsHistory);
    }

    #[tokio::test]
    async fn new_proxy_provenance_remains_effective_after_many_observations() {
        let engine = Engine::new(Some(acl("[bypass_all]\n")), None, DnsEcs::default(), false);
        let name = hickory_resolver::proto::rr::Name::from_ascii("proxy.invalid.").unwrap();
        let target = Address::SocketAddress("1.2.3.4:443".parse().unwrap());
        let now = Instant::now();
        assert_eq!(engine.decide(&target, true).await.route, Route::Direct);
        {
            let mut cache = engine.provenance.lock().await;
            for n in 0..5000u32 {
                cache.observe(std::net::Ipv4Addr::from(n).into(), &name, true, 60, now);
            }
            cache.observe("1.2.3.4".parse().unwrap(), &name, true, 60, now);
        }
        let plan = engine
            .plan(&target, true, &ConnectOpts::default())
            .await
            .unwrap();
        assert_eq!(plan.decision.route, Route::Proxy);
        assert_eq!(plan.decision.reason, DecisionReason::DnsHistory);
        assert_eq!(plan.targets, vec![target]);
    }

    #[derive(Default)]
    struct Counts {
        routes: AtomicUsize,
        cname: AtomicUsize,
        geoip: AtomicUsize,
        hits: AtomicUsize,
        negative_hits: AtomicUsize,
        misses: AtomicUsize,
        rejected: AtomicUsize,
    }

    struct GeoPolicy {
        endpoint: SocketAddr,
        allow_local: bool,
        counts: Arc<Counts>,
    }

    impl AdaptiveRouter for GeoPolicy {
        fn adaptive_enabled(&self) -> bool {
            false
        }

        fn bypass(&self, _: &Address) -> Option<bool> {
            panic!("GeoIP must not act as a TCP learner")
        }

        fn explicit_direct_dns_endpoint(&self) -> Option<SocketAddr> {
            Some(self.endpoint)
        }

        fn explicit_direct_allows_local(&self) -> bool {
            self.allow_local
        }

        fn explicit_direct_ip_bypassed(&self, ip: IpAddr) -> bool {
            self.allow_local
                || ip == "1.2.3.4".parse::<IpAddr>().unwrap()
                || ip == "2400:3200::1".parse::<IpAddr>().unwrap()
        }

        fn observe_route(&self, decision: RouteDecision) {
            self.counts.routes.fetch_add(1, Ordering::Relaxed);
            match decision.reason {
                DecisionReason::Cname => {
                    self.counts.cname.fetch_add(1, Ordering::Relaxed);
                }
                DecisionReason::GeoIp => {
                    self.counts.geoip.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }

        fn observe_candidate_cache(&self, event: CandidateCacheEvent) {
            let count = match event {
                CandidateCacheEvent::PositiveHit => &self.counts.hits,
                CandidateCacheEvent::NegativeHit => &self.counts.negative_hits,
                CandidateCacheEvent::Miss => &self.counts.misses,
            };
            count.fetch_add(1, Ordering::Relaxed);
        }

        fn observe_candidate_rejection(&self) {
            self.counts.rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    // A local UDP-only DNS fixture. Proxy aliases may appear in the empty
    // AAAA family while the A family supplies the numerical destination.
    fn route_fixture_answer(bytes: &[u8]) -> Vec<u8> {
        let request = Message::from_vec(bytes).unwrap();
        let query = &request.queries[0];
        let name = query.name().to_ascii();
        let a = query.query_type() == RecordType::A;
        let proxy_alias = name.starts_with("alias-proxy.") || name.starts_with("alias-private.");
        let direct_alias = name.starts_with("alias-direct.") && a;
        let alias: Option<&[u8]> = if proxy_alias && !a {
            Some(b"\x05proxy\x06direct\x07invalid\0")
        } else if direct_alias {
            Some(b"\x06direct\x07invalid\0")
        } else {
            None
        };
        let ips: &[&str] = if a {
            if name.starts_with("mixed.") {
                &["8.8.8.8", "1.2.3.4"]
            } else if name.starts_with("foreign.") {
                &["8.8.8.8"]
            } else if name.starts_with("private.") || name.starts_with("alias-private.") {
                &["127.0.0.1"]
            } else if proxy_alias || direct_alias {
                &["1.2.3.4"]
            } else {
                &[]
            }
        } else if name.starts_with("v6.") {
            &["2400:3200::1"]
        } else {
            &[]
        };
        let mut end = 12;
        while bytes[end] != 0 {
            end += 1 + usize::from(bytes[end]);
        }
        end += 5;
        let mut response = bytes[..2].to_vec();
        response.extend_from_slice(&[0x81, 0x80, 0, 1]);
        let count = (ips.len() + usize::from(alias.is_some())) as u16;
        response.extend_from_slice(&count.to_be_bytes());
        response.extend_from_slice(&[0; 4]);
        response.extend_from_slice(&bytes[12..end]);
        if let Some(alias) = alias {
            response.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30]);
            response.extend_from_slice(&(alias.len() as u16).to_be_bytes());
            response.extend_from_slice(alias);
        }
        for ip in ips {
            response.extend_from_slice(alias.unwrap_or(&[0xc0, 0x0c]));
            response.extend_from_slice(&(if a { 1u16 } else { 28 }).to_be_bytes());
            response.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
            match ip.parse::<IpAddr>().unwrap() {
                IpAddr::V4(ip) => {
                    response.extend_from_slice(&[0, 4]);
                    response.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    response.extend_from_slice(&[0, 16]);
                    response.extend_from_slice(&ip.octets());
                }
            }
        }
        response
    }

    async fn route_fixture() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0u8; 512];
            loop {
                let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
                observed.fetch_add(1, Ordering::Relaxed);
                let response = route_fixture_answer(&bytes[..length]);
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        (endpoint, calls, task)
    }

    #[tokio::test]
    async fn native_route_plan_preserves_geoip_cname_and_numeric_pinning() {
        let (endpoint, calls, fixture) = route_fixture().await;
        let rules =
            "[bypass_all]\n[bypass_list]\n||direct.invalid\n[proxy_list]\n||proxy.direct.invalid\n";
        let counts = Arc::new(Counts::default());
        let engine = Engine::new(
            Some(acl(rules)),
            Some(Arc::new(GeoPolicy {
                endpoint,
                allow_local: false,
                counts: counts.clone(),
            })),
            DnsEcs::default(),
            false,
        );
        let opts = ConnectOpts::default();
        let named = |host: &str, port| Address::DomainNameAddress(host.into(), port);
        for target in [
            named("proxy.direct.invalid", 443),
            Address::SocketAddress("1.2.3.4:443".parse().unwrap()),
        ] {
            let plan = engine.plan(&target, true, &opts).await.unwrap();
            assert_eq!(plan.targets, vec![target]);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(engine.adaptive_router().is_none());
        for (host, port, direct, expected) in [
            ("mixed.direct.invalid", 443, true, "1.2.3.4:443"),
            ("mixed.direct.invalid", 80, true, "1.2.3.4:80"),
            ("foreign.direct.invalid", 443, false, "8.8.8.8:443"),
            ("v6.direct.invalid", 443, true, "[2400:3200::1]:443"),
            ("alias-proxy.direct.invalid", 443, false, "1.2.3.4:443"),
            ("alias-proxy.direct.invalid", 80, false, "1.2.3.4:80"),
            ("alias-direct.direct.invalid", 443, true, "1.2.3.4:443"),
            ("foreign.unknown.invalid", 443, true, "8.8.8.8:443"),
            ("alias-proxy.unknown.invalid", 443, false, "1.2.3.4:443"),
        ] {
            let plan = engine.plan(&named(host, port), true, &opts).await.unwrap();
            assert_eq!(plan.decision.is_direct(), direct, "{host}");
            assert_eq!(
                plan.targets,
                vec![Address::SocketAddress(expected.parse().unwrap())],
                "{host}"
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 14);
        for _ in 0..2 {
            assert_eq!(
                engine
                    .plan(&named("private.direct.invalid", 443), false, &opts)
                    .await
                    .err(),
                Some(DnsFailure::PolicyFiltered)
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 16);
        assert_eq!(counts.routes.load(Ordering::Relaxed), 11);
        assert_eq!(counts.cname.load(Ordering::Relaxed), 3);
        assert_eq!(counts.geoip.load(Ordering::Relaxed), 5);
        assert_eq!(counts.hits.load(Ordering::Relaxed), 2);
        assert_eq!(counts.negative_hits.load(Ordering::Relaxed), 1);
        assert_eq!(counts.misses.load(Ordering::Relaxed), 8);
        assert_eq!(counts.rejected.load(Ordering::Relaxed), 2);

        // A fresh generation with GeoIP disabled still enforces the Proxy
        // alias restriction: private numerical targets must never be exported.
        let engine = Engine::new(
            Some(acl(rules)),
            Some(Arc::new(GeoPolicy {
                endpoint,
                allow_local: true,
                counts: Arc::new(Counts::default()),
            })),
            DnsEcs::default(),
            false,
        );
        for (host, direct, expected) in [
            ("foreign.direct.invalid", true, "8.8.8.8:443"),
            ("private.direct.invalid", true, "127.0.0.1:443"),
            ("alias-proxy.direct.invalid", false, "1.2.3.4:443"),
        ] {
            let plan = engine.plan(&named(host, 443), false, &opts).await.unwrap();
            assert_eq!(plan.decision.is_direct(), direct, "{host}");
            assert_eq!(
                plan.targets,
                vec![Address::SocketAddress(expected.parse().unwrap())]
            );
        }
        assert_eq!(
            engine
                .plan(&named("alias-private.direct.invalid", 443), false, &opts)
                .await
                .err(),
            Some(DnsFailure::PolicyFiltered)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 24);
        fixture.abort();
    }
}
