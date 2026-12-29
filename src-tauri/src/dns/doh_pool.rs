use crate::dns::odoh::OdohClient;
use crate::proxy::fingerprint::FingerprintPool;
use rand::seq::IndexedRandom;
use reqwest::Client;
use simple_dns::rdata::RData;
use simple_dns::{Name, Packet, PacketFlag, Question, CLASS, QCLASS, QTYPE, RCODE, TYPE};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Clone, Debug)]
pub struct UpstreamResolver {
    pub name: &'static str,
    pub doh_url: &'static str,
    pub is_private: bool,
}

pub static RESOLVERS: &[UpstreamResolver] = &[
    UpstreamResolver {
        name: "Quad9 (Malware/Tracker Blocked)",
        doh_url: "https://dns.quad9.net/dns-query",
        is_private: true,
    },
    UpstreamResolver {
        name: "Mullvad (Zero-Log Privacy)",
        doh_url: "https://dns.mullvad.net/dns-query",
        is_private: true,
    },
    UpstreamResolver {
        name: "Cloudflare (1.1.1.1)",
        doh_url: "https://cloudflare-dns.com/dns-query",
        is_private: false,
    },
    UpstreamResolver {
        name: "LibreDNS (Community Encrypted)",
        doh_url: "https://doh.libredns.gr/dns-query",
        is_private: true,
    },
];

#[derive(Debug, Clone)]
pub enum ResolveError {
    CnameCloakedTracker {
        original_domain: String,
        canonical_target: Option<String>,
        matched_tracker: String,
    },
    Failed(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::CnameCloakedTracker {
                original_domain,
                canonical_target,
                matched_tracker,
            } => write!(
                f,
                "CNAME cloaked tracker '{}' -> '{}' ({})",
                original_domain,
                canonical_target.as_deref().unwrap_or("unknown"),
                matched_tracker
            ),
            ResolveError::Failed(msg) => write!(f, "{}", msg),
        }
    }
}

#[derive(Clone, Debug)]
struct CachedResolution {
    ips: Vec<IpAddr>,
    used_odoh: bool,
    route_name: &'static str,
    expires_at: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsUpstreamOverride {
    Auto,
    Pinned(usize),
    Custom(String),
}

#[derive(Clone)]
pub struct DohPool {
    client: Client,
    pub fp_pool: FingerprintPool,
    pub odoh: OdohClient,
    rr_index: Arc<AtomicUsize>,
    ip_cache: Arc<RwLock<HashMap<(String, bool), CachedResolution>>>,
    upstream_override: Arc<RwLock<DnsUpstreamOverride>>,
}

/// Validates that a raw DNS wire response parses cleanly and is not a resolver error
/// (`SERVFAIL`, `REFUSED`, `FORMERR`, or `NOTIMP`). `NXDOMAIN` is treated as a valid answer.
pub(crate) fn validate_dns_reply(resp_bytes: &[u8]) -> Result<(), String> {
    let parsed = Packet::parse(resp_bytes).map_err(|e| format!("Invalid DNS packet: {}", e))?;
    match parsed.rcode() {
        RCODE::FormatError | RCODE::ServerFailure | RCODE::NotImplemented | RCODE::Refused => {
            Err(format!("Upstream DNS returned {:?}", parsed.rcode()))
        }
        _ => Ok(()),
    }
}

impl DohPool {
    pub fn new() -> Self {
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| Client::new());

        let fp_pool = FingerprintPool::new();
        let odoh = OdohClient::new(fp_pool.clone());

        Self {
            client,
            fp_pool,
            odoh,
            rr_index: Arc::new(AtomicUsize::new(0)),
            ip_cache: Arc::new(RwLock::new(HashMap::new())),
            upstream_override: Arc::new(RwLock::new(DnsUpstreamOverride::Auto)),
        }
    }

    /// Updates the DNS upstream selection mode (`auto`, `quad9`, `mullvad`, `cloudflare`, `libredns`, or `custom`).
    pub async fn set_upstream_override(&self, mode: &str, custom_url: &str) -> Result<String, String> {
        let next = match mode.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => DnsUpstreamOverride::Auto,
            "quad9" => DnsUpstreamOverride::Pinned(0),
            "mullvad" => DnsUpstreamOverride::Pinned(1),
            "cloudflare" => DnsUpstreamOverride::Pinned(2),
            "libredns" => DnsUpstreamOverride::Pinned(3),
            "custom" => {
                let trimmed = custom_url.trim();
                let parsed = url::Url::parse(trimmed)
                    .map_err(|_| "Enter a valid HTTPS DoH URL (e.g. https://dns.nextdns.io/abc123)".to_string())?;
                if parsed.scheme() != "https" || parsed.host_str().is_none() {
                    return Err("Custom DoH URL must use https:// with a valid hostname".to_string());
                }
                DnsUpstreamOverride::Custom(trimmed.to_string())
            }
            other => return Err(format!("Unsupported DNS upstream mode: {}", other)),
        };

        let label = match &next {
            DnsUpstreamOverride::Auto => {
                "ODoH Relay + Rotated DoH (Quad9, Mullvad, Cloudflare)".to_string()
            }
            DnsUpstreamOverride::Pinned(idx) => format!("Pinned DoH: {}", RESOLVERS[*idx].name),
            DnsUpstreamOverride::Custom(u) => format!("Custom DoH: {}", u),
        };

        *self.upstream_override.write().await = next;
        self.clear_cache().await;
        Ok(label)
    }

    /// Clears the volatile RAM DNS cache (e.g. on panic reset or filter updates).
    pub async fn clear_cache(&self) {
        self.ip_cache.write().await.clear();
    }

    /// Selects the next resolver in round-robin fashion for decorrelation
    pub fn next_resolver(&self) -> &'static UpstreamResolver {
        let idx = self.rr_index.fetch_add(1, Ordering::Relaxed) % RESOLVERS.len();
        &RESOLVERS[idx]
    }

    /// Selects a random resolver, optionally excluding a specific one
    pub fn random_resolver(&self, exclude: Option<&str>) -> &'static UpstreamResolver {
        let mut rng = rand::rng();
        let candidates: Vec<&UpstreamResolver> = RESOLVERS
            .iter()
            .filter(|r| exclude.map_or(true, |ex| r.name != ex))
            .collect();

        candidates.choose(&mut rng).copied().unwrap_or(&RESOLVERS[0])
    }

    async fn query_doh_url_profiled(
        &self,
        raw_dns_packet: &[u8],
        doh_url: &str,
        label: &str,
        ja3_shuffle: bool,
    ) -> Result<Vec<u8>, String> {
        let client = if ja3_shuffle {
            &self.fp_pool.next_profile().client
        } else {
            &self.client
        };

        let resp = client
            .post(doh_url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(raw_dns_packet.to_vec())
            .send()
            .await
            .map_err(|e| format!("DoH connection error to {}: {}", label, e))?;

        if !resp.status().is_success() {
            return Err(format!(
                "DoH upstream {} returned HTTP status {}",
                label,
                resp.status()
            ));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading DoH response: {}", e))?;

        Ok(bytes.to_vec())
    }

    /// Performs an RFC 8484 DNS over HTTPS query with optional JA3 cipher-shuffled profile
    pub async fn query_doh_profiled(
        &self,
        raw_dns_packet: &[u8],
        resolver: &UpstreamResolver,
        ja3_shuffle: bool,
    ) -> Result<Vec<u8>, String> {
        self.query_doh_url_profiled(raw_dns_packet, resolver.doh_url, resolver.name, ja3_shuffle)
            .await
    }

    /// Performs an RFC 8484 DNS over HTTPS query with the specified resolver
    pub async fn query_doh(&self, raw_dns_packet: &[u8], resolver: &UpstreamResolver) -> Result<Vec<u8>, String> {
        self.query_doh_profiled(raw_dns_packet, resolver, true).await
    }

    /// Smart DNS query: respects any user-selected pinned/custom DoH upstream first, otherwise
    /// attempts RFC 9230 Oblivious DoH Relay when `use_odoh` is enabled and falls back across rotated DoH.
    /// Returns `(response_bytes, used_odoh, route_or_resolver_name)`.
    pub async fn query_dns_smart(
        &self,
        raw_dns_packet: &[u8],
        use_odoh: bool,
        ja3_shuffle: bool,
    ) -> Result<(Vec<u8>, bool, &'static str), String> {
        let override_mode = self.upstream_override.read().await.clone();
        match override_mode {
            DnsUpstreamOverride::Custom(ref custom_url) => {
                match self
                    .query_doh_url_profiled(raw_dns_packet, custom_url, "Custom DoH", ja3_shuffle)
                    .await
                {
                    Ok(resp) => {
                        validate_dns_reply(&resp)?;
                        return Ok((resp, false, "Custom DoH"));
                    }
                    Err(e) => {
                        eprintln!("[DNS] Custom DoH '{}' failed (falling back): {}", custom_url, e);
                    }
                }
            }
            DnsUpstreamOverride::Pinned(idx) => {
                let resolver = &RESOLVERS[idx];
                match self
                    .query_doh_profiled(raw_dns_packet, resolver, ja3_shuffle)
                    .await
                {
                    Ok(resp) => {
                        if validate_dns_reply(&resp).is_ok() {
                            return Ok((resp, false, resolver.name));
                        }
                    }
                    Err(e) => {
                        eprintln!("[DNS] Pinned {} failed (falling back): {}", resolver.name, e);
                    }
                }
            }
            DnsUpstreamOverride::Auto => {
                if use_odoh {
                    match self.odoh.query_odoh(raw_dns_packet, ja3_shuffle).await {
                        Ok((resp, route_name)) => {
                            return Ok((resp, true, route_name));
                        }
                        Err(e) => {
                            eprintln!("[ODOH] Relay notice (falling back to rotated DoH): {}", e);
                        }
                    }
                }
            }
        }

        let start = self.rr_index.fetch_add(1, Ordering::Relaxed) % RESOLVERS.len();
        let mut last_err = String::from("No DoH resolvers configured");
        for offset in 0..RESOLVERS.len() {
            let resolver = &RESOLVERS[(start + offset) % RESOLVERS.len()];
            match self
                .query_doh_profiled(raw_dns_packet, resolver, ja3_shuffle)
                .await
            {
                Ok(resp) => match validate_dns_reply(&resp) {
                    Ok(()) => return Ok((resp, false, resolver.name)),
                    Err(e) => last_err = format!("{}: {}", resolver.name, e),
                },
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn query_record_ips_verified(
        &self,
        clean: &str,
        qtype: TYPE,
        use_odoh: bool,
        ja3_shuffle: bool,
        block_trackers: bool,
    ) -> Result<(Vec<IpAddr>, bool, &'static str, u64), ResolveError> {
        let name = Name::new(clean).map_err(|e| ResolveError::Failed(e.to_string()))?;
        let mut query = Packet::new_query(rand::random());
        query.set_flags(PacketFlag::RECURSION_DESIRED);
        query.questions.push(Question::new(
            name,
            QTYPE::TYPE(qtype),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let raw_packet = query
            .build_bytes_vec_compressed()
            .map_err(|e| ResolveError::Failed(e.to_string()))?;

        let (resp_bytes, used_odoh, route_name) = self
            .query_dns_smart(&raw_packet, use_odoh, ja3_shuffle)
            .await
            .map_err(ResolveError::Failed)?;

        if block_trackers {
            if let Some(cname_res) = crate::dns::cname::inspect_cname_response(&resp_bytes) {
                if cname_res.is_cloaked_tracker {
                    let rule = cname_res
                        .canonical_target
                        .as_deref()
                        .and_then(crate::dns::sinkhole::match_tracker)
                        .unwrap_or_else(|| {
                            cname_res
                                .matched_tracker
                                .unwrap_or("cname-tracker")
                                .to_string()
                        });
                    return Err(ResolveError::CnameCloakedTracker {
                        original_domain: cname_res.original_domain,
                        canonical_target: cname_res.canonical_target,
                        matched_tracker: rule,
                    });
                }
            }
        }

        let parsed = Packet::parse(&resp_bytes).map_err(|e| ResolveError::Failed(e.to_string()))?;
        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        for ans in &parsed.answers {
            match &ans.rdata {
                RData::A(a) => {
                    ips.push(IpAddr::V4(std::net::Ipv4Addr::from(a.address)));
                    min_ttl = Some(min_ttl.map_or(ans.ttl, |t| t.min(ans.ttl)));
                }
                RData::AAAA(aaaa) => {
                    ips.push(IpAddr::V6(std::net::Ipv6Addr::from(aaaa.address)));
                    min_ttl = Some(min_ttl.map_or(ans.ttl, |t| t.min(ans.ttl)));
                }
                _ => {}
            }
        }

        let ttl_secs = min_ttl.unwrap_or(60).clamp(30, 300) as u64;
        Ok((ips, used_odoh, route_name, ttl_secs))
    }

    /// Resolves all A and fallback AAAA IPs via ODoH/DoH while enforcing real-time CNAME tracker inspection
    /// and caching verified results in volatile RAM respecting DNS TTL (30s–300s).
    pub async fn resolve_ips_verified(
        &self,
        domain: &str,
        use_odoh: bool,
        ja3_shuffle: bool,
        block_trackers: bool,
    ) -> Result<(Vec<IpAddr>, bool, &'static str), ResolveError> {
        let clean = domain.trim_end_matches('.');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok((vec![ip], false, "Direct IP"));
        }

        let cache_key = (clean.to_ascii_lowercase(), use_odoh);
        {
            let cache = self.ip_cache.read().await;
            if let Some(entry) = cache.get(&cache_key) {
                if Instant::now() < entry.expires_at {
                    return Ok((entry.ips.clone(), entry.used_odoh, entry.route_name));
                }
            }
        }

        let (mut ips, mut used_odoh, mut route_name, mut ttl_secs) = self
            .query_record_ips_verified(clean, TYPE::A, use_odoh, ja3_shuffle, block_trackers)
            .await?;

        if ips.is_empty() {
            if let Ok((v6_ips, v6_odoh, v6_route, v6_ttl)) = self
                .query_record_ips_verified(clean, TYPE::AAAA, use_odoh, ja3_shuffle, block_trackers)
                .await
            {
                if !v6_ips.is_empty() {
                    ips = v6_ips;
                    used_odoh = v6_odoh;
                    route_name = v6_route;
                    ttl_secs = v6_ttl;
                }
            }
        }

        if ips.is_empty() {
            return Err(ResolveError::Failed(format!("No IP address found for {}", clean)));
        }

        {
            let mut cache = self.ip_cache.write().await;
            if cache.len() >= 1024 {
                let now = Instant::now();
                cache.retain(|_, v| v.expires_at > now);
                if cache.len() >= 1024 {
                    cache.clear();
                }
            }
            cache.insert(
                cache_key,
                CachedResolution {
                    ips: ips.clone(),
                    used_odoh,
                    route_name,
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
            );
        }

        Ok((ips, used_odoh, route_name))
    }

    /// Performs encrypted DNS resolution returning first IP with optional CNAME tracker blocking.
    pub async fn resolve_ip_verified(
        &self,
        domain: &str,
        use_odoh: bool,
        ja3_shuffle: bool,
        block_trackers: bool,
    ) -> Result<(IpAddr, bool, &'static str), ResolveError> {
        let (ips, used_odoh, route_name) = self
            .resolve_ips_verified(domain, use_odoh, ja3_shuffle, block_trackers)
            .await?;
        Ok((ips[0], used_odoh, route_name))
    }

    /// Performs encrypted DNS resolution (ODoH Relay when enabled, rotated DoH fallback)
    /// returning `(IpAddr, used_odoh, route_or_resolver_name)`.
    pub async fn resolve_ip_smart(
        &self,
        domain: &str,
        use_odoh: bool,
        ja3_shuffle: bool,
    ) -> Result<(IpAddr, bool, &'static str), String> {
        self.resolve_ip_verified(domain, use_odoh, ja3_shuffle, false)
            .await
            .map_err(|e| e.to_string())
    }

    /// Legacy wrapper resolving via encrypted DoH
    pub async fn resolve_ip(&self, domain: &str) -> Result<IpAddr, String> {
        let (ip, _, _) = self.resolve_ip_smart(domain, false, true).await?;
        Ok(ip)
    }
}
