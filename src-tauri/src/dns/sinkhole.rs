use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterListSource {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub enabled: bool,
    pub is_default: bool,
    pub rule_count: usize,
    pub last_updated: u64,
    pub last_error: Option<String>,
}

pub fn default_filter_lists() -> Vec<FilterListSource> {
    vec![
        FilterListSource {
            id: "hagezi-pro".into(),
            name: "HaGeZi Multi PRO".into(),
            category: "Ads & Trackers".into(),
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
        FilterListSource {
            id: "adguard-dns".into(),
            name: "AdGuard DNS Filter".into(),
            category: "Ads & Trackers".into(),
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
        FilterListSource {
            id: "oisd-big".into(),
            name: "OISD Big".into(),
            category: "Ads & Trackers".into(),
            url: "https://big.oisd.nl/domainswild".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
        FilterListSource {
            id: "stevenblack-hosts".into(),
            name: "StevenBlack Unified Hosts".into(),
            category: "Ads & Malware".into(),
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
        FilterListSource {
            id: "peter-lowe".into(),
            name: "Peter Lowe's Ad & Tracking Servers".into(),
            category: "Ads & Trackers".into(),
            url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0&mimetype=plaintext".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
        FilterListSource {
            id: "hagezi-tif".into(),
            name: "HaGeZi Threat Intelligence (Mini)".into(),
            category: "Malware & Phishing".into(),
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt".into(),
            enabled: true,
            is_default: true,
            rule_count: 0,
            last_updated: 0,
            last_error: None,
        },
    ]
}

static FILTER_LISTS: std::sync::OnceLock<std::sync::RwLock<Vec<FilterListSource>>> =
    std::sync::OnceLock::new();

fn filter_lists_store() -> &'static std::sync::RwLock<Vec<FilterListSource>> {
    FILTER_LISTS.get_or_init(|| std::sync::RwLock::new(default_filter_lists()))
}

pub fn list_filter_lists() -> Vec<FilterListSource> {
    filter_lists_store()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| default_filter_lists())
}

pub fn replace_filter_lists(lists: Vec<FilterListSource>) {
    if let Ok(mut guard) = filter_lists_store().write() {
        *guard = lists;
    }
}

pub fn toggle_filter_list(id: &str, enabled: bool) -> Result<Vec<FilterListSource>, String> {
    let mut guard = filter_lists_store()
        .write()
        .map_err(|_| "Filter list lock poisoned".to_string())?;
    let item = guard
        .iter_mut()
        .find(|l| l.id == id)
        .ok_or_else(|| format!("Filter list '{}' not found", id))?;
    item.enabled = enabled;
    Ok(guard.clone())
}

pub fn add_filter_list(name: &str, url: &str) -> Result<Vec<FilterListSource>, String> {
    let clean_name = name.trim();
    let clean_url = url.trim();
    if clean_name.is_empty() {
        return Err("Enter a name for the filter list".to_string());
    }
    let parsed = url::Url::parse(clean_url)
        .map_err(|_| "Enter a valid https:// filter list URL".to_string())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err("Filter list URL must use https:// with a valid hostname".to_string());
    }

    let mut guard = filter_lists_store()
        .write()
        .map_err(|_| "Filter list lock poisoned".to_string())?;
    if guard.iter().any(|l| l.url.eq_ignore_ascii_case(clean_url)) {
        return Err("A filter list with this URL already exists".to_string());
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    guard.push(FilterListSource {
        id: format!("custom-{}", now),
        name: clean_name.to_string(),
        category: "Custom".to_string(),
        url: clean_url.to_string(),
        enabled: true,
        is_default: false,
        rule_count: 0,
        last_updated: 0,
        last_error: None,
    });
    Ok(guard.clone())
}

pub fn remove_filter_list(id: &str) -> Result<Vec<FilterListSource>, String> {
    let mut guard = filter_lists_store()
        .write()
        .map_err(|_| "Filter list lock poisoned".to_string())?;
    let before = guard.len();
    guard.retain(|l| l.id != id);
    if guard.len() == before {
        return Err(format!("Filter list '{}' not found", id));
    }
    Ok(guard.clone())
}

pub fn reset_default_filter_lists() -> Vec<FilterListSource> {
    let defaults = default_filter_lists();
    if let Ok(mut guard) = filter_lists_store().write() {
        *guard = defaults.clone();
    }
    defaults
}

// Comprehensive high-impact ad & tracking domain roots
pub static TRACKER_PATTERNS: &[&str] = &[
    // Major Ad Exchanges & Tracking Pixels
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "adservice.google.com",
    "criteo.com",
    "criteo.net",
    "adnxs.com",
    "rubiconproject.com",
    "scorecardresearch.com",
    "taboola.com",
    "outbrain.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "quantserve.com",
    "moatads.com",
    "yieldmo.com",
    "amazon-adsystem.com",
    // Social Surveillance & Ad Pixels
    "pixel.facebook.com",
    "an.facebook.com",
    "ads-twitter.com",
    "analytics.twitter.com",
    "ads.tiktok.com",
    "analytics.tiktok.com",
    "ads.pinterest.com",
    "tr.snapchat.com",
    "sc-static.net",
    "ads.linkedin.com",
    "snap.licdn.com",
    // Mobile / App Tracking & Device Fingerprinting
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "singular.net",
    "kochava.com",
    "flurry.com",
    "app-measurement.com",
    "applovin.com",
    "unityads.unity3d.com",
    "ironsrc.com",
    "vungle.com",
    "chartboost.com",
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "hotjar.com",
    "crazyegg.com",
    "fullstory.com",
    "clarity.ms",
    // OS Telemetry
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "feedback.microsoft.com",
    "diagtrack.microsoft.com",
    "metrics.apple.com",
    "iadsdk.apple.com",
    "notes-analytics-events.apple.com",
    "smoot.apple.com",
    "whoopsie.canonical.com",
    "daisy.ubuntu.com",
];

pub const EXTRA_TRACKER_PATTERNS: &[&str] = &[
    // Google Publisher Tag, Video Ads & Conversion Trackers
    "googletagservices.com",
    "googleadservices.com",
    "adtrafficquality.google",
    "fundingchoicesmessages.google.com",
    "imasdk.googleapis.com",
    // Meta / Social / Search Conversion Pixels & SDKs
    "connect.facebook.net",
    "bat.bing.com",
    "ads.reddit.com",
    "events.reddit.com",
    "ct.pinterest.com",
    // Adobe Experience Cloud, Tag Manager & CNAME Cloaking Roots
    "adobedtm.com",
    "adobedc.net",
    "omtrdc.net",
    "demdex.net",
    "2o7.net",
    "everesttech.net",
    // News Publisher Ad-Tech, DMPs, Consent & Push Trackers (GlobalNews etc.)
    "permutive.com",
    "permutive.app",
    "parsely.com",
    "evidon.com",
    "onesignal.com",
    "stats.wp.com",
    "pixel.wp.com",
    // Programmatic Exchanges, SSPs & Header Bidding
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "indexww.com",
    "3lift.com",
    "triplelift.com",
    "sharethrough.com",
    "smartadserver.com",
    "sascdn.com",
    "adsrvr.org",
    "adnxs.com",
    "appnexus.com",
    "mediavine.com",
    "adthrive.com",
    "raptive.com",
    "sovrn.com",
    "lijit.com",
    "bidswitch.net",
    "media.net",
    "teads.tv",
    "connatix.com",
    "kargo.com",
    "gumgum.com",
    "nativo.com",
    "nativery.com",
    "yieldmo.com",
    "sonobi.com",
    "undertone.com",
    "stickyadstv.com",
    "contextweb.com",
    "pulsepoint.com",
    "springserve.com",
    "spotxchange.com",
    "spotx.tv",
    "fwmrm.net",
    "innovid.com",
    "flashtalking.com",
    "sizmek.com",
    "serving-sys.com",
    "zemanta.com",
    "revcontent.com",
    "mgid.com",
    "adform.net",
    "adition.com",
    "smartclip.net",
    "33across.com",
    "rhythmone.com",
    "emxdgt.com",
    "lkqd.net",
    "telaria.com",
    "tremorhub.com",
    "taboola.com",
    "outbrainimg.com",
    "adcolony.com",
    "vungle.com",
    "applovin.com",
    "inmobi.com",
    "unityads.unity3d.com",
    // Brand Safety, Ad Verification & Identity Stitching
    "adsafeprotected.com",
    "moatads.com",
    "doubleverify.com",
    "confiant-integrations.net",
    "iasds01.com",
    "id5-sync.com",
    "liveramp.com",
    "rlcdn.com",
    "crwdcntrl.net",
    "bluekai.com",
    "krxd.net",
    "exelator.com",
    "agkn.com",
    "tapad.com",
    "eyeota.net",
    "uidapi.com",
    "criteo.com",
    // Telemetry, Session Replay & Behavioral Analytics (host-scoped to protect dashboards)
    "chartbeat.com",
    "chartbeat.net",
    "nr-data.net",
    "js-agent.newrelic.com",
    "browser-intake-datadoghq.com",
    "optimizely.com",
    "hotjar.com",
    "fullstory.com",
    "logrocket.com",
    "mouseflow.com",
    "crazyegg.com",
    "clarity.ms",
    "heapanalytics.com",
    "api.amplitude.com",
    "api2.amplitude.com",
    "cdn.amplitude.com",
    "api.mixpanel.com",
    "cdn.mxpnl.com",
    "mxpnl.com",
    "cdn.segment.com",
    "api.segment.io",
    "segment.io",
    "mparticle.com",
    "bounceexchange.com",
    "bouncex.net",
    "wunderkind.co",
    "bat.bing.com",
    "c.bing.com",
    "clarity.bing.com",
    // Dedicated First-Party CNAME Cloaking Networks
    "eulerian.net",
    "commandersact.com",
    "dnsdelegation.io",
    "storetail.io",
    "keyade.com",
    "wizaly.com",
    "affex.org",
    "pardot.com",
    "mktoresp.com",
];

static AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(TRACKER_PATTERNS)
        .expect("Failed to build AhoCorasick tracker engine")
});

static EXTRA_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(EXTRA_TRACKER_PATTERNS)
        .expect("Failed to build extended AhoCorasick tracker engine")
});

static DYNAMIC_BLOCKLIST: std::sync::OnceLock<std::sync::RwLock<Vec<Box<str>>>> =
    std::sync::OnceLock::new();
static DYNAMIC_RULE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static CUSTOM_ALLOWLIST: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();
static CUSTOM_BLOCKLIST: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();
static CUSTOM_BLOCK_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn dynamic_blocklist() -> &'static std::sync::RwLock<Vec<Box<str>>> {
    DYNAMIC_BLOCKLIST.get_or_init(|| std::sync::RwLock::new(Vec::new()))
}

fn custom_allowlist() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    CUSTOM_ALLOWLIST.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()))
}

fn custom_blocklist() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    CUSTOM_BLOCKLIST.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()))
}

fn normalize_domain_input(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = trimmed.split('/').next().unwrap_or(trimmed);
    let host = host.split(':').next().unwrap_or(host);
    let clean = host
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.len() >= 3 && clean.contains('.') && !clean.contains(' ') {
        Some(clean)
    } else {
        None
    }
}

pub fn add_allowlist_domain(raw: &str) -> Result<String, String> {
    let clean = normalize_domain_input(raw).ok_or_else(|| "Enter a valid domain like example.com".to_string())?;
    if let Ok(mut guard) = custom_allowlist().write() {
        guard.insert(clean.clone());
    }
    Ok(clean)
}

pub fn remove_allowlist_domain(raw: &str) -> bool {
    let Some(clean) = normalize_domain_input(raw) else {
        return false;
    };
    custom_allowlist()
        .write()
        .map(|mut guard| guard.remove(&clean))
        .unwrap_or(false)
}

pub fn list_allowlist_domains() -> Vec<String> {
    let mut items: Vec<String> = custom_allowlist()
        .read()
        .map(|guard| guard.iter().cloned().collect())
        .unwrap_or_default();
    items.sort();
    items
}

pub fn is_allowlisted(clean: &str) -> bool {
    let Ok(guard) = custom_allowlist().read() else {
        return false;
    };
    if guard.is_empty() {
        return false;
    }
    let mut suffix = clean;
    loop {
        if !suffix.contains('.') {
            break;
        }
        if guard.contains(suffix) {
            return true;
        }
        match suffix.find('.') {
            Some(dot_idx) => suffix = &suffix[dot_idx + 1..],
            None => break,
        }
    }
    false
}

pub fn add_custom_block_domain(raw: &str) -> Result<String, String> {
    let clean = normalize_domain_input(raw)
        .ok_or_else(|| "Enter a valid domain like ads.example.com".to_string())?;
    if let Ok(mut guard) = custom_blocklist().write() {
        guard.insert(clean.clone());
        CUSTOM_BLOCK_COUNT.store(guard.len(), std::sync::atomic::Ordering::Relaxed);
    }
    Ok(clean)
}

pub fn remove_custom_block_domain(raw: &str) -> bool {
    let Some(clean) = normalize_domain_input(raw) else {
        return false;
    };
    custom_blocklist()
        .write()
        .map(|mut guard| {
            let removed = guard.remove(&clean);
            CUSTOM_BLOCK_COUNT.store(guard.len(), std::sync::atomic::Ordering::Relaxed);
            removed
        })
        .unwrap_or(false)
}

pub fn list_custom_block_domains() -> Vec<String> {
    let mut items: Vec<String> = custom_blocklist()
        .read()
        .map(|guard| guard.iter().cloned().collect())
        .unwrap_or_default();
    items.sort();
    items
}

fn match_custom_blocklist(clean: &str) -> Option<String> {
    let guard = custom_blocklist().read().ok()?;
    if guard.is_empty() {
        return None;
    }
    let mut suffix = clean;
    loop {
        if !suffix.contains('.') {
            break;
        }
        if guard.contains(suffix) {
            return Some(format!("custom:{}", suffix));
        }
        match suffix.find('.') {
            Some(dot_idx) => suffix = &suffix[dot_idx + 1..],
            None => break,
        }
    }
    None
}

static UNIQUE_STATIC_RULE_COUNT: LazyLock<usize> = LazyLock::new(|| {
    let mut uniq = std::collections::HashSet::with_capacity(
        TRACKER_PATTERNS.len() + EXTRA_TRACKER_PATTERNS.len(),
    );
    for &p in TRACKER_PATTERNS.iter().chain(EXTRA_TRACKER_PATTERNS.iter()) {
        uniq.insert(p);
    }
    uniq.len()
});

pub fn total_blocklist_rules() -> usize {
    *UNIQUE_STATIC_RULE_COUNT
        + DYNAMIC_RULE_COUNT.load(std::sync::atomic::Ordering::Relaxed)
        + CUSTOM_BLOCK_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

fn match_static_ac<'a>(
    ac: &AhoCorasick,
    patterns: &[&'static str],
    clean: &str,
) -> Option<&'static str> {
    for mat in ac.find_iter(clean) {
        let pattern = patterns[mat.pattern()];
        if clean == pattern
            || (clean.len() > pattern.len()
                && clean.ends_with(pattern)
                && clean.as_bytes()[clean.len() - pattern.len() - 1] == b'.')
        {
            return Some(pattern);
        }
    }
    None
}

fn match_dynamic_domain(clean: &str) -> Option<String> {
    let guard = dynamic_blocklist().read().ok()?;
    if guard.is_empty() {
        return None;
    }

    let mut suffix = clean;
    loop {
        if !suffix.contains('.') {
            break;
        }
        if guard
            .binary_search_by(|entry| entry.as_ref().cmp(suffix))
            .is_ok()
        {
            return Some(suffix.to_string());
        }
        match suffix.find('.') {
            Some(dot_idx) => suffix = &suffix[dot_idx + 1..],
            None => break,
        }
    }
    None
}

/// Core authentication, CAPTCHA, SSO, and Xbox Remote Play domains that must never be
/// sinkholed by community DNS blocklists so logins and console streaming keep working.
static COMPATIBILITY_SAFE_DOMAINS: &[&str] = &[
    "login.live.com",
    "login.microsoftonline.com",
    "account.microsoft.com",
    "account.live.com",
    "auth.xboxlive.com",
    "user.auth.xboxlive.com",
    "device.auth.xboxlive.com",
    "xsts.auth.xboxlive.com",
    "xboxlive.com",
    "xbox.com",
    "xboxservices.com",
    "gamepass.com",
    "xcloud.microsoft.com",
    "msauth.net",
    "msftauth.net",
    "playfabapi.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "newassets.hcaptcha.com",
    "recaptcha.net",
    "accounts.google.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "auth0.com",
    "okta.com",
    "clerk.com",
    "workos.com",
];

fn is_compat_safe(clean: &str) -> bool {
    COMPATIBILITY_SAFE_DOMAINS
        .iter()
        .any(|&d| clean == d || clean.ends_with(&format!(".{}", d)))
}

/// Checks whether a domain belongs to a known ad, tracker, or first-party CNAME cloak.
pub fn is_tracker(domain: &str) -> Option<&'static str> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || is_allowlisted(&clean) {
        return None;
    }

    if match_custom_blocklist(&clean).is_some() {
        return Some("custom-blocklist");
    }
    if is_compat_safe(&clean) {
        return None;
    }
    if let Some(pat) = match_static_ac(&AC, TRACKER_PATTERNS, &clean) {
        return Some(pat);
    }
    if let Some(pat) = match_static_ac(&EXTRA_AC, EXTRA_TRACKER_PATTERNS, &clean) {
        return Some(pat);
    }
    if clean.starts_with("smetrics.") || clean.starts_with("omtrdc.") {
        return Some("first-party-cname-tracker");
    }
    if match_dynamic_domain(&clean).is_some() {
        return Some("community-blocklist");
    }
    None
}

/// Same policy check as `is_tracker`, returning the exact matched domain rule for live logs.
pub fn match_tracker(domain: &str) -> Option<String> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || is_allowlisted(&clean) {
        return None;
    }

    if let Some(custom) = match_custom_blocklist(&clean) {
        return Some(custom);
    }
    if is_compat_safe(&clean) {
        return None;
    }
    if let Some(pat) = match_static_ac(&AC, TRACKER_PATTERNS, &clean) {
        return Some(pat.to_string());
    }
    if let Some(pat) = match_static_ac(&EXTRA_AC, EXTRA_TRACKER_PATTERNS, &clean) {
        return Some(pat.to_string());
    }
    if clean.starts_with("smetrics.") {
        return Some("smetrics.* (First-Party Tracker CNAME)".to_string());
    }
    if clean.starts_with("omtrdc.") {
        return Some("omtrdc.* (Adobe Tracker CNAME)".to_string());
    }
    match_dynamic_domain(&clean)
}

/// Parses AdBlock/AdGuard (`||domain^`), wildcard (`*.domain`), hosts (`0.0.0.0 domain`),
/// and plain domain filter lists cleanly into a HashSet, returning the number of parsed rules.
fn parse_blocklist_into(raw: &str, out: &mut std::collections::HashSet<String>) -> usize {
    let mut count = 0usize;
    for line in raw.lines() {
        let mut trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('!')
            || trimmed.starts_with('[')
            || trimmed.starts_with("@@")
        {
            continue;
        }
        // Strip inline comments (`0.0.0.0 tracker.com # comment`)
        if let Some(idx) = trimmed.find(" #") {
            trimmed = trimmed[..idx].trim();
        }
        // Skip cosmetic/element-hiding rules (`example.com##.ad`)
        if trimmed.contains("##") || trimmed.contains("#@#") || trimmed.contains("#?#") {
            continue;
        }

        let candidate = if let Some(rest) = trimmed.strip_prefix("||") {
            // AdBlock Plus / AdGuard DNS domain rule: `||doubleclick.net^` or `||ads.example.com^$important`
            let end = rest
                .find(|c: char| matches!(c, '^' | '/' | '$' | '*'))
                .unwrap_or(rest.len());
            // Skip path-specific rules (`||example.com/ads.js`) so we don't accidentally block the whole root domain
            if rest.as_bytes().get(end) == Some(&b'/') {
                continue;
            }
            &rest[..end]
        } else if let Some(rest) = trimmed.strip_prefix("*.") {
            rest
        } else if trimmed.starts_with("0.0.0.0 ")
            || trimmed.starts_with("127.0.0.1 ")
            || trimmed.starts_with("::1 ")
            || trimmed.starts_with(":: ")
        {
            trimmed.split_whitespace().nth(1).unwrap_or("")
        } else {
            trimmed
        };

        let clean = candidate.trim_matches('.').to_ascii_lowercase();
        if clean.len() >= 4
            && clean.contains('.')
            && !clean.contains(' ')
            && !clean.contains('/')
            && !clean.contains(':')
            && !clean.contains('*')
            && !clean.contains('$')
            && clean != "localhost"
            && clean != "localhost.localdomain"
            && clean != "broadcasthost"
            && clean != "local"
        {
            out.insert(clean);
            count += 1;
        }
    }
    count
}

/// Fetches all enabled filter lists in parallel strictly into volatile RAM (zero disk storage),
/// updating each source's live rule count, timestamp, and status.
pub async fn sync_community_blocklists_once(
    state: std::sync::Arc<crate::state::AppState>,
) -> Result<u64, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(8))
        .timeout(std::time::Duration::from_secs(25))
        .user_agent("EphemeralPrivacySuite/0.2")
        .build()
        .map_err(|e| format!("Failed creating blocklist HTTP client: {}", e))?;

    let sources = list_filter_lists();
    let enabled_sources: Vec<FilterListSource> =
        sources.iter().filter(|s| s.enabled).cloned().collect();

    if enabled_sources.is_empty() {
        if let Ok(mut guard) = dynamic_blocklist().write() {
            guard.clear();
            guard.shrink_to_fit();
        }
        DYNAMIC_RULE_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
        let total = total_blocklist_rules() as u64;
        state
            .blocklist_rules
            .store(total, std::sync::atomic::Ordering::Relaxed);
        return Ok(total);
    }

    let mut join_set = tokio::task::JoinSet::new();
    for src in enabled_sources {
        let c = client.clone();
        join_set.spawn(async move {
            match c.get(&src.url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.text().await {
                    Ok(body) if !body.is_empty() => (src.id, Ok(body)),
                    Ok(_) => (src.id, Err("Empty filter list response".to_string())),
                    Err(e) => (src.id, Err(format!("Read error: {}", e))),
                },
                Ok(resp) => (src.id, Err(format!("HTTP {}", resp.status()))),
                Err(e) => (src.id, Err(format!("Network error: {}", e))),
            }
        });
    }

    let mut fetched: Vec<(String, String)> = Vec::new();
    let mut errors: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok((id, outcome)) = res {
            match outcome {
                Ok(body) => fetched.push((id, body)),
                Err(err) => {
                    errors.insert(id, err);
                }
            }
        }
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if fetched.is_empty() {
        if let Ok(mut guard) = filter_lists_store().write() {
            for item in guard.iter_mut() {
                if let Some(err) = errors.get(&item.id) {
                    item.last_error = Some(err.clone());
                }
            }
        }
        return Err("Could not reach any enabled filter list sources".to_string());
    }

    let (sorted_compact, per_list_counts) = tokio::task::spawn_blocking(move || {
        let mut set = std::collections::HashSet::with_capacity(550_000);
        let mut counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for (id, text) in fetched {
            let parsed = parse_blocklist_into(&text, &mut set);
            counts.insert(id, parsed);
        }
        let mut compact: Vec<Box<str>> = set.into_iter().map(String::into_boxed_str).collect();
        compact.sort_unstable();
        compact.shrink_to_fit();
        (compact, counts)
    })
    .await
    .map_err(|e| format!("Blocklist parse worker failed: {}", e))?;

    let dynamic_count = sorted_compact.len();
    if let Ok(mut guard) = dynamic_blocklist().write() {
        *guard = sorted_compact;
    }
    if let Ok(mut guard) = filter_lists_store().write() {
        for item in guard.iter_mut() {
            if !item.enabled {
                item.rule_count = 0;
                item.last_error = None;
            } else if let Some(&cnt) = per_list_counts.get(&item.id) {
                item.rule_count = cnt;
                item.last_updated = now_secs;
                item.last_error = None;
            } else if let Some(err) = errors.get(&item.id) {
                item.last_error = Some(err.clone());
            }
        }
    }

    DYNAMIC_RULE_COUNT.store(dynamic_count, std::sync::atomic::Ordering::Relaxed);
    let total = total_blocklist_rules() as u64;
    state
        .blocklist_rules
        .store(total, std::sync::atomic::Ordering::Relaxed);

    state
        .log_event(
            "SYSTEM_BLOCKLIST",
            "Filter Lists Auto-Synced (RAM Only)",
            &format!(
                "Loaded {} deduplicated rules from {} lists + {} built-in ({} total) in volatile memory.",
                dynamic_count,
                per_list_counts.len(),
                *UNIQUE_STATIC_RULE_COUNT,
                total
            ),
            "ram://blocklist",
        )
        .await;

    Ok(total)
}

/// Fetches community ad/tracker blocklists strictly into volatile RAM (never written to disk).
pub fn spawn_blocklist_sync(state: std::sync::Arc<crate::state::AppState>) {
    state.blocklist_rules.store(
        total_blocklist_rules() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );

    tauri::async_runtime::spawn(async move {
        loop {
            let _ = sync_community_blocklists_once(state.clone()).await;
            // Refresh every 6 hours while running
            tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
        }
    });
}

#[cfg(test)]
mod extended_sinkhole_tests {
    use super::*;

    #[test]
    fn test_allowlist_overrides_tracker_blocking() {
        assert!(is_tracker("bat.bing.com").is_some());
        let added = add_allowlist_domain("https://bat.bing.com/bat.js").unwrap();
        assert_eq!(added, "bat.bing.com");
        assert!(is_tracker("bat.bing.com").is_none());
        assert!(match_tracker("sub.bat.bing.com").is_none());
        assert!(list_allowlist_domains().contains(&"bat.bing.com".to_string()));
        assert!(remove_allowlist_domain("bat.bing.com"));
        assert!(is_tracker("bat.bing.com").is_some());
    }

    #[test]
    fn test_custom_blocklist_blocks_subdomains_and_respects_allowlist() {
        assert!(is_tracker("noisy.custom-test.invalid").is_none());
        let blocked = add_custom_block_domain("custom-test.invalid").unwrap();
        assert_eq!(blocked, "custom-test.invalid");
        assert_eq!(is_tracker("sub.custom-test.invalid"), Some("custom-blocklist"));
        assert_eq!(
            match_tracker("sub.custom-test.invalid").as_deref(),
            Some("custom:custom-test.invalid")
        );
        // Allowlist takes precedence over custom blocklist
        add_allowlist_domain("sub.custom-test.invalid").unwrap();
        assert!(is_tracker("sub.custom-test.invalid").is_none());
        assert!(remove_allowlist_domain("sub.custom-test.invalid"));
        assert!(remove_custom_block_domain("custom-test.invalid"));
        assert!(is_tracker("sub.custom-test.invalid").is_none());
    }

    #[test]
    fn test_globalnews_trackers_blocked_without_false_positives() {
        let blocked = [
            "www.googletagservices.com",
            "c.amazon-adsystem.com",
            "widgets.outbrain.com",
            "assets.adobedtm.com",
            "smetrics.globalnews.ca",
            "globalnews.ca.data.adobedc.net",
            "api.permutive.com",
            "f7e98148-cb09-4cf1-9b9f-b5aee3465d6e.edge.permutive.app",
            "cdn.parsely.com",
            "experiments.parsely.com",
            "c.evidon.com",
            "cdn.onesignal.com",
            "sb.scorecardresearch.com",
            "stats.wp.com",
            "securepubads.g.doubleclick.net",
            "connect.facebook.net",
            "bat.bing.com",
            "ads.reddit.com",
        ];
        for host in blocked {
            assert!(
                is_tracker(host).is_some(),
                "Expected tracker/ad host '{}' to be blocked",
                host
            );
            assert!(match_tracker(host).is_some());
        }

        let allowed = [
            "globalnews.ca",
            "static.globalnews.ca",
            "widgets.media.weather.com",
            "i0.wp.com",
            "i1.wp.com",
            "api.w.org",
            "track.canadapost.ca",
            "newrelic.com",
        ];
        for host in allowed {
            assert!(
                is_tracker(host).is_none(),
                "Expected legitimate host '{}' NOT to be blocked (matched {:?})",
                host,
                match_tracker(host)
            );
        }
    }

    #[test]
    fn test_parse_blocklist_formats_and_suffix_walk() {
        let sample = "# comment\r\n! adguard comment\n[Adblock Plus 2.0]\n||adguard-abp.example^\n||path-only.example/ads.js^\n@@||exception.example^\n*.tracker-wild.example\r\nad-host.example\n0.0.0.0 metrics-hosts.example # inline note\nexample.com##.banner\nlocalhost\n";
        let mut set = std::collections::HashSet::new();
        parse_blocklist_into(sample, &mut set);
        assert!(set.contains("adguard-abp.example"));
        assert!(!set.contains("path-only.example"));
        assert!(!set.contains("exception.example"));
        assert!(set.contains("tracker-wild.example"));
        assert!(set.contains("ad-host.example"));
        assert!(set.contains("metrics-hosts.example"));
        assert!(!set.contains("localhost"));

        if let Ok(mut guard) = dynamic_blocklist().write() {
            for item in set {
                guard.push(item.into_boxed_str());
            }
            guard.sort_unstable();
            guard.dedup();
        }
        assert!(is_tracker("sub.deep.tracker-wild.example").is_some());
        assert_eq!(
            match_tracker("sub.deep.tracker-wild.example").as_deref(),
            Some("tracker-wild.example")
        );
        assert!(is_tracker("nottracker-wild.example").is_none());

        if let Ok(mut guard) = dynamic_blocklist().write() {
            guard.retain(|s| {
                !matches!(
                    s.as_ref(),
                    "tracker-wild.example" | "ad-host.example" | "metrics-hosts.example"
                )
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracker_detection() {
        assert!(is_tracker("adservice.google.com").is_some());
        assert!(is_tracker("subdomain.pixel.facebook.com").is_some());
        assert!(is_tracker("tracking.criteo.net").is_some());
        assert!(is_tracker("vortex.data.microsoft.com").is_some());
        assert!(is_tracker("wikipedia.org").is_none());
        assert!(is_tracker("github.com").is_none());
        assert!(is_tracker("rust-lang.org").is_none());
        // Auth, CAPTCHA, and Xbox Remote Play must never be sinkholed
        assert!(is_tracker("login.live.com").is_none());
        assert!(is_tracker("xsts.auth.xboxlive.com").is_none());
        assert!(is_tracker("challenges.cloudflare.com").is_none());
        assert!(is_tracker("accounts.google.com").is_none());
    }
}
