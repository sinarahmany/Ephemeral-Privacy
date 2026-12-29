use serde::{Deserialize, Serialize};
use std::time::Duration;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/sinarahmany/Ephemeral-Privacy/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_name: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    name: Option<String>,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches('v').split('-').next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Checks GitHub Releases (over `.no_proxy()`) for a newer version of Ephemeral Privacy Suite.
pub async fn check_github_updates() -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("EphemeralPrivacySuite/{}", current))
        .build()
        .map_err(|e| format!("Failed creating update HTTP client: {}", e))?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Could not reach GitHub Releases: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub Releases API returned HTTP {}", resp.status()));
    }

    let rel: GitHubRelease = resp
        .json()
        .await
        .map_err(|e| format!("Failed parsing GitHub Release response: {}", e))?;

    let latest_clean = rel.tag_name.trim().trim_start_matches('v').to_string();
    let update_available = is_newer_version(&current, &latest_clean);

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: latest_clean,
        update_available,
        release_url: rel.html_url,
        release_name: rel.name.unwrap_or(rel.tag_name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_comparison() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
    }
}
