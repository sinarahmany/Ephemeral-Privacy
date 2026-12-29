use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/sinarahmany/Ephemeral-Privacy/releases/latest";
const ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/sinarahmany/Ephemeral-Privacy/releases/download/";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_name: String,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_sha256: Option<String>,
    pub can_install_in_app: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub stage: String, // "downloading" | "verifying" | "installing" | "restarting" | "error"
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
    pub size: u64,
    pub digest: Option<String>,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    name: Option<String>,
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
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

pub fn parse_sha256_digest(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Selects the best GitHub Release installer asset for the given OS & architecture.
pub fn select_asset_for_platform<'a>(
    assets: &'a [GitHubAsset],
    os: &str,
    arch: &str,
) -> Option<&'a GitHubAsset> {
    let find_suffix = |suffix: &str| {
        assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
    };

    match (os, arch) {
        ("macos", "aarch64") => find_suffix("_aarch64.dmg").or_else(|| find_suffix("arm64.dmg")),
        ("macos", "x86_64") => find_suffix("_x64.dmg").or_else(|| find_suffix("x86_64.dmg")),
        ("windows", _) => find_suffix("-setup.exe")
            .or_else(|| find_suffix(".msi"))
            .or_else(|| find_suffix(".exe")),
        ("linux", _) => find_suffix(".appimage").or_else(|| find_suffix(".deb")),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Checks GitHub Releases (over `.no_proxy()`) for a newer version of Ephemeral Privacy Suite.
pub async fn check_github_updates() -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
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
    let matched = select_asset_for_platform(&rel.assets, std::env::consts::OS, std::env::consts::ARCH);

    let asset_sha256 = matched.and_then(|a| parse_sha256_digest(a.digest.as_deref()));

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: latest_clean,
        update_available,
        release_url: rel.html_url,
        release_name: rel.name.unwrap_or(rel.tag_name),
        release_notes: rel.body.unwrap_or_default().trim().to_string(),
        asset_name: matched.map(|a| a.name.clone()),
        asset_url: matched.map(|a| a.browser_download_url.clone()),
        asset_size: matched.map(|a| a.size),
        asset_sha256,
        can_install_in_app: matched.is_some(),
    })
}

/// Streams a GitHub Release installer directly to a temp file, reporting progress and verifying
/// byte size + SHA-256 digest before returning the local file path.
pub async fn download_and_verify_asset<F>(
    asset_url: &str,
    asset_name: &str,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
    mut on_progress: F,
) -> Result<(PathBuf, String), String>
where
    F: FnMut(UpdateProgress),
{
    if !asset_url.starts_with(ALLOWED_DOWNLOAD_PREFIX) {
        return Err("Refusing to download update from an untrusted URL.".to_string());
    }
    let safe_name = Path::new(asset_name)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid installer filename.".to_string())?;

    let staging_dir = std::env::temp_dir().join("ephemeral-privacy-update");
    tokio::fs::create_dir_all(&staging_dir)
        .await
        .map_err(|e| format!("Failed creating update staging directory: {}", e))?;

    let dest_path = staging_dir.join(safe_name);
    let part_path = staging_dir.join(format!("{}.part", safe_name));

    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .user_agent(format!("EphemeralPrivacySuite/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Failed building download client: {}", e))?;

    let mut resp = client
        .get(asset_url)
        .send()
        .await
        .map_err(|e| format!("Download request failed: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("Download failed with HTTP {}", resp.status()));
    }

    let total_bytes = resp
        .content_length()
        .or(expected_size)
        .unwrap_or(0);

    on_progress(UpdateProgress {
        stage: "downloading".into(),
        downloaded_bytes: 0,
        total_bytes,
        percent: 0,
        message: format!("Downloading {}…", safe_name),
    });

    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| format!("Failed creating temp installer file: {}", e))?;

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Download interrupted: {}", e))?
    {
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("Disk write error: {}", e))?;
        hasher.update(&chunk);
        downloaded += chunk.len() as u64;

        if last_emit.elapsed() >= Duration::from_millis(100) || downloaded == total_bytes {
            let pct = if total_bytes > 0 {
                ((downloaded.saturating_mul(100)) / total_bytes).min(100) as u8
            } else {
                0
            };
            on_progress(UpdateProgress {
                stage: "downloading".into(),
                downloaded_bytes: downloaded,
                total_bytes,
                percent: pct,
                message: format!(
                    "Downloading {:.1} / {:.1} MB ({}%)",
                    downloaded as f64 / 1_048_576.0,
                    total_bytes as f64 / 1_048_576.0,
                    pct
                ),
            });
            last_emit = Instant::now();
        }
    }

    file.flush()
        .await
        .map_err(|e| format!("Failed flushing downloaded file: {}", e))?;
    drop(file);

    on_progress(UpdateProgress {
        stage: "verifying".into(),
        downloaded_bytes: downloaded,
        total_bytes,
        percent: 100,
        message: "Verifying SHA-256 checksum…".into(),
    });

    if let Some(exp_size) = expected_size {
        if exp_size > 0 && downloaded != exp_size {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(format!(
                "Downloaded file size mismatch (expected {} bytes, got {}).",
                exp_size, downloaded
            ));
        }
    }

    let computed_sha256 = hex_encode(&hasher.finalize());
    if let Some(exp_hash) = expected_sha256 {
        if !computed_sha256.eq_ignore_ascii_case(exp_hash) {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(format!(
                "SHA-256 verification failed (expected {}, got {}).",
                exp_hash, computed_sha256
            ));
        }
    }

    tokio::fs::rename(&part_path, &dest_path)
        .await
        .map_err(|e| format!("Failed finalizing downloaded installer: {}", e))?;

    Ok((dest_path, computed_sha256))
}

/// Resolves the `.app` bundle path of the running macOS executable (e.g.
/// `/Applications/Ephemeral Privacy.app`), falling back to `/Applications/Ephemeral Privacy.app`.
#[cfg(target_os = "macos")]
pub fn current_macos_app_bundle_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.extension().and_then(|e| e.to_str()) == Some("app") {
                return ancestor.to_path_buf();
            }
        }
    }
    PathBuf::from("/Applications/Ephemeral Privacy.app")
}

/// Mounts a downloaded `.dmg`, verifies that `Ephemeral Privacy.app` is present inside, and returns
/// `(mount_point, app_inside_dmg)`.
#[cfg(target_os = "macos")]
pub fn mount_and_verify_macos_dmg(dmg_path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let mount_point = std::env::temp_dir().join(format!(
        "ephemeral-privacy-mount-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&mount_point);
    std::fs::create_dir_all(&mount_point)
        .map_err(|e| format!("Failed creating DMG mount directory: {}", e))?;

    let attach = std::process::Command::new("hdiutil")
        .args([
            "attach",
            "-nobrowse",
            "-readonly",
            "-mountpoint",
            mount_point.to_str().ok_or("Invalid mount path")?,
            dmg_path.to_str().ok_or("Invalid DMG path")?,
        ])
        .output()
        .map_err(|e| format!("Failed running hdiutil: {}", e))?;

    if !attach.status.success() {
        let stderr = String::from_utf8_lossy(&attach.stderr).trim().to_string();
        return Err(format!("Failed mounting DMG: {}", stderr));
    }

    // Locate the `.app` bundle inside the mounted DMG
    let mut found_app: Option<PathBuf> = None;
    if let Ok(entries) = std::fs::read_dir(&mount_point) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("app") {
                found_app = Some(p);
                break;
            }
        }
    }

    let Some(app_in_dmg) = found_app else {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-force", mount_point.to_str().unwrap_or("")])
            .output();
        return Err("Downloaded DMG does not contain an .app bundle.".to_string());
    };

    let binary_inside = app_in_dmg.join("Contents/MacOS/tauri-app");
    if !binary_inside.is_file() {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-force", mount_point.to_str().unwrap_or("")])
            .output();
        return Err("App bundle inside DMG is missing its executable.".to_string());
    }

    Ok((mount_point, app_in_dmg))
}

#[cfg(target_os = "macos")]
pub fn detach_macos_dmg(mount_point: &Path) {
    if let Some(mp) = mount_point.to_str() {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-force", mp])
            .output();
    }
    let _ = std::fs::remove_dir_all(mount_point);
}

/// Spawns a detached helper process to swap the `.app` bundle after the current PID exits and
/// relaunch the updated app cleanly.
#[cfg(target_os = "macos")]
pub fn spawn_macos_swap_and_relaunch(
    mount_point: &Path,
    source_app: &Path,
    target_app: &Path,
    dmg_path: &Path,
) -> Result<(), String> {
    let pid = std::process::id();
    let script = r#"
PID="$1"
SRC_APP="$2"
DST_APP="$3"
MOUNT_DIR="$4"
DMG_FILE="$5"
BACKUP_APP="${DST_APP}.ephemeral-backup"

# Wait for the running app to exit cleanly (up to 15s)
i=0
while kill -0 "$PID" 2>/dev/null && [ $i -lt 75 ]; do
  sleep 0.2
  i=$((i + 1))
done

rm -rf "$BACKUP_APP"
if [ -d "$DST_APP" ]; then
  mv "$DST_APP" "$BACKUP_APP" || exit 1
fi

if ditto "$SRC_APP" "$DST_APP"; then
  xattr -cr "$DST_APP" 2>/dev/null || true
  rm -rf "$BACKUP_APP"
else
  # Roll back on copy failure
  rm -rf "$DST_APP"
  if [ -d "$BACKUP_APP" ]; then
    mv "$BACKUP_APP" "$DST_APP"
  fi
fi

hdiutil detach -force "$MOUNT_DIR" >/dev/null 2>&1 || true
rmdir "$MOUNT_DIR" 2>/dev/null || true
rm -f "$DMG_FILE"

open -n -a "$DST_APP"
"#;

    std::process::Command::new("/bin/sh")
        .args([
            "-c",
            script,
            "ephemeral-updater",
            &pid.to_string(),
            source_app.to_str().ok_or("Invalid source app path")?,
            target_app.to_str().ok_or("Invalid target app path")?,
            mount_point.to_str().ok_or("Invalid mount point path")?,
            dmg_path.to_str().ok_or("Invalid DMG path")?,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching update helper: {}", e))?;

    Ok(())
}

/// Launches the downloaded installer on Windows/Linux after disabling the local proxy.
#[cfg(target_os = "windows")]
pub fn launch_platform_installer(installer_path: &Path) -> Result<(), String> {
    std::process::Command::new(installer_path)
        .spawn()
        .map_err(|e| format!("Failed launching Windows installer: {}", e))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn launch_platform_installer(installer_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if installer_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("appimage"))
        .unwrap_or(false)
    {
        if let Ok(meta) = std::fs::metadata(installer_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(installer_path, perms);
        }
        if let Ok(current_appimage) = std::env::var("APPIMAGE") {
            let target = PathBuf::from(current_appimage);
            if std::fs::copy(installer_path, &target).is_ok() {
                let _ = std::process::Command::new(&target).spawn();
                return Ok(());
            }
        }
        std::process::Command::new(installer_path)
            .spawn()
            .map_err(|e| format!("Failed launching AppImage: {}", e))?;
        return Ok(());
    }

    std::process::Command::new("xdg-open")
        .arg(installer_path)
        .spawn()
        .map_err(|e| format!("Failed opening Linux package: {}", e))?;
    Ok(())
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

    #[test]
    fn test_platform_asset_selection_and_sha256_parsing() {
        let assets = vec![
            GitHubAsset {
                name: "Ephemeral.Privacy_0.3.0_aarch64.dmg".into(),
                browser_download_url: "https://github.com/sinarahmany/Ephemeral-Privacy/releases/download/v0.3.0/Ephemeral.Privacy_0.3.0_aarch64.dmg".into(),
                size: 7_000_000,
                digest: Some("sha256:1d194b076e4f1f24a783c9f2c8a3413ac9e8ab061dce53e707a68a1a75e128b2".into()),
            },
            GitHubAsset {
                name: "Ephemeral.Privacy_0.3.0_x64.dmg".into(),
                browser_download_url: "https://github.com/sinarahmany/Ephemeral-Privacy/releases/download/v0.3.0/Ephemeral.Privacy_0.3.0_x64.dmg".into(),
                size: 7_800_000,
                digest: None,
            },
            GitHubAsset {
                name: "Ephemeral.Privacy_0.3.0_x64-setup.exe".into(),
                browser_download_url: "https://github.com/sinarahmany/Ephemeral-Privacy/releases/download/v0.3.0/Ephemeral.Privacy_0.3.0_x64-setup.exe".into(),
                size: 4_200_000,
                digest: None,
            },
            GitHubAsset {
                name: "Ephemeral.Privacy_0.3.0_amd64.AppImage".into(),
                browser_download_url: "https://github.com/sinarahmany/Ephemeral-Privacy/releases/download/v0.3.0/Ephemeral.Privacy_0.3.0_amd64.AppImage".into(),
                size: 86_000_000,
                digest: None,
            },
        ];

        assert_eq!(
            select_asset_for_platform(&assets, "macos", "aarch64").unwrap().name,
            "Ephemeral.Privacy_0.3.0_aarch64.dmg"
        );
        assert_eq!(
            select_asset_for_platform(&assets, "macos", "x86_64").unwrap().name,
            "Ephemeral.Privacy_0.3.0_x64.dmg"
        );
        assert_eq!(
            select_asset_for_platform(&assets, "windows", "x86_64").unwrap().name,
            "Ephemeral.Privacy_0.3.0_x64-setup.exe"
        );
        assert_eq!(
            select_asset_for_platform(&assets, "linux", "x86_64").unwrap().name,
            "Ephemeral.Privacy_0.3.0_amd64.AppImage"
        );
        assert_eq!(
            parse_sha256_digest(assets[0].digest.as_deref()).as_deref(),
            Some("1d194b076e4f1f24a783c9f2c8a3413ac9e8ab061dce53e707a68a1a75e128b2")
        );
        assert!(parse_sha256_digest(Some("sha256:short")).is_none());
    }

    #[tokio::test]
    #[ignore = "Live network test against GitHub Releases"]
    async fn test_live_github_download_verify_and_mount_dmg() {
        let info = check_github_updates()
            .await
            .expect("GitHub Releases API check failed");
        println!(
            "[LIVE UPDATER] latest=v{} asset={:?} size={:?} sha256={:?}",
            info.latest_version, info.asset_name, info.asset_size, info.asset_sha256
        );
        let url = info.asset_url.expect("Expected platform asset URL");
        let name = info.asset_name.expect("Expected platform asset name");

        let mut progress_ticks = 0usize;
        let (path, computed_sha) = download_and_verify_asset(
            &url,
            &name,
            info.asset_size,
            info.asset_sha256.as_deref(),
            |p| {
                progress_ticks += 1;
                if p.stage != "downloading" || progress_ticks == 1 || p.percent == 100 {
                    println!("[LIVE UPDATER] stage={} {}% {}", p.stage, p.percent, p.message);
                }
            },
        )
        .await
        .expect("Live download + SHA-256 verification failed");

        println!(
            "[LIVE UPDATER] Verified {} (sha256={}, progress_events={})",
            path.display(),
            computed_sha,
            progress_ticks
        );
        assert!(progress_ticks >= 2);

        #[cfg(target_os = "macos")]
        {
            let (mount_point, app_in_dmg) =
                mount_and_verify_macos_dmg(&path).expect("DMG mount & verify failed");
            println!(
                "[LIVE UPDATER] Mounted DMG at {} and verified {}",
                mount_point.display(),
                app_in_dmg.display()
            );
            assert!(app_in_dmg.join("Contents/MacOS/tauri-app").is_file());
            detach_macos_dmg(&mount_point);
        }

        let _ = std::fs::remove_file(&path);
    }
}
