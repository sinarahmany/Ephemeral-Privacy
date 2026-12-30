pub mod autostart;
pub mod decorrelator;
pub mod dns;
pub mod panic;
pub mod privacy;
pub mod proxy;
pub mod settings;
pub mod state;
pub mod tray;
pub mod updater;

use crate::decorrelator::DecorrelatorEngine;
use crate::dns::doh_pool::DohPool;
use crate::dns::DnsServer;
use crate::panic::execute_panic_killswitch;
use crate::privacy::{
    get_telemetry_profiles, probe_hardware_state, redact_pii, restore_pii, run_full_privacy_audit,
    start_clipboard_monitor, start_hardware_sentinel, HardwareStatus, OsTelemetryItem,
    PrivacyAuditReport, RedactionResult,
};
use crate::proxy::sys_proxy::{
    detect_macos_vpn_override, disable_system_proxy, enable_macos_vpn_proxy_override,
    enable_system_proxy, is_system_proxy_active,
};
use crate::proxy::ProxyServer;
use crate::state::{AppState, ChaffIntensity, DomainBlockStat, PrivacyEvent, PrivacyMetrics};
use crate::tray::{setup_tray, TrayController};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, State};

pub struct ManagedTray(pub Mutex<Option<TrayController>>);

#[derive(Serialize, Deserialize)]
pub struct AppConfigStatus {
    pub proxy_enabled: bool,
    pub dns_enabled: bool,
    pub chaff_enabled: bool,
    pub sni_fragmentation: bool,
    pub clipboard_cleaner: bool,
    pub pii_redactor: bool,
    pub odoh_enabled: bool,
    pub webrtc_shield: bool,
    pub ja3_shuffle: bool,
    pub hardware_sentinel_enabled: bool,
    pub minimize_to_tray: bool,
    pub hide_dock_when_closed: bool,
    pub autostart_enabled: bool,
    pub remember_settings: bool,
    pub dns_upstream_mode: String,
    pub custom_doh_url: String,
    pub upstream_proxy_enabled: bool,
    pub upstream_proxy_addr: String,
    pub chaff_intensity: String,
    pub upstream_resolver: String,
    pub os_proxy_active: bool,
    pub vpn_override_interface: Option<String>,
    pub app_version: String,
    pub active_profile: String,
    pub profile_revert_at: u64,
}

#[tauri::command]
async fn get_privacy_status(state: State<'_, Arc<AppState>>) -> Result<AppConfigStatus, String> {
    let intensity_str = match *state.chaff_intensity.read().await {
        ChaffIntensity::Ghost => "Ghost",
        ChaffIntensity::Smokescreen => "Smokescreen",
        ChaffIntensity::HeavyFog => "HeavyFog",
    };
    let resolver_str = state.upstream_resolver.read().await.clone();
    let dns_upstream_mode = state.dns_upstream_mode.read().await.clone();
    let custom_doh_url = state.custom_doh_url.read().await.clone();
    let upstream_proxy_addr = state.upstream_proxy_addr.read().await.clone();
    let active_profile = state.active_profile.read().await.clone();
    let (os_proxy_active, vpn_override_interface, autostart_enabled) =
        tokio::task::spawn_blocking(|| {
            let active = is_system_proxy_active(1080);
            let vpn_iface = if active {
                None
            } else {
                detect_macos_vpn_override().map(|(iface, _)| iface)
            };
            (active, vpn_iface, autostart::is_autostart_enabled())
        })
        .await
        .unwrap_or((false, None, false));

    Ok(AppConfigStatus {
        proxy_enabled: state.proxy_enabled.load(Ordering::Relaxed),
        dns_enabled: state.dns_enabled.load(Ordering::Relaxed),
        chaff_enabled: state.chaff_enabled.load(Ordering::Relaxed),
        sni_fragmentation: state.sni_fragmentation.load(Ordering::Relaxed),
        clipboard_cleaner: state.clipboard_cleaner.load(Ordering::Relaxed),
        pii_redactor: state.pii_redactor.load(Ordering::Relaxed),
        odoh_enabled: state.odoh_enabled.load(Ordering::Relaxed),
        webrtc_shield: state.webrtc_shield.load(Ordering::Relaxed),
        ja3_shuffle: state.ja3_shuffle.load(Ordering::Relaxed),
        hardware_sentinel_enabled: state.hardware_sentinel_enabled.load(Ordering::Relaxed),
        minimize_to_tray: state.minimize_to_tray.load(Ordering::Relaxed),
        hide_dock_when_closed: state.hide_dock_when_closed.load(Ordering::Relaxed),
        autostart_enabled,
        remember_settings: state.remember_settings.load(Ordering::Relaxed),
        dns_upstream_mode,
        custom_doh_url,
        upstream_proxy_enabled: state.upstream_proxy_enabled.load(Ordering::Relaxed),
        upstream_proxy_addr,
        chaff_intensity: intensity_str.to_string(),
        upstream_resolver: resolver_str,
        os_proxy_active,
        vpn_override_interface,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        active_profile,
        profile_revert_at: state.profile_revert_at.load(Ordering::Relaxed),
    })
}

#[tauri::command]
async fn get_privacy_metrics(state: State<'_, Arc<AppState>>) -> Result<PrivacyMetrics, String> {
    Ok(state.get_metrics().await)
}

#[tauri::command]
async fn get_recent_events(state: State<'_, Arc<AppState>>) -> Result<Vec<PrivacyEvent>, String> {
    let events = state.recent_events.read().await;
    Ok(events.iter().cloned().collect())
}

#[tauri::command]
async fn clear_recent_events(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.clear_events().await;
    Ok(())
}

#[tauri::command]
async fn get_top_blocked_domains(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<DomainBlockStat>, String> {
    Ok(state.get_top_blocked_domains(12).await)
}

#[tauri::command]
async fn apply_privacy_profile(
    app: tauri::AppHandle,
    profile: String,
    duration_mins: Option<u64>,
    state: State<'_, Arc<AppState>>,
    tray: State<'_, Arc<ManagedTray>>,
) -> Result<String, String> {
    let clean = profile.trim().to_ascii_lowercase();
    let timer_gen = state.profile_timer_gen.fetch_add(1, Ordering::Relaxed) + 1;
    state.profile_revert_at.store(0, Ordering::Relaxed);

    let summary = match clean.as_str() {
        "everyday" => {
            state.odoh_enabled.store(true, Ordering::Relaxed);
            state.sni_fragmentation.store(true, Ordering::Relaxed);
            state.dns_enabled.store(true, Ordering::Relaxed);
            state.chaff_enabled.store(true, Ordering::Relaxed);
            state.ja3_shuffle.store(true, Ordering::Relaxed);
            state.webrtc_shield.store(true, Ordering::Relaxed);
            state.hardware_sentinel_enabled.store(true, Ordering::Relaxed);
            *state.chaff_intensity.write().await = ChaffIntensity::Smokescreen;
            *state.active_profile.write().await = "everyday".to_string();
            "Everyday Balanced profile active (ODoH, SNI Split, WebRTC Shield, Balanced Decoys)."
                .to_string()
        }
        "stealth" => {
            state.odoh_enabled.store(true, Ordering::Relaxed);
            state.sni_fragmentation.store(true, Ordering::Relaxed);
            state.dns_enabled.store(true, Ordering::Relaxed);
            state.chaff_enabled.store(true, Ordering::Relaxed);
            state.ja3_shuffle.store(true, Ordering::Relaxed);
            state.webrtc_shield.store(true, Ordering::Relaxed);
            state.hardware_sentinel_enabled.store(true, Ordering::Relaxed);
            state.clipboard_cleaner.store(true, Ordering::Relaxed);
            *state.chaff_intensity.write().await = ChaffIntensity::HeavyFog;
            *state.active_profile.write().await = "stealth".to_string();
            "Public Wi-Fi Stealth profile active (Maximum Heavy decoy noise + all shields ON)."
                .to_string()
        }
        "call_mode" => {
            let mins = duration_mins.unwrap_or(30).clamp(5, 240);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let revert_at = now + mins * 60;

            state.odoh_enabled.store(true, Ordering::Relaxed);
            state.sni_fragmentation.store(true, Ordering::Relaxed);
            state.dns_enabled.store(true, Ordering::Relaxed);
            state.webrtc_shield.store(false, Ordering::Relaxed);
            state.hardware_sentinel_enabled.store(true, Ordering::Relaxed);
            *state.chaff_intensity.write().await = ChaffIntensity::Ghost;
            *state.active_profile.write().await = "call_mode".to_string();
            state.profile_revert_at.store(revert_at, Ordering::Relaxed);

            let state_bg = state.inner().clone();
            let tray_bg = tray.inner().clone();
            let app_bg = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(mins * 60)).await;
                if state_bg.profile_timer_gen.load(Ordering::Relaxed) != timer_gen {
                    return;
                }
                state_bg.webrtc_shield.store(true, Ordering::Relaxed);
                state_bg.chaff_enabled.store(true, Ordering::Relaxed);
                *state_bg.chaff_intensity.write().await = ChaffIntensity::Smokescreen;
                *state_bg.active_profile.write().await = "everyday".to_string();
                state_bg.profile_revert_at.store(0, Ordering::Relaxed);
                if let Ok(guard) = tray_bg.0.lock() {
                    if let Some(ref ctrl) = *guard {
                        ctrl.sync_with_state(&state_bg);
                    }
                }
                let _ = settings::persist_if_enabled(&app_bg, &state_bg).await;
                state_bg
                    .log_event(
                        "CONFIG_CHANGE",
                        "Video Call Mode Expired — Restored Everyday Shield",
                        "Auto-reverted WebRTC IP Leak Shield and Balanced decoy noise.",
                        "localhost",
                    )
                    .await;
                let _ = app_bg.emit("privacy-state-changed", ());
            });

            format!(
                "Video Call Mode active for {}m (WebRTC relaxed; auto-reverts to Everyday).",
                mins
            )
        }
        _ => return Err(format!("Unknown privacy profile: {}", profile)),
    };

    if let Ok(guard) = tray.0.lock() {
        if let Some(ref ctrl) = *guard {
            ctrl.sync_with_state(&state);
        }
    }
    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event("CONFIG_CHANGE", "Privacy Profile Applied", &summary, "localhost")
        .await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(summary)
}

#[tauri::command]
async fn toggle_feature(
    app: tauri::AppHandle,
    feature: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
    tray: State<'_, Arc<ManagedTray>>,
) -> Result<(), String> {
    match feature.as_str() {
        "proxy" => {
            state.proxy_enabled.store(enabled, Ordering::Relaxed);
            if enabled {
                let _ = enable_system_proxy(1080);
            } else {
                let _ = disable_system_proxy();
            }
        }
        "dns" => state.dns_enabled.store(enabled, Ordering::Relaxed),
        "chaff" => state.chaff_enabled.store(enabled, Ordering::Relaxed),
        "sni" => state.sni_fragmentation.store(enabled, Ordering::Relaxed),
        "clipboard" => state.clipboard_cleaner.store(enabled, Ordering::Relaxed),
        "pii" => state.pii_redactor.store(enabled, Ordering::Relaxed),
        "odoh" => state.odoh_enabled.store(enabled, Ordering::Relaxed),
        "webrtc" => state.webrtc_shield.store(enabled, Ordering::Relaxed),
        "ja3" => state.ja3_shuffle.store(enabled, Ordering::Relaxed),
        "sentinel" => state
            .hardware_sentinel_enabled
            .store(enabled, Ordering::Relaxed),
        "minimize_to_tray" => state.minimize_to_tray.store(enabled, Ordering::Relaxed),
        "hide_dock_when_closed" => state.hide_dock_when_closed.store(enabled, Ordering::Relaxed),
        "autostart" => {
            tokio::task::spawn_blocking(move || autostart::set_autostart(enabled))
                .await
                .map_err(|e| format!("Autostart worker failed: {}", e))??;
        }
        "remember_settings" => {
            state.remember_settings.store(enabled, Ordering::Relaxed);
            if !enabled {
                settings::delete_persisted_settings(&app)?;
            }
        }
        "upstream_proxy" => state
            .upstream_proxy_enabled
            .store(enabled, Ordering::Relaxed),
        _ => return Err(format!("Unknown feature: {}", feature)),
    }

    if let Ok(guard) = tray.0.lock() {
        if let Some(ref ctrl) = *guard {
            ctrl.sync_with_state(&state);
        }
    }

    let _ = settings::persist_if_enabled(&app, &state).await;

    state
        .log_event(
            "CONFIG_CHANGE",
            &format!("Module '{}' toggled to {}", feature, enabled),
            "User updated privacy module settings.",
            "localhost",
        )
        .await;

    Ok(())
}

#[tauri::command]
async fn set_chaff_intensity(
    app: tauri::AppHandle,
    intensity: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let val = match intensity.to_ascii_lowercase().as_str() {
        "ghost" => ChaffIntensity::Ghost,
        "smokescreen" => ChaffIntensity::Smokescreen,
        "heavyfog" | "heavy_fog" => ChaffIntensity::HeavyFog,
        _ => return Err("Invalid chaff intensity".into()),
    };

    {
        let mut guard = state.chaff_intensity.write().await;
        *guard = val;
    }

    let _ = settings::persist_if_enabled(&app, &state).await;

    state
        .log_event(
            "CHAFF_CONFIG",
            &format!("Chaff Engine Intensity set to {}", intensity),
            "Adjusted Poisson delay distribution and decoy density.",
            "localhost",
        )
        .await;

    Ok(())
}

#[tauri::command]
async fn set_dns_upstream(
    app: tauri::AppHandle,
    mode: String,
    custom_url: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<String, String> {
    let clean_mode = mode.trim().to_ascii_lowercase();
    let label = doh_pool.set_upstream_override(&clean_mode, &custom_url).await?;
    *state.dns_upstream_mode.write().await = clean_mode.clone();
    *state.custom_doh_url.write().await = custom_url.trim().to_string();
    *state.upstream_resolver.write().await = label.clone();

    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            "Updated Upstream DNS Resolver",
            &format!("DNS upstream switched to {}", label),
            "localhost",
        )
        .await;

    Ok(label)
}

#[tauri::command]
async fn set_upstream_proxy(
    app: tauri::AppHandle,
    enabled: bool,
    addr: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let trimmed = addr.trim().to_string();
    if enabled {
        let mut parts = trimmed.rsplitn(2, ':');
        let port_ok = parts
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .is_some();
        let host_ok = parts.next().map(|h| !h.is_empty()).unwrap_or(false);
        if !host_ok || !port_ok {
            return Err("Enter upstream SOCKS5 address as host:port (e.g. 127.0.0.1:9050)".to_string());
        }
    }

    state.upstream_proxy_enabled.store(enabled, Ordering::Relaxed);
    if !trimmed.is_empty() {
        *state.upstream_proxy_addr.write().await = trimmed.clone();
    }

    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            if enabled {
                "Enabled Upstream SOCKS5 Chaining"
            } else {
                "Disabled Upstream SOCKS5 Chaining"
            },
            &format!("Upstream SOCKS5 endpoint: {} (enabled={})", trimmed, enabled),
            &trimmed,
        )
        .await;

    Ok(())
}

#[tauri::command]
async fn check_for_updates() -> Result<updater::UpdateCheckResult, String> {
    updater::check_github_updates().await
}

#[tauri::command]
async fn install_update(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let info = updater::check_github_updates().await?;
    if !info.update_available {
        return Err(format!(
            "Already on the latest version (v{}).",
            info.current_version
        ));
    }
    let asset_url = info
        .asset_url
        .ok_or_else(|| "No compatible installer found for this platform.".to_string())?;
    let asset_name = info
        .asset_name
        .ok_or_else(|| "Missing installer filename.".to_string())?;

    let emit_app = app.clone();
    let (installer_path, sha256) = updater::download_and_verify_asset(
        &asset_url,
        &asset_name,
        info.asset_size,
        info.asset_sha256.as_deref(),
        move |progress| {
            let _ = emit_app.emit("update-progress", &progress);
        },
    )
    .await
    .map_err(|e| {
        let _ = app.emit(
            "update-progress",
            &updater::UpdateProgress {
                stage: "error".into(),
                downloaded_bytes: 0,
                total_bytes: 0,
                percent: 0,
                message: e.clone(),
            },
        );
        e
    })?;

    state
        .log_event(
            "APP_UPDATE",
            &format!("Verified update v{} ({})", info.latest_version, asset_name),
            &format!("SHA-256: {}…", &sha256[..16.min(sha256.len())]),
            "github.com",
        )
        .await;

    #[cfg(target_os = "macos")]
    {
        let _ = app.emit(
            "update-progress",
            &updater::UpdateProgress {
                stage: "installing".into(),
                downloaded_bytes: info.asset_size.unwrap_or(0),
                total_bytes: info.asset_size.unwrap_or(0),
                percent: 100,
                message: "Mounting & verifying macOS app bundle…".into(),
            },
        );

        let dmg_for_mount = installer_path.clone();
        let (mount_point, app_in_dmg) =
            tokio::task::spawn_blocking(move || updater::mount_and_verify_macos_dmg(&dmg_for_mount))
                .await
                .map_err(|e| format!("Mount task failed: {}", e))??;

        let target_app = updater::current_macos_app_bundle_path();

        // Cleanly disable OS system proxy before swapping & exiting so internet never drops
        let _ = tokio::task::spawn_blocking(disable_system_proxy).await;

        let _ = app.emit(
            "update-progress",
            &updater::UpdateProgress {
                stage: "restarting".into(),
                downloaded_bytes: info.asset_size.unwrap_or(0),
                total_bytes: info.asset_size.unwrap_or(0),
                percent: 100,
                message: format!(
                    "Installing v{} & restarting Ephemeral Privacy…",
                    info.latest_version
                ),
            },
        );

        if let Err(e) = updater::spawn_macos_swap_and_relaunch(
            &mount_point,
            &app_in_dmg,
            &target_app,
            &installer_path,
        ) {
            updater::detach_macos_dmg(&mount_point);
            return Err(e);
        }

        let exit_app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            exit_app.exit(0);
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            std::process::exit(0);
        });
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = tokio::task::spawn_blocking(disable_system_proxy).await;
        let _ = app.emit(
            "update-progress",
            &updater::UpdateProgress {
                stage: "restarting".into(),
                downloaded_bytes: info.asset_size.unwrap_or(0),
                total_bytes: info.asset_size.unwrap_or(0),
                percent: 100,
                message: "Launching installer…".into(),
            },
        );
        updater::launch_platform_installer(&installer_path)?;
        let exit_app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            exit_app.exit(0);
        });
        Ok(())
    }
}

#[tauri::command]
async fn enable_vpn_proxy_override(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<String, String> {
    let iface = tokio::task::spawn_blocking(|| enable_macos_vpn_proxy_override(1080))
        .await
        .map_err(|e| format!("Task join error: {}", e))??;
    state
        .log_event(
            "VPN_PROXY_ATTACHED",
            &format!("Attached fail-open PAC proxy to VPN ({})", iface),
            "Traffic now flows Browser -> Ephemeral Privacy (:1080 ad/tracker sinkhole) -> VPN tunnel, with automatic DIRECT fallback on exit.",
            "127.0.0.1",
        )
        .await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(iface)
}

#[tauri::command]
async fn reassert_system_proxy(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    if state.proxy_enabled.load(Ordering::Relaxed) {
        enable_system_proxy(1080)?;
        state
            .log_event(
                "SYSTEM_PROXY_ASSERTED",
                "OS Proxy Routing Re-asserted",
                "Ensured system proxy is actively routing network traffic through 127.0.0.1:1080",
                "127.0.0.1",
            )
            .await;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
async fn trigger_manual_chaff_burst(
    state: State<'_, Arc<AppState>>,
    decorrelator: State<'_, Arc<DecorrelatorEngine>>,
) -> Result<bool, String> {
    if !state.chaff_enabled.load(Ordering::Relaxed) {
        return Ok(false);
    }
    decorrelator.trigger_chaff_burst("MANUAL", "manual.chaff.trigger");
    state
        .log_event(
            "DNS_CHAFF",
            "Manual Chaff Smokescreen Triggered",
            "Dispatched synthetic query cluster across rotated DoH resolvers.",
            "manual.chaff.trigger",
        )
        .await;
    Ok(true)
}

#[tauri::command]
async fn trigger_panic(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
    tray: State<'_, Arc<ManagedTray>>,
) -> Result<String, String> {
    doh_pool.clear_cache().await;
    let msg = execute_panic_killswitch(state.inner().clone()).await?;
    if let Ok(guard) = tray.0.lock() {
        if let Some(ref ctrl) = *guard {
            ctrl.sync_with_state(&state);
        }
    }
    let _ = app.emit("privacy-state-changed", ());
    Ok(msg)
}

#[tauri::command]
fn get_allowlist_domains() -> Vec<String> {
    crate::dns::sinkhole::list_allowlist_domains()
}

#[tauri::command]
async fn add_allowlist_domain(
    app: tauri::AppHandle,
    domain: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<String>, String> {
    let added = crate::dns::sinkhole::add_allowlist_domain(&domain)?;
    doh_pool.clear_cache().await;
    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            "Added Site Exception (Allowlist)",
            &format!("Allowed '{}' & subdomains through ad/tracker filter.", added),
            &added,
        )
        .await;
    Ok(crate::dns::sinkhole::list_allowlist_domains())
}

#[tauri::command]
async fn remove_allowlist_domain(
    app: tauri::AppHandle,
    domain: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<String>, String> {
    crate::dns::sinkhole::remove_allowlist_domain(&domain);
    doh_pool.clear_cache().await;
    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            "Removed Site Exception (Allowlist)",
            &format!("Restored default tracker filtering for '{}'.", domain),
            &domain,
        )
        .await;
    Ok(crate::dns::sinkhole::list_allowlist_domains())
}

#[tauri::command]
fn get_custom_blocklist_domains() -> Vec<String> {
    crate::dns::sinkhole::list_custom_block_domains()
}

#[tauri::command]
async fn add_custom_block_domain(
    app: tauri::AppHandle,
    domain: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<String>, String> {
    let added = crate::dns::sinkhole::add_custom_block_domain(&domain)?;
    doh_pool.clear_cache().await;
    state.blocklist_rules.store(
        crate::dns::sinkhole::total_blocklist_rules() as u64,
        Ordering::Relaxed,
    );
    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            "Added Custom Block Rule",
            &format!("Blocking '{}' & subdomains in local sinkhole.", added),
            &added,
        )
        .await;
    Ok(crate::dns::sinkhole::list_custom_block_domains())
}

#[tauri::command]
async fn remove_custom_block_domain(
    app: tauri::AppHandle,
    domain: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<String>, String> {
    crate::dns::sinkhole::remove_custom_block_domain(&domain);
    doh_pool.clear_cache().await;
    state.blocklist_rules.store(
        crate::dns::sinkhole::total_blocklist_rules() as u64,
        Ordering::Relaxed,
    );
    let _ = settings::persist_if_enabled(&app, &state).await;
    state
        .log_event(
            "CONFIG_CHANGE",
            "Removed Custom Block Rule",
            &format!("Removed '{}' from custom blocklist.", domain),
            &domain,
        )
        .await;
    Ok(crate::dns::sinkhole::list_custom_block_domains())
}

#[tauri::command]
async fn refresh_blocklists_now(
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<u64, String> {
    let total = crate::dns::sinkhole::sync_community_blocklists_once(state.inner().clone()).await?;
    doh_pool.clear_cache().await;
    Ok(total)
}

#[tauri::command]
fn get_filter_lists() -> Vec<crate::dns::sinkhole::FilterListSource> {
    crate::dns::sinkhole::list_filter_lists()
}

#[tauri::command]
async fn toggle_filter_list(
    app: tauri::AppHandle,
    id: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<crate::dns::sinkhole::FilterListSource>, String> {
    crate::dns::sinkhole::toggle_filter_list(&id, enabled)?;
    let _ = settings::persist_if_enabled(&app, &state).await;
    let _ = crate::dns::sinkhole::sync_community_blocklists_once(state.inner().clone()).await;
    doh_pool.clear_cache().await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(crate::dns::sinkhole::list_filter_lists())
}

#[tauri::command]
async fn add_filter_list(
    app: tauri::AppHandle,
    name: String,
    url: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<crate::dns::sinkhole::FilterListSource>, String> {
    crate::dns::sinkhole::add_filter_list(&name, &url)?;
    let _ = settings::persist_if_enabled(&app, &state).await;
    let _ = crate::dns::sinkhole::sync_community_blocklists_once(state.inner().clone()).await;
    doh_pool.clear_cache().await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(crate::dns::sinkhole::list_filter_lists())
}

#[tauri::command]
async fn remove_filter_list(
    app: tauri::AppHandle,
    id: String,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<crate::dns::sinkhole::FilterListSource>, String> {
    crate::dns::sinkhole::remove_filter_list(&id)?;
    let _ = settings::persist_if_enabled(&app, &state).await;
    let _ = crate::dns::sinkhole::sync_community_blocklists_once(state.inner().clone()).await;
    doh_pool.clear_cache().await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(crate::dns::sinkhole::list_filter_lists())
}

#[tauri::command]
async fn reset_default_filter_lists(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<Vec<crate::dns::sinkhole::FilterListSource>, String> {
    crate::dns::sinkhole::reset_default_filter_lists();
    let _ = settings::persist_if_enabled(&app, &state).await;
    let _ = crate::dns::sinkhole::sync_community_blocklists_once(state.inner().clone()).await;
    doh_pool.clear_cache().await;
    let _ = app.emit("privacy-state-changed", ());
    Ok(crate::dns::sinkhole::list_filter_lists())
}

#[tauri::command]
fn sanitize_url_input(raw: String) -> Option<String> {
    crate::privacy::clipboard::sanitize_url(&raw)
}

#[tauri::command]
fn redact_pii_prompt(prompt: String) -> RedactionResult {
    redact_pii(&prompt)
}

#[tauri::command]
fn restore_pii_prompt(prompt: String, token_map: HashMap<String, String>) -> String {
    restore_pii(&prompt, &token_map)
}

#[tauri::command]
fn get_os_telemetry_list() -> Vec<OsTelemetryItem> {
    get_telemetry_profiles()
}

#[tauri::command]
async fn run_privacy_audit(
    state: State<'_, Arc<AppState>>,
    doh_pool: State<'_, DohPool>,
) -> Result<PrivacyAuditReport, String> {
    Ok(run_full_privacy_audit(state.inner().clone(), doh_pool.inner().clone()).await)
}

#[tauri::command]
async fn get_hardware_status() -> Result<HardwareStatus, String> {
    tokio::task::spawn_blocking(probe_hardware_state)
        .await
        .map_err(|e| format!("Hardware probe failed: {}", e))
}

extern "C" fn atexit_cleanup() {
    let _ = disable_system_proxy();
}

pub fn run() {
    // 1. Register atexit handler so proxy is always restored on any process exit
    unsafe {
        libc::atexit(atexit_cleanup);
    }

    // 2. Register panic hook to restore direct connection on panic
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = disable_system_proxy();
        default_hook(panic_info);
    }));

    let app_state = Arc::new(AppState::new());
    let doh_pool = DohPool::new();
    let decorrelator = Arc::new(DecorrelatorEngine::new(app_state.clone(), doh_pool.clone()));
    let managed_tray = Arc::new(ManagedTray(Mutex::new(None)));

    let state_for_setup = app_state.clone();
    let decorrelator_for_setup = decorrelator.clone();
    let doh_pool_for_manage = doh_pool.clone();
    let tray_for_setup = managed_tray.clone();
    let state_for_window = app_state.clone();
    let state_for_run = app_state.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(state_for_setup)
        .manage(decorrelator_for_setup)
        .manage(doh_pool_for_manage)
        .manage(managed_tray)
        .on_window_event(move |window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if state_for_window.minimize_to_tray.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let app_handle = window.app_handle().clone();
                    let hide_dock = state_for_window
                        .hide_dock_when_closed
                        .load(Ordering::Relaxed);
                    #[cfg(target_os = "macos")]
                    if hide_dock {
                        println!("[TRAY] Window closed — hiding Dock icon and unloading UI to free WebKit RAM (menu bar shield stays active).");
                        let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
                    } else {
                        println!("[TRAY] Window closed — unloading UI to free WebKit RAM (menu bar shield stays active).");
                    }
                    #[cfg(not(target_os = "macos"))]
                    let _ = hide_dock;
                    // Destroy the WebviewWindow so the WKWebView/WebKit renderer frees its RAM
                    // immediately; tray::show_main_window recreates it on demand.
                    let w = window.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = w.destroy();
                    });
                } else {
                    println!("[SHUTDOWN] Window close requested, restoring direct connection...");
                    state_for_window.app_quitting.store(true, Ordering::Relaxed);
                    let _ = disable_system_proxy();
                    window.app_handle().exit(0);
                }
            }
            if let tauri::WindowEvent::Destroyed = event {
                if state_for_window.app_quitting.load(Ordering::Relaxed) {
                    let _ = disable_system_proxy();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_privacy_status,
            get_privacy_metrics,
            get_recent_events,
            clear_recent_events,
            get_top_blocked_domains,
            apply_privacy_profile,
            toggle_feature,
            reassert_system_proxy,
            enable_vpn_proxy_override,
            set_chaff_intensity,
            set_dns_upstream,
            set_upstream_proxy,
            check_for_updates,
            install_update,
            trigger_manual_chaff_burst,
            trigger_panic,
            sanitize_url_input,
            redact_pii_prompt,
            restore_pii_prompt,
            get_os_telemetry_list,
            run_privacy_audit,
            get_hardware_status,
            get_allowlist_domains,
            add_allowlist_domain,
            remove_allowlist_domain,
            get_custom_blocklist_domains,
            add_custom_block_domain,
            remove_custom_block_domain,
            refresh_blocklists_now,
            get_filter_lists,
            toggle_filter_list,
            add_filter_list,
            remove_filter_list,
            reset_default_filter_lists
        ])
        .setup(move |app| {
            // Load opt-in persisted preferences if user previously enabled `remember_settings`
            tauri::async_runtime::block_on(settings::load_persisted_settings(
                app.handle(),
                &app_state,
                &doh_pool,
            ));

            // Initialize Menu Bar / System Tray Companion
            match setup_tray(app.handle(), app_state.clone(), decorrelator.clone()) {
                Ok(ctrl) => {
                    if let Ok(mut guard) = tray_for_setup.0.lock() {
                        *guard = Some(ctrl);
                    }
                }
                Err(e) => {
                    eprintln!("Warning: could not initialize tray icon: {}", e);
                }
            }

            // Pre-warm ODoH target public keys in the background so first request is fast
            let odoh_prewarm = doh_pool.odoh.clone();
            let prewarm_ja3 = app_state.ja3_shuffle.load(Ordering::Relaxed);
            tauri::async_runtime::spawn(async move {
                odoh_prewarm.prewarm_routes(prewarm_ja3).await;
            });

            let dns_server = DnsServer::new(
                app_state.clone(),
                doh_pool.clone(),
                decorrelator.clone(),
            );
            let proxy_server = ProxyServer::new(
                app_state.clone(),
                decorrelator.clone(),
                doh_pool.clone(),
            );

            // Spawn Background DNS Server with auto-port fallback (5300, 1053, etc.)
            tauri::async_runtime::spawn(async move {
                if let Err(e) = dns_server.run_auto().await {
                    eprintln!("DNS Server error: {}", e);
                }
            });

            // Spawn Background Proxy Server on 127.0.0.1:1080 within Tauri async runtime
            let proxy_bind: SocketAddr = "127.0.0.1:1080".parse().unwrap();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = proxy_server.run(proxy_bind).await {
                    eprintln!("Proxy Server error: {}", e);
                }
            });

            let sig_state = app_state.clone();
            async fn graceful_signal_shutdown(app: tauri::AppHandle, state: Arc<AppState>) {
                state.app_quitting.store(true, Ordering::Relaxed);
                let _ = tokio::task::spawn_blocking(disable_system_proxy).await;
                app.exit(0);
                // Ensure prompt termination even if an idle headless/webview loop refuses to pump Exit
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                std::process::exit(0);
            }

            // Register graceful termination cleanup BEFORE configuring system proxies so even an
            // early SIGINT/SIGTERM/SIGHUP always restores every touched Wi-Fi / VPN proxy.
            let sig_int_app = app.handle().clone();
            let sig_int_state = sig_state.clone();
            tauri::async_runtime::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    graceful_signal_shutdown(sig_int_app, sig_int_state).await;
                }
            });

            #[cfg(unix)]
            {
                let sig_term_app = app.handle().clone();
                let sig_term_state = sig_state.clone();
                tauri::async_runtime::spawn(async move {
                    use tokio::signal::unix::{signal, SignalKind};
                    if let Ok(mut term) = signal(SignalKind::terminate()) {
                        term.recv().await;
                        graceful_signal_shutdown(sig_term_app, sig_term_state).await;
                    }
                });

                let sig_hup_app = app.handle().clone();
                let sig_hup_state = sig_state.clone();
                tauri::async_runtime::spawn(async move {
                    use tokio::signal::unix::{signal, SignalKind};
                    if let Ok(mut hup) = signal(SignalKind::hangup()) {
                        hup.recv().await;
                        graceful_signal_shutdown(sig_hup_app, sig_hup_state).await;
                    }
                });
            }

            // Automatically configure OS system proxy on startup (non-blocking) if enabled
            if app_state.proxy_enabled.load(Ordering::Relaxed) {
                let startup_proxy_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    match tokio::task::spawn_blocking(|| enable_system_proxy(1080)).await {
                        Ok(Ok(())) => {
                            println!("[SYSTEM] Configured OS proxy to 127.0.0.1:1080");
                            let _ = startup_proxy_app.emit("privacy-state-changed", ());
                        }
                        Ok(Err(e)) => {
                            eprintln!("Warning: could not set OS system proxy on startup: {}", e);
                        }
                        Err(e) => {
                            eprintln!("Warning: startup proxy task failed: {}", e);
                        }
                    }
                });
            }

            // Watchdog: when a VPN connects or the primary network interface changes, macOS can
            // switch `PrimaryService` to a VPN `utun` interface whose proxy was off. Re-apply
            // `127.0.0.1:1080` automatically so ad/tracker blocking stays active over the VPN.
            #[cfg(target_os = "macos")]
            {
                let watchdog_state = app_state.clone();
                let watchdog_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let mut override_warned = false;
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(8));
                    interval.tick().await; // skip immediate tick right after startup
                    loop {
                        interval.tick().await;
                        if !watchdog_state.proxy_enabled.load(Ordering::Relaxed) {
                            override_warned = false;
                            continue;
                        }
                        let active = tokio::task::spawn_blocking(|| is_system_proxy_active(1080))
                            .await
                            .unwrap_or(true);
                        if active {
                            if override_warned {
                                override_warned = false;
                                let _ = watchdog_app.emit("privacy-state-changed", ());
                            }
                            continue;
                        }

                        // Proxy disappeared from global scutil state (e.g. VPN connected) — re-apply
                        let recovered = tokio::task::spawn_blocking(|| {
                            let _ = enable_system_proxy(1080);
                            is_system_proxy_active(1080)
                        })
                        .await
                        .unwrap_or(false);

                        if recovered {
                            override_warned = false;
                            watchdog_state
                                .log_event(
                                    "SYSTEM_PROXY",
                                    "Re-applied proxy after VPN / network switch",
                                    "Kept 127.0.0.1:1080 active on the new primary / VPN service.",
                                    "127.0.0.1",
                                )
                                .await;
                            let _ = watchdog_app.emit("privacy-state-changed", ());
                        } else if !override_warned {
                            override_warned = true;
                            watchdog_state
                                .log_event(
                                    "VPN_PROXY_OVERRIDE",
                                    "VPN is overriding macOS global proxy",
                                    "Your VPN tunnel took over system proxy settings. Set HTTP/HTTPS proxy to 127.0.0.1:1080 in your browser (or disable VPN split-DNS/override) to keep ad blocking active while on VPN.",
                                    "127.0.0.1",
                                )
                                .await;
                            let _ = watchdog_app.emit("privacy-state-changed", ());
                        }
                    }
                });
            }

            // Start background clipboard monitor (uses thread::spawn internally)
            start_clipboard_monitor(app_state.clone());

            // Start Hardware Snooping Sentinel (Camera & Microphone watchdog)
            start_hardware_sentinel(app_state.clone());

            // Sync community ad/tracker blocklists strictly into volatile RAM
            crate::dns::sinkhole::spawn_blocklist_sync(app_state.clone());

            // Log startup
            let state_clone = app_state.clone();
            tauri::async_runtime::spawn(async move {
                state_clone
                    .log_event(
                        "SYSTEM_STARTUP",
                        "Ephemeral Privacy Suite Initialized",
                        "Proxy :1080, ODoH Relay DNS :5300, WebRTC Shield & Hardware Watchdog active.",
                        "127.0.0.1",
                    )
                    .await;
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(move |app_handle, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                crate::tray::show_main_window(app_handle);
            }
            tauri::RunEvent::ExitRequested { api, .. } => {
                // Destroying the window to free WebKit RAM triggers ExitRequested when no windows
                // remain; keep the background proxy/DNS/tray daemon running unless actually quitting.
                if state_for_run.minimize_to_tray.load(Ordering::Relaxed)
                    && !state_for_run.app_quitting.load(Ordering::Relaxed)
                {
                    api.prevent_exit();
                } else {
                    let _ = disable_system_proxy();
                    println!("[SYSTEM] Reset OS proxy to direct connection on exit.");
                }
            }
            tauri::RunEvent::Exit => {
                let _ = disable_system_proxy();
                println!("[SYSTEM] Reset OS proxy to direct connection on exit.");
            }
            _ => {
                let _ = app_handle;
            }
        });
}
