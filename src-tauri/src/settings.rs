use crate::dns::doh_pool::DohPool;
use crate::dns::sinkhole;
use crate::state::{AppState, ChaffIntensity};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Manager};

/// Opt-in persisted preferences ONLY (never logs, visited domains, or metrics).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSettings {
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
    #[serde(default = "default_true")]
    pub hide_dock_when_closed: bool,
    pub chaff_intensity: String,
    pub dns_upstream_mode: String,
    pub custom_doh_url: String,
    pub upstream_proxy_enabled: bool,
    pub upstream_proxy_addr: String,
    pub allowlist_domains: Vec<String>,
    pub custom_blocklist_domains: Vec<String>,
    #[serde(default)]
    pub filter_lists: Option<Vec<sinkhole::FilterListSource>>,
}

fn default_true() -> bool {
    true
}

fn settings_file_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join("settings.json"))
}

pub fn has_saved_settings(app: &AppHandle) -> bool {
    settings_file_path(app).map(|p| p.exists()).unwrap_or(false)
}

/// Loads opt-in persisted preferences on startup if `settings.json` exists.
pub async fn load_persisted_settings(
    app: &AppHandle,
    state: &AppState,
    doh_pool: &DohPool,
) -> bool {
    let Some(path) = settings_file_path(app) else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(cfg) = serde_json::from_str::<PersistedSettings>(&raw) else {
        return false;
    };

    state.remember_settings.store(true, Ordering::Relaxed);
    state.proxy_enabled.store(cfg.proxy_enabled, Ordering::Relaxed);
    state.dns_enabled.store(cfg.dns_enabled, Ordering::Relaxed);
    state.chaff_enabled.store(cfg.chaff_enabled, Ordering::Relaxed);
    state
        .sni_fragmentation
        .store(cfg.sni_fragmentation, Ordering::Relaxed);
    state
        .clipboard_cleaner
        .store(cfg.clipboard_cleaner, Ordering::Relaxed);
    state.pii_redactor.store(cfg.pii_redactor, Ordering::Relaxed);
    state.odoh_enabled.store(cfg.odoh_enabled, Ordering::Relaxed);
    state.webrtc_shield.store(cfg.webrtc_shield, Ordering::Relaxed);
    state.ja3_shuffle.store(cfg.ja3_shuffle, Ordering::Relaxed);
    state
        .hardware_sentinel_enabled
        .store(cfg.hardware_sentinel_enabled, Ordering::Relaxed);
    state
        .minimize_to_tray
        .store(cfg.minimize_to_tray, Ordering::Relaxed);
    state
        .hide_dock_when_closed
        .store(cfg.hide_dock_when_closed, Ordering::Relaxed);

    let intensity = match cfg.chaff_intensity.to_ascii_lowercase().as_str() {
        "ghost" => ChaffIntensity::Ghost,
        "heavyfog" | "heavy_fog" => ChaffIntensity::HeavyFog,
        _ => ChaffIntensity::Smokescreen,
    };
    *state.chaff_intensity.write().await = intensity;

    *state.dns_upstream_mode.write().await = cfg.dns_upstream_mode.clone();
    *state.custom_doh_url.write().await = cfg.custom_doh_url.clone();
    let _ = doh_pool
        .set_upstream_override(&cfg.dns_upstream_mode, &cfg.custom_doh_url)
        .await;

    state
        .upstream_proxy_enabled
        .store(cfg.upstream_proxy_enabled, Ordering::Relaxed);
    if !cfg.upstream_proxy_addr.trim().is_empty() {
        *state.upstream_proxy_addr.write().await = cfg.upstream_proxy_addr.clone();
    }

    for dom in &cfg.allowlist_domains {
        let _ = sinkhole::add_allowlist_domain(dom);
    }
    for dom in &cfg.custom_blocklist_domains {
        let _ = sinkhole::add_custom_block_domain(dom);
    }
    if let Some(lists) = cfg.filter_lists {
        sinkhole::replace_filter_lists(lists);
    }
    state
        .blocklist_rules
        .store(sinkhole::total_blocklist_rules() as u64, Ordering::Relaxed);

    true
}

/// Saves preferences to `settings.json` only when opt-in `remember_settings` is ON.
pub async fn persist_if_enabled(app: &AppHandle, state: &AppState) -> Result<(), String> {
    if !state.remember_settings.load(Ordering::Relaxed) {
        return Ok(());
    }
    let path = settings_file_path(app)
        .ok_or_else(|| "Could not locate app config directory".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating config dir: {}", e))?;
    }

    let intensity = match *state.chaff_intensity.read().await {
        ChaffIntensity::Ghost => "Ghost",
        ChaffIntensity::Smokescreen => "Smokescreen",
        ChaffIntensity::HeavyFog => "HeavyFog",
    }
    .to_string();

    let cfg = PersistedSettings {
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
        chaff_intensity: intensity,
        dns_upstream_mode: state.dns_upstream_mode.read().await.clone(),
        custom_doh_url: state.custom_doh_url.read().await.clone(),
        upstream_proxy_enabled: state.upstream_proxy_enabled.load(Ordering::Relaxed),
        upstream_proxy_addr: state.upstream_proxy_addr.read().await.clone(),
        allowlist_domains: sinkhole::list_allowlist_domains(),
        custom_blocklist_domains: sinkhole::list_custom_block_domains(),
        filter_lists: Some(sinkhole::list_filter_lists()),
    };

    let json = serde_json::to_string_pretty(&cfg)
        .map_err(|e| format!("Failed serializing settings: {}", e))?;
    std::fs::write(&path, json).map_err(|e| format!("Failed writing settings.json: {}", e))?;
    Ok(())
}

/// Immediately deletes `settings.json` when the user disables opt-in persistence.
pub fn delete_persisted_settings(app: &AppHandle) -> Result<(), String> {
    if let Some(path) = settings_file_path(app) {
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("Failed removing settings.json: {}", e))?;
        }
    }
    Ok(())
}
