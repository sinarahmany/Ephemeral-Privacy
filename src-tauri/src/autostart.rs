use std::path::PathBuf;

#[cfg(target_os = "macos")]
fn plist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join("com.ephemeral.privacy.plist"),
    )
}

#[cfg(target_os = "linux")]
fn desktop_entry_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("autostart")
            .join("ephemeral-privacy.desktop"),
    )
}

/// Checks whether Launch at Login is currently configured for the current OS user.
pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        plist_path().map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        desktop_entry_path().map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "EphemeralPrivacy",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

/// Enables or disables Launch at Login for the current OS user without requiring admin privileges.
pub fn set_autostart(enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let path = plist_path().ok_or_else(|| "Could not determine HOME directory".to_string())?;
        if !enabled {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("Failed removing LaunchAgent: {}", e))?;
            }
            return Ok(false);
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed locating current executable: {}", e))?;
        let exe_str = exe.to_string_lossy();
        let escaped_exe = exe_str
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating LaunchAgents directory: {}", e))?;
        }

        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ephemeral.privacy</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#,
            escaped_exe
        );

        std::fs::write(&path, plist)
            .map_err(|e| format!("Failed writing LaunchAgent plist: {}", e))?;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    {
        let path = desktop_entry_path()
            .ok_or_else(|| "Could not determine HOME directory".to_string())?;
        if !enabled {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("Failed removing autostart entry: {}", e))?;
            }
            return Ok(false);
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed locating current executable: {}", e))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating autostart directory: {}", e))?;
        }
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Ephemeral Privacy\nExec=\"{}\"\nX-GNOME-Autostart-enabled=true\n",
            exe.to_string_lossy()
        );
        std::fs::write(&path, desktop)
            .map_err(|e| format!("Failed writing autostart desktop file: {}", e))?;
        Ok(true)
    }

    #[cfg(target_os = "windows")]
    {
        if !enabled {
            let _ = std::process::Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "EphemeralPrivacy",
                    "/f",
                ])
                .output();
            return Ok(false);
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed locating current executable: {}", e))?;
        let quoted = format!("\"{}\"", exe.to_string_lossy());
        let status = std::process::Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "EphemeralPrivacy",
                "/t",
                "REG_SZ",
                "/d",
                &quoted,
                "/f",
            ])
            .status()
            .map_err(|e| format!("Failed updating Windows Run key: {}", e))?;
        if !status.success() {
            return Err("Windows registry update failed".to_string());
        }
        Ok(true)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = enabled;
        Err("Launch at Login is not supported on this OS".to_string())
    }
}
