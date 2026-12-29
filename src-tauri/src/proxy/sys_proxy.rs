use sysproxy::Sysproxy;

#[cfg(target_os = "macos")]
static CONFIGURED_MACOS_SERVICES: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "macos")]
fn configured_services() -> &'static std::sync::Mutex<Vec<String>> {
    CONFIGURED_MACOS_SERVICES.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

const PROXY_BYPASS_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "169.254.0.0/16",
];

#[cfg(target_os = "macos")]
fn list_macos_services() -> Vec<String> {
    let mut services = Vec::new();
    if let Ok(output) = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    {
        if let Ok(stdout) = std::str::from_utf8(&output.stdout) {
            for line in stdout.lines() {
                let service = line.trim();
                if service.is_empty()
                    || service.starts_with('*')
                    || service.contains("denotes that")
                {
                    continue;
                }
                services.push(service.to_string());
            }
        }
    }
    services
}

#[cfg(target_os = "macos")]
fn macos_service_has_active_ipv4(service: &str) -> bool {
    let Ok(output) = std::process::Command::new("networksetup")
        .args(["-getinfo", service])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(ip) = trimmed.strip_prefix("IP address:") {
            let ip = ip.trim();
            if !ip.is_empty() && !ip.eq_ignore_ascii_case("none") && ip != "0.0.0.0" {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn macos_configure_service_proxy(service: &str, port: u16) -> bool {
    let port_str = port.to_string();
    // `-setwebproxy`, `-setsecurewebproxy`, and `-setsocksfirewallproxy` automatically
    // enable the proxy state on macOS, avoiding 3 redundant `networksetup` invocations per service.
    let ok_http = std::process::Command::new("networksetup")
        .args(["-setwebproxy", service, "127.0.0.1", &port_str])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let ok_https = std::process::Command::new("networksetup")
        .args(["-setsecurewebproxy", service, "127.0.0.1", &port_str])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::process::Command::new("networksetup")
        .args(["-setsocksfirewallproxy", service, "127.0.0.1", &port_str])
        .output();

    let mut bypass_args = vec!["-setproxybypassdomains", service];
    bypass_args.extend(PROXY_BYPASS_DOMAINS.iter().copied());
    let _ = std::process::Command::new("networksetup")
        .args(&bypass_args)
        .output();

    ok_http || ok_https
}

#[cfg(target_os = "macos")]
fn macos_scutil_run(commands: &str) -> Option<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(commands.as_bytes());
    }
    let output = child.wait_with_output().ok()?;
    String::from_utf8(output.stdout).ok()
}

/// Discovers macOS VPN / tunnel network services (e.g. Surfshark, ProtonVPN, Tailscale, WireGuard)
/// via `scutil` (`Type : VPN` / `PPP` / `IPSec`) plus the currently active `PrimaryService`.
/// Without configuring these services, turning on a VPN switches macOS's `PrimaryService` to a
/// service with Proxy=Off, causing browsers to bypass `127.0.0.1:1080`.
#[cfg(target_os = "macos")]
fn list_macos_vpn_and_primary_services(all_services: &[String]) -> Vec<String> {
    let mut results = Vec::new();

    // 1. Query scutil for all service UUIDs + PrimaryService
    let mut uuids: Vec<String> = Vec::new();
    let mut primary_uuid: Option<String> = None;

    if let Some(out) = macos_scutil_run(
        "list Setup:/Network/Service/.*/Interface\nshow State:/Network/Global/IPv4\n",
    ) {
        for line in out.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.split("Setup:/Network/Service/").nth(1) {
                if let Some(uuid) = rest.strip_suffix("/Interface") {
                    if !uuid.is_empty() && !uuids.iter().any(|u| u == uuid) {
                        uuids.push(uuid.to_string());
                    }
                }
            } else if let Some(val) = trimmed.strip_prefix("PrimaryService :") {
                let id = val.trim();
                if !id.is_empty() {
                    primary_uuid = Some(id.to_string());
                }
            }
        }
    }

    if let Some(ref p) = primary_uuid {
        if !uuids.iter().any(|u| u == p) {
            uuids.push(p.clone());
        }
    }

    // 2. Batch-inspect all discovered service UUIDs in a single `scutil` call
    if !uuids.is_empty() {
        let mut script = String::new();
        for uuid in &uuids {
            script.push_str(&format!(
                "show Setup:/Network/Service/{}\nshow Setup:/Network/Service/{}/Interface\n",
                uuid, uuid
            ));
        }

        if let Some(out) = macos_scutil_run(&script) {
            // Each `show` prints a `<dictionary> { ... }` (or `No such key`).
            // Parse sequentially in pairs: (service dict, interface dict).
            let mut blocks: Vec<String> = Vec::new();
            let mut current = String::new();
            let mut in_dict = false;
            for line in out.lines() {
                let t = line.trim();
                if t.starts_with("<dictionary>") {
                    in_dict = true;
                    current.clear();
                } else if in_dict && t == "}" {
                    in_dict = false;
                    blocks.push(std::mem::take(&mut current));
                } else if in_dict {
                    current.push_str(t);
                    current.push('\n');
                } else if t.contains("No such key") {
                    blocks.push(String::new());
                }
            }

            for (idx, uuid) in uuids.iter().enumerate() {
                let svc_block = blocks.get(idx * 2).map(String::as_str).unwrap_or("");
                let iface_block = blocks.get(idx * 2 + 1).map(String::as_str).unwrap_or("");

                let name = svc_block
                    .lines()
                    .find_map(|l| l.strip_prefix("UserDefinedName :"))
                    .map(|s| s.trim().to_string());

                let iface_type = iface_block
                    .lines()
                    .find_map(|l| l.strip_prefix("Type :"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();

                let iface_subtype = iface_block
                    .lines()
                    .find_map(|l| l.strip_prefix("SubType :"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();

                let is_primary = primary_uuid.as_deref() == Some(uuid.as_str());
                let is_vpn = matches!(iface_type.as_str(), "vpn" | "ppp" | "ipsec")
                    || iface_subtype.contains("vpn")
                    || iface_subtype.contains("wireguard")
                    || iface_subtype.contains("tailscale")
                    || iface_subtype.contains("openvpn");

                if (is_vpn || is_primary) && name.is_some() {
                    let n = name.unwrap();
                    if all_services.iter().any(|s| s == &n) && !results.contains(&n) {
                        results.push(n);
                    }
                }
            }
        }
    }

    // 3. Name-based fallback for VPN services if scutil didn't list them
    const VPN_KEYWORDS: &[&str] = &[
        "vpn",
        "wireguard",
        "tailscale",
        "mullvad",
        "proton",
        "surfshark",
        "nord",
        "expressvpn",
        "openvpn",
        "warp",
        "zerotier",
        "ikev2",
        "l2tp",
    ];
    for svc in all_services {
        let lower = svc.to_ascii_lowercase();
        if VPN_KEYWORDS.iter().any(|kw| lower.contains(kw)) && !results.contains(svc) {
            results.push(svc.clone());
        }
    }

    results
}

pub fn enable_system_proxy(port: u16) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let services = list_macos_services();
        let mut active_targets: Vec<String> = services
            .iter()
            .filter(|svc| macos_service_has_active_ipv4(svc))
            .cloned()
            .collect();

        // Also include all VPN / tunnel services and the active PrimaryService so turning on a
        // VPN (Surfshark, ProtonVPN, Tailscale, WireGuard, etc.) keeps routing through :1080.
        for vpn_svc in list_macos_vpn_and_primary_services(&services) {
            if !active_targets.contains(&vpn_svc) {
                active_targets.push(vpn_svc);
            }
        }

        // Fallback to common physical interfaces if IPv4/VPN detection found none
        if active_targets.is_empty() {
            for svc in &services {
                let lower = svc.to_ascii_lowercase();
                if lower.contains("wi-fi")
                    || lower.contains("wifi")
                    || lower.contains("ethernet")
                    || lower.contains("usb")
                {
                    active_targets.push(svc.clone());
                }
            }
        }

        let mut configured_any = false;
        for svc in active_targets {
            if let Ok(mut guard) = configured_services().lock() {
                if !guard.contains(&svc) {
                    guard.push(svc.clone());
                }
            }
            if macos_configure_service_proxy(&svc, port) {
                configured_any = true;
            }
        }

        if configured_any {
            return Ok(());
        }
    }

    let proxy = Sysproxy {
        enable: true,
        host: "127.0.0.1".into(),
        port,
        bypass: PROXY_BYPASS_DOMAINS.join(","),
    };

    proxy
        .set_system_proxy()
        .map_err(|e| format!("Failed to configure OS system proxy: {}", e))?;

    Ok(())
}

/// Checks whether the OS system proxy is currently configured and enabled for `127.0.0.1:<port>`.
/// On macOS, `scutil --proxy` is the live global proxy dictionary that browsers actually consult;
/// if a VPN overrides `PrimaryService` with an unproxied interface, `scutil --proxy` reflects that
/// immediately instead of falsely reporting `true` from an inactive Wi-Fi entry.
pub fn is_system_proxy_active(port: u16) -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("scutil")
            .arg("--proxy")
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            let port_line = format!(": {}", port);
            let has_http = text.contains("HTTPEnable : 1")
                && text.contains("HTTPProxy : 127.0.0.1")
                && text.contains(&format!("HTTPPort {}", port_line));
            let has_https = text.contains("HTTPSEnable : 1")
                && text.contains("HTTPSProxy : 127.0.0.1")
                && text.contains(&format!("HTTPSPort {}", port_line));
            let pac_url = format!("http://127.0.0.1:{}/proxy.pac", port);
            let has_pac = text.contains("ProxyAutoConfigEnable : 1")
                && text.contains(&pac_url);
            return has_http || has_https || has_pac;
        }
        return false;
    }

    #[cfg(not(target_os = "macos"))]
    Sysproxy::get_system_proxy()
        .map(|p| p.enable && p.port == port && (p.host == "127.0.0.1" || p.host == "localhost"))
        .unwrap_or(false)
}

/// Detects when macOS's active `PrimaryInterface` is a dynamic VPN tunnel (e.g. `utun22` from
/// Surfshark, ProtonVPN, WireGuard, Mullvad) and returns `(PrimaryInterface, PrimaryServiceUUID)`.
pub fn detect_macos_vpn_override() -> Option<(String, String)> {
    #[cfg(target_os = "macos")]
    {
        let out = macos_scutil_run("show State:/Network/Global/IPv4\n")?;
        let mut iface: Option<String> = None;
        let mut service: Option<String> = None;
        for line in out.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("PrimaryInterface :") {
                iface = Some(v.trim().to_string());
            } else if let Some(v) = t.strip_prefix("PrimaryService :") {
                service = Some(v.trim().to_string());
            }
        }
        let iface = iface?;
        let service = service?;
        let lower = iface.to_ascii_lowercase();
        if lower.starts_with("utun") || lower.starts_with("ppp") || lower.starts_with("ipsec") {
            return Some((iface, service));
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Attaches the fail-open PAC proxy (`http://127.0.0.1:<port>/proxy.pac`) directly to the active
/// dynamic VPN `State:/Network/Service/<UUID>/Proxies` dictionary on macOS using a native macOS
/// administrator prompt (`osascript`). Because PAC falls back to `DIRECT` when Ephemeral Privacy
/// is closed, quitting the app never breaks VPN connectivity and requires no exit prompt.
pub fn enable_macos_vpn_proxy_override(port: u16) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let (iface, service_uuid) = detect_macos_vpn_override()
            .ok_or_else(|| "No active VPN tunnel (utun) detected.".to_string())?;

        if service_uuid.is_empty()
            || !service_uuid
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err("Invalid VPN service UUID from macOS SystemConfiguration.".to_string());
        }

        let pac_url = format!("http://127.0.0.1:{}/proxy.pac", port);
        // Safe shell script: only validated UUID + numeric port are interpolated.
        let shell_cmd = format!(
            "/usr/sbin/scutil <<'EOF'\nopen\nd.init\nd.add FTPPassive # 1\nd.add ProxyAutoConfigEnable # 1\nd.add ProxyAutoConfigURLString {}\nset State:/Network/Service/{}/Proxies\nquit\nEOF",
            pac_url, service_uuid
        );
        let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let apple_script = format!(
            "do shell script \"{}\" with administrator privileges",
            escaped
        );

        let output = std::process::Command::new("osascript")
            .args(["-e", &apple_script])
            .output()
            .map_err(|e| format!("Failed to invoke macOS authorization prompt: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "Authorization cancelled or failed.".to_string()
            } else {
                stderr
            });
        }

        if is_system_proxy_active(port) {
            Ok(iface)
        } else {
            Err("VPN service did not accept the PAC proxy update; try setting the PAC URL in your browser.".to_string())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = port;
        Err("VPN proxy override is only needed on macOS.".to_string())
    }
}

pub fn disable_system_proxy() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut targets: Vec<String> = configured_services()
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();

        if targets.is_empty() {
            // Cold reset fallback: cover active IPv4, Wi-Fi/Ethernet, and VPN services
            let all = list_macos_services();
            for svc in &all {
                let lower = svc.to_ascii_lowercase();
                if macos_service_has_active_ipv4(svc)
                    || lower.contains("wi-fi")
                    || lower.contains("wifi")
                    || lower.contains("ethernet")
                {
                    targets.push(svc.clone());
                }
            }
            for vpn_svc in list_macos_vpn_and_primary_services(&all) {
                if !targets.contains(&vpn_svc) {
                    targets.push(vpn_svc);
                }
            }
        }

        for service in &targets {
            let _ = std::process::Command::new("networksetup")
                .args(["-setwebproxystate", service, "off"])
                .output();
            let _ = std::process::Command::new("networksetup")
                .args(["-setsecurewebproxystate", service, "off"])
                .output();
            let _ = std::process::Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", service, "off"])
                .output();
        }
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
        let proxy = Sysproxy {
            enable: false,
            host: "127.0.0.1".into(),
            port: 1080,
            bypass: "".into(),
        };

        let _ = proxy.set_system_proxy();
        Ok(())
    }
}
