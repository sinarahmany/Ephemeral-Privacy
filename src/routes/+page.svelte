<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { openUrl } from "@tauri-apps/plugin-opener";
  import {
    Activity,
    AlertTriangle,
    Camera,
    Check,
    CheckCircle,
    ChevronDown,
    ChevronUp,
    Clock,
    Copy,
    Filter,
    Globe,
    Info,
    Lock,
    Mic,
    Play,
    Radio,
    RefreshCw,
    Search,
    ShieldAlert,
    ShieldCheck,
    Sliders,
    Trash2,
    Zap
  } from "@lucide/svelte";

  type NavSection = "overview" | "map" | "protections" | "audit" | "tools";
  type EventFilter = "all" | "alerts" | "network";
  type MapFilter = "all" | "protected" | "blocked" | "decoy";

  let activeSection = $state<NavSection>("overview");
  let eventFilter = $state<EventFilter>("all");
  let activeGlossary = $state<string | null>(null);
  let showTelemetryList = $state(false);
  let showVaultMap = $state(false);

  let status = $state({
    proxy_enabled: true,
    dns_enabled: true,
    chaff_enabled: true,
    sni_fragmentation: true,
    clipboard_cleaner: true,
    pii_redactor: true,
    odoh_enabled: true,
    webrtc_shield: true,
    ja3_shuffle: true,
    hardware_sentinel_enabled: true,
    minimize_to_tray: true,
    hide_dock_when_closed: true,
    autostart_enabled: false,
    remember_settings: false,
    dns_upstream_mode: "auto",
    custom_doh_url: "",
    upstream_proxy_enabled: false,
    upstream_proxy_addr: "127.0.0.1:9050",
    chaff_intensity: "Smokescreen",
    upstream_resolver: "ODoH Relay + Rotated DoH",
    os_proxy_active: true,
    vpn_override_interface: null as string | null,
    app_version: "0.2.0",
    active_profile: "everyday",
    profile_revert_at: 0,
  });

  let metrics = $state({
    queries_intercepted: 0,
    chaff_queries_sent: 0,
    trackers_blocked: 0,
    pii_sanitized: 0,
    sni_sliced_handshakes: 0,
    odoh_queries_relayed: 0,
    webrtc_leaks_blocked: 0,
    ja3_fingerprints_shuffled: 0,
    hardware_alerts_count: 0,
    blocklist_rules: 0,
    odoh_fallback_active: false,
    camera_active: false,
    mic_active: false,
    camera_apps: [] as string[],
    mic_apps: [] as string[],
  });

  interface PrivacyEvent {
    id: number;
    timestamp: number;
    category: string;
    title: string;
    details: string;
    target: string;
  }

  interface AuditCheckResult {
    id: string;
    name: string;
    status: "PASS" | "WARN" | "FAIL";
    points_earned: number;
    max_points: number;
    latency_ms: number;
    summary: string;
    proof: string;
  }

  interface PrivacyAuditReport {
    score: number;
    timestamp: number;
    checks: AuditCheckResult[];
  }

  interface OsItem {
    id: string;
    name: string;
    os: string;
    description: string;
    risk_level: string;
  }

  let recentEvents = $state<PrivacyEvent[]>([]);
  let telemetryList = $state<OsItem[]>([]);
  let auditReport = $state<PrivacyAuditReport | null>(null);

  let isAuditRunning = $state(false);
  let expandedAuditProofs = $state<Record<string, boolean>>({});
  let decoySentFeedback = $state(false);

  // Two-step inline emergency disconnect state (avoids disruptive modal confirm)
  let panicArmed = $state(false);
  let isPanicLoading = $state(false);
  let panicMessage = $state("");

  // Privacy Tools states
  let sandboxInput = $state(
    "Please review this code for user alex.morgan@fintech.io. Authorization: Bearer sk-ant-api03-9999888877776666555544443333222211110000. Customer card on file is 4532 0151 1283 0366."
  );
  let sandboxResult = $state<{
    sanitized_text: string;
    redactions_count: number;
    token_map: Record<string, string>;
  } | null>(null);
  let sandboxRestored = $state("");
  let copiedMasked = $state(false);

  let testUrlInput = $state(
    "https://store.example.com/item/4829?utm_source=facebook&utm_medium=cpc&utm_campaign=winter_sale&fbclid=IwAR29184712048124&gclid=Cj0KCQjwgJ8&ref_src=twsrc"
  );
  let testUrlCleaned = $state<string | null>(null);
  let copiedUrl = $state(false);

  // Custom Domain Rules (RAM-only allowlist & blocklist)
  let ruleMode = $state<"allow" | "block">("allow");
  let allowlistDomains = $state<string[]>([]);
  let customBlockDomains = $state<string[]>([]);
  let domainRuleInput = $state("");
  let domainRuleError = $state("");
  let isRefreshingFilters = $state(false);
  let filterRefreshNotice = $state("");

  // Auto-Updating Community & Custom Filter Lists
  interface FilterListSource {
    id: string;
    name: string;
    category: string;
    url: string;
    enabled: boolean;
    is_default: boolean;
    rule_count: number;
    last_updated: number;
    last_error: string | null;
  }
  let filterLists = $state<FilterListSource[]>([]);
  let newFilterName = $state("");
  let newFilterUrl = $state("");
  let newFilterError = $state("");
  let isMutatingFilterList = $state(false);

  // Browser Hardening Guide (QUIC / WebRTC UDP)
  let showBrowserHardening = $state(false);
  let copiedFlag = $state<string | null>(null);

  // Advanced Upstream DNS, SOCKS5 Chaining & Updates
  let hydratedAdvancedInputs = false;
  let customDohInput = $state("");
  let dnsUpstreamError = $state("");
  let dnsUpstreamNotice = $state("");
  let upstreamProxyInput = $state("127.0.0.1:9050");
  let upstreamProxyError = $state("");
  let upstreamProxyNotice = $state("");
  let isCheckingUpdates = $state(false);
  let updateStatus = $state<{
    current_version: string;
    latest_version: string;
    update_available: boolean;
    release_url: string;
    release_name: string;
    release_notes: string;
    asset_name: string | null;
    asset_url: string | null;
    asset_size: number | null;
    asset_sha256: string | null;
    can_install_in_app: boolean;
  } | null>(null);
  let updateNotice = $state("");
  let showUpdateModal = $state(false);
  let isInstallingUpdate = $state(false);
  let updateBannerDismissed = $state(false);
  let updateError = $state("");
  let updateProgress = $state<{
    stage: string;
    downloaded_bytes: number;
    total_bytes: number;
    percent: number;
    message: string;
  } | null>(null);

  // Live Feed Search, Quick Block/Allow, Profiles Countdown, Network Map & Worst Offenders
  let feedSearch = $state("");
  let quickActionFeedback = $state<Record<string, "blocked" | "allowed">>({});
  let topBlockedDomains = $state<Array<{ domain: string; count: number }>>([]);
  let mapFilter = $state<MapFilter>("all");
  let selectedMapDomain = $state<string | null>(null);
  let nowSec = $state(Math.floor(Date.now() / 1000));

  function isActionableDomain(target: string): boolean {
    const t = target.trim().toLowerCase();
    return (
      t.length >= 4 &&
      t.includes(".") &&
      !t.startsWith("http://") &&
      !t.startsWith("https://") &&
      !t.startsWith("ram://") &&
      !t.includes(" ") &&
      t !== "localhost" &&
      t !== "127.0.0.1" &&
      t !== "manual.chaff.trigger" &&
      t !== "tray.decoy.trigger"
    );
  }

  let profileCountdown = $derived.by(() => {
    if (!status.profile_revert_at || status.profile_revert_at <= nowSec) return "";
    const rem = status.profile_revert_at - nowSec;
    const mins = Math.floor(rem / 60);
    const secs = rem % 60;
    return `${mins}m ${secs.toString().padStart(2, "0")}s`;
  });

  let filteredEvents = $derived.by(() => {
    let list = recentEvents;
    if (eventFilter === "alerts") {
      list = list.filter((ev) =>
        ["TRACKER_BLOCKED", "WEBRTC_BLOCKED", "HARDWARE_ALERT", "PANIC_TRIGGERED"].includes(ev.category)
      );
    } else if (eventFilter === "network") {
      list = list.filter((ev) =>
        ["ODOH_RESOLVED", "DOH_RESOLVED", "SNI_FRAGMENTED", "DNS_CHAFF", "SEARCH_CHAFF", "UPSTREAM_CHAINED"].includes(ev.category)
      );
    }
    const q = feedSearch.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (ev) =>
          ev.target.toLowerCase().includes(q) ||
          ev.title.toLowerCase().includes(q) ||
          ev.details.toLowerCase().includes(q)
      );
    }
    return list;
  });

  interface NetworkMapNode {
    domain: string;
    kind: "protected" | "blocked" | "decoy";
    hits: number;
    lastTimestamp: number;
    x: number;
    y: number;
    label: string;
  }

  let networkMapNodes = $derived.by(() => {
    const byDomain = new Map<
      string,
      { kind: "protected" | "blocked" | "decoy"; hits: number; lastTimestamp: number }
    >();

    for (const item of topBlockedDomains) {
      byDomain.set(item.domain, { kind: "blocked", hits: item.count, lastTimestamp: nowSec });
    }

    for (const ev of recentEvents) {
      if (!isActionableDomain(ev.target)) continue;
      const dom = ev.target.trim().toLowerCase();
      let kind: "protected" | "blocked" | "decoy" = "protected";
      if (ev.category === "TRACKER_BLOCKED" || ev.category === "WEBRTC_BLOCKED") {
        kind = "blocked";
      } else if (ev.category === "DNS_CHAFF" || ev.category === "SEARCH_CHAFF") {
        kind = "decoy";
      }
      const existing = byDomain.get(dom);
      if (existing) {
        existing.hits = Math.max(existing.hits + 1, existing.hits);
        if (kind === "blocked") existing.kind = "blocked";
        existing.lastTimestamp = Math.max(existing.lastTimestamp, ev.timestamp);
      } else {
        byDomain.set(dom, { kind, hits: 1, lastTimestamp: ev.timestamp });
      }
    }

    let entries = Array.from(byDomain.entries()).map(([domain, info]) => ({ domain, ...info }));
    if (mapFilter !== "all") {
      entries = entries.filter((e) => e.kind === mapFilter);
    }
    entries.sort((a, b) => b.hits - a.hits || b.lastTimestamp - a.lastTimestamp);
    entries = entries.slice(0, 16);

    const cx = 410;
    const cy = 185;
    return entries.map((entry, idx): NetworkMapNode => {
      const inner = idx < 6;
      const ringCount = inner ? Math.min(entries.length, 6) : Math.max(entries.length - 6, 1);
      const ringIdx = inner ? idx : idx - 6;
      const angle = (ringIdx / ringCount) * Math.PI * 2 - Math.PI / 2 + (inner ? 0.25 : 0.55);
      const rx = inner ? 150 : 300;
      const ry = inner ? 88 : 148;
      const x = Math.round(cx + Math.cos(angle) * rx);
      const y = Math.round(cy + Math.sin(angle) * ry);
      const shortLabel = entry.domain.length > 22 ? entry.domain.slice(0, 20) + "…" : entry.domain;
      return {
        domain: entry.domain,
        kind: entry.kind,
        hits: entry.hits,
        lastTimestamp: entry.lastTimestamp,
        x,
        y,
        label: shortLabel,
      };
    });
  });

  let selectedNode = $derived.by(() => {
    if (!selectedMapDomain) return null;
    return networkMapNodes.find((n) => n.domain === selectedMapDomain) ?? null;
  });

  function formatCategoryBadge(category: string): { label: string; tone: string } {
    switch (category) {
      case "TRACKER_BLOCKED":
        return { label: "Blocked", tone: "bg-amber-500/10 text-amber-300 border-amber-500/25" };
      case "WEBRTC_BLOCKED":
        return { label: "IP Leak Stopped", tone: "bg-rose-500/15 text-rose-300 border-rose-500/30" };
      case "HARDWARE_ALERT":
        return { label: "Sensor Alert", tone: "bg-rose-500/20 text-rose-200 border-rose-500/40" };
      case "HARDWARE_CLEAR":
        return { label: "Sensor Idle", tone: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25" };
      case "ODOH_RESOLVED":
        return { label: "Double-Blind DNS", tone: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25" };
      case "DOH_RESOLVED":
        return { label: "Encrypted DNS", tone: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" };
      case "UPSTREAM_CHAINED":
        return { label: "SOCKS5 Chain", tone: "bg-cyan-500/15 text-cyan-200 border-cyan-500/30" };
      case "SNI_FRAGMENTED":
        return { label: "ISP Blinded", tone: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25" };
      case "DNS_CHAFF":
      case "SEARCH_CHAFF":
        return { label: "Decoy Noise", tone: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" };
      case "URL_SANITIZED":
        return { label: "Link Cleaned", tone: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25" };
      case "PRIVACY_AUDIT":
        return { label: "Security Check", tone: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" };
      default:
        return { label: "System", tone: "bg-white/[0.05] text-zinc-300 border-white/10" };
    }
  }

  async function fetchStatus() {
    try {
      const nextStatus = await invoke<typeof status>("get_privacy_status");
      status = nextStatus;
      if (!hydratedAdvancedInputs) {
        hydratedAdvancedInputs = true;
        customDohInput = nextStatus.custom_doh_url || "";
        upstreamProxyInput = nextStatus.upstream_proxy_addr || "127.0.0.1:9050";
      }
      metrics = await invoke("get_privacy_metrics");
      recentEvents = await invoke("get_recent_events");
      topBlockedDomains = await invoke("get_top_blocked_domains");
    } catch (e) {
      console.error("Failed fetching privacy status:", e);
    }
  }

  async function handleApplyProfile(profile: "everyday" | "stealth" | "call_mode") {
    try {
      await invoke("apply_privacy_profile", {
        profile,
        durationMins: profile === "call_mode" ? 30 : null
      });
      await fetchStatus();
    } catch (e) {
      console.error("Failed applying profile:", e);
    }
  }

  async function handleClearFeed() {
    try {
      await invoke("clear_recent_events");
      recentEvents = [];
    } catch (e) {
      console.error("Failed clearing feed:", e);
    }
  }

  async function handleQuickDomainAction(domain: string, action: "block" | "allow") {
    try {
      if (action === "block") {
        customBlockDomains = await invoke<string[]>("add_custom_block_domain", { domain });
      } else {
        allowlistDomains = await invoke<string[]>("add_allowlist_domain", { domain });
      }
      quickActionFeedback = {
        ...quickActionFeedback,
        [domain]: action === "block" ? "blocked" : "allowed",
      };
      setTimeout(() => {
        const next = { ...quickActionFeedback };
        delete next[domain];
        quickActionFeedback = next;
      }, 2200);
      await fetchStatus();
    } catch (e) {
      console.error(`Quick ${action} error:`, e);
    }
  }

  async function handleSelectDnsMode(mode: string) {
    dnsUpstreamError = "";
    dnsUpstreamNotice = "";
    if (mode === "custom" && !customDohInput.trim()) {
      status.dns_upstream_mode = "custom";
      return;
    }
    try {
      await invoke("set_dns_upstream", { mode, customUrl: customDohInput.trim() });
      dnsUpstreamNotice = "Updated";
      setTimeout(() => (dnsUpstreamNotice = ""), 2000);
      await fetchStatus();
    } catch (e) {
      dnsUpstreamError = typeof e === "string" ? e : "Could not update DNS resolver.";
    }
  }

  async function handleSaveUpstreamProxy(nextEnabled: boolean) {
    upstreamProxyError = "";
    upstreamProxyNotice = "";
    try {
      await invoke("set_upstream_proxy", {
        enabled: nextEnabled,
        addr: upstreamProxyInput.trim()
      });
      upstreamProxyNotice = nextEnabled ? "Chaining active" : "Direct exit";
      setTimeout(() => (upstreamProxyNotice = ""), 2000);
      await fetchStatus();
    } catch (e) {
      upstreamProxyError = typeof e === "string" ? e : "Invalid SOCKS5 host:port.";
    }
  }

  async function handleCheckForUpdates(silent = false) {
    if (isCheckingUpdates) return;
    isCheckingUpdates = true;
    if (!silent) updateNotice = "";
    try {
      const res = await invoke<NonNullable<typeof updateStatus>>("check_for_updates");
      updateStatus = res;
      if (res.update_available) {
        updateBannerDismissed = false;
        if (!silent) {
          showUpdateModal = true;
        }
      } else if (!silent) {
        updateNotice = "Up to date";
        setTimeout(() => (updateNotice = ""), 3000);
      }
    } catch {
      if (!silent) {
        updateNotice = "Check failed";
        setTimeout(() => (updateNotice = ""), 3000);
      }
    } finally {
      isCheckingUpdates = false;
    }
  }

  async function handleInstallUpdate() {
    if (isInstallingUpdate) return;
    isInstallingUpdate = true;
    updateError = "";
    updateProgress = {
      stage: "downloading",
      downloaded_bytes: 0,
      total_bytes: updateStatus?.asset_size ?? 0,
      percent: 0,
      message: "Starting download from GitHub Releases…",
    };
    try {
      await invoke("install_update");
    } catch (e) {
      updateError = String(e);
      isInstallingUpdate = false;
    }
  }

  async function handleOpenReleaseUrl() {
    if (!updateStatus?.release_url) return;
    try {
      await openUrl(updateStatus.release_url);
    } catch (e) {
      console.error("Failed opening release URL:", e);
    }
  }

  async function runPrivacyAudit() {
    if (isAuditRunning) return;
    isAuditRunning = true;
    try {
      auditReport = await invoke("run_privacy_audit");
      await fetchStatus();
    } catch (e) {
      console.error("Failed running privacy audit:", e);
    } finally {
      isAuditRunning = false;
    }
  }

  function openAuditSection() {
    activeSection = "audit";
    if (!auditReport && !isAuditRunning) {
      runPrivacyAudit();
    }
  }

  function toggleProof(id: string) {
    expandedAuditProofs = {
      ...expandedAuditProofs,
      [id]: !expandedAuditProofs[id],
    };
  }

  async function handleToggle(feature: string, current: boolean) {
    try {
      await invoke("toggle_feature", { feature, enabled: !current });
      await fetchStatus();
    } catch (e) {
      console.error(`Toggle error for ${feature}:`, e);
    }
  }

  async function handleIntensityChange(intensity: string) {
    try {
      await invoke("set_chaff_intensity", { intensity });
      await fetchStatus();
    } catch (e) {
      console.error("Failed setting intensity:", e);
    }
  }

  async function triggerManualBurst() {
    try {
      const sent = await invoke<boolean>("trigger_manual_chaff_burst");
      if (sent) {
        decoySentFeedback = true;
        setTimeout(() => {
          decoySentFeedback = false;
        }, 2000);
      }
      await fetchStatus();
    } catch (e) {
      console.error("Manual burst error:", e);
    }
  }

  let enablingVpnProxy = $state(false);
  let pacCopied = $state(false);
  let vpnProxyError = $state("");

  async function handleReassertProxy() {
    vpnProxyError = "";
    try {
      await invoke("reassert_system_proxy");
      await fetchStatus();
    } catch (e) {
      console.error("Failed to re-assert system proxy:", e);
    }
  }

  async function handleEnableVpnProxy() {
    enablingVpnProxy = true;
    vpnProxyError = "";
    try {
      const iface = await invoke<string>("enable_vpn_proxy_override");
      panicMessage = `Attached fail-open privacy shield to VPN tunnel (${iface}).`;
      await fetchStatus();
    } catch (e) {
      vpnProxyError = String(e);
    } finally {
      enablingVpnProxy = false;
    }
  }

  async function handleCopyPacUrl() {
    try {
      await navigator.clipboard.writeText("http://127.0.0.1:1080/proxy.pac");
      pacCopied = true;
      setTimeout(() => {
        pacCopied = false;
      }, 2500);
    } catch (e) {
      console.error("Failed to copy PAC URL:", e);
    }
  }

  function armPanic() {
    panicArmed = true;
    setTimeout(() => {
      panicArmed = false;
    }, 5000);
  }

  async function confirmPanic() {
    panicArmed = false;
    isPanicLoading = true;
    try {
      panicMessage = await invoke("trigger_panic");
      await fetchStatus();
    } catch (e) {
      panicMessage = `Reset failed: ${e}`;
    } finally {
      isPanicLoading = false;
      setTimeout(() => {
        panicMessage = "";
      }, 5000);
    }
  }

  async function runSandboxRedact() {
    try {
      sandboxResult = await invoke("redact_pii_prompt", { prompt: sandboxInput });
      sandboxRestored = "";
    } catch (e) {
      console.error("Sandbox redact error:", e);
    }
  }

  async function runSandboxRestore() {
    if (!sandboxResult) return;
    try {
      sandboxRestored = await invoke("restore_pii_prompt", {
        prompt: sandboxResult.sanitized_text,
        tokenMap: sandboxResult.token_map,
      });
    } catch (e) {
      console.error("Sandbox restore error:", e);
    }
  }

  async function runUrlCleaner() {
    try {
      testUrlCleaned = await invoke("sanitize_url_input", { raw: testUrlInput });
    } catch (e) {
      console.error("URL cleaner error:", e);
    }
  }

  async function copyText(text: string, which: "masked" | "url") {
    try {
      await navigator.clipboard.writeText(text);
      if (which === "masked") {
        copiedMasked = true;
        setTimeout(() => (copiedMasked = false), 1800);
      } else {
        copiedUrl = true;
        setTimeout(() => (copiedUrl = false), 1800);
      }
    } catch (e) {
      console.error("Clipboard write error:", e);
    }
  }

  async function loadTelemetry() {
    try {
      telemetryList = await invoke("get_os_telemetry_list");
    } catch (e) {
      console.error("Failed loading telemetry list:", e);
    }
  }

  async function loadCustomRules() {
    try {
      allowlistDomains = await invoke<string[]>("get_allowlist_domains");
      customBlockDomains = await invoke<string[]>("get_custom_blocklist_domains");
      filterLists = await invoke<FilterListSource[]>("get_filter_lists");
    } catch (e) {
      console.error("Failed loading custom domain rules:", e);
    }
  }

  async function handleToggleFilterList(id: string, currentEnabled: boolean) {
    if (isMutatingFilterList) return;
    isMutatingFilterList = true;
    newFilterError = "";
    try {
      filterLists = await invoke<FilterListSource[]>("toggle_filter_list", {
        id,
        enabled: !currentEnabled,
      });
      await fetchStatus();
    } catch (e) {
      newFilterError = typeof e === "string" ? e : "Failed toggling filter list.";
    } finally {
      isMutatingFilterList = false;
    }
  }

  async function handleAddFilterList() {
    if (isMutatingFilterList) return;
    newFilterError = "";
    const name = newFilterName.trim();
    const url = newFilterUrl.trim();
    if (!name || !url) {
      newFilterError = "Enter both a list name and an https:// URL.";
      return;
    }
    isMutatingFilterList = true;
    try {
      filterLists = await invoke<FilterListSource[]>("add_filter_list", { name, url });
      newFilterName = "";
      newFilterUrl = "";
      await fetchStatus();
    } catch (e) {
      newFilterError = typeof e === "string" ? e : "Could not add filter list.";
    } finally {
      isMutatingFilterList = false;
    }
  }

  async function handleRemoveFilterList(id: string) {
    if (isMutatingFilterList) return;
    isMutatingFilterList = true;
    newFilterError = "";
    try {
      filterLists = await invoke<FilterListSource[]>("remove_filter_list", { id });
      await fetchStatus();
    } catch (e) {
      newFilterError = typeof e === "string" ? e : "Could not delete filter list.";
    } finally {
      isMutatingFilterList = false;
    }
  }

  async function handleResetDefaultLists() {
    if (isMutatingFilterList) return;
    isMutatingFilterList = true;
    newFilterError = "";
    try {
      filterLists = await invoke<FilterListSource[]>("reset_default_filter_lists");
      await fetchStatus();
    } catch (e) {
      newFilterError = typeof e === "string" ? e : "Could not reset defaults.";
    } finally {
      isMutatingFilterList = false;
    }
  }

  async function handleAddDomainRule() {
    domainRuleError = "";
    const raw = domainRuleInput.trim();
    if (!raw) return;
    try {
      if (ruleMode === "allow") {
        allowlistDomains = await invoke<string[]>("add_allowlist_domain", { domain: raw });
      } else {
        customBlockDomains = await invoke<string[]>("add_custom_block_domain", { domain: raw });
      }
      domainRuleInput = "";
      await fetchStatus();
    } catch (e) {
      domainRuleError = typeof e === "string" ? e : "Could not add domain.";
    }
  }

  async function handleRemoveAllowlist(domain: string) {
    try {
      allowlistDomains = await invoke<string[]>("remove_allowlist_domain", { domain });
      await fetchStatus();
    } catch (e) {
      console.error("Failed removing allowlist domain:", e);
    }
  }

  async function handleRemoveCustomBlock(domain: string) {
    try {
      customBlockDomains = await invoke<string[]>("remove_custom_block_domain", { domain });
      await fetchStatus();
    } catch (e) {
      console.error("Failed removing custom block domain:", e);
    }
  }

  async function handleRefreshFilters() {
    if (isRefreshingFilters) return;
    isRefreshingFilters = true;
    filterRefreshNotice = "";
    try {
      const count = await invoke<number>("refresh_blocklists_now");
      filterLists = await invoke<FilterListSource[]>("get_filter_lists");
      filterRefreshNotice = `Synced ${count.toLocaleString()} RAM rules`;
      await fetchStatus();
      setTimeout(() => {
        filterRefreshNotice = "";
      }, 3000);
    } catch (e) {
      filterRefreshNotice = typeof e === "string" ? e : "Filter sync failed";
    } finally {
      isRefreshingFilters = false;
    }
  }

  async function copyFlagText(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copiedFlag = text;
      setTimeout(() => {
        if (copiedFlag === text) copiedFlag = null;
      }, 1800);
    } catch (e) {
      console.error("Clipboard copy error:", e);
    }
  }

  onMount(() => {
    fetchStatus();
    runSandboxRedact();
    runUrlCleaner();
    loadTelemetry();
    loadCustomRules();

    let unlisten: (() => void) | undefined;
    listen("privacy-state-changed", () => {
      fetchStatus();
    }).then((fn) => {
      unlisten = fn;
    });

    let unlistenUpdate: (() => void) | undefined;
    listen<NonNullable<typeof updateProgress>>("update-progress", (event) => {
      updateProgress = event.payload;
      if (event.payload.stage === "error") {
        updateError = event.payload.message;
        isInstallingUpdate = false;
      }
    }).then((fn) => {
      unlistenUpdate = fn;
    });

    // Silent background update check shortly after launch
    const updateTimer = setTimeout(() => {
      handleCheckForUpdates(true);
    }, 3500);

    const interval = setInterval(fetchStatus, 1500);
    const clockTick = setInterval(() => {
      nowSec = Math.floor(Date.now() / 1000);
    }, 1000);
    return () => {
      clearTimeout(updateTimer);
      clearInterval(interval);
      clearInterval(clockTick);
      if (unlisten) unlisten();
      if (unlistenUpdate) unlistenUpdate();
    };
  });
</script>

<!-- APP SHELL: STEALTH SIDEBAR + BREATHABLE WORKSPACE -->
<div class="h-screen w-screen flex bg-[#050709] text-zinc-100 antialiased overflow-hidden">
  <!-- LEFT NAVIGATION RAIL -->
  <aside class="w-56 shrink-0 bg-[#080b0f] border-r border-white/[0.07] flex flex-col justify-between p-4">
    <div class="space-y-6">
      <!-- Brand Lockup -->
      <div class="flex items-center gap-3 px-1">
        <div class="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center shrink-0">
          <ShieldCheck class="w-5 h-5 text-emerald-400" />
        </div>
        <div class="min-w-0">
          <div class="text-sm font-semibold tracking-tight text-zinc-100 leading-none">Ephemeral</div>
          <div class="flex items-center gap-1.5 mt-1.5">
            <span class="w-1.5 h-1.5 rounded-full {status.os_proxy_active && status.proxy_enabled ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}"></span>
            <span class="text-[11px] font-medium {status.os_proxy_active && status.proxy_enabled ? 'text-emerald-400' : 'text-amber-300'}">
              {status.os_proxy_active && status.proxy_enabled ? "Shield Active" : "Shield Paused"}
            </span>
          </div>
        </div>
      </div>

      <!-- Primary Navigation -->
      <nav class="space-y-1" aria-label="Main sections">
        <button
          onclick={() => (activeSection = "overview")}
          class="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors {activeSection === 'overview' ? 'bg-white/[0.07] text-zinc-100 border border-white/[0.08]' : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03] border border-transparent'}"
        >
          <Activity class="w-4 h-4 {activeSection === 'overview' ? 'text-emerald-400' : 'text-zinc-500'}" />
          <span>Overview</span>
        </button>

        <button
          onclick={() => (activeSection = "map")}
          class="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors {activeSection === 'map' ? 'bg-white/[0.07] text-zinc-100 border border-white/[0.08]' : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03] border border-transparent'}"
        >
          <span class="flex items-center gap-2.5">
            <Globe class="w-4 h-4 {activeSection === 'map' ? 'text-emerald-400' : 'text-zinc-500'}" />
            <span>Network Map</span>
          </span>
          {#if topBlockedDomains.length > 0}
            <span class="text-[11px] font-mono tabular-nums px-1.5 py-0.5 rounded text-amber-300 bg-amber-500/10">
              {topBlockedDomains.length}
            </span>
          {/if}
        </button>

        <button
          onclick={() => (activeSection = "protections")}
          class="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors {activeSection === 'protections' ? 'bg-white/[0.07] text-zinc-100 border border-white/[0.08]' : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03] border border-transparent'}"
        >
          <Sliders class="w-4 h-4 {activeSection === 'protections' ? 'text-emerald-400' : 'text-zinc-500'}" />
          <span>Protections</span>
        </button>

        <button
          onclick={openAuditSection}
          class="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors {activeSection === 'audit' ? 'bg-white/[0.07] text-zinc-100 border border-white/[0.08]' : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03] border border-transparent'}"
        >
          <span class="flex items-center gap-2.5">
            <Lock class="w-4 h-4 {activeSection === 'audit' ? 'text-emerald-400' : 'text-zinc-500'}" />
            <span>Security Check</span>
          </span>
          {#if auditReport}
            <span class="text-[11px] font-mono tabular-nums px-1.5 py-0.5 rounded {auditReport.score >= 85 ? 'text-emerald-300 bg-emerald-500/10' : 'text-amber-300 bg-amber-500/10'}">
              {auditReport.score}
            </span>
          {/if}
        </button>

        <button
          onclick={() => (activeSection = "tools")}
          class="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors {activeSection === 'tools' ? 'bg-white/[0.07] text-zinc-100 border border-white/[0.08]' : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.03] border border-transparent'}"
        >
          <Filter class="w-4 h-4 {activeSection === 'tools' ? 'text-emerald-400' : 'text-zinc-500'}" />
          <span>Privacy Tools</span>
        </button>
      </nav>
    </div>

    <!-- Bottom Controls & Hardware Status -->
    <div class="space-y-3 pt-4 border-t border-white/[0.07]">
      <!-- Hardware Sensor Watchdog Pill -->
      <div class="px-3 py-2 rounded-lg border text-xs flex items-center justify-between {metrics.camera_active || metrics.mic_active ? 'bg-rose-950/60 border-rose-500/50 text-rose-200 animate-pulse' : 'bg-[#0b0f14] border-white/[0.06] text-zinc-400'}">
        <span class="flex items-center gap-1.5 truncate">
          <Camera class="w-3.5 h-3.5 {metrics.camera_active ? 'text-rose-400' : 'text-zinc-500'}" />
          <Mic class="w-3.5 h-3.5 {metrics.mic_active ? 'text-rose-400' : 'text-zinc-500'}" />
          <span class="truncate">
            {#if metrics.camera_active || metrics.mic_active}
              {metrics.camera_active && metrics.mic_active ? "Cam & Mic On" : metrics.camera_active ? "Camera On" : "Mic On"}
            {:else}
              {status.hardware_sentinel_enabled ? "Sensors Idle" : "Watchdog Off"}
            {/if}
          </span>
        </span>
      </div>

      <!-- Decoy Noise Action -->
      <button
        onclick={triggerManualBurst}
        disabled={!status.chaff_enabled}
        class="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-[#10151c] hover:bg-[#161d26] disabled:opacity-45 disabled:cursor-not-allowed border border-white/[0.08] text-xs font-medium text-zinc-200 transition-colors"
        title={status.chaff_enabled
          ? "Mix harmless background searches with your traffic to confuse ad trackers"
          : "Enable Decoy Noise in Protections before triggering a manual burst"}
      >
        {#if !status.chaff_enabled}
          <Radio class="w-3.5 h-3.5 text-zinc-500" />
          <span class="text-zinc-400">Decoy Mode Off</span>
        {:else if decoySentFeedback}
          <Check class="w-3.5 h-3.5 text-emerald-400" />
          <span class="text-emerald-300">Decoys Sent</span>
        {:else}
          <Radio class="w-3.5 h-3.5 text-cyan-400" />
          <span>Send Decoy Noise</span>
        {/if}
      </button>

      <!-- Emergency Disconnect with clean 2-step confirmation -->
      {#if !panicArmed}
        <button
          onclick={armPanic}
          disabled={isPanicLoading}
          class="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-rose-950/40 hover:bg-rose-950/70 border border-rose-500/30 text-xs font-medium text-rose-300 transition-colors disabled:opacity-50"
          title="Instantly turns off system routing, clears DNS cache, and empties clipboard"
        >
          <Zap class="w-3.5 h-3.5 text-rose-400" />
          <span>{isPanicLoading ? "Resetting..." : "Restore Direct Wi-Fi"}</span>
        </button>
      {:else}
        <div class="grid grid-cols-2 gap-1.5">
          <button
            onclick={confirmPanic}
            class="px-2 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-[11px] font-semibold text-white transition-colors"
          >
            Confirm
          </button>
          <button
            onclick={() => (panicArmed = false)}
            class="px-2 py-2 rounded-lg bg-white/[0.06] hover:bg-white/[0.1] text-[11px] font-medium text-zinc-300 transition-colors"
          >
            Cancel
          </button>
        </div>
      {/if}

      <!-- Version & Update Check -->
      <div class="pt-1 flex items-center justify-between px-0.5 text-[11px] font-mono text-zinc-500">
        <span>v{status.app_version}</span>
        {#if updateStatus?.update_available}
          <button
            onclick={() => (showUpdateModal = true)}
            class="px-2 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-300 transition-colors"
            title={`Install ${updateStatus.release_name}`}
          >
            v{updateStatus.latest_version} ↑
          </button>
        {:else if updateNotice}
          <span class="text-emerald-400/90">{updateNotice}</span>
        {:else}
          <button
            onclick={() => handleCheckForUpdates(false)}
            disabled={isCheckingUpdates}
            class="text-zinc-500 hover:text-zinc-200 disabled:opacity-50 transition-colors"
          >
            {isCheckingUpdates ? "Checking..." : "Check updates"}
          </button>
        {/if}
      </div>
    </div>
  </aside>

  <!-- MAIN WORKSPACE -->
  <div class="flex-1 flex flex-col min-w-0 cyber-grid-bg overflow-hidden">
    <!-- CONTEXTUAL ALERT BARS (ONLY VISIBLE WHEN NEEDED) -->
    {#if metrics.camera_active || metrics.mic_active}
      <div class="px-7 py-2.5 bg-rose-950/80 border-b border-rose-500/40 text-xs flex items-center justify-between text-rose-100 shrink-0">
        <div class="flex items-center gap-2.5">
          <ShieldAlert class="w-4 h-4 text-rose-400 shrink-0" />
          <span>
            <strong class="font-semibold">Hardware Access Detected:</strong>
            {#if metrics.camera_active}
              Camera in use by <span class="font-mono text-rose-200">{metrics.camera_apps.length ? metrics.camera_apps.join(", ") : "Unknown App"}</span>
            {/if}
            {#if metrics.camera_active && metrics.mic_active} · {/if}
            {#if metrics.mic_active}
              Microphone in use by <span class="font-mono text-rose-200">{metrics.mic_apps.length ? metrics.mic_apps.join(", ") : "Unknown App"}</span>
            {/if}
          </span>
        </div>
        <span class="text-[11px] text-rose-200/80">Make sure you opened this app</span>
      </div>
    {/if}

    {#if !status.os_proxy_active}
      <div class="px-7 py-2.5 bg-amber-950/60 border-b border-amber-500/35 text-xs flex flex-wrap items-center justify-between gap-2 text-amber-100 shrink-0">
        <div class="flex items-center gap-2 min-w-0">
          <AlertTriangle class="w-4 h-4 text-amber-400 shrink-0" />
          {#if status.vpn_override_interface}
            <span>
              VPN tunnel (<span class="font-mono text-amber-300">{status.vpn_override_interface}</span>) is overriding macOS's system proxy — attach the fail-open PAC proxy to keep ad blocking active over your VPN.
              {#if vpnProxyError}
                <span class="text-rose-300 ml-1">({vpnProxyError})</span>
              {/if}
            </span>
          {:else}
            <span>Your Mac is currently bypassing the privacy shield (direct connection active).</span>
          {/if}
        </div>
        <div class="flex items-center gap-2 shrink-0">
          {#if status.vpn_override_interface}
            <button
              onclick={handleCopyPacUrl}
              class="px-2.5 py-1 rounded-md bg-zinc-900/90 hover:bg-zinc-800 border border-amber-500/35 text-amber-200 font-medium text-[11px] transition-colors"
              title="Paste http://127.0.0.1:1080/proxy.pac into Firefox/Zen Automatic Proxy Configuration URL for password-free VPN support"
            >
              {pacCopied ? "Copied PAC URL" : "Copy PAC URL"}
            </button>
            <button
              onclick={handleEnableVpnProxy}
              disabled={enablingVpnProxy}
              class="px-3 py-1 rounded-md bg-amber-500 hover:bg-amber-400 disabled:opacity-60 text-zinc-950 font-semibold text-[11px] transition-colors"
            >
              {enablingVpnProxy ? "Attaching…" : "Enable Over VPN"}
            </button>
          {:else}
            <button
              onclick={handleReassertProxy}
              class="px-3 py-1 rounded-md bg-amber-500 hover:bg-amber-400 text-zinc-950 font-semibold text-[11px] transition-colors"
            >
              Re-enable Shield
            </button>
          {/if}
        </div>
      </div>
    {/if}

    {#if updateStatus?.update_available && !updateBannerDismissed}
      <div class="px-7 py-2 bg-emerald-950/55 border-b border-emerald-500/30 text-xs flex items-center justify-between gap-2 text-emerald-100 shrink-0">
        <div class="flex items-center gap-2 min-w-0">
          <CheckCircle class="w-4 h-4 text-emerald-400 shrink-0" />
          <span>
            <strong class="font-semibold">Update ready:</strong>
            <span class="font-mono text-emerald-300">v{updateStatus.latest_version}</span>
            is available (you are on <span class="font-mono">v{updateStatus.current_version}</span>).
          </span>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <button
            onclick={() => (updateBannerDismissed = true)}
            class="text-emerald-300/80 hover:text-white text-[11px] px-1.5 py-0.5"
          >
            Later
          </button>
          <button
            onclick={() => (showUpdateModal = true)}
            class="px-3 py-1 rounded-md bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-[11px] transition-colors"
          >
            Update Now
          </button>
        </div>
      </div>
    {/if}

    {#if panicMessage}
      <div class="px-7 py-2.5 bg-emerald-950/70 border-b border-emerald-500/35 text-xs flex items-center justify-between text-emerald-100 shrink-0">
        <span class="flex items-center gap-2">
          <CheckCircle class="w-4 h-4 text-emerald-400 shrink-0" />
          {panicMessage}
        </span>
        <button onclick={() => (panicMessage = "")} class="text-emerald-300 hover:text-white text-[11px]">Dismiss</button>
      </div>
    {/if}

    <!-- SCROLLABLE CONTENT AREA -->
    <main class="flex-1 overflow-y-auto px-7 py-6">
      {#if activeSection === "overview"}
        {@const shieldLive = status.os_proxy_active && status.proxy_enabled}
        {@const streamSpeed = status.chaff_intensity === "HeavyFog" ? "1.35s" : status.chaff_intensity === "Ghost" ? "3.2s" : "2.1s"}
        <div class="max-w-5xl mx-auto space-y-5">
          <!-- COMPACT VISUAL SHIELD CONDUIT HERO -->
          <section class="relative bg-[#0b0f14] border border-white/[0.07] rounded-xl px-5 py-4 overflow-hidden">
            <div class="flex items-center justify-between gap-5">
              <!-- Left: Animated Shield Radar + Concise Status -->
              <div class="flex items-center gap-4 min-w-0">
                <div class="relative w-12 h-12 shrink-0 flex items-center justify-center" aria-hidden="true">
                  <svg viewBox="0 0 64 64" class="w-12 h-12 overflow-visible">
                    {#if shieldLive}
                      <circle
                        cx="32"
                        cy="32"
                        r="24"
                        fill="none"
                        stroke="rgba(16, 185, 129, 0.32)"
                        stroke-width="1.25"
                        class="ep-sonar"
                      />
                    {/if}
                    <circle
                      cx="32"
                      cy="32"
                      r="25"
                      fill="none"
                      stroke={shieldLive ? "rgba(16, 185, 129, 0.16)" : "rgba(245, 158, 11, 0.2)"}
                      stroke-width="1"
                    />
                    {#if shieldLive}
                      <circle
                        cx="32"
                        cy="32"
                        r="25"
                        fill="none"
                        stroke="#34d399"
                        stroke-width="1.75"
                        stroke-linecap="round"
                        stroke-dasharray="36 122"
                        class="ep-orbit"
                      />
                    {/if}
                    <circle
                      cx="32"
                      cy="32"
                      r="17"
                      fill={shieldLive ? "rgba(16, 185, 129, 0.1)" : "rgba(245, 158, 11, 0.09)"}
                      stroke={shieldLive ? "rgba(52, 211, 153, 0.35)" : "rgba(251, 191, 36, 0.35)"}
                      stroke-width="1"
                    />
                  </svg>
                  <ShieldCheck class="w-5 h-5 absolute {shieldLive ? 'text-emerald-400' : 'text-amber-400'}" />
                </div>

                <div class="min-w-0 space-y-1.5">
                  <h1 class="text-base font-semibold tracking-tight text-zinc-100 leading-none">
                    {shieldLive ? "Connection private" : "Shield paused"}
                  </h1>
                  <div class="flex items-center gap-1.5 flex-wrap text-[11px] font-mono">
                    <span class="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.07] {shieldLive ? 'text-emerald-300' : 'text-amber-300'}">
                      {status.odoh_enabled ? (metrics.odoh_fallback_active ? "DoH Fallback" : "ODoH") : "DoH"}
                    </span>
                    <span class="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.07] text-zinc-400">
                      :1080
                    </span>
                    {#if status.upstream_proxy_enabled}
                      <span class="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300">
                        SOCKS5 Chain
                      </span>
                    {/if}
                  </div>
                </div>
              </div>

              <!-- Center: Live Animated Encrypted Conduit SVG -->
              <div class="hidden md:flex flex-1 items-center justify-center max-w-[300px]" aria-hidden="true">
                <svg
                  viewBox="0 0 280 54"
                  class="w-full h-[54px]"
                  style={`--ep-stream-speed: ${streamSpeed};`}
                >
                  <!-- Base conduit rails -->
                  <path
                    d="M 16 27 L 264 27"
                    fill="none"
                    stroke="rgba(255,255,255,0.08)"
                    stroke-width="1.5"
                    stroke-linecap="round"
                  />
                  <path
                    d="M 60 27 C 98 27, 108 10, 146 10 L 244 10"
                    fill="none"
                    stroke="rgba(34, 211, 238, 0.14)"
                    stroke-width="1.25"
                    stroke-linecap="round"
                  />
                  <path
                    d="M 60 27 C 98 27, 108 44, 142 44 L 186 44"
                    fill="none"
                    stroke="rgba(245, 158, 11, 0.16)"
                    stroke-width="1.25"
                    stroke-linecap="round"
                  />

                  {#if shieldLive}
                    <!-- Live encrypted traffic stream -->
                    <path
                      d="M 16 27 L 264 27"
                      fill="none"
                      stroke="#34d399"
                      stroke-width="2"
                      stroke-linecap="round"
                      class="ep-stream"
                    />
                    <!-- Decoy chaff stream (when enabled) -->
                    {#if status.chaff_enabled}
                      <path
                        d="M 60 27 C 98 27, 108 10, 146 10 L 244 10"
                        fill="none"
                        stroke="#22d3ee"
                        stroke-width="1.6"
                        stroke-linecap="round"
                        class="ep-stream-delayed"
                      />
                    {/if}
                    <!-- Deflected tracker drop marker -->
                    <circle cx="186" cy="44" r="3" fill="#f59e0b" opacity="0.85" />
                    <path
                      d="M 192 40 L 198 48 M 198 40 L 192 48"
                      stroke="#f59e0b"
                      stroke-width="1.4"
                      stroke-linecap="round"
                      opacity="0.7"
                    />
                  {/if}

                  <!-- Nodes: Mac -> Shield -> Internet -->
                  <circle cx="16" cy="27" r="4" fill="#0b0f14" stroke="#71717a" stroke-width="1.5" />
                  <circle
                    cx="140"
                    cy="27"
                    r="6"
                    fill="#0b0f14"
                    stroke={shieldLive ? "#34d399" : "#f59e0b"}
                    stroke-width="1.75"
                  />
                  <circle
                    cx="140"
                    cy="27"
                    r="2.2"
                    fill={shieldLive ? "#34d399" : "#f59e0b"}
                  />
                  <circle
                    cx="264"
                    cy="27"
                    r="4"
                    fill="#0b0f14"
                    stroke={shieldLive ? "#34d399" : "#52525b"}
                    stroke-width="1.5"
                  />
                  <text x="16" y="47" text-anchor="middle" fill="#71717a" font-size="8.5" font-family="ui-monospace, monospace">MAC</text>
                  <text x="264" y="47" text-anchor="middle" fill="#71717a" font-size="8.5" font-family="ui-monospace, monospace">WEB</text>
                  <text x="244" y="6" text-anchor="end" fill="#22d3ee" opacity="0.75" font-size="8" font-family="ui-monospace, monospace">DECOY</text>
                </svg>
              </div>

              <!-- Right: 1-Click Privacy Profiles (with Auto-Revert Countdown) -->
              <div class="shrink-0 space-y-1.5 text-right">
                <div class="flex items-center justify-end gap-2 text-[11px] font-medium text-zinc-400">
                  <span>Privacy Profile</span>
                  {#if status.active_profile === "call_mode" && profileCountdown}
                    <span class="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 font-mono text-[10px] text-amber-300 tabular-nums">
                      {profileCountdown}
                    </span>
                  {/if}
                </div>
                <div class="inline-flex p-0.5 rounded-lg bg-[#050709] border border-white/[0.07]">
                  {#each [
                    { id: "everyday", label: "Everyday", tip: "Balanced shields + ODoH + WebRTC Shield" },
                    { id: "stealth", label: "Stealth", tip: "Public Wi-Fi mode: Heavy decoy noise + all shields ON" },
                    { id: "call_mode", label: "Call 30m", tip: "Relaxes WebRTC for Zoom/Meet for 30 min, then auto-reverts" }
                  ] as prof (prof.id)}
                    <button
                      onclick={() => handleApplyProfile(prof.id as "everyday" | "stealth" | "call_mode")}
                      title={prof.tip}
                      class="px-2.5 py-1 rounded-md text-xs font-medium transition-colors {status.active_profile === prof.id ? (prof.id === 'call_mode' ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30' : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30') : 'text-zinc-400 hover:text-zinc-200 border border-transparent'}"
                    >
                      {prof.label}
                    </button>
                  {/each}
                </div>
              </div>
            </div>
          </section>

          <!-- UNIFIED 4-COLUMN TELEMETRY STRIP -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <div class="grid grid-cols-4 divide-x divide-white/[0.06]">
              <div class="p-4">
                <div class="flex items-center justify-between text-xs text-zinc-400">
                  <span>Sites Protected</span>
                  <button
                    onclick={() => (activeGlossary = activeGlossary === "sites" ? null : "sites")}
                    class="text-zinc-500 hover:text-emerald-400 transition-colors"
                    aria-label="Explain Sites Protected"
                  >
                    <Info class="w-3.5 h-3.5" />
                  </button>
                </div>
                <div class="text-2xl font-semibold font-mono tabular-nums text-zinc-100 mt-1.5">
                  {metrics.queries_intercepted}
                </div>
                <div class="text-[11px] font-mono tabular-nums text-emerald-400/90 mt-1">
                  {metrics.odoh_queries_relayed} double-blind lookups
                </div>
              </div>

              <div class="p-4">
                <div class="flex items-center justify-between text-xs text-zinc-400">
                  <span>Ads &amp; IP Leaks Stopped</span>
                  <button
                    onclick={() => (activeGlossary = activeGlossary === "blocks" ? null : "blocks")}
                    class="text-zinc-500 hover:text-amber-400 transition-colors"
                    aria-label="Explain Ads & IP Leaks Stopped"
                  >
                    <Info class="w-3.5 h-3.5" />
                  </button>
                </div>
                <div class="text-2xl font-semibold font-mono tabular-nums text-amber-400 mt-1.5">
                  {metrics.trackers_blocked + metrics.webrtc_leaks_blocked}
                </div>
                <div class="text-[11px] font-mono tabular-nums text-zinc-400 mt-1">
                  {metrics.trackers_blocked} trackers · {metrics.webrtc_leaks_blocked} IP leaks
                </div>
              </div>

              <div class="p-4">
                <div class="flex items-center justify-between text-xs text-zinc-400">
                  <span>Decoy Noise Sent</span>
                  <button
                    onclick={() => (activeGlossary = activeGlossary === "decoys" ? null : "decoys")}
                    class="text-zinc-500 hover:text-cyan-400 transition-colors"
                    aria-label="Explain Decoy Noise Sent"
                  >
                    <Info class="w-3.5 h-3.5" />
                  </button>
                </div>
                <div class="text-2xl font-semibold font-mono tabular-nums text-cyan-400 mt-1.5">
                  {metrics.chaff_queries_sent}
                </div>
                <div class="text-[11px] font-mono tabular-nums text-zinc-400 mt-1">
                  {metrics.ja3_fingerprints_shuffled} rotated TLS signatures
                </div>
              </div>

              <div class="p-4">
                <div class="flex items-center justify-between text-xs text-zinc-400">
                  <span>ISP Snoops Blinded</span>
                  <button
                    onclick={() => (activeGlossary = activeGlossary === "isp" ? null : "isp")}
                    class="text-zinc-500 hover:text-emerald-400 transition-colors"
                    aria-label="Explain ISP Snoops Blinded"
                  >
                    <Info class="w-3.5 h-3.5" />
                  </button>
                </div>
                <div class="text-2xl font-semibold font-mono tabular-nums text-zinc-100 mt-1.5">
                  {metrics.sni_sliced_handshakes}
                </div>
                <div class="text-[11px] font-mono tabular-nums text-zinc-400 mt-1">
                  {metrics.hardware_alerts_count} cam/mic alerts logged
                </div>
              </div>
            </div>

            {#if activeGlossary}
              <div class="px-4 py-2.5 bg-[#10151c] border-t border-white/[0.06] text-xs flex items-center justify-between text-zinc-300">
                <span>
                  {#if activeGlossary === "sites"}
                    Web &amp; app connections routed through the local shield (:1080) using encrypted DNS (direct CLI and non-proxy UDP tools still use macOS system DNS).
                  {:else if activeGlossary === "blocks"}
                    Trackers dropped before loading plus proxy-routed WebRTC STUN/TURN and SOCKS5 UDP probes stopped before revealing IPs.
                  {:else if activeGlossary === "decoys"}
                    Fake background lookups sent with randomized timing while rotating cipher profiles across internal DoH/ODoH resolvers.
                  {:else if activeGlossary === "isp"}
                    HTTPS handshakes split across multiple TLS records on :1080 to evade stateless single-packet ISP domain scanners.
                  {/if}
                </span>
                <button onclick={() => (activeGlossary = null)} class="text-zinc-400 hover:text-zinc-100 ml-4 shrink-0">Close</button>
              </div>
            {/if}
          </section>

          <!-- LIVE ACTIVITY STREAM (RAM-ONLY FLAT FEED) -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <div class="px-5 py-3 border-b border-white/[0.06] flex items-center justify-between gap-3 flex-wrap">
              <div class="flex items-center gap-2">
                <span class="w-1.5 h-1.5 rounded-full {shieldLive ? 'bg-emerald-400' : 'bg-zinc-600'}"></span>
                <h2 class="text-sm font-semibold text-zinc-100">Live Protection Feed</h2>
              </div>

              <div class="flex items-center gap-2">
                <div class="relative">
                  <Search class="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    bind:value={feedSearch}
                    placeholder="Filter domain..."
                    aria-label="Filter live feed by domain"
                    class="w-40 bg-[#050709] border border-white/[0.07] rounded-lg pl-8 pr-2.5 py-1 text-[11px] font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/50 select-text"
                  />
                </div>

                <div class="inline-flex p-0.5 rounded-lg bg-[#050709] border border-white/[0.07] text-[11px]">
                  {#each [
                    { id: "all", label: "All" },
                    { id: "alerts", label: "Blocks" },
                    { id: "network", label: "Stealth" }
                  ] as tab}
                    <button
                      onclick={() => (eventFilter = tab.id as EventFilter)}
                      class="px-2.5 py-1 rounded-md font-medium transition-colors {eventFilter === tab.id ? 'bg-white/[0.08] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'}"
                    >
                      {tab.label}
                    </button>
                  {/each}
                </div>

                {#if recentEvents.length > 0}
                  <button
                    onclick={handleClearFeed}
                    title="Clear live RAM feed"
                    aria-label="Clear live feed"
                    class="p-1.5 rounded-lg bg-[#050709] hover:bg-white/[0.07] border border-white/[0.07] text-zinc-500 hover:text-zinc-200 transition-colors"
                  >
                    <Trash2 class="w-3.5 h-3.5" />
                  </button>
                {/if}
              </div>
            </div>

            {#if filteredEvents.length === 0}
              <div class="py-12 px-6 text-center text-xs text-zinc-500 space-y-2">
                <p class="text-zinc-300 font-medium">
                  {feedSearch.trim() ? "No matching events" : "Waiting for browser or app activity"}
                </p>
                <p>
                  {feedSearch.trim()
                    ? "Try a different domain filter or clear the search box."
                    : "Open any website in Safari or Chrome — encrypted DNS lookups, blocked trackers, and ISP blinding will stream here live."}
                </p>
              </div>
            {:else}
              <div class="max-h-[340px] overflow-y-auto divide-y divide-white/[0.05]">
                {#each filteredEvents as ev (ev.id)}
                  {@const badge = formatCategoryBadge(ev.category)}
                  {@const actionable = isActionableDomain(ev.target)}
                  {@const feedback = quickActionFeedback[ev.target]}
                  <div class="group ep-feed-row px-5 py-3 hover:bg-white/[0.02] transition-colors flex items-start justify-between gap-4">
                    <div class="min-w-0 space-y-1">
                      <div class="flex items-center gap-2.5 flex-wrap">
                        <span class="px-2 py-0.5 rounded border text-[10px] font-medium shrink-0 {badge.tone}">
                          {badge.label}
                        </span>
                        <span class="text-xs font-medium text-zinc-200">{ev.title}</span>
                      </div>
                      <p class="text-[11px] text-zinc-400 leading-relaxed">{ev.details}</p>
                    </div>
                    <div class="text-right shrink-0 space-y-1.5">
                      <div class="flex items-center justify-end gap-2">
                        {#if actionable}
                          {#if feedback}
                            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded {feedback === 'blocked' ? 'bg-amber-500/15 text-amber-300' : 'bg-emerald-500/15 text-emerald-300'}">
                              {feedback === "blocked" ? "Blocked ✓" : "Allowed ✓"}
                            </span>
                          {:else}
                            <div class="opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity inline-flex items-center gap-1">
                              <button
                                onclick={() => handleQuickDomainAction(ev.target, "block")}
                                class="px-1.5 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/25 border border-amber-500/25 text-[10px] font-medium text-amber-300 transition-colors"
                              >
                                Block
                              </button>
                              <button
                                onclick={() => handleQuickDomainAction(ev.target, "allow")}
                                class="px-1.5 py-0.5 rounded bg-emerald-500/10 hover:bg-emerald-500/25 border border-emerald-500/25 text-[10px] font-medium text-emerald-300 transition-colors"
                              >
                                Allow
                              </button>
                            </div>
                          {/if}
                        {/if}
                        <span class="text-[11px] font-mono tabular-nums text-zinc-500">
                          {new Date(ev.timestamp * 1000).toLocaleTimeString()}
                        </span>
                      </div>
                      <div class="text-[10px] font-mono text-emerald-400/75 max-w-[210px] truncate ml-auto">
                        {ev.target}
                      </div>
                    </div>
                  </div>
                {/each}
              </div>
            {/if}
          </section>
        </div>

      {:else if activeSection === "map"}
        <!-- INTERACTIVE LIVE NETWORK MAP & WORST OFFENDERS LEADERBOARD -->
        <div class="max-w-5xl mx-auto space-y-5">
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <div class="px-5 py-3.5 border-b border-white/[0.06] flex items-center justify-between gap-4 flex-wrap">
              <div class="flex items-center gap-3">
                <h1 class="text-sm font-semibold text-zinc-100">Live Network Constellation</h1>
                <div class="flex items-center gap-3 text-[11px] text-zinc-400">
                  <span class="inline-flex items-center gap-1.5"><span class="w-2 h-2 rounded-full bg-emerald-400"></span>Protected</span>
                  <span class="inline-flex items-center gap-1.5"><span class="w-2 h-2 rounded-full bg-amber-400"></span>Blocked</span>
                  <span class="inline-flex items-center gap-1.5"><span class="w-2 h-2 rounded-full bg-cyan-400"></span>Decoy</span>
                </div>
              </div>

              <div class="inline-flex p-0.5 rounded-lg bg-[#050709] border border-white/[0.07] text-[11px]">
                {#each [
                  { id: "all", label: "All" },
                  { id: "protected", label: "Protected" },
                  { id: "blocked", label: "Blocked" },
                  { id: "decoy", label: "Decoys" }
                ] as tab}
                  <button
                    onclick={() => { mapFilter = tab.id as MapFilter; selectedMapDomain = null; }}
                    class="px-2.5 py-1 rounded-md font-medium transition-colors {mapFilter === tab.id ? 'bg-white/[0.08] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'}"
                  >
                    {tab.label}
                  </button>
                {/each}
              </div>
            </div>

            <div class="relative bg-[#06090d] px-4 py-2">
              <svg viewBox="0 0 820 370" class="w-full h-[350px] select-none">
                <!-- Radar orbit guides -->
                <ellipse cx="410" cy="185" rx="150" ry="88" fill="none" stroke="rgba(255,255,255,0.05)" stroke-dasharray="4 6" />
                <ellipse cx="410" cy="185" rx="300" ry="148" fill="none" stroke="rgba(255,255,255,0.04)" stroke-dasharray="4 8" />

                <!-- Edges from Mac center to live domain nodes -->
                {#each networkMapNodes as node (node.domain)}
                  {@const strokeColor = node.kind === "blocked" ? "#f59e0b" : node.kind === "decoy" ? "#22d3ee" : "#34d399"}
                  <line
                    x1="410"
                    y1="185"
                    x2={node.x}
                    y2={node.y}
                    stroke={strokeColor}
                    stroke-opacity={selectedMapDomain === node.domain ? "0.75" : "0.28"}
                    stroke-width={selectedMapDomain === node.domain ? "2" : "1.25"}
                    stroke-dasharray={node.kind === "blocked" ? "3 5" : "6 10"}
                    class={node.kind === "blocked" ? "" : "ep-stream"}
                  />
                {/each}

                <!-- Center Hub: Your Mac -->
                <circle cx="410" cy="185" r="30" fill="rgba(16, 185, 129, 0.08)" stroke="rgba(52, 211, 153, 0.35)" stroke-width="1.25" class="ep-sonar" />
                <circle cx="410" cy="185" r="22" fill="#0b0f14" stroke="#34d399" stroke-width="1.75" />
                <text x="410" y="183" text-anchor="middle" fill="#e4e4e7" font-size="9.5" font-weight="600" font-family="ui-monospace, monospace">MAC</text>
                <text x="410" y="195" text-anchor="middle" fill="#34d399" font-size="8" font-family="ui-monospace, monospace">:1080</text>

                <!-- Interactive Domain Nodes -->
                {#each networkMapNodes as node (node.domain)}
                  {@const fill = node.kind === "blocked" ? "#f59e0b" : node.kind === "decoy" ? "#22d3ee" : "#34d399"}
                  {@const isSelected = selectedMapDomain === node.domain}
                  <g
                    role="button"
                    tabindex="0"
                    onclick={() => (selectedMapDomain = isSelected ? null : node.domain)}
                    onkeydown={(e) => (e.key === "Enter" || e.key === " ") && (selectedMapDomain = isSelected ? null : node.domain)}
                    class="cursor-pointer"
                  >
                    <circle
                      cx={node.x}
                      cy={node.y}
                      r={isSelected ? 10 : Math.min(8, 5 + Math.floor(node.hits / 3))}
                      fill="#0b0f14"
                      stroke={fill}
                      stroke-width={isSelected ? "2.25" : "1.5"}
                    />
                    <circle cx={node.x} cy={node.y} r="3" fill={fill} />
                    <text
                      x={node.x}
                      y={node.y > 185 ? node.y + 19 : node.y - 12}
                      text-anchor="middle"
                      fill={isSelected ? "#f4f4f5" : "#a1a1aa"}
                      font-size="9.5"
                      font-family="ui-monospace, monospace"
                    >
                      {node.label}
                    </text>
                  </g>
                {/each}
              </svg>

              {#if networkMapNodes.length === 0}
                <div class="absolute inset-0 flex items-center justify-center pointer-events-none">
                  <div class="px-4 py-2 rounded-lg bg-[#0b0f14]/90 border border-white/[0.08] text-xs text-zinc-400">
                    Browse any website to populate live domain nodes
                  </div>
                </div>
              {/if}
            </div>

            {#if selectedNode}
              {@const nodeFeedback = quickActionFeedback[selectedNode.domain]}
              <div class="px-5 py-3 bg-[#10151c] border-t border-white/[0.06] flex items-center justify-between gap-4 text-xs">
                <div class="flex items-center gap-3 min-w-0">
                  <span class="w-2 h-2 rounded-full shrink-0 {selectedNode.kind === 'blocked' ? 'bg-amber-400' : selectedNode.kind === 'decoy' ? 'bg-cyan-400' : 'bg-emerald-400'}"></span>
                  <span class="font-mono text-zinc-100 truncate">{selectedNode.domain}</span>
                  <span class="text-[11px] font-mono text-zinc-400">{selectedNode.hits} {selectedNode.hits === 1 ? "hit" : "hits"}</span>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                  {#if nodeFeedback}
                    <span class="text-[11px] font-mono text-emerald-300">
                      {nodeFeedback === "blocked" ? "Added to Blocklist ✓" : "Added to Allowlist ✓"}
                    </span>
                  {:else}
                    <button
                      onclick={() => handleQuickDomainAction(selectedNode.domain, "block")}
                      class="px-2.5 py-1 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-[11px] font-medium text-amber-300 transition-colors"
                    >
                      Block Domain
                    </button>
                    <button
                      onclick={() => handleQuickDomainAction(selectedNode.domain, "allow")}
                      class="px-2.5 py-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-[11px] font-medium text-emerald-300 transition-colors"
                    >
                      Allow Domain
                    </button>
                  {/if}
                </div>
              </div>
            {/if}
          </section>

          <!-- WORST OFFENDERS (PER-DOMAIN TRACKER LEADERBOARD) -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <div class="px-5 py-3.5 border-b border-white/[0.06] flex items-center justify-between">
              <h2 class="text-sm font-semibold text-zinc-100">Worst Offenders</h2>
              <span class="text-[11px] font-mono text-zinc-500">Top blocked trackers this session</span>
            </div>

            {#if topBlockedDomains.length === 0}
              <div class="py-8 px-6 text-center text-xs text-zinc-500">
                No trackers blocked yet this session.
              </div>
            {:else}
              {@const maxHits = Math.max(...topBlockedDomains.map((d) => d.count), 1)}
              <div class="divide-y divide-white/[0.05]">
                {#each topBlockedDomains as offender (offender.domain)}
                  {@const pct = Math.max(6, Math.round((offender.count / maxHits) * 100))}
                  {@const fb = quickActionFeedback[offender.domain]}
                  <div class="px-5 py-2.5 flex items-center justify-between gap-4 hover:bg-white/[0.02] transition-colors">
                    <div class="min-w-0 flex-1 space-y-1.5">
                      <div class="flex items-center justify-between gap-3">
                        <span class="text-xs font-mono text-zinc-200 truncate">{offender.domain}</span>
                        <span class="text-xs font-mono tabular-nums text-amber-400 shrink-0">{offender.count} blocked</span>
                      </div>
                      <div class="h-1.5 w-full rounded-full bg-white/[0.05] overflow-hidden">
                        <div class="h-full rounded-full bg-amber-400/75" style={`width: ${pct}%`}></div>
                      </div>
                    </div>
                    <button
                      onclick={() => handleQuickDomainAction(offender.domain, "allow")}
                      class="px-2.5 py-1 rounded-md bg-white/[0.04] hover:bg-emerald-500/15 border border-white/[0.07] hover:border-emerald-500/30 text-[11px] text-zinc-400 hover:text-emerald-300 transition-colors shrink-0"
                    >
                      {fb === "allowed" ? "Allowed ✓" : "Allow"}
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          </section>
        </div>

      {:else if activeSection === "protections"}
        <!-- CLEAN GROUPED PROTECTIONS -->
        <div class="max-w-3xl mx-auto space-y-6">
          <div>
            <h1 class="text-lg font-semibold tracking-tight text-zinc-100">Privacy Protections</h1>
            <p class="text-xs text-zinc-400 mt-1">Turn individual shields on or off. Recommended settings are enabled by default.</p>
          </div>

          <!-- Group 1: Browsing & Network Stealth -->
          <div class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 px-1">Browsing &amp; Network Stealth</h2>
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl divide-y divide-white/[0.06]">
              {#each [
                {
                  key: "odoh",
                  on: status.odoh_enabled,
                  title: "Hide Site Lookups (Double-Blind DNS)",
                  tag: "RFC 9230 ODoH",
                  desc: "Separates your IP from proxied & internal domain lookups across an ODoH relay and target; automatically falls back to rotated DoH if a relay drops."
                },
                {
                  key: "sni",
                  on: status.sni_fragmentation,
                  title: "Hide Visited Websites From Your ISP",
                  tag: "Anti-Single-Packet DPI",
                  desc: "Splits initial HTTPS ClientHello headers across tiny TLS records on :1080 to bypass stateless single-packet ISP scanners (stateful DPI reassembly requires browser ECH or a VPN)."
                },
                {
                  key: "dns",
                  on: status.dns_enabled,
                  title: "Block Ads, Trackers & Disguised Analytics",
                  tag: metrics.blocklist_rules > 0
                    ? `${metrics.blocklist_rules.toLocaleString()} RAM Rules`
                    : "Sinkhole + CNAME",
                  desc: "Drops connections to known ad brokers, spyware servers, and CNAME-cloaked trackers before they load."
                },
                {
                  key: "chaff",
                  on: status.chaff_enabled,
                  title: "Confuse Profilers With Decoy Noise",
                  tag: "Traffic Camouflage",
                  desc: "Mixes realistic decoy lookups at random intervals with your real browsing so tracking profiles become unreliable."
                },
                {
                  key: "ja3",
                  on: status.ja3_shuffle,
                  title: "Harden HTTP Headers & DoH Signatures",
                  tag: "DoH TLS + HTTP Scrub",
                  desc: "Rotates TLS cipher suites on internal ODoH/DoH & decoy queries and strips Proxy-Connection/X-Forwarded-For headers on plain HTTP (HTTPS browser ciphers pass through unchanged)."
                }
              ] as item}
                <div class="px-5 py-4 flex items-center justify-between gap-6">
                  <div class="space-y-1 min-w-0">
                    <div class="flex items-center gap-2">
                      <span class="text-sm font-medium text-zinc-100">{item.title}</span>
                      <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">{item.tag}</span>
                    </div>
                    <p class="text-xs text-zinc-400 leading-relaxed">{item.desc}</p>
                  </div>
                  <button
                    aria-label={`Toggle ${item.title}`}
                    onclick={() => handleToggle(item.key, item.on)}
                    class="w-11 h-6 rounded-full transition-colors relative shrink-0 {item.on ? 'bg-emerald-500' : 'bg-zinc-700'}"
                  >
                    <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {item.on ? 'translate-x-5' : ''}"></span>
                  </button>
                </div>
              {/each}
            </div>
          </div>

          <!-- Group 2: Leak & Hardware Watchdogs -->
          <div class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 px-1">IP Leak &amp; Sensor Defense</h2>
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl divide-y divide-white/[0.06]">
              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="flex items-center gap-2">
                    <span class="text-sm font-medium text-zinc-100">Stop Real IP Leaks in Calls &amp; Chat</span>
                    <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">WebRTC Shield</span>
                  </div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Blocks STUN/TURN leak probes (ports 3478, 5349, 19302) and SOCKS5 UDP requests routed through :1080. For direct browser UDP defense, also disable non-proxied UDP in Chromium/Firefox.
                  </p>
                </div>
                <button
                  aria-label="Toggle WebRTC IP Leak Shield"
                  onclick={() => handleToggle("webrtc", status.webrtc_shield)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.webrtc_shield ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.webrtc_shield ? 'translate-x-5' : ''}"></span>
                </button>
              </div>

              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="flex items-center gap-2">
                    <span class="text-sm font-medium text-zinc-100">Camera &amp; Microphone Watchdog</span>
                    <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">Hardware Sentinel</span>
                  </div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Quietly monitors CoreAudio and CoreMediaIO hardware state (with zero macOS permission popups) and alerts whenever a camera or mic turns on.
                  </p>
                </div>
                <button
                  aria-label="Toggle Camera & Mic Watchdog"
                  onclick={() => handleToggle("sentinel", status.hardware_sentinel_enabled)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.hardware_sentinel_enabled ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.hardware_sentinel_enabled ? 'translate-x-5' : ''}"></span>
                </button>
              </div>
            </div>
          </div>

          <!-- Group 3: App & System Preferences -->
          <div class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 px-1">App &amp; Clipboard Preferences</h2>
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl divide-y divide-white/[0.06]">
              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="text-sm font-medium text-zinc-100">Strip Tracking Codes From Copied Links</div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Removes tracking tokens like <code class="text-zinc-300">fbclid</code>, <code class="text-zinc-300">utm_*</code>, and share IDs automatically when you copy URLs.
                  </p>
                </div>
                <button
                  aria-label="Toggle Clipboard Link Stripper"
                  onclick={() => handleToggle("clipboard", status.clipboard_cleaner)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.clipboard_cleaner ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.clipboard_cleaner ? 'translate-x-5' : ''}"></span>
                </button>
              </div>

              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="text-sm font-medium text-zinc-100">Route System Traffic Through Shield</div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Sets your Mac's active network proxy to <code class="text-zinc-300">127.0.0.1:1080</code> while running, and automatically restores direct networking on quit.
                  </p>
                </div>
                <button
                  aria-label="Toggle OS Proxy Routing"
                  onclick={() => handleToggle("proxy", status.proxy_enabled)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.proxy_enabled ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.proxy_enabled ? 'translate-x-5' : ''}"></span>
                </button>
              </div>

              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="text-sm font-medium text-zinc-100">Run Quietly in Menu Bar When Window Closes</div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Closing the window unloads the UI (freeing WebKit RAM) while keeping shields running in your macOS Menu Bar. Choose <strong>Quit Ephemeral Privacy</strong> from the Menu Bar or press <kbd class="px-1 py-0.5 rounded bg-white/[0.06] text-zinc-300 font-mono text-[11px]">Cmd+Q</kbd> to exit completely.
                  </p>
                </div>
                <button
                  aria-label="Toggle Run in Menu Bar on Close"
                  onclick={() => handleToggle("minimize_to_tray", status.minimize_to_tray)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.minimize_to_tray ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.minimize_to_tray ? 'translate-x-5' : ''}"></span>
                </button>
              </div>

              {#if status.minimize_to_tray}
                <div class="px-5 py-4 flex items-center justify-between gap-6">
                  <div class="space-y-1 min-w-0">
                    <div class="text-sm font-medium text-zinc-100">Hide Dock Icon When Closed (Menu Bar Only)</div>
                    <p class="text-xs text-zinc-400 leading-relaxed">
                      Removes Ephemeral Privacy from the macOS Dock while the dashboard is closed so it only lives in your top menu bar. Clicking the menu bar icon restores the window and Dock icon.
                    </p>
                  </div>
                  <button
                    aria-label="Toggle Hide Dock Icon When Closed"
                    onclick={() => handleToggle("hide_dock_when_closed", status.hide_dock_when_closed)}
                    class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.hide_dock_when_closed ? 'bg-emerald-500' : 'bg-zinc-700'}"
                  >
                    <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.hide_dock_when_closed ? 'translate-x-5' : ''}"></span>
                  </button>
                </div>
              {/if}

              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="text-sm font-medium text-zinc-100">Launch at Login</div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Automatically start Ephemeral Privacy when you log in to your computer so protection is ready right away.
                  </p>
                </div>
                <button
                  aria-label="Toggle Launch at Login"
                  onclick={() => handleToggle("autostart", status.autostart_enabled)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.autostart_enabled ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.autostart_enabled ? 'translate-x-5' : ''}"></span>
                </button>
              </div>

              <div class="px-5 py-4 flex items-center justify-between gap-6">
                <div class="space-y-1 min-w-0">
                  <div class="flex items-center gap-2">
                    <span class="text-sm font-medium text-zinc-100">Remember My Toggles &amp; Custom Rules</span>
                    <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">Opt-In</span>
                  </div>
                  <p class="text-xs text-zinc-400 leading-relaxed">
                    Saves only your switches, DNS/SOCKS5 config, and allow/block rules locally. Browsing activity &amp; logs stay 100% RAM-only; turning this OFF deletes the config file immediately.
                  </p>
                </div>
                <button
                  aria-label="Toggle Remember Settings"
                  onclick={() => handleToggle("remember_settings", status.remember_settings)}
                  class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.remember_settings ? 'bg-emerald-500' : 'bg-zinc-700'}"
                >
                  <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.remember_settings ? 'translate-x-5' : ''}"></span>
                </button>
              </div>
            </div>
          </div>

          <!-- Group 4: Upstream DNS & SOCKS5 Chaining -->
          <div class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 px-1">Upstream DNS &amp; Proxy Chaining</h2>
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl divide-y divide-white/[0.06]">
              <!-- Custom Upstream DNS Picker -->
              <div class="p-5 space-y-3">
                <div class="flex items-center justify-between gap-4">
                  <div class="space-y-0.5">
                    <div class="flex items-center gap-2">
                      <span class="text-sm font-medium text-zinc-100">Encrypted DNS Upstream</span>
                      {#if dnsUpstreamNotice}
                        <span class="text-[11px] font-mono text-emerald-400">{dnsUpstreamNotice}</span>
                      {/if}
                    </div>
                    <p class="text-xs text-zinc-400">
                      Use automatic double-blind ODoH rotation or pin a specific encrypted DoH resolver (like Mullvad, Quad9, NextDNS, or Control D).
                    </p>
                  </div>
                </div>
                <div class="flex flex-wrap gap-1.5">
                  {#each [
                    { id: "auto", label: "Auto (ODoH + Pool)" },
                    { id: "mullvad", label: "Mullvad" },
                    { id: "quad9", label: "Quad9" },
                    { id: "cloudflare", label: "Cloudflare" },
                    { id: "libredns", label: "LibreDNS" },
                    { id: "custom", label: "Custom DoH URL" }
                  ] as opt (opt.id)}
                    <button
                      onclick={() => handleSelectDnsMode(opt.id)}
                      class="px-3 py-1.5 rounded-lg text-xs font-medium transition-colors border {status.dns_upstream_mode === opt.id ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-[#050709] text-zinc-400 hover:text-zinc-200 border-white/[0.07]'}"
                    >
                      {opt.label}
                    </button>
                  {/each}
                </div>
                {#if status.dns_upstream_mode === "custom"}
                  <div class="flex gap-2.5 pt-1">
                    <input
                      type="text"
                      bind:value={customDohInput}
                      onkeydown={(e) => e.key === "Enter" && handleSelectDnsMode("custom")}
                      placeholder="https://dns.nextdns.io/your-profile-id"
                      aria-label="Custom DoH HTTPS URL"
                      class="flex-1 bg-[#050709] border border-white/[0.08] rounded-lg px-3.5 py-2 text-xs font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/60 select-text"
                    />
                    <button
                      onclick={() => handleSelectDnsMode("custom")}
                      class="px-4 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-xs font-medium text-emerald-300 transition-colors shrink-0"
                    >
                      Apply
                    </button>
                  </div>
                {/if}
                {#if dnsUpstreamError}
                  <p class="text-[11px] text-rose-400">{dnsUpstreamError}</p>
                {/if}
              </div>

              <!-- Upstream SOCKS5 Chaining (Tor / Local VPN) -->
              <div class="p-5 space-y-3">
                <div class="flex items-center justify-between gap-6">
                  <div class="space-y-1 min-w-0">
                    <div class="flex items-center gap-2">
                      <span class="text-sm font-medium text-zinc-100">Chain Outbound Traffic to Upstream SOCKS5</span>
                      <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">Tor / VPN</span>
                      {#if upstreamProxyNotice}
                        <span class="text-[11px] font-mono text-emerald-400">{upstreamProxyNotice}</span>
                      {/if}
                    </div>
                    <p class="text-xs text-zinc-400 leading-relaxed">
                      After local ad/tracker &amp; WebRTC checks pass, forward connections through Tor (<code class="text-zinc-300">127.0.0.1:9050</code>) or a local VPN SOCKS5 port to also hide your IP from websites.
                    </p>
                  </div>
                  <button
                    aria-label="Toggle Upstream SOCKS5 Chaining"
                    onclick={() => handleSaveUpstreamProxy(!status.upstream_proxy_enabled)}
                    class="w-11 h-6 rounded-full transition-colors relative shrink-0 {status.upstream_proxy_enabled ? 'bg-emerald-500' : 'bg-zinc-700'}"
                  >
                    <span class="absolute top-1 left-1 w-4 h-4 rounded-full bg-white transition-transform {status.upstream_proxy_enabled ? 'translate-x-5' : ''}"></span>
                  </button>
                </div>
                <div class="flex gap-2.5">
                  <input
                    type="text"
                    bind:value={upstreamProxyInput}
                    onkeydown={(e) => e.key === "Enter" && handleSaveUpstreamProxy(status.upstream_proxy_enabled)}
                    placeholder="127.0.0.1:9050"
                    aria-label="Upstream SOCKS5 host and port"
                    class="flex-1 bg-[#050709] border border-white/[0.08] rounded-lg px-3.5 py-2 text-xs font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/60 select-text"
                  />
                  <button
                    onclick={() => handleSaveUpstreamProxy(true)}
                    class="px-4 py-2 rounded-lg bg-white/[0.05] hover:bg-white/[0.09] border border-white/[0.09] text-xs font-medium text-zinc-200 transition-colors shrink-0"
                  >
                    Save &amp; Enable
                  </button>
                </div>
                {#if upstreamProxyError}
                  <p class="text-[11px] text-rose-400">{upstreamProxyError}</p>
                {/if}
              </div>
            </div>
          </div>

          <!-- Group 5: Ad & Tracker Filter Lists (Auto-Updated Every 6h) -->
          <div class="space-y-2">
            <div class="flex items-center justify-between px-1 gap-3 flex-wrap">
              <div class="flex items-center gap-2">
                <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400">Filter Lists (Auto-Updates Every 6h)</h2>
                <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25 tabular-nums">
                  {metrics.blocklist_rules.toLocaleString()} active rules
                </span>
              </div>
              <div class="flex items-center gap-2">
                {#if filterRefreshNotice}
                  <span class="text-[11px] font-mono text-emerald-400">{filterRefreshNotice}</span>
                {/if}
                <button
                  onclick={handleResetDefaultLists}
                  disabled={isMutatingFilterList || isRefreshingFilters}
                  class="px-2.5 py-1 rounded-md bg-white/[0.03] hover:bg-white/[0.07] disabled:opacity-50 border border-white/[0.07] text-[11px] text-zinc-400 hover:text-zinc-200 transition-colors"
                >
                  Reset Defaults
                </button>
                <button
                  onclick={handleRefreshFilters}
                  disabled={isRefreshingFilters || isMutatingFilterList}
                  class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-white/[0.04] hover:bg-white/[0.08] disabled:opacity-50 border border-white/[0.07] text-[11px] text-zinc-300 transition-colors"
                >
                  <RefreshCw class="w-3 h-3 {isRefreshingFilters || isMutatingFilterList ? 'animate-spin' : ''}" />
                  {isRefreshingFilters || isMutatingFilterList ? "Syncing..." : "Sync All"}
                </button>
              </div>
            </div>

            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden divide-y divide-white/[0.06]">
              {#if filterLists.length === 0}
                <div class="p-5 text-xs text-zinc-500 flex items-center justify-between">
                  <span>All external filter lists removed (only built-in rules active).</span>
                  <button
                    onclick={handleResetDefaultLists}
                    class="text-emerald-400 hover:text-emerald-300 font-medium"
                  >
                    Restore Defaults
                  </button>
                </div>
              {:else}
                {#each filterLists as fl (fl.id)}
                  <div class="px-5 py-3.5 flex items-center justify-between gap-4">
                    <div class="min-w-0 space-y-1">
                      <div class="flex items-center gap-2 flex-wrap">
                        <span class="text-sm font-medium text-zinc-100">{fl.name}</span>
                        <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.04] text-zinc-400 border border-white/[0.06]">
                          {fl.category}
                        </span>
                        {#if fl.enabled && fl.rule_count > 0}
                          <span class="text-[10px] font-mono text-emerald-400/90 tabular-nums">
                            {fl.rule_count.toLocaleString()} rules
                          </span>
                        {:else if fl.last_error}
                          <span class="text-[10px] font-mono text-rose-400">
                            {fl.last_error}
                          </span>
                        {/if}
                      </div>
                      <div class="flex items-center gap-2 text-[11px] font-mono text-zinc-500">
                        <span class="truncate max-w-[360px]">{fl.url}</span>
                        {#if fl.last_updated > 0}
                          <span class="shrink-0">· Updated {new Date(fl.last_updated * 1000).toLocaleTimeString()}</span>
                        {/if}
                      </div>
                    </div>

                    <div class="flex items-center gap-2.5 shrink-0">
                      <button
                        aria-label={`Toggle ${fl.name}`}
                        disabled={isMutatingFilterList}
                        onclick={() => handleToggleFilterList(fl.id, fl.enabled)}
                        class="w-10 h-5 rounded-full transition-colors relative shrink-0 disabled:opacity-50 {fl.enabled ? 'bg-emerald-500' : 'bg-zinc-700'}"
                      >
                        <span class="absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white transition-transform {fl.enabled ? 'translate-x-5' : ''}"></span>
                      </button>
                      <button
                        onclick={() => handleRemoveFilterList(fl.id)}
                        disabled={isMutatingFilterList}
                        title={`Delete ${fl.name}`}
                        aria-label={`Delete ${fl.name}`}
                        class="p-1.5 rounded-md bg-white/[0.03] hover:bg-rose-500/15 border border-white/[0.06] hover:border-rose-500/30 text-zinc-500 hover:text-rose-300 disabled:opacity-50 transition-colors"
                      >
                        <Trash2 class="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                {/each}
              {/if}

              <!-- Add Custom Filter List URL -->
              <div class="p-4 bg-[#080b0f]/70 space-y-2.5">
                <div class="text-[11px] font-medium text-zinc-400">
                  Add Custom Filter List (supports AdGuard/ABP <code class="text-zinc-300">||domain^</code>, hosts, wildcard, or plain domains)
                </div>
                <div class="flex gap-2">
                  <input
                    type="text"
                    bind:value={newFilterName}
                    placeholder="List name (e.g. EasyPrivacy)"
                    aria-label="Custom filter list name"
                    class="w-44 bg-[#050709] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/60 select-text"
                  />
                  <input
                    type="text"
                    bind:value={newFilterUrl}
                    onkeydown={(e) => e.key === "Enter" && handleAddFilterList()}
                    placeholder="https://example.com/blocklist.txt"
                    aria-label="Custom filter list HTTPS URL"
                    class="flex-1 bg-[#050709] border border-white/[0.08] rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/60 select-text"
                  />
                  <button
                    onclick={handleAddFilterList}
                    disabled={isMutatingFilterList}
                    class="px-3.5 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-50 border border-emerald-500/30 text-xs font-medium text-emerald-300 transition-colors shrink-0"
                  >
                    Add &amp; Sync
                  </button>
                </div>
                {#if newFilterError}
                  <p class="text-[11px] text-rose-400">{newFilterError}</p>
                {/if}
              </div>
            </div>
          </div>

          <!-- Group 6: Custom Domain Rules (RAM-Only Allowlist & Blocklist) -->
          <div class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-zinc-400 px-1">Custom Domain Rules (RAM Only)</h2>
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl p-5 space-y-3.5">
              <div class="flex items-center justify-between gap-4">
                <p class="text-xs text-zinc-400 leading-relaxed">
                  {#if ruleMode === "allow"}
                    Bypass ad/tracker rules for a trusted domain during this session (never saved to disk).
                  {:else}
                    Block any extra domain &amp; its subdomains immediately across proxy and local DNS (RAM only).
                  {/if}
                </p>
                <div class="inline-flex p-0.5 rounded-lg bg-[#050709] border border-white/[0.07] text-[11px] shrink-0">
                  <button
                    onclick={() => { ruleMode = "allow"; domainRuleError = ""; }}
                    class="px-2.5 py-1 rounded-md font-medium transition-colors {ruleMode === 'allow' ? 'bg-emerald-500/15 text-emerald-300' : 'text-zinc-400 hover:text-zinc-200'}"
                  >
                    Allowlist ({allowlistDomains.length})
                  </button>
                  <button
                    onclick={() => { ruleMode = "block"; domainRuleError = ""; }}
                    class="px-2.5 py-1 rounded-md font-medium transition-colors {ruleMode === 'block' ? 'bg-amber-500/15 text-amber-300' : 'text-zinc-400 hover:text-zinc-200'}"
                  >
                    Blocklist ({customBlockDomains.length})
                  </button>
                </div>
              </div>
              <div class="flex gap-2.5">
                <input
                  type="text"
                  bind:value={domainRuleInput}
                  onkeydown={(e) => e.key === "Enter" && handleAddDomainRule()}
                  placeholder={ruleMode === "allow" ? "e.g. bank.example.com" : "e.g. telemetry.example.com"}
                  aria-label={ruleMode === "allow" ? "Domain to allowlist" : "Domain to block"}
                  class="flex-1 bg-[#050709] border border-white/[0.08] rounded-lg px-3.5 py-2 text-xs font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-emerald-500/60 select-text"
                />
                <button
                  onclick={handleAddDomainRule}
                  class="px-4 py-2 rounded-lg text-xs font-medium transition-colors shrink-0 border {ruleMode === 'allow' ? 'bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/30 text-emerald-300' : 'bg-amber-500/15 hover:bg-amber-500/25 border-amber-500/30 text-amber-300'}"
                >
                  {ruleMode === "allow" ? "Allow Domain" : "Block Domain"}
                </button>
              </div>
              {#if domainRuleError}
                <p class="text-[11px] text-rose-400">{domainRuleError}</p>
              {/if}
              {#if ruleMode === "allow" && allowlistDomains.length > 0}
                <div class="flex flex-wrap gap-2 pt-1">
                  {#each allowlistDomains as dom (dom)}
                    <span class="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#050709] border border-emerald-500/25 text-xs font-mono text-zinc-300">
                      {dom}
                      <button
                        onclick={() => handleRemoveAllowlist(dom)}
                        aria-label={`Remove ${dom} from allowlist`}
                        class="text-zinc-500 hover:text-rose-400 transition-colors"
                      >
                        ×
                      </button>
                    </span>
                  {/each}
                </div>
              {:else if ruleMode === "block" && customBlockDomains.length > 0}
                <div class="flex flex-wrap gap-2 pt-1">
                  {#each customBlockDomains as dom (dom)}
                    <span class="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#050709] border border-amber-500/25 text-xs font-mono text-zinc-300">
                      {dom}
                      <button
                        onclick={() => handleRemoveCustomBlock(dom)}
                        aria-label={`Remove ${dom} from blocklist`}
                        class="text-zinc-500 hover:text-rose-400 transition-colors"
                      >
                        ×
                      </button>
                    </span>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        </div>

      {:else if activeSection === "audit"}
        <!-- INTERACTIVE PRIVACY CHECKUP & TELEMETRY DOMAINS -->
        <div class="max-w-3xl mx-auto space-y-5">
          <!-- Top Summary Strip -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl p-6 flex items-center justify-between gap-6">
            <div class="flex items-center gap-5">
              <div class="px-4 py-3 rounded-xl bg-[#050709] border border-white/[0.08] text-center min-w-[96px]">
                <div class="text-3xl font-bold font-mono tabular-nums {auditReport ? (auditReport.score >= 85 ? 'text-emerald-400' : auditReport.score >= 60 ? 'text-amber-400' : 'text-rose-400') : 'text-zinc-500'}">
                  {auditReport ? auditReport.score : "--"}
                </div>
                <div class="text-[10px] font-mono text-zinc-500 mt-0.5">/ 100 SCORE</div>
              </div>

              <div class="space-y-1">
                <div class="flex items-center gap-2.5">
                  <h1 class="text-lg font-semibold tracking-tight text-zinc-100">Live Security Check</h1>
                  {#if auditReport}
                    <span class="text-[11px] font-mono px-2 py-0.5 rounded border {auditReport.score >= 85 ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : auditReport.score >= 60 ? 'bg-amber-500/10 text-amber-300 border-amber-500/25' : 'bg-rose-500/10 text-rose-300 border-rose-500/25'}">
                      {auditReport.score >= 85 ? "VERIFIED" : auditReport.score >= 60 ? "PARTIAL" : "AT RISK"}
                    </span>
                  {/if}
                </div>
                <p class="text-xs text-zinc-400 max-w-md leading-relaxed">
                  Tests live proxy routing on :1080, ODoH DNS, proxy WebRTC blocking, TLS SNI record slicing, tracker sinkholing, and hardware sensors (transparently noting proxy vs OS scope).
                </p>
                {#if auditReport}
                  <div class="text-[11px] font-mono text-zinc-500 inline-flex items-center gap-1.5 pt-0.5">
                    <Clock class="w-3 h-3" />
                    Last verified {new Date(auditReport.timestamp * 1000).toLocaleTimeString()}
                  </div>
                {/if}
              </div>
            </div>

            <button
              onclick={runPrivacyAudit}
              disabled={isAuditRunning}
              class="px-4 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-xs font-semibold text-zinc-950 transition-colors inline-flex items-center gap-2 shrink-0"
            >
              {#if isAuditRunning}
                <RefreshCw class="w-4 h-4 animate-spin" />
                Checking...
              {:else}
                <Play class="w-3.5 h-3.5" />
                Run Check
              {/if}
            </button>
          </section>

          {#if auditReport}
            <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl divide-y divide-white/[0.06]">
              {#each auditReport.checks as check (check.id)}
                <div class="p-4">
                  <div class="flex items-center justify-between gap-4">
                    <div class="flex items-start gap-3 min-w-0">
                      {#if check.status === "PASS"}
                        <CheckCircle class="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                      {:else if check.status === "WARN"}
                        <AlertTriangle class="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
                      {:else}
                        <ShieldAlert class="w-4 h-4 text-rose-400 mt-0.5 shrink-0" />
                      {/if}
                      <div class="space-y-0.5 min-w-0">
                        <div class="flex items-center gap-2">
                          <span class="text-sm font-medium text-zinc-100">{check.name}</span>
                          <span class="text-[10px] font-mono px-1.5 py-0.5 rounded border {check.status === 'PASS' ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25' : check.status === 'WARN' ? 'bg-amber-500/10 text-amber-300 border-amber-500/25' : 'bg-rose-500/10 text-rose-300 border-rose-500/25'}">
                            {check.status}
                          </span>
                        </div>
                        <p class="text-xs text-zinc-400 leading-relaxed">{check.summary}</p>
                      </div>
                    </div>

                    <div class="flex items-center gap-3 shrink-0">
                      <span class="text-[11px] font-mono tabular-nums text-zinc-500">{check.latency_ms}ms</span>
                      <span class="text-[11px] font-mono tabular-nums text-zinc-300">{check.points_earned}/{check.max_points}</span>
                      <button
                        onclick={() => toggleProof(check.id)}
                        class="px-2.5 py-1 rounded-md bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.07] text-[11px] text-zinc-300 inline-flex items-center gap-1 transition-colors"
                      >
                        Details
                        {#if expandedAuditProofs[check.id]}
                          <ChevronUp class="w-3 h-3" />
                        {:else}
                          <ChevronDown class="w-3 h-3" />
                        {/if}
                      </button>
                    </div>
                  </div>

                  {#if expandedAuditProofs[check.id]}
                    <div class="mt-3 ml-7 text-[11px] font-mono text-cyan-300 bg-[#050709] border border-white/[0.07] rounded-lg p-3 select-all break-all">
                      {check.proof}
                    </div>
                  {/if}
                </div>
              {/each}
            </section>
          {:else if !isAuditRunning}
            <div class="bg-[#0b0f14] border border-white/[0.07] rounded-xl p-10 text-center text-xs text-zinc-400">
              Click <strong class="text-zinc-200">Run Check</strong> to run live leak and configuration diagnostics.
            </div>
          {/if}

          <!-- Browser Hardening Guide (HTTP/3 QUIC & Direct WebRTC UDP) -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <button
              onclick={() => (showBrowserHardening = !showBrowserHardening)}
              class="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-white/[0.02] transition-colors"
            >
              <div>
                <div class="text-sm font-medium text-zinc-200">
                  Browser Hardening: Stop HTTP/3 (QUIC) &amp; Direct WebRTC UDP Bypasses
                </div>
                <div class="text-xs text-zinc-500">
                  Modern browsers can bypass local TCP proxies over UDP/443 (QUIC) or direct WebRTC ICE sockets. Apply these one-time flags for maximum leak protection.
                </div>
              </div>
              <span class="text-xs text-zinc-400 inline-flex items-center gap-1 shrink-0 ml-4">
                {showBrowserHardening ? "Hide" : "Guide"}
                {#if showBrowserHardening}
                  <ChevronUp class="w-3.5 h-3.5" />
                {:else}
                  <ChevronDown class="w-3.5 h-3.5" />
                {/if}
              </span>
            </button>

            {#if showBrowserHardening}
              <div class="border-t border-white/[0.06] divide-y divide-white/[0.05] text-xs">
                {#each [
                  {
                    browser: "Chrome / Edge",
                    action: "Disable Experimental QUIC protocol (forces HTTPS through :1080)",
                    flag: "chrome://flags/#enable-quic"
                  },
                  {
                    browser: "Brave",
                    action: "Disable QUIC + set WebRTC IP Handling to 'Disable non-proxied UDP'",
                    flag: "brave://flags/#enable-quic"
                  },
                  {
                    browser: "Firefox (HTTP/3)",
                    action: "Open about:config and set network.http.http3.enable = false",
                    flag: "network.http.http3.enable"
                  },
                  {
                    browser: "Firefox (WebRTC)",
                    action: "Open about:config and set media.peerconnection.ice.proxy_only_if_behind_proxy = true",
                    flag: "media.peerconnection.ice.proxy_only_if_behind_proxy"
                  }
                ] as tip (tip.flag)}
                  <div class="px-5 py-3 flex items-center justify-between gap-4">
                    <div class="space-y-0.5 min-w-0">
                      <div class="flex items-center gap-2">
                        <span class="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-white/[0.05] text-zinc-300">{tip.browser}</span>
                        <code class="text-[11px] font-mono text-emerald-300 truncate">{tip.flag}</code>
                      </div>
                      <p class="text-[11px] text-zinc-400">{tip.action}</p>
                    </div>
                    <button
                      onclick={() => copyFlagText(tip.flag)}
                      class="px-2.5 py-1 rounded-md bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.07] text-[11px] text-zinc-300 inline-flex items-center gap-1.5 shrink-0 transition-colors"
                    >
                      {#if copiedFlag === tip.flag}
                        <Check class="w-3 h-3 text-emerald-400" />
                        <span class="text-emerald-300">Copied</span>
                      {:else}
                        <Copy class="w-3 h-3" />
                        <span>Copy</span>
                      {/if}
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          </section>

          <!-- Blocked OS Telemetry Expandable List -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl overflow-hidden">
            <button
              onclick={() => (showTelemetryList = !showTelemetryList)}
              class="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-white/[0.02] transition-colors"
            >
              <div>
                <div class="text-sm font-medium text-zinc-200">
                  Built-In OS Telemetry Blocklist ({telemetryList.length})
                </div>
                <div class="text-xs text-zinc-500">macOS, Windows, and Linux diagnostic servers dropped silently by the local sinkhole.</div>
              </div>
              <span class="text-xs text-zinc-400 inline-flex items-center gap-1 shrink-0">
                {showTelemetryList ? "Hide" : "Inspect"}
                {#if showTelemetryList}
                  <ChevronUp class="w-3.5 h-3.5" />
                {:else}
                  <ChevronDown class="w-3.5 h-3.5" />
                {/if}
              </span>
            </button>

            {#if showTelemetryList}
              <div class="border-t border-white/[0.06] divide-y divide-white/[0.05]">
                {#each telemetryList as item}
                  <div class="px-5 py-3 flex items-start justify-between gap-4">
                    <div class="space-y-0.5">
                      <div class="flex items-center gap-2">
                        <span class="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-white/[0.05] text-zinc-300">{item.os}</span>
                        <span class="text-xs font-medium text-zinc-200">{item.name}</span>
                      </div>
                      <p class="text-[11px] text-zinc-400">{item.description}</p>
                    </div>
                    <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25 shrink-0">
                      BLOCKED
                    </span>
                  </div>
                {/each}
              </div>
            {/if}
          </section>
        </div>

      {:else if activeSection === "tools"}
        <!-- CLEAN 2-TOOL PRIVACY WORKBENCH -->
        <div class="max-w-4xl mx-auto space-y-6">
          <div>
            <h1 class="text-lg font-semibold tracking-tight text-zinc-100">Privacy Tools</h1>
            <p class="text-xs text-zinc-400 mt-1">Hide private secrets before using AI chatbots, or strip tracking codes from URLs.</p>
          </div>

          <!-- Tool 1: URL Tracking Link Cleaner -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl p-5 space-y-3.5">
            <div>
              <h2 class="text-sm font-semibold text-zinc-100">Remove Tracking Codes From Links</h2>
              <p class="text-xs text-zinc-400 mt-0.5">Your copied links are cleaned automatically in the background. You can also test or clean any link manually below.</p>
            </div>

            <div class="flex gap-2.5">
              <input
                type="text"
                bind:value={testUrlInput}
                aria-label="URL with tracking parameters"
                class="flex-1 bg-[#050709] border border-white/[0.08] rounded-lg px-3.5 py-2 text-xs font-mono text-zinc-200 focus:outline-none focus:border-emerald-500/60 select-text"
              />
              <button
                onclick={runUrlCleaner}
                class="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-xs font-semibold text-zinc-950 transition-colors shrink-0"
              >
                Clean Link
              </button>
            </div>

            {#if testUrlCleaned}
              <div class="bg-[#050709] border border-white/[0.07] rounded-lg p-3 flex items-center justify-between gap-3">
                <div class="text-xs font-mono text-emerald-300 break-all select-all">{testUrlCleaned}</div>
                <button
                  onclick={() => copyText(testUrlCleaned || "", "url")}
                  class="px-2.5 py-1 rounded bg-white/[0.05] hover:bg-white/[0.1] text-[11px] text-zinc-200 inline-flex items-center gap-1 shrink-0 transition-colors"
                >
                  {#if copiedUrl}
                    <Check class="w-3 h-3 text-emerald-400" />
                    Copied
                  {:else}
                    <Copy class="w-3 h-3" />
                    Copy
                  {/if}
                </button>
              </div>
            {/if}
          </section>

          <!-- Tool 2: Hide Secrets Before Using AI -->
          <section class="bg-[#0b0f14] border border-white/[0.07] rounded-xl p-5 space-y-4">
            <div class="flex items-center justify-between">
              <div>
                <h2 class="text-sm font-semibold text-zinc-100">Hide Private Details Before Pasting to AI</h2>
                <p class="text-xs text-zinc-400 mt-0.5">Replaces emails, API keys, and credit cards locally with safe placeholders. Restore real values after the AI replies.</p>
              </div>
              {#if sandboxResult}
                <span class="text-[11px] font-mono px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">
                  {sandboxResult.redactions_count} Masked
                </span>
              {/if}
            </div>

            <div class="grid grid-cols-2 gap-4">
              <div class="space-y-2">
                <label for="ai-prompt-input" class="text-xs font-medium text-zinc-300 block">1. Original Text (Stays on This Mac)</label>
                <textarea
                  id="ai-prompt-input"
                  bind:value={sandboxInput}
                  class="w-full bg-[#050709] border border-white/[0.08] rounded-lg p-3 text-xs font-mono text-zinc-200 resize-none focus:outline-none focus:border-emerald-500/60 h-36 select-text"
                ></textarea>
                <button
                  onclick={runSandboxRedact}
                  class="w-full py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-xs font-semibold text-zinc-950 transition-colors"
                >
                  Mask Secrets
                </button>
              </div>

              <div class="space-y-2">
                <div class="flex items-center justify-between">
                  <span class="text-xs font-medium text-zinc-300">2. Safe Text to Paste</span>
                  {#if sandboxResult?.sanitized_text}
                    <button
                      onclick={() => copyText(sandboxResult?.sanitized_text || "", "masked")}
                      class="text-[11px] text-zinc-400 hover:text-zinc-100 inline-flex items-center gap-1"
                    >
                      {#if copiedMasked}
                        <Check class="w-3 h-3 text-emerald-400" />
                        Copied
                      {:else}
                        <Copy class="w-3 h-3" />
                        Copy Safe Text
                      {/if}
                    </button>
                  {/if}
                </div>
                <div class="w-full bg-[#050709] border border-white/[0.08] rounded-lg p-3 text-xs font-mono text-zinc-300 overflow-y-auto h-36 whitespace-pre-wrap select-all">
                  {sandboxResult?.sanitized_text || "Click 'Mask Secrets' to sanitize text."}
                </div>
                <button
                  onclick={runSandboxRestore}
                  disabled={!sandboxResult}
                  class="w-full py-2 rounded-lg bg-white/[0.06] hover:bg-white/[0.1] border border-white/[0.08] text-xs font-medium text-zinc-200 transition-colors disabled:opacity-40"
                >
                  Restore Real Details From AI Output
                </button>
              </div>
            </div>

            {#if sandboxRestored}
              <div class="bg-[#050709] border border-emerald-500/30 rounded-lg p-3 text-xs space-y-1">
                <div class="font-medium text-emerald-400">Restored Text:</div>
                <p class="font-mono text-zinc-200 select-all break-words">{sandboxRestored}</p>
              </div>
            {/if}

            {#if sandboxResult && Object.keys(sandboxResult.token_map).length > 0}
              <div class="pt-1">
                <button
                  onclick={() => (showVaultMap = !showVaultMap)}
                  class="text-[11px] text-zinc-400 hover:text-zinc-200 inline-flex items-center gap-1"
                >
                  {showVaultMap ? "Hide temporary placeholder map" : "View temporary placeholder map"}
                  {#if showVaultMap}
                    <ChevronUp class="w-3 h-3" />
                  {:else}
                    <ChevronDown class="w-3 h-3" />
                  {/if}
                </button>

                {#if showVaultMap}
                  <div class="mt-2.5 grid grid-cols-2 gap-2">
                    {#each Object.entries(sandboxResult.token_map) as [token, orig]}
                      <div class="bg-[#050709] border border-white/[0.06] rounded-lg px-3 py-2 text-[11px] font-mono flex items-center justify-between gap-2">
                        <span class="text-emerald-400 font-semibold">{token}</span>
                        <span class="text-zinc-500 truncate">{orig}</span>
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>
            {/if}
          </section>
        </div>
      {/if}
    </main>
  </div>

  {#if showUpdateModal && updateStatus}
    <div class="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div class="w-full max-w-lg rounded-2xl bg-[#0b1016] border border-white/[0.1] shadow-2xl overflow-hidden">
        <div class="px-6 py-4 border-b border-white/[0.07] flex items-center justify-between">
          <div>
            <h3 class="text-base font-semibold text-zinc-100">
              Software Update Available
            </h3>
            <p class="text-xs font-mono text-zinc-400 mt-0.5">
              v{updateStatus.current_version} → <span class="text-emerald-400 font-semibold">v{updateStatus.latest_version}</span>
            </p>
          </div>
          {#if !isInstallingUpdate}
            <button
              onclick={() => (showUpdateModal = false)}
              class="text-zinc-400 hover:text-zinc-100 text-xs px-2 py-1 rounded-md hover:bg-white/[0.06]"
            >
              Close
            </button>
          {/if}
        </div>

        <div class="px-6 py-5 space-y-4">
          {#if updateStatus.asset_name}
            <div class="rounded-xl bg-white/[0.03] border border-white/[0.07] px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
              <div class="min-w-0">
                <div class="font-mono text-zinc-200 truncate">{updateStatus.asset_name}</div>
                <div class="text-[11px] text-zinc-500 mt-0.5">
                  {#if updateStatus.asset_size}
                    {(updateStatus.asset_size / 1_048_576).toFixed(1)} MB
                  {/if}
                  {#if updateStatus.asset_sha256}
                    · SHA-256 verified
                  {/if}
                </div>
              </div>
              <span class="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono text-[10px] shrink-0">
                GitHub Release
              </span>
            </div>
          {/if}

          {#if updateStatus.release_notes}
            <div class="max-h-44 overflow-y-auto rounded-xl bg-[#050709] border border-white/[0.06] p-3.5 text-xs text-zinc-300 whitespace-pre-wrap leading-relaxed font-sans">
              {updateStatus.release_notes}
            </div>
          {/if}

          {#if updateProgress}
            <div class="space-y-2">
              <div class="flex items-center justify-between text-xs">
                <span class="text-zinc-300">{updateProgress.message}</span>
                <span class="font-mono text-emerald-400">{updateProgress.percent}%</span>
              </div>
              <div class="h-2 rounded-full bg-white/[0.07] overflow-hidden">
                <div
                  class="h-full bg-emerald-400 transition-all duration-150"
                  style={`width: ${updateProgress.percent}%`}
                ></div>
              </div>
            </div>
          {/if}

          {#if updateError}
            <div class="rounded-lg bg-rose-950/60 border border-rose-500/35 px-3 py-2 text-xs text-rose-200">
              {updateError}
            </div>
          {/if}
        </div>

        <div class="px-6 py-3.5 bg-white/[0.02] border-t border-white/[0.07] flex items-center justify-between gap-3">
          <button
            onclick={handleOpenReleaseUrl}
            class="text-xs text-zinc-400 hover:text-zinc-200 transition-colors"
          >
            View on GitHub ↗
          </button>
          <div class="flex items-center gap-2">
            {#if !isInstallingUpdate}
              <button
                onclick={() => (showUpdateModal = false)}
                class="px-3.5 py-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.09] text-xs font-medium text-zinc-300 transition-colors"
              >
                Later
              </button>
            {/if}
            {#if updateStatus.can_install_in_app}
              <button
                onclick={handleInstallUpdate}
                disabled={isInstallingUpdate}
                class="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 text-zinc-950 font-semibold text-xs transition-colors"
              >
                {isInstallingUpdate ? "Updating…" : "Install & Restart"}
              </button>
            {:else}
              <button
                onclick={handleOpenReleaseUrl}
                class="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs transition-colors"
              >
                Download Installer
              </button>
            {/if}
          </div>
        </div>
      </div>
    </div>
  {/if}
</div>
