/* Shared Vanilla JS UX Contract for pmfleet (App 1 /, App 2 /slo, App 3 /posture)
 * Implements:
 * 1. Bidirectional URL Query State (readFleetUrlState, syncFleetStateToUrl, rewriteNavLinks)
 * 2. Deterministic pmfleet -> pmhost Deep Link Generator (buildPmhostDeepLink)
 * 3. Deterministic Polling & 15s Pointer-Inactivity Freeze-on-Hover (bindHoverFreeze)
 * 4. sessionStorage RBAC Token Management (never serialized to URL)
 */
(function (global) {
  "use strict";

  const FLEET_DEFAULTS = Object.freeze({
    os: "all",
    role: "all",
    az: "all",
    slo: "all",
    posture: "all",
    lens: "all",
    search: "",
    window: "60",
    refresh: "10000",
    scenario: "live",
    host: "",
    wallboard: "0"
  });

  const ALLOWED_OS = new Set(["all", "linux", "windows", "macos", "darwin"]);
  const ALLOWED_SLO = new Map([
    ["all", "all"],
    ["good", "Good"],
    ["bad", "Bad"],
    ["unknown", "Unknown"]
  ]);
  const ALLOWED_POSTURE = new Map([
    ["all", "all"],
    ["healthy", "Healthy"],
    ["watch", "Watch"],
    ["at risk", "At risk"],
    ["unhealthy", "Unhealthy"],
    ["unknown", "Unknown"],
    ["eol", "eol"],
    ["kev", "kev"],
    ["reboot_pending", "reboot_pending"],
    ["config_risk", "config_risk"],
    ["weak_security", "weak_security"],
    ["partial_obs", "partial_obs"],
    ["nominal", "nominal"]
  ]);
  const ALLOWED_LENS = new Set(["all", "1", "2", "3", "4", "5", "6"]);
  const ALLOWED_WINDOW = new Set(["60", "300", "900", "1800", "3600"]);
  const ALLOWED_REFRESH = new Set(["0", "1000", "2000", "5000", "10000"]);
  const ALLOWED_SCENARIO = new Set([
    "live",
    "healthy",
    "windows_dpc_cohort",
    "linux_cgroup_throttle",
    "san_brownout",
    "storage_san_brownout",
    "vip_retrans",
    "dark_partition",
    "kev_0day_wave",
    "mixed_incident"
  ]);
  const TOKEN_RE = /^[a-zA-Z0-9_-]{1,32}$/;
  const HOST_RE = /^[a-zA-Z0-9._-]{1,64}$/;
  const RBAC_STORAGE_KEY = "pmfleet_rbac_token";

  function sanitizeSearch(raw) {
    if (typeof raw !== "string") return "";
    return raw.replace(/[<>]/g, "").trim().slice(0, 64);
  }

  function readFleetUrlState(searchStr) {
    const qs = typeof searchStr === "string" ? searchStr : global.location.search;
    const params = new URLSearchParams(qs);
    const out = Object.assign({}, FLEET_DEFAULTS);

    const rawOs = (params.get("os") || "").trim().toLowerCase();
    if (ALLOWED_OS.has(rawOs)) {
      out.os = rawOs === "darwin" ? "macos" : rawOs;
    }

    const rawRole = (params.get("role") || "").trim();
    if (rawRole === "all" || TOKEN_RE.test(rawRole)) {
      out.role = rawRole;
    }

    const rawAz = (params.get("az") || "").trim();
    if (rawAz === "all" || TOKEN_RE.test(rawAz)) {
      out.az = rawAz;
    }

    const rawSlo = (params.get("slo") || "").trim().toLowerCase();
    if (ALLOWED_SLO.has(rawSlo)) {
      out.slo = ALLOWED_SLO.get(rawSlo);
    }

    const rawPosture = (params.get("posture") || "").trim().toLowerCase();
    if (ALLOWED_POSTURE.has(rawPosture)) {
      out.posture = ALLOWED_POSTURE.get(rawPosture);
    }

    const rawLens = (params.get("lens") || "").trim().toLowerCase();
    if (ALLOWED_LENS.has(rawLens)) {
      out.lens = rawLens;
    }

    if (params.has("search")) {
      out.search = sanitizeSearch(params.get("search") || "");
    }

    const rawWin = (params.get("window") || "").trim();
    if (ALLOWED_WINDOW.has(rawWin)) {
      out.window = rawWin;
    }

    const rawRefresh = (params.get("refresh") || "").trim();
    if (ALLOWED_REFRESH.has(rawRefresh)) {
      out.refresh = rawRefresh;
    }

    const rawScenario = (params.get("scenario") || "").trim().toLowerCase();
    if (ALLOWED_SCENARIO.has(rawScenario)) {
      out.scenario = rawScenario;
    }

    const rawHost = (params.get("host") || "").trim();
    if (rawHost && HOST_RE.test(rawHost)) {
      out.host = rawHost;
    }

    const rawWallboard = (params.get("wallboard") || "").trim().toLowerCase();
    if (rawWallboard === "1" || rawWallboard === "true") {
      out.wallboard = "1";
    } else if (rawWallboard === "0" || rawWallboard === "false") {
      out.wallboard = "0";
    }

    return out;
  }

  function serializeFleetParams(state) {
    const params = new URLSearchParams();
    const keys = [
      "os",
      "role",
      "az",
      "slo",
      "posture",
      "lens",
      "search",
      "window",
      "refresh",
      "scenario",
      "host",
      "wallboard"
    ];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const val = state && state[k] != null ? String(state[k]).trim() : FLEET_DEFAULTS[k];
      if (!val || val === FLEET_DEFAULTS[k]) continue;
      params.set(k, val);
    }
    return params.toString();
  }

  function rewriteNavLinks(queryStr) {
    const qs = typeof queryStr === "string"
      ? queryStr.replace(/^\?/, "")
      : global.location.search.replace(/^\?/, "");
    const links = global.document.querySelectorAll('a[data-preserve-query="true"]');
    links.forEach(function (a) {
      let basePath = a.getAttribute("data-base-href");
      if (!basePath) {
        const rawHref = a.getAttribute("href") || "/";
        basePath = rawHref.split("?")[0].split("#")[0] || "/";
        a.setAttribute("data-base-href", basePath);
      }
      const hashPart = a.getAttribute("data-preserve-hash") || "";
      a.setAttribute("href", basePath + (qs ? "?" + qs : "") + hashPart);
    });
  }

  function syncFleetStateToUrl(state) {
    const qs = serializeFleetParams(state);
    const nextUrl = global.location.pathname + (qs ? "?" + qs : "") + (global.location.hash || "");
    try {
      global.history.replaceState(null, "", nextUrl);
    } catch (_e) {
      // Ignore in restricted history contexts
    }
    rewriteNavLinks(qs);
    return qs;
  }

  function mapToPmhostSource(focus, scenario) {
    const f = String(focus || "").trim().toLowerCase();
    const s = String(scenario || "").trim().toLowerCase();

    if (s === "dark_partition") return "sim:stale_unknown";
    if (s === "healthy") return "sim:healthy";

    if (f === "cpu" || f === "compute" || f === "irq") return "sim:cpu_bound";
    if (f === "memory" || f === "mem") return "sim:memory_pressure";
    if (f === "storage" || f === "disk" || f === "io") return "sim:disk_bottleneck";
    if (f === "network" || f === "net") return "sim:network_saturation";
    if (f === "gpu" || f === "accelerator") return "sim:gpu_saturation";

    if (s === "windows_dpc_cohort" || s === "linux_cgroup_throttle") return "sim:cpu_bound";
    if (s === "storage_san_brownout" || s === "san_brownout") return "sim:disk_bottleneck";
    if (s === "vip_retrans") return "sim:network_saturation";

    return "";
  }

  function inferFocusFromBottleneck(bottleneck, scenario) {
    const b = String(bottleneck || "").trim().toLowerCase();
    const s = String(scenario || "").trim().toLowerCase();
    if (b.includes("irq") || b.includes("dpc") || b.includes("cpu") || b.includes("compute")) return "cpu";
    if (b.includes("mem") || b.includes("ram") || b.includes("swap") || b.includes("oom")) return "memory";
    if (b.includes("disk") || b.includes("storage") || b.includes("io") || b.includes("await")) return "storage";
    if (b.includes("net") || b.includes("tcp") || b.includes("retrans") || b.includes("socket")) return "network";
    if (b.includes("gpu")) return "gpu";
    if (b.includes("kev") || b.includes("eol") || b.includes("config") || b.includes("posture")) return "holistic";
    if (s === "windows_dpc_cohort" || s === "linux_cgroup_throttle") return "cpu";
    if (s === "san_brownout" || s === "storage_san_brownout") return "storage";
    if (s === "vip_retrans") return "network";
    return "slo";
  }

  function buildPmhostDeepLink(opts) {
    const o = opts || {};
    const hostId = String(o.hostId || "").trim();
    const windowSec = String(o.windowSec || "300").trim();
    const scenario = String(o.scenario || "live").trim().toLowerCase();
    const focus = o.focus ? String(o.focus).trim().toLowerCase() : inferFocusFromBottleneck(o.bottleneck, scenario);
    const pmhostPort = o.pmhostPort || 8765;
    const mappedSource = mapToPmhostSource(focus, scenario);

    const params = new URLSearchParams();
    if (hostId && HOST_RE.test(hostId)) params.set("host", hostId);
    if (ALLOWED_WINDOW.has(windowSec) || windowSec === "120" || windowSec === "600") {
      params.set("window", windowSec);
    } else {
      params.set("window", "300");
    }
    if (focus) params.set("focus", focus);
    if (mappedSource) params.set("source", mappedSource);
    params.set("from_fleet", global.location.href);

    return "http://127.0.0.1:" + String(pmhostPort) + "/slo?" + params.toString();
  }

  function bindHoverFreeze(selectors, timeoutMs, onStateChange) {
    const releaseMs = typeof timeoutMs === "number" && timeoutMs > 0 ? timeoutMs : 15000;
    let isHoverFrozen = false;
    let inactivityTimer = null;
    let pendingCallback = null;

    function notify() {
      if (typeof onStateChange === "function") {
        onStateChange(isHoverFrozen);
      }
    }

    function clearTimer() {
      if (inactivityTimer !== null) {
        global.clearTimeout(inactivityTimer);
        inactivityTimer = null;
      }
    }

    function releaseAndFlush() {
      clearTimer();
      const wasFrozen = isHoverFrozen;
      isHoverFrozen = false;
      if (wasFrozen) notify();
      if (typeof pendingCallback === "function") {
        const fn = pendingCallback;
        pendingCallback = null;
        fn();
      }
    }

    function armFreeze() {
      if (!isHoverFrozen) {
        isHoverFrozen = true;
        notify();
      }
      clearTimer();
      inactivityTimer = global.setTimeout(releaseAndFlush, releaseMs);
    }

    const list = Array.isArray(selectors) ? selectors : [selectors];
    list.forEach(function (sel) {
      const el = typeof sel === "string" ? global.document.querySelector(sel) : sel;
      if (!el) return;
      el.addEventListener("mouseenter", armFreeze);
      el.addEventListener("mousemove", armFreeze);
      el.addEventListener("mouseleave", releaseAndFlush);
    });

    return {
      isFrozen: function () { return isHoverFrozen; },
      setPending: function (fn) { pendingCallback = fn; },
      flush: releaseAndFlush,
      release: releaseAndFlush
    };
  }

  function getRbacToken() {
    try {
      return global.sessionStorage.getItem(RBAC_STORAGE_KEY) || "";
    } catch (_e) {
      return "";
    }
  }

  function setRbacToken(token) {
    try {
      const clean = String(token || "").trim();
      if (clean) global.sessionStorage.setItem(RBAC_STORAGE_KEY, clean);
      else global.sessionStorage.removeItem(RBAC_STORAGE_KEY);
    } catch (_e) {
      // Ignore storage errors
    }
  }

  function clearRbacToken() {
    try {
      global.sessionStorage.removeItem(RBAC_STORAGE_KEY);
    } catch (_e) {
      // Ignore storage errors
    }
  }

  function updatePollStatusBadge(badgeEl, refreshMs, isFrozen) {
    if (!badgeEl) return;
    if (isFrozen) {
      badgeEl.textContent = "⏸ Frozen (Hover)";
      badgeEl.className = "px-2 py-0.5 rounded text-[10px] font-mono font-bold border border-amber-500/50 bg-amber-500/15 text-amber-300";
    } else if (Number(refreshMs) === 0) {
      badgeEl.textContent = "⏸ Paused";
      badgeEl.className = "px-2 py-0.5 rounded text-[10px] font-mono font-bold border border-slate-600 bg-slate-800 text-slate-300";
    } else {
      const sec = Math.max(0.5, Number(refreshMs) / 1000);
      badgeEl.textContent = "Live " + sec + "s";
      badgeEl.className = "px-2 py-0.5 rounded text-[10px] font-mono font-bold border border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    }
  }

  const api = {
    FLEET_DEFAULTS: FLEET_DEFAULTS,
    readFleetUrlState: readFleetUrlState,
    serializeFleetParams: serializeFleetParams,
    syncFleetStateToUrl: syncFleetStateToUrl,
    rewriteNavLinks: rewriteNavLinks,
    mapToPmhostSource: mapToPmhostSource,
    inferFocusFromBottleneck: inferFocusFromBottleneck,
    buildPmhostDeepLink: buildPmhostDeepLink,
    bindHoverFreeze: bindHoverFreeze,
    getRbacToken: getRbacToken,
    setRbacToken: setRbacToken,
    clearRbacToken: clearRbacToken,
    updatePollStatusBadge: updatePollStatusBadge
  };

  global.PMFleetUX = api;
  global.readFleetUrlState = readFleetUrlState;
  global.syncFleetStateToUrl = syncFleetStateToUrl;
  global.rewriteNavLinks = rewriteNavLinks;
  global.buildPmhostDeepLink = buildPmhostDeepLink;
  global.bindHoverFreeze = bindHoverFreeze;
})(window);
