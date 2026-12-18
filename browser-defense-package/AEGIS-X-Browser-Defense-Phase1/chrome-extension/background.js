const API_BASE = "http://127.0.0.1:8000";
const REPORT_SCORE_THRESHOLD = 25;
const WARN_SCORE_THRESHOLD = 45;
const REPORT_COOLDOWN_MS = 60_000;
// Avoid hammering the API during rapid navigations or while it is unavailable.
const ATTEMPT_COOLDOWN_MS = 5_000;

const SUSPICIOUS_HOST_WORDS = [
  "login", "signin", "verify", "account", "password", "secure",
  "billing", "wallet", "payment", "update", "support", "webscr"
];
const SHORTENER_HOSTS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly"
]);
const EXECUTABLE_EXTENSIONS = /\.(exe|scr|bat|cmd|msi|ps1|vbs|js)(?:$|\/)/i;

function isIPv4Literal(hostname) {
  const match = String(hostname || "").match(/^(\d{1,3}\.){3}\d{1,3}$/);
  if (!match) return false;
  return String(hostname).split(".").every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

function isPrivateIPv4(hostname) {
  if (!isIPv4Literal(hostname)) return false;
  const [a, b] = hostname.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168);
}

function isPrivateOrLocalHost(hostname) {
  const host = String(hostname || "").toLowerCase();
  return host === "localhost" || host.endsWith(".localhost") ||
    host.endsWith(".local") || host.endsWith(".test") ||
    host.endsWith(".example") || host.endsWith(".invalid") ||
    isPrivateIPv4(host) || host === "::1" || host === "[::1]" ||
    host.startsWith("[fe80:") || host.startsWith("[fc") || host.startsWith("[fd");
}

function assessUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      risk_score: 0,
      risk_level: "LOW",
      decision: "ALLOW",
      reasons: ["The URL could not be parsed; no risk conclusion was made."],
      hostname: ""
    };
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { risk_score: 0, risk_level: "LOW", decision: "ALLOW", reasons: [], hostname: parsed.hostname };
  }

  const host = parsed.hostname.toLowerCase();
  if (isPrivateOrLocalHost(host)) {
    return {
      risk_score: 0,
      risk_level: "LOW",
      decision: "ALLOW",
      reasons: ["Local, private-network, or test address excluded from heuristic scoring."],
      hostname: host
    };
  }

  let score = 0;
  const reasons = [];
  const labels = host.split(".").filter(Boolean);
  const hostWithoutWww = labels.filter((label) => label !== "www").join(".");

  if (parsed.username || parsed.password) {
    score += 45;
    reasons.push("URL contains embedded username/password text.");
  }

  if (labels.some((label) => label.startsWith("xn--"))) {
    score += 30;
    reasons.push("Hostname contains a punycode label; inspect for lookalike characters.");
  }

  if (isIPv4Literal(host)) {
    score += 25;
    reasons.push("Website uses a numeric IPv4 address instead of a domain name.");
  }

  const lowerHost = hostWithoutWww.toLowerCase();
  const matchedHostWords = SUSPICIOUS_HOST_WORDS.filter((word) => lowerHost.includes(word));
  const hasHyphenatedLabel = labels.some((label) => label.includes("-"));
  if (matchedHostWords.length > 0 && (hasHyphenatedLabel || labels.length >= 3)) {
    score += 15;
    reasons.push(`Hostname contains a sensitive-action term (${matchedHostWords.slice(0, 3).join(", ")}) combined with other hostname indicators.`);
  }

  if (labels.length >= 5) {
    score += 10;
    reasons.push("Hostname contains many subdomain labels.");
  }

  const hyphenCount = (host.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    score += 10;
    reasons.push("Hostname contains multiple hyphens.");
  }

  if (SHORTENER_HOSTS.has(host)) {
    score += 10;
    reasons.push("URL uses a known link-shortening domain; the destination is not apparent from the short URL.");
  }

  if (EXECUTABLE_EXTENSIONS.test(parsed.pathname)) {
    score += 15;
    reasons.push("URL path appears to point to an executable or script download.");
  }

  if (parsed.protocol === "http:") {
    score += 5;
    reasons.push("Page uses HTTP rather than HTTPS; this alone does not indicate phishing.");
  }

  score = Math.min(score, 100);
  const risk_level = score >= 65 ? "CRITICAL" : score >= 45 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
  const decision = score >= WARN_SCORE_THRESHOLD ? "WARN" : score >= REPORT_SCORE_THRESHOLD ? "MONITOR" : "ALLOW";
  if (reasons.length === 0) reasons.push("No configured URL heuristic was triggered; this does not prove the website is safe.");

  return { risk_score: score, risk_level, decision, reasons, hostname: host };
}

function privacySafeSiteUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    // Only send scheme + host/port. Never upload page paths, queries, fragments, or credentials.
    return `${parsed.protocol}//${parsed.host}/`;
  } catch {
    return "";
  }
}

function normalizeTimestampMap(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

async function getHostCooldownReason(hostname) {
  const now = Date.now();
  const stored = await chrome.storage.local.get([
    "lastReportedByHost",
    "lastReportAttemptByHost"
  ]);
  const reported = normalizeTimestampMap(stored.lastReportedByHost);
  const attempts = normalizeTimestampMap(stored.lastReportAttemptByHost);

  if (now - Number(reported[hostname] || 0) < REPORT_COOLDOWN_MS) {
    return "host-cooldown";
  }
  if (now - Number(attempts[hostname] || 0) < ATTEMPT_COOLDOWN_MS) {
    return "recent-attempt-cooldown";
  }
  return "";
}

async function setHostTimestampMap(key, hostname, timestamp) {
  const stored = await chrome.storage.local.get(key);
  const map = normalizeTimestampMap(stored[key]);
  map[hostname] = timestamp;
  const entries = Object.entries(map)
    .filter(([, value]) => Number.isFinite(Number(value)))
    .sort((a, b) => Number(b[1]) - Number(a[1]))
    .slice(0, 100);
  await chrome.storage.local.set({ [key]: Object.fromEntries(entries) });
}

async function reportAssessment(details, assessment, options = {}) {
  const force = options.force === true;
  const synthetic = options.synthetic === true;
  const hostname = String(assessment?.hostname || "").toLowerCase();

  if (assessment.risk_score < REPORT_SCORE_THRESHOLD && !synthetic) {
    return { sent: false, reason: "below-report-threshold", risk_score: assessment.risk_score };
  }

  if (!force) {
    const cooldownReason = await getHostCooldownReason(hostname);
    if (cooldownReason) {
      return { sent: false, reason: cooldownReason, risk_score: assessment.risk_score };
    }
    // Track attempts separately. A failed request gets only a short retry delay,
    // rather than incorrectly consuming the full successful-report cooldown.
    await setHostTimestampMap("lastReportAttemptByHost", hostname, Date.now());
  }

  const reasons = [...(Array.isArray(assessment.reasons) ? assessment.reasons : [])];
  if (synthetic) reasons.unshift("Synthetic reporting-path test; no page navigation was performed.");

  const payload = {
    event_id: `${synthetic ? "BROWSER-EXT-TEST" : "BROWSER"}-${crypto.randomUUID()}`,
    timestamp: new Date().toISOString(),
    // Privacy: send only scheme + hostname + port; no paths, queries, fragments, or credentials.
    url: privacySafeSiteUrl(details.url),
    hostname,
    risk_score: assessment.risk_score,
    risk_level: assessment.risk_level,
    decision: assessment.decision,
    reasons,
    extension_version: chrome.runtime.getManifest().version
  };

  try {
    const response = await fetch(`${API_BASE}/api/browser-events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });

    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }

    if (!response.ok) {
      const result = {
        sent: false,
        reason: "api-rejected-event",
        http_status: response.status,
        error: data?.detail || data?.message || "API rejected the browser event",
        event_id: payload.event_id,
        risk_score: assessment.risk_score
      };
      console.warn("AEGIS-X API rejected browser event:", result);
      return result;
    }

    if (!force) {
      await setHostTimestampMap("lastReportedByHost", hostname, Date.now());
    }

    return {
      sent: true,
      reason: synthetic ? "synthetic-test-submitted" : "submitted",
      http_status: response.status,
      event_id: payload.event_id,
      risk_score: assessment.risk_score,
      saved_records: data?.saved_records,
      database_event_saved: data?.database_event_saved
    };
  } catch (error) {
    const result = {
      sent: false,
      reason: "api-unavailable",
      error: error?.message || String(error),
      event_id: payload.event_id,
      risk_score: assessment.risk_score
    };
    console.warn("AEGIS-X API unavailable; assessment remains local:", result.error);
    return result;
  }
}

async function handleCommittedNavigation(details) {
  if (details.frameId !== 0 || !/^https?:\/\//i.test(details.url)) return;

  const assessment = assessUrl(details.url);
  const latest = {
    ...assessment,
    url: privacySafeSiteUrl(details.url),
    checked_at: new Date().toISOString(),
    tab_id: details.tabId
  };
  await chrome.storage.local.set({ latestAssessment: latest });

  if (assessment.risk_score >= WARN_SCORE_THRESHOLD) {
    await chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
    await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#c2413b" });
    await chrome.action.setTitle({ tabId: details.tabId, title: "AEGIS-X: review URL risk indicators" });
  } else if (assessment.risk_score >= REPORT_SCORE_THRESHOLD) {
    await chrome.action.setBadgeText({ tabId: details.tabId, text: "?" });
    await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#c58b27" });
    await chrome.action.setTitle({ tabId: details.tabId, title: "AEGIS-X: URL indicators need review" });
  } else {
    await chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
    await chrome.action.setTitle({ tabId: details.tabId, title: "AEGIS-X Browser Defense" });
  }

  const reportStatus = await reportAssessment(details, assessment);
  await chrome.storage.local.set({
    lastAutomaticReport: {
      ...reportStatus,
      hostname: assessment.hostname,
      checked_at: new Date().toISOString()
    }
  });
}

chrome.webNavigation.onCommitted.addListener((details) => {
  handleCommittedNavigation(details).catch(async (error) => {
    console.error("AEGIS-X navigation assessment failed:", error);
    try {
      await chrome.storage.local.set({
        lastAutomaticReport: {
          sent: false,
          reason: "navigation-handler-error",
          error: error?.message || String(error),
          checked_at: new Date().toISOString()
        }
      });
    } catch (storageError) {
      console.error("AEGIS-X could not save navigation error state:", storageError);
    }
  });
}, { url: [{ schemes: ["http", "https"] }] });

chrome.runtime.onInstalled.addListener(async () => {
  const saved = await chrome.storage.local.get("adBlockingEnabled");
  if (typeof saved.adBlockingEnabled !== "boolean") {
    await chrome.storage.local.set({ adBlockingEnabled: true });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "AEGIS_GET_API_STATUS") {
    fetch(`${API_BASE}/api/browser-defense/status`)
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        sendResponse({ ok: true, data });
      })
      .catch((error) => sendResponse({ ok: false, error: error?.message || "API unavailable" }));
    return true;
  }

  if (message?.type === "AEGIS_SEND_TEST_EVENT") {
    const payload = {
      event_id: `BROWSER-EXT-TEST-${Date.now()}`,
      timestamp: new Date().toISOString(),
      // Documentation-only address: submitted as data only; it is never visited.
      url: "http://192.0.2.1/",
      hostname: "192.0.2.1",
      risk_score: 30,
      risk_level: "MEDIUM",
      decision: "MONITOR",
      reasons: [
        "Synthetic extension integration test only.",
        "Numeric IPv4 hostname indicator.",
        "HTTP scheme indicator."
      ],
      extension_version: chrome.runtime.getManifest().version
    };

    fetch(`${API_BASE}/api/browser-events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    })
      .then(async (response) => {
        let data = null;
        try { data = await response.json(); } catch { data = null; }
        if (!response.ok) throw new Error(`HTTP ${response.status}: ${JSON.stringify(data)}`);
        sendResponse({ ok: true, data });
      })
      .catch((error) => sendResponse({ ok: false, error: error?.message || "Event submission failed" }));
    return true;
  }
});

// Development/test helper: remove this export before distributing a production build.
async function assessAndReportTestUrl(rawUrl) {
  const assessment = assessUrl(rawUrl);
  const reportStatus = await reportAssessment(
    { url: rawUrl },
    assessment,
    { force: true, synthetic: true }
  );
  const checkedAt = new Date().toISOString();
  await chrome.storage.local.set({
    latestAssessment: {
      ...assessment,
      url: privacySafeSiteUrl(rawUrl),
      checked_at: checkedAt,
      tab_id: null,
      synthetic_test: true
    },
    lastAutomaticReport: {
      ...reportStatus,
      hostname: assessment.hostname,
      checked_at: checkedAt
    }
  });
  return { assessment, report: reportStatus };
}

globalThis.__AEGIS_X_TEST__ = {
  assessUrl,
  assessAndReportTestUrl
};
