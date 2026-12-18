import React, { useCallback, useEffect, useMemo, useState } from "react";
import axios from "axios";
import TrustGraph from "./TrustGraph";
import "./App.css";
import EmailPhishing from "./EmailPhishing";
import GmailAlerts from "./GmailAlerts";

const API_BASE = "http://127.0.0.1:8000";

const NAV_GROUPS = [
  {
    label: "MONITOR",
    items: [
      { id: "overview", label: "Live Overview", icon: "dashboard" },
      { id: "events", label: "Live Updates", icon: "activity" },
    ],
  },
  {
    label: "INVESTIGATE",
    items: [
      { id: "alerts", label: "Security Alerts", icon: "bell", badgeKey: "alerts" },
      { id: "responses", label: "Decision & Response", icon: "history" },
      { id: "chains", label: "Attack Chains", icon: "git-branch" },
      { id: "graph", label: "Trust Graph", icon: "network" },
    ],
  },
  {
    label: "INTELLIGENCE",
    items: [
      { id: "trust", label: "Adaptive Trust", icon: "shield" },
      { id: "assessment", label: "Latest Assessment", icon: "clipboard" },
      { id: "system", label: "System Status", icon: "settings" },
      { id: "email-phishing", label: "Email Phishing", icon: "mail-warning" },
      { id: "gmail-alerts", label: "Gmail Alerts", icon: "bell", badgeKey: "gmail-alerts" },
    ],
  },
];



const PAGE_META = {
  overview: ["Live Overview", "A real-time view of endpoint activity and security posture."],
  events: ["Live Updates", "Inspect the latest events collected by AEGIS-X."],
  alerts: ["Live Security Alerts", "Review warnings and decisions that need attention."],
  responses: ["Decision & Response History", "Audit decisions, response modes, risk and trust context."],
  chains: ["Attack Chains", "Explore sequences of related activity rather than isolated events."],
  graph: ["Trust Graph", "Visualize relationships between processes, files, networks and devices."],
  trust: ["Adaptive Trust Context", "Review the trust profiles built from device and Wi-Fi observations."],
  assessment: ["Latest Assessment", "Inspect the most recent risk calculation and its context."],
  system: ["System Status", "Check API connectivity and the availability of intelligence data."],
  "email-phishing": ["Email Phishing", "Analyze suspicious emails and potentially malicious links."],
  "gmail-alerts": ["Gmail Alerts", "Review messages detected by the read-only Gmail background monitor."],
};

function Icon({ name, size = 18 }) {
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    "aria-hidden": true,
  };
  const paths = {
    dashboard: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="4" rx="1.5"/><rect x="14" y="10" width="7" height="11" rx="1.5"/><rect x="3" y="13" width="7" height="8" rx="1.5"/></>,
    activity: <><path d="M3 12h4l3-8 4 16 3-8h4"/></>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></>,
    "mail-warning": <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/><path d="M18.5 12.5v2.5M18.5 17h.01"/></>,
    history: <><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/></>,
    "git-branch": <><circle cx="6" cy="4" r="2"/><circle cx="18" cy="20" r="2"/><circle cx="18" cy="4" r="2"/><path d="M6 6v7a5 5 0 0 0 5 5h5"/><path d="M18 6v12"/></>,
    network: <><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="m10.7 7-4.4 8.7M13.3 7l4.4 8.7M7.5 18h9"/></>,
    shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
    clipboard: <><rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4.5V3h6v1.5M8 10h8M8 14h8M8 18h5"/></>,
    "check-circle": <><circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16.5 8.5"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="m19.4 15 .1.1 1.1.9-1.2 2.1-1.4-.5a7.9 7.9 0 0 1-1.7 1l-.2 1.5h-2.4l-.3-1.5a7.9 7.9 0 0 1-1.7-1l-1.4.5-1.2-2.1 1.1-.9a7.2 7.2 0 0 1 0-2l-1.1-.9 1.2-2.1 1.4.5a7.9 7.9 0 0 1 1.7-1l.3-1.5h2.4l.2 1.5a7.9 7.9 0 0 1 1.7 1l1.4-.5 1.2 2.1-1.1.9a7.2 7.2 0 0 1 0 2Z"/></>,
    search: <><circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 5 5"/></>,
    refresh: <><path d="M20 7v5h-5"/><path d="M4.5 9a8 8 0 0 1 13.2-3L20 7M4 17v-5h5"/><path d="M19.5 15a8 8 0 0 1-13.2 3L4 17"/></>,
    chevron: <path d="m9 18 6-6-6-6" />,
    pulse: <><path d="M3 12h3l2-5 4 10 2-5h7"/></>,
  };
  return <svg {...common}>{paths[name] || paths.pulse}</svg>;
}

function safeArray(value) {
  return Array.isArray(value) ? value : [];
}

function clamp(value, min = 0, max = 100) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(min, Math.min(max, number)) : min;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatDateTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function eventName(event) {
  const data = eventPayload(event);
  return data.process_name || data.name || data.device_name || data.ssid || data.current?.ssid || data.hostname || data.domain || data.file_path || data.path || event?.hostname || event?.url || event?.event_type || "Unknown event";
}

// Convert the Browser Defense extension's separate API records into the same
// event shape used by the endpoint event stream, without discarding source fields.
function normalizeBrowserEvent(record) {
  if (!record || typeof record !== "object") return null;
  const details = {
    ...(record.data && typeof record.data === "object" ? record.data : {}),
    url: record.url || record.data?.url || "",
    hostname: record.hostname || record.data?.hostname || "",
    risk_score: record.risk_score ?? record.data?.risk_score ?? null,
    risk_level: record.risk_level || record.data?.risk_level || "UNKNOWN",
    decision: record.decision || record.data?.decision || "MONITOR",
    reasons: safeArray(record.reasons || record.data?.reasons),
    extension_version: record.extension_version || record.data?.extension_version || "",
  };
  return {
    ...record,
    event_id: record.event_id || record.id || `browser:${record.timestamp || record.received_at || ""}:${record.url || record.hostname || ""}`,
    event_type: record.event_type || record.type || "BROWSER_URL_ASSESSED",
    source: record.source || "BROWSER_DEFENSE",
    timestamp: record.timestamp || record.received_at || record.created_at || "",
    data: details,
    risk_score: details.risk_score,
    risk_level: details.risk_level,
    decision: details.decision,
    reasons: details.reasons,
    url: details.url,
    hostname: details.hostname,
  };
}

function isBrowserEvent(record) {
  const source = String(record?.source || record?.collector || "").toUpperCase();
  const type = String(record?.event_type || record?.type || "").toUpperCase();
  const data = eventPayload(record);
  // Hostname alone is not enough: endpoint network records may also contain
  // hostname fields. Prefer explicit browser source/type; URL is a fallback.
  return source.includes("BROWSER") || type.startsWith("BROWSER_") ||
    Boolean(record?.url || data?.url);
}

function eventFamily(record) {
  const type = String(record?.event_type || record?.type || "").toUpperCase();
  if (isBrowserEvent(record)) return "BROWSER";
  if (type.startsWith("PROCESS_")) return "PROCESS";
  if (type.startsWith("FILE_")) return "FILE";
  if (type.startsWith("NETWORK_")) return "NETWORK";
  if (type.startsWith("DEVICE_")) return "DEVICE";
  if (type.startsWith("WIFI_")) return "WIFI";
  return "OTHER";
}

function timestampMs(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value < 1e12 ? value * 1000 : value;
  }
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : Number.NaN;
  }
  return Number.NaN;
}

// Keep a bounded history buffer instead of replacing all events with each
// WebSocket snapshot. The API REST response can contain up to 500 events,
// while the live snapshot contains only the newest 20.
function mergeRecentEvents(previous, incoming, limit = 500) {
  const byKey = new Map();

  const add = (record, sourcePriority) => {
    if (!record || typeof record !== "object" || Array.isArray(record)) return;

    const eventId = String(record.event_id ?? record.id ?? "").trim();
    const timestamp = String(record.timestamp ?? record.created_at ?? "");
    let fallbackData = "";
    if (!eventId) {
      try {
        fallbackData = JSON.stringify(record.data ?? record.payload ?? record.details ?? "");
      } catch {
        fallbackData = String(record.event_type ?? "");
      }
    }
    const key = eventId
      ? `id:${eventId}`
      : `fallback:${timestamp}::${record.event_type ?? ""}::${record.source ?? ""}::${fallbackData}`;

    const existing = byKey.get(key);
    if (!existing || sourcePriority >= existing.sourcePriority) {
      byKey.set(key, { record, sourcePriority });
    }
  };

  safeArray(previous).forEach((record) => add(record, 0));
  safeArray(incoming).forEach((record) => add(record, 1));

  const sorted = Array.from(byKey.values(), (entry) => entry.record).sort((a, b) => {
    const timeA = timestampMs(a?.timestamp ?? a?.created_at ?? a?.received_at);
    const timeB = timestampMs(b?.timestamp ?? b?.created_at ?? b?.received_at);
    const validA = Number.isFinite(timeA);
    const validB = Number.isFinite(timeB);
    if (validA && validB) return timeB - timeA;
    if (validA) return -1;
    if (validB) return 1;
    return 0;
  });

  // Keep browser telemetry in its own bounded quota. Otherwise, 500 newer
  // endpoint records can evict every browser assessment before the BROWSER
  // filter is applied, even when /api/browser-events is returning data.
  const browserEvents = sorted.filter(isBrowserEvent).slice(0, 100);
  const endpointEvents = sorted.filter((record) => !isBrowserEvent(record)).slice(0, limit);
  return [...endpointEvents, ...browserEvents].sort((a, b) => {
    const timeA = timestampMs(a?.timestamp ?? a?.created_at ?? a?.received_at);
    const timeB = timestampMs(b?.timestamp ?? b?.created_at ?? b?.received_at);
    const validA = Number.isFinite(timeA);
    const validB = Number.isFinite(timeB);
    if (validA && validB) return timeB - timeA;
    if (validA) return -1;
    if (validB) return 1;
    return 0;
  });
}

function eventPayload(record) {
  const raw = record?.data ?? record?.payload ?? record?.details;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw;
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

function normalizedIdentifier(value) {
  if (value === undefined || value === null) return "";
  const text = String(value).trim().toLowerCase();
  if (!text || text === "unknown" || text === "none" || text === "null" || text === "n/a") return "";
  return text.replace(/\\/g, "/").replace(/\s+/g, " ");
}

function firstIdentifier(sources, keys) {
  for (const source of sources) {
    if (!source || typeof source !== "object") continue;
    for (const key of keys) {
      const normalized = normalizedIdentifier(source[key]);
      if (normalized) return normalized;
    }
  }
  return "";
}

function getEventIdentifiers(record) {
  const data = eventPayload(record);
  const nested = data.current && typeof data.current === "object" ? data.current : {};
  const sources = [record, data, nested];
  const rawPid = firstIdentifier(sources, ["pid", "process_id", "processId", "process_pid"]);
  const pidNumber = rawPid ? Number(rawPid) : Number.NaN;
  const processId = Number.isFinite(pidNumber) && pidNumber > 0 ? String(Math.trunc(pidNumber)) : "";
  const rawProcessName = firstIdentifier(sources, ["process_name", "processName", "image_name", "imageName"]);
  const processName = rawProcessName !== "system idle process" ? rawProcessName : "";
  const executablePath = firstIdentifier(sources, ["executable_path", "executablePath", "image_path", "imagePath"]);
  const eventType = normalizedIdentifier(record?.event_type || data?.event_type).replace(/\s+/g, "_");
  const genericPath = firstIdentifier(sources, ["path"]);
  const filePath = firstIdentifier(sources, ["file_path", "filePath", "full_path", "fullPath"])
    || (/file|write|delete|modify|create/.test(eventType) ? genericPath : "");
  const remoteAddress = firstIdentifier(sources, ["remote_address", "remote_ip", "destination_ip", "destination", "remote_host", "hostname", "domain"]);
  const remotePortRaw = firstIdentifier(sources, ["remote_port", "destination_port", "remotePort", "destinationPort"]);
  const remotePortNumber = remotePortRaw ? Number(remotePortRaw) : Number.NaN;
  const remotePort = Number.isFinite(remotePortNumber) && remotePortNumber > 0 ? String(Math.trunc(remotePortNumber)) : "";
  const ssid = firstIdentifier(sources, ["ssid", "wifi_ssid", "network_name"]);
  const deviceId = firstIdentifier(sources, ["device_id", "instance_id", "serial_number", "bluetooth_address"]);
  const rawName = firstIdentifier(sources, ["name", "device_name"]);
  const displayName = rawProcessName || rawName || "";

  return { processId, processName, executablePath, filePath, remoteAddress, remotePort, ssid, deviceId, displayName, eventType };
}

function mergeAlertIdentifiers(alert, sourceEvent) {
  const alertIds = getEventIdentifiers(alert);
  const sourceIds = getEventIdentifiers(sourceEvent);
  const merged = {};
  for (const key of Object.keys(sourceIds)) merged[key] = alertIds[key] || sourceIds[key] || "";
  return merged;
}

function getContextRelation(anchor, candidate, sameEventId) {
  if (sameEventId) {
    return { relationType: "exact", relationLabel: "Exact event ID", relationReasons: ["The event ID matches the alert."], matchScore: 4 };
  }

  const reasons = [];
  if (anchor.processId && candidate.processId && anchor.processId === candidate.processId) {
    reasons.push(`Same process ID (PID ${candidate.processId})`);
  }
  if (anchor.remoteAddress && candidate.remoteAddress && anchor.remoteAddress === candidate.remoteAddress) {
    if (anchor.remotePort && candidate.remotePort && anchor.remotePort === candidate.remotePort) {
      reasons.push(`Same remote endpoint (${candidate.remoteAddress}:${candidate.remotePort})`);
    } else {
      reasons.push(`Same remote destination host (${candidate.remoteAddress})`);
    }
  }
  if (anchor.executablePath && candidate.executablePath && anchor.executablePath === candidate.executablePath) {
    reasons.push("Same executable path");
  }
  if (anchor.filePath && candidate.filePath && anchor.filePath === candidate.filePath) {
    reasons.push("Same file path");
  }
  if (anchor.deviceId && candidate.deviceId && anchor.deviceId === candidate.deviceId) {
    reasons.push("Same device identifier");
  }
  if (anchor.ssid && candidate.ssid && anchor.ssid === candidate.ssid) {
    reasons.push("Same Wi-Fi network name");
  }

  const processNameIsUseful = (value) => Boolean(value && !["system idle process", "system", "unknown", "kernel"].includes(value));
  if (
    anchor.processName && candidate.processName &&
    anchor.processName === candidate.processName &&
    processNameIsUseful(anchor.processName) &&
    !reasons.some((reason) => reason.startsWith("Same process ID"))
  ) {
    reasons.push(`Same process name (${candidate.processName})`);
  }
  if (reasons.some((reason) => /process ID|remote endpoint|remote destination host|executable path/.test(reason))) {
    return { relationType: "strong", relationLabel: "Strong context match", relationReasons: reasons, matchScore: 3 };
  }
  if (reasons.length) {
    return { relationType: "entity", relationLabel: "Entity match", relationReasons: reasons, matchScore: 2 };
  }
  if (anchor.eventType && candidate.eventType && anchor.eventType === candidate.eventType) {
    return {
      relationType: "type",
      relationLabel: "Same event type only",
      relationReasons: ["The event type matches, but no shared process ID or destination identifier was found."],
      matchScore: 1,
    };
  }
  return {
    relationType: "nearby",
    relationLabel: "Nearby in time only",
    relationReasons: ["This event is temporally close to the alert; no shared identifier was found."],
    matchScore: 0,
  };
}

function getContextEvents(alert, events, limit = 6) {
  const allEvents = safeArray(events);
  const alertTimestamp = timestampMs(alert?.timestamp || alert?.created_at);
  const alertEventId = String(alert?.event_id || "").trim();
  const windowMs = 5 * 60 * 1000;
  const sourceEvent = alertEventId
    ? allEvents.find((event) => String(event?.event_id || "").trim() === alertEventId)
    : null;
  const anchor = mergeAlertIdentifiers(alert, sourceEvent);

  return allEvents
    .map((event) => {
      const eventId = String(event?.event_id || "").trim();
      const sameEventId = Boolean(alertEventId && eventId && alertEventId === eventId);
      const eventTimestamp = timestampMs(event?.timestamp || event?.created_at);
      const deltaMs = Number.isFinite(alertTimestamp) && Number.isFinite(eventTimestamp)
        ? eventTimestamp - alertTimestamp
        : Number.NaN;
      const withinWindow = Number.isFinite(deltaMs) && Math.abs(deltaMs) <= windowMs;
      if (!sameEventId && !withinWindow) return null;
      const relation = getContextRelation(anchor, getEventIdentifiers(event), sameEventId);
      return { event, sameEventId, deltaMs, ...relation };
    })
    .filter(Boolean)
    .sort((a, b) => {
      if (a.matchScore !== b.matchScore) return b.matchScore - a.matchScore;
      const aDistance = Number.isFinite(a.deltaMs) ? Math.abs(a.deltaMs) : Number.POSITIVE_INFINITY;
      const bDistance = Number.isFinite(b.deltaMs) ? Math.abs(b.deltaMs) : Number.POSITIVE_INFINITY;
      return aDistance - bDistance;
    })
    .slice(0, limit);
}

function normalizedHost(value) {
  const host = normalizedIdentifier(value).replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return host.startsWith("www.") ? host : host;
}

function hostFromUrl(value) {
  if (!value) return "";
  try {
    return normalizedHost(new URL(String(value)).hostname);
  } catch {
    return "";
  }
}

function isIpLiteral(value) {
  const host = normalizedHost(value);
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || (host.includes(":") && /^[0-9a-f:]+$/i.test(host));
}

function candidateHostnames(record) {
  const data = eventPayload(record);
  const nested = data.current && typeof data.current === "object" ? data.current : {};
  const sources = [record, data, nested];
  const keys = ["remote_host", "remote_hostname", "destination_host", "destination_hostname", "domain", "dns_query", "query_name", "server_name", "host"];
  const hosts = new Set();
  for (const source of sources) {
    if (!source || typeof source !== "object") continue;
    for (const key of keys) {
      const value = normalizedHost(source[key]);
      if (value && !isIpLiteral(value) && value.includes(".")) hosts.add(value);
    }
    const urlHost = hostFromUrl(source.url);
    if (urlHost && !isIpLiteral(urlHost)) hosts.add(urlHost);
  }
  // Some collectors put the remote DNS name in hostname; only consider it as
  // a remote host for network/DNS events, not for arbitrary process records.
  const type = String(record?.event_type || record?.type || "").toUpperCase();
  if (type.startsWith("NETWORK_") || type.includes("DNS")) {
    const host = normalizedHost(data.hostname || record?.hostname);
    if (host && !isIpLiteral(host) && host.includes(".")) hosts.add(host);
  }
  return hosts;
}

function getBrowserCorrelationData(browserEvent, events, windowMinutes = 5) {
  const allEvents = safeArray(events);
  const browserData = eventPayload(browserEvent);
  const browserUrl = browserData.url || browserEvent?.url || "";
  const browserHost = normalizedHost(browserData.hostname || browserEvent?.hostname || hostFromUrl(browserUrl));
  const browserTime = timestampMs(browserEvent?.timestamp || browserEvent?.created_at || browserEvent?.received_at);
  const windowMs = windowMinutes * 60 * 1000;
  const browserIds = getEventIdentifiers(browserEvent);

  const scored = allEvents
    .filter((candidate) => candidate && !isBrowserEvent(candidate))
    .map((candidate) => {
      const candidateTime = timestampMs(candidate?.timestamp || candidate?.created_at || candidate?.received_at);
      const deltaMs = Number.isFinite(browserTime) && Number.isFinite(candidateTime)
        ? candidateTime - browserTime : Number.NaN;
      const withinWindow = Number.isFinite(deltaMs) && Math.abs(deltaMs) <= windowMs;
      const ids = getEventIdentifiers(candidate);
      const hosts = candidateHostnames(candidate);
      const reasons = [];

      if (browserHost && hosts.has(browserHost)) reasons.push(`Exact hostname match (${browserHost})`);
      if (isIpLiteral(browserHost) && ids.remoteAddress === browserHost) reasons.push(`URL IP matches remote address (${browserHost})`);
      if (browserIds.processId && ids.processId && browserIds.processId === ids.processId) reasons.push(`Same process ID (PID ${ids.processId})`);
      if (browserIds.executablePath && ids.executablePath && browserIds.executablePath === ids.executablePath) reasons.push("Same executable path");
      if (browserIds.processName && ids.processName && browserIds.processName === ids.processName) reasons.push(`Same process name (${ids.processName})`);
      if (browserIds.remoteAddress && ids.remoteAddress && browserIds.remoteAddress === ids.remoteAddress) reasons.push(`Same remote address (${ids.remoteAddress})`);

      const strong = reasons.some((reason) => /Exact hostname match|URL IP matches|Same process ID|Same executable path|Same remote address/.test(reason));
      const contextual = !strong && reasons.length > 0;
      return {
        event: candidate,
        deltaMs,
        withinWindow,
        matchStrength: strong ? "STRONG" : contextual ? "CONTEXT" : "TIME_ONLY",
        relationLabel: strong ? "Strong identifier match" : contextual ? "Context identifier match" : "Time proximity only",
        relationReasons: reasons.length ? reasons : ["No shared hostname, IP, process, or executable identifier was available."],
        matchScore: strong ? 3 : contextual ? 2 : 0,
      };
    });

  const withinWindow = scored
    .filter((entry) => entry.withinWindow)
    .sort((a, b) => {
      if (a.matchScore !== b.matchScore) return b.matchScore - a.matchScore;
      return Math.abs(a.deltaMs) - Math.abs(b.deltaMs);
    })
    .slice(0, 8);

  // When the strict correlation window is empty, show nearest telemetry only
  // as a separate diagnostic reference. Never label these records correlated.
  const outsideWindow = withinWindow.length ? [] : scored
    .filter((entry) => Number.isFinite(entry.deltaMs) && Math.abs(entry.deltaMs) > windowMs && Math.abs(entry.deltaMs) <= 24 * 60 * 60 * 1000)
    .sort((a, b) => Math.abs(a.deltaMs) - Math.abs(b.deltaMs))
    .slice(0, 3);

  return { withinWindow, outsideWindow, browserHost, windowMinutes };
}

function alertIdentity(alert) {
  const explicitId = alert?.alert_id ?? alert?.event_id ?? alert?.decision_id ?? alert?.id;
  if (explicitId !== undefined && explicitId !== null && String(explicitId).trim()) return `id:${String(explicitId)}`;
  return `fp:${[alert?.timestamp || "", alert?.event_type || "", eventName(alert), alert?.decision || "", alert?.explanation || ""].join("::")}`;
}

function downloadTextFile(filename, text, mimeType) {
  const blob = new Blob([text], { type: mimeType });
  const url = window.URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(url), 1000);
}


function buildBrowserInvestigationReport({
  event,
  url,
  hostname,
  riskScore,
  riskLevel,
  decision,
  reasons,
  extensionVersion,
  browserCorrelation,
  correlatedEndpointEvents,
  strongCorrelationCount,
  outsideWindowEndpointEvents,
}) {
  return {
    report_type: "AEGIS-X Browser Investigation",
    generated_at: new Date().toISOString(),
    interpretation: "Heuristic context report; correlation does not prove causation or malicious intent.",
    browser_assessment: {
      event_id: event?.event_id || null,
      timestamp: event?.timestamp || event?.received_at || null,
      url,
      hostname,
      risk_score: riskScore ?? null,
      risk_level: riskLevel || null,
      decision: decision || null,
      reasons: safeArray(reasons),
      extension_version: extensionVersion,
      source: event?.source || "BROWSER_DEFENSE",
      raw_event: event,
    },
    correlation: {
      window_minutes: browserCorrelation?.windowMinutes || 5,
      browser_hostname_used: browserCorrelation?.browserHost || null,
      candidate_count: safeArray(correlatedEndpointEvents).length,
      strong_match_count: strongCorrelationCount || 0,
      candidates: safeArray(correlatedEndpointEvents).map((entry) => ({
        match_strength: entry.matchStrength || "UNKNOWN",
        relation_label: entry.relationLabel || null,
        relation_reasons: entry.relationReasons || [],
        delta_ms: Number.isFinite(entry.deltaMs) ? entry.deltaMs : null,
        event: entry.event,
      })),
      outside_window_references_not_correlated: safeArray(outsideWindowEndpointEvents).map((entry) => ({
        delta_ms: Number.isFinite(entry.deltaMs) ? entry.deltaMs : null,
        event: entry.event,
      })),
      methodology: "Endpoint events are compared against the browser assessment using available identifiers and a strict time window. Time-only matches are weaker evidence. Outside-window references are diagnostic only.",
    },
  };
}

function openBrowserInvestigationPdf(report, safeHost) {
  const assessment = report?.browser_assessment || {};
  const correlation = report?.correlation || {};
  const items = (value) => safeArray(value).map((item) => typeof item === "string" ? item : JSON.stringify(item));
  const reasons = items(assessment.reasons);
  const detailRows = [
    ["Hostname", assessment.hostname || "Not reported"],
    ["Full URL", assessment.url || "Not reported"],
    ["Risk score", assessment.risk_score === null || assessment.risk_score === undefined ? "Not reported" : `${assessment.risk_score}/100`],
    ["Risk level", assessment.risk_level || "UNKNOWN"],
    ["Decision", assessment.decision || "UNKNOWN"],
    ["Assessment time", formatDateTime(assessment.timestamp)],
    ["Event ID", assessment.event_id || "Not reported"],
    ["Event source", assessment.source || "BROWSER_DEFENSE"],
    ["Extension version", assessment.extension_version || "Not reported"],
    ["Correlation window", `±${correlation.window_minutes || 5} minutes`],
    ["Candidate events", String(correlation.candidate_count ?? 0)],
    ["Strong matches", String(correlation.strong_match_count ?? 0)],
  ];
  const detailHtml = detailRows.map(([label, value]) => `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`).join("");
  const reasonHtml = reasons.length
    ? `<ul>${reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join("")}</ul>`
    : `<p class="muted">No URL assessment reasons were reported.</p>`;
  const candidates = safeArray(correlation.candidates);
  const candidateHtml = candidates.length
    ? candidates.map((entry) => {
        const ev = entry?.event || {};
        const delta = Number.isFinite(entry?.delta_ms) ? `${Math.round(Math.abs(entry.delta_ms) / 1000)}s ${entry.delta_ms < 0 ? "before" : "after"}` : "time unavailable";
        const why = items(entry?.relation_reasons);
        return `<tr><td>${escapeHtml(entry?.match_strength || "UNKNOWN")}</td><td>${escapeHtml(entry?.relation_label || "Context match")}</td><td>${escapeHtml(String(ev.event_type || ev.type || "ENDPOINT_EVENT").replaceAll("_", " "))}</td><td>${escapeHtml(eventName(ev))}</td><td>${escapeHtml(formatDateTime(ev.timestamp || ev.received_at))}</td><td>${escapeHtml(delta)}</td><td>${escapeHtml(why.join("; ") || "No shared identifier reason supplied")}</td></tr>`;
      }).join("")
    : `<tr><td colspan="7" class="muted">No endpoint events were found within the configured correlation window. This does not confirm that the website is safe.</td></tr>`;
  const outside = safeArray(correlation.outside_window_references_not_correlated);
  const outsideHtml = outside.length
    ? `<p class="notice">The events below are outside the correlation window and are shown for context only. They are not counted as correlated.</p><table><thead><tr><th>Event type</th><th>Details</th><th>Timestamp</th><th>Time delta</th></tr></thead><tbody>${outside.map((entry) => {
        const ev = entry?.event || {};
        const delta = Number.isFinite(entry?.delta_ms) ? `${Math.round(Math.abs(entry.delta_ms) / 60000)} min ${entry.delta_ms < 0 ? "before" : "after"}` : "time unavailable";
        return `<tr><td>${escapeHtml(String(ev.event_type || ev.type || "ENDPOINT_EVENT").replaceAll("_", " "))}</td><td>${escapeHtml(eventName(ev))}</td><td>${escapeHtml(formatDateTime(ev.timestamp || ev.received_at))}</td><td>${escapeHtml(delta)}</td></tr>`;
      }).join("")}</tbody></table>`
    : `<p class="muted">No outside-window references were included.</p>`;

  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS-X Browser Investigation — ${escapeHtml(assessment.hostname || "browser-event")}</title>
<style>
  @page { size: A4; margin: 14mm; }
  * { box-sizing: border-box; }
  body { color: #172338; background: #fff; font: 10.5pt/1.45 Arial, Helvetica, sans-serif; margin: 0; }
  h1 { font-size: 22pt; margin: 0; color: #075c67; }
  h2 { margin: 22px 0 8px; padding-bottom: 5px; border-bottom: 1px solid #cbd5e1; font-size: 14pt; color: #075c67; break-after: avoid; }
  .brand { font-size: 9pt; letter-spacing: 2px; font-weight: 800; color: #087e8b; margin: 0 0 8px; }
  .sub { margin: 5px 0 16px; color: #526176; font-size: 9pt; }
  .summary { display: flex; gap: 8px; margin: 16px 0; }
  .metric { flex: 1; padding: 10px; border: 1px solid #cbd5e1; border-radius: 7px; background: #f8fafc; }
  .metric span { display: block; color: #526176; font-size: 8pt; margin-bottom: 4px; text-transform: uppercase; }
  .metric strong { font-size: 15pt; overflow-wrap: anywhere; }
  table { border-collapse: collapse; width: 100%; table-layout: fixed; margin: 8px 0 14px; }
  th, td { text-align: left; vertical-align: top; border: 1px solid #d8e0e9; padding: 6px 7px; overflow-wrap: anywhere; }
  thead th { background: #eef5f7; color: #17414a; }
  tbody th { background: #f8fafc; width: 25%; }
  ul { padding-left: 20px; margin: 8px 0; }
  li { margin: 4px 0; overflow-wrap: anywhere; }
  .muted { color: #64748b; }
  .notice { padding: 9px; background: #fff8e8; border-left: 3px solid #d39a2c; }
  .footer { border-top: 1px solid #d8e0e9; margin-top: 26px; padding-top: 9px; font-size: 8pt; color: #64748b; }
  .toolbar { display: flex; justify-content: flex-end; margin-bottom: 12px; }
  .toolbar button { padding: 8px 12px; border: 0; border-radius: 6px; color: #fff; background: #087e8b; font-weight: 700; cursor: pointer; }
  @media print { .toolbar { display: none; } h2, table, .metric { break-inside: avoid; } }
</style></head><body>
<div class="toolbar"><button type="button" onclick="window.print()">Print / Save as PDF</button></div>
<header><p class="brand">AEGIS-X · BROWSER DEFENSE</p><h1>Browser Investigation Report</h1><p class="sub">Generated ${escapeHtml(formatDateTime(report?.generated_at))} · Based on locally available browser and endpoint telemetry</p></header>
<div class="summary"><div class="metric"><span>Threat risk</span><strong>${escapeHtml(assessment.risk_score === null || assessment.risk_score === undefined ? "N/A" : `${assessment.risk_score}/100`)}</strong></div><div class="metric"><span>Risk level</span><strong>${escapeHtml(assessment.risk_level || "UNKNOWN")}</strong></div><div class="metric"><span>Decision</span><strong>${escapeHtml(assessment.decision || "UNKNOWN")}</strong></div><div class="metric"><span>Strong matches</span><strong>${escapeHtml(correlation.strong_match_count ?? 0)}</strong></div></div>
<h2>Browser assessment details</h2><table><tbody>${detailHtml}</tbody></table>
<h2>Assessment evidence</h2>${reasonHtml}
<h2>Endpoint correlation (within configured window)</h2><p class="sub">Candidates are evaluated using available identifiers and timestamps. A time match alone is weak evidence and does not prove causation.</p><table><thead><tr><th>Match</th><th>Relationship</th><th>Event type</th><th>Entity / details</th><th>Event time</th><th>Offset</th><th>Reasons</th></tr></thead><tbody>${candidateHtml}</tbody></table>
<h2>Outside-window references</h2>${outsideHtml}
<h2>Interpretation and limitations</h2><p>${escapeHtml(report?.interpretation || "This is a heuristic assessment, not proof of malicious activity.")}</p><p>Browser URL scoring can produce false positives and false negatives. Related timestamps or shared identifiers provide context but do not independently prove an attack. A MONITOR decision does not block the page.</p>
<footer class="footer">AEGIS-X local report · Exported from the current dashboard data · Handle securely: this report may contain URLs, process names, IP addresses, and security telemetry.</footer>
</body></html>`;

  const reportWindow = window.open("", "_blank", "width=1000,height=850");
  if (!reportWindow) {
    downloadTextFile(`aegis-x-browser-investigation-${safeHost}.html`, html, "text/html;charset=utf-8");
    window.alert("The report window was blocked. A print-ready HTML report was downloaded. Open it in Chrome and choose Print → Save as PDF.");
    return;
  }
  try {
    reportWindow.opener = null;
    reportWindow.document.open();
    reportWindow.document.write(html);
    reportWindow.document.close();
    reportWindow.focus();
    window.setTimeout(() => {
      try { reportWindow.print(); } catch { /* The report contains a manual print button. */ }
    }, 500);
  } catch (error) {
    try { reportWindow.close(); } catch { /* no-op */ }
    downloadTextFile(`aegis-x-browser-investigation-${safeHost}.html`, html, "text/html;charset=utf-8");
    window.alert("The print dialog could not be opened. A print-ready HTML report was downloaded instead; open it and choose Print → Save as PDF.");
  }
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : (typeof value === "object" ? JSON.stringify(value) : String(value));
  // Prevent spreadsheet formula injection from event names or explanations.
  if (/^\s*[=+@\-]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function exportAlertSummary(alert, acknowledgedIds = []) {
  const trustScore = alert?.trust_score ?? alert?.adaptive_trust_score ?? alert?.trust?.score ?? "";
  const confidence = alert?.confidence ?? alert?.detection_confidence ?? alert?.confidence_score ?? "";
  const riskScore = alert?.risk_score ?? alert?.threat_risk ?? alert?.risk ?? "";
  return {
    alert_id: alert?.alert_id ?? alert?.event_id ?? alert?.decision_id ?? alert?.id ?? "",
    timestamp: alert?.timestamp ?? alert?.created_at ?? "",
    severity: String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase(),
    risk_level: alert?.risk_level ?? "",
    event_type: alert?.event_type ?? "",
    entity: eventName(alert),
    decision: alert?.decision ?? "",
    risk_score: riskScore,
    confidence,
    trust_score: trustScore,
    review_status: acknowledgedIds.includes(alertIdentity(alert)) ? "REVIEWED" : "PENDING REVIEW",
    explanation: alert?.explanation ?? alert?.reason ?? "",
    evidence: alert?.evidence ?? alert?.reasons ?? alert?.context ?? [],
  };
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

function printableItems(value) {
  if (Array.isArray(value)) {
    return value.map((item) => typeof item === "string" ? item : JSON.stringify(item));
  }
  if (value && typeof value === "object") {
    return Object.entries(value).map(([key, item]) => `${key}: ${typeof item === "string" ? item : JSON.stringify(item)}`);
  }
  return value ? [String(value)] : [];
}

function printIncidentReport(alert, analystNotes = "", isReviewed = false, events = []) {
  const trust = alert?.adaptive_trust || {};
  const contextEvents = getContextEvents(alert, events, 8);
  const severity = String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase();
  const decision = String(alert?.decision || "WARN").toUpperCase();
  const riskScore = clamp(alert?.threat_risk ?? alert?.risk_score ?? alert?.risk ?? 0);
  const confidence = alert?.detection_confidence ?? alert?.confidence ?? "N/A";
  const evidence = printableItems(alert?.evidence ?? alert?.reasons ?? alert?.context);
  const trustReasons = printableItems(alert?.trust_reasons);
  const entity = eventName(alert);
  const generatedAt = new Date().toLocaleString();
  const alertId = alert?.alert_id ?? alert?.event_id ?? alert?.decision_id ?? alert?.id ?? "Not supplied";
  const eventId = alert?.event_id ?? "Not supplied";

  const listHtml = (items, emptyLabel) => items.length
    ? `<ul>${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : `<p class="muted">${escapeHtml(emptyLabel)}</p>`;
  const noteHtml = String(analystNotes || "").trim()
    ? `<p class="notes">${escapeHtml(analystNotes).replace(/\n/g, "<br>")}</p>`
    : '<p class="muted">No analyst notes recorded.</p>';
  const contextHtml = contextEvents.length
    ? `<ol>${contextEvents.map(({ event, sameEventId, deltaMs, relationLabel, relationReasons }) => {
        const offset = Number.isFinite(deltaMs)
          ? `${Math.round(Math.abs(deltaMs) / 1000)} seconds ${deltaMs < 0 ? "before" : "after"} alert time`
          : "Timestamp unavailable";
        const relation = sameEventId ? "Exact event ID" : (relationLabel || "Nearby in time only");
        const reasons = (relationReasons || []).map((reason) => escapeHtml(reason)).join("; ");
        return `<li><strong>${escapeHtml(String(event?.event_type || "UNKNOWN EVENT").replaceAll("_", " "))}</strong> — ${escapeHtml(eventName(event))}; ${escapeHtml(formatDateTime(event?.timestamp))}; <strong>${escapeHtml(relation)}</strong>; ${escapeHtml(offset)}${reasons ? `; ${reasons}` : ""}${event?.source ? `; source: ${escapeHtml(event.source)}` : ""}</li>`;
      }).join("")}</ol>`
    : '<p class="muted">No exact event-ID match or events within five minutes were found in the currently loaded event window.</p>';

  const reportHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AEGIS-X Incident Report — ${escapeHtml(alertId)}</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 34px; color: #172338; background: #fff; font: 14px/1.55 "Segoe UI", Arial, sans-serif; }
    .report { max-width: 950px; margin: 0 auto; }
    header { display: flex; align-items: flex-start; justify-content: space-between; gap: 24px; padding-bottom: 20px; border-bottom: 3px solid #087e8b; }
    .brand { margin: 0 0 5px; color: #087e8b; font-size: 13px; font-weight: 800; letter-spacing: .16em; }
    h1 { margin: 0; font-size: 28px; line-height: 1.2; }
    .generated { margin: 7px 0 0; color: #526176; font-size: 12px; }
    .pill { display: inline-block; margin: 2px 4px 2px 0; padding: 4px 9px; border: 1px solid #ccd6e2; border-radius: 999px; font-size: 11px; font-weight: 800; letter-spacing: .04em; }
    .severity { border-color: #e2b982; background: #fff6e8; color: #8f4a00; }
    .decision { border-color: #9acbd0; background: #eaf8f8; color: #075c67; }
    .summary { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin: 20px 0; }
    .metric { padding: 13px; border: 1px solid #dce3eb; border-radius: 10px; background: #f8fafc; }
    .metric span { display: block; margin-bottom: 4px; color: #526176; font-size: 11px; }
    .metric strong { font-size: 20px; overflow-wrap: anywhere; }
    section { margin-top: 22px; break-inside: avoid; }
    h2 { margin: 0 0 10px; padding-bottom: 7px; border-bottom: 1px solid #dce3eb; font-size: 16px; }
    .details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 20px; }
    .detail { padding: 4px 0; overflow-wrap: anywhere; }
    .detail span { display: block; color: #526176; font-size: 11px; }
    .detail strong { font-weight: 650; }
    ul { margin: 7px 0 0; padding-left: 22px; }
    li { margin: 5px 0; overflow-wrap: anywhere; }
    .muted { color: #65748a; }
    .notes { white-space: normal; overflow-wrap: anywhere; padding: 13px; border: 1px solid #dce3eb; border-radius: 8px; background: #fbfcfd; }
    footer { margin-top: 30px; padding-top: 12px; border-top: 1px solid #dce3eb; color: #65748a; font-size: 11px; }
    .toolbar { max-width: 950px; margin: 0 auto 18px; display: flex; justify-content: flex-end; }
    .toolbar button { padding: 9px 13px; border: 0; border-radius: 7px; background: #087e8b; color: #fff; font-weight: 750; cursor: pointer; }
    @media (max-width: 650px) { body { padding: 18px; } .summary { grid-template-columns: repeat(2, minmax(0, 1fr)); } .details { grid-template-columns: 1fr; } header { flex-direction: column; } }
    @media print { body { padding: 0; } .toolbar { display: none; } .report { max-width: none; } a { color: inherit; text-decoration: none; } }
  </style>
</head>
<body>
  <div class="toolbar"><button onclick="window.print()" type="button">Print / Save as PDF</button></div>
  <main class="report">
    <header>
      <div><p class="brand">AEGIS-X · ENDPOINT DEFENSE</p><h1>Security Incident Report</h1><p class="generated">Generated ${escapeHtml(generatedAt)} · Prepared from locally available alert data</p></div>
      <div><span class="pill severity">${escapeHtml(severity)}</span><span class="pill decision">${escapeHtml(decision)}</span><p class="generated">Review status: ${isReviewed ? "Reviewed" : "Pending review"}</p></div>
    </header>
    <div class="summary">
      <div class="metric"><span>Threat risk</span><strong>${escapeHtml(riskScore)} / 100</strong></div>
      <div class="metric"><span>Detection confidence</span><strong>${escapeHtml(confidence)}${confidence === "N/A" ? "" : "%"}</strong></div>
      <div class="metric"><span>Risk level</span><strong>${escapeHtml(alert?.risk_level || severity)}</strong></div>
      <div class="metric"><span>Decision</span><strong>${escapeHtml(decision)}</strong></div>
    </div>
    <section><h2>Alert details</h2><div class="details">
      <div class="detail"><span>Alert ID</span><strong>${escapeHtml(alertId)}</strong></div>
      <div class="detail"><span>Event ID</span><strong>${escapeHtml(eventId)}</strong></div>
      <div class="detail"><span>Event type</span><strong>${escapeHtml(String(alert?.event_type || "UNKNOWN").replaceAll("_", " "))}</strong></div>
      <div class="detail"><span>Entity / process</span><strong>${escapeHtml(entity)}</strong></div>
      <div class="detail"><span>Event timestamp</span><strong>${escapeHtml(formatDateTime(alert?.timestamp))}</strong></div>
      <div class="detail"><span>Adaptive trust entity</span><strong>${escapeHtml(trust?.entity_type || "GENERAL")} · ${escapeHtml(trust?.entity_name || trust?.name || "Unknown")}</strong></div>
      <div class="detail"><span>Trust score / level</span><strong>${escapeHtml(trust?.trust_score === undefined ? "N/A" : `${trust.trust_score}/100`)} · ${escapeHtml(trust?.trust_level || "UNKNOWN")}</strong></div>
      <div class="detail"><span>Previously seen</span><strong>${escapeHtml(trust?.previously_seen === undefined ? "N/A" : (trust.previously_seen ? "Yes" : "No"))}</strong></div>
    </div></section>
    <section><h2>Alert explanation</h2><p>${escapeHtml(alert?.explanation || alert?.reason || "No explanation was supplied by the API.")}</p></section>
    <section><h2>Supporting evidence</h2>${listHtml(evidence, "No evidence fields were supplied by the API.")}</section>
    <section><h2>Event context timeline</h2><p class="muted">Events are ranked by exact ID, shared process/destination identifiers, entity matches, event-type matches, then timestamp proximity. A relationship label is contextual evidence, not proof of causation.</p>${contextHtml}</section>
    <section><h2>Adaptive trust reasoning</h2>${listHtml(trustReasons, "No separate adaptive trust reasoning was supplied.")}</section>
    <section><h2>Analyst investigation notes</h2>${noteHtml}</section>
    <footer>AEGIS-X report generated from the alert data currently returned by the local API. Browser-local review status and analyst notes are included when available. This report is not proof that malicious activity occurred and does not indicate that remediation was executed.</footer>
  </main>
</body>
</html>`;

  const normalizedId = String(alertId).replace(/[^a-z0-9_-]/gi, "-").slice(0, 60) || "alert";
  const reportWindow = window.open("", "_blank", "width=1000,height=800");
  if (!reportWindow) {
    downloadTextFile(`aegis-x-incident-report-${normalizedId}.html`, reportHtml, "text/html;charset=utf-8");
    return;
  }
  try {
    reportWindow.opener = null;
    reportWindow.document.open();
    reportWindow.document.write(reportHtml);
    reportWindow.document.close();
    reportWindow.focus();
    window.setTimeout(() => {
      try { reportWindow.print(); } catch { /* The user can use the report's print button. */ }
    }, 450);
  } catch {
    downloadTextFile(`aegis-x-incident-report-${normalizedId}.html`, reportHtml, "text/html;charset=utf-8");
  }
}

function levelClass(value) {
  const level = String(value || "unknown").toLowerCase().replace(/[^a-z0-9_-]/g, "");
  return `level-${level}`;
}

function EmptyState({ title = "Nothing to show yet", detail = "New activity will appear here when the agent collects it." }) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon"><Icon name="pulse" size={22} /></div>
      <strong>{title}</strong>
      <span>{detail}</span>
    </div>
  );
}

function Panel({ title, subtitle, action, children, className = "" }) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <div className="panel-heading">
          <div>
            {title && <h2>{title}</h2>}
            {subtitle && <p>{subtitle}</p>}
          </div>
          {action && <div className="panel-action">{action}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

function StatusPill({ children, tone = "neutral", dot = false }) {
  return <span className={`status-pill status-pill-${tone}`}>{dot && <i />} {children}</span>;
}

function MetricCard({ label, value, suffix, hint, icon, accent = "cyan", children }) {
  return (
    <article className={`metric-card metric-${accent}`}>
      <div className="metric-card-top">
        <span>{label}</span>
        <span className="metric-icon"><Icon name={icon} size={18} /></span>
      </div>
      <div className="metric-number">{value}<small>{suffix}</small></div>
      {hint && <div className="metric-hint">{hint}</div>}
      {children}
    </article>
  );
}

function RiskChart({ items }) {
  const points = useMemo(() => safeArray(items).slice(-30).map((item, index, list) => {
    const width = 720;
    const height = 220;
    const padX = 14;
    const padY = 18;
    const score = clamp(item?.threat_risk ?? item?.risk_score ?? item?.risk ?? 0);
    const x = list.length <= 1 ? width / 2 : padX + (index / (list.length - 1)) * (width - padX * 2);
    const y = height - padY - (score / 100) * (height - padY * 2);
    return { ...item, x, y, score };
  }), [items]);

  if (!points.length) return <EmptyState title="No risk history yet" detail="Risk data will appear after security events are analysed." />;
  const path = points.map((point, index) => `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`).join(" ");
  const area = `${path} L ${points[points.length - 1].x} 202 L ${points[0].x} 202 Z`;
  return (
    <div className="risk-chart-wrap">
      <div className="chart-legend"><span><i className="legend-line" /> Risk score</span><span>Last {points.length} assessments</span></div>
      <svg className="risk-chart-svg" viewBox="0 0 720 220" role="img" aria-label="Threat risk history line chart">
        {[0, 25, 50, 75, 100].map((tick) => {
          const y = 202 - (tick / 100) * 184;
          return <g key={tick}><line x1="14" y1={y} x2="706" y2={y} className="chart-grid-line" /><text x="0" y={y + 4} className="chart-axis-label">{tick}</text></g>;
        })}
        <path d={area} className="chart-area" />
        <path d={path} className="chart-line" />
        {points.map((point, index) => <circle key={`${point.timestamp || index}-${index}`} cx={point.x} cy={point.y} r="3.5" className="chart-dot"><title>{point.score}/100</title></circle>)}
      </svg>
      <div className="chart-foot"><span>Lower risk</span><span>Higher risk</span></div>
    </div>
  );
}

function EventTable({ events, compact = false, allEvents = events }) {
  const [expandedBrowserEvent, setExpandedBrowserEvent] = useState(null);
  if (!events.length) return <EmptyState title="No security events" detail="Keep the agent running to collect endpoint activity." />;
  return (
    <div className={`table-wrap ${compact ? "table-compact" : ""}`}>
      <table>
        <thead><tr><th>Event</th><th>Entity / Details</th><th>Source</th><th>Time</th></tr></thead>
        <tbody>
          {events.map((event, index) => {
            const data = eventPayload(event);
            const isBrowser = String(event?.source || "").toUpperCase().includes("BROWSER") || String(event?.event_type || "").toUpperCase().startsWith("BROWSER_");
            const riskScore = event?.risk_score ?? data?.risk_score;
            const riskLevel = event?.risk_level || data?.risk_level;
            const decision = event?.decision || data?.decision;
            const reasons = safeArray(event?.reasons || data?.reasons);
            const eventKey = String(event?.event_id || `${event?.timestamp}-${index}`);
            const isExpanded = expandedBrowserEvent === eventKey;
            const url = data?.url || event?.url || "Not provided";
            const hostname = data?.hostname || event?.hostname || "Unknown hostname";
            const extensionVersion = data?.extension_version || event?.extension_version || "Not reported";
            // Correlate this browser assessment with endpoint telemetry observed
            // within five minutes. These are contextual links, not proof of causation.
            const browserCorrelation = isBrowser && !compact
              ? getBrowserCorrelationData(event, allEvents, 5)
              : { withinWindow: [], outsideWindow: [], browserHost: "", windowMinutes: 5 };
            const correlatedEndpointEvents = browserCorrelation.withinWindow;
            const outsideWindowEndpointEvents = browserCorrelation.outsideWindow;
            const strongCorrelationCount = correlatedEndpointEvents.filter((entry) => entry.matchStrength === "STRONG").length;
            return <React.Fragment key={eventKey}>
              <tr>
                <td><span className="event-type"><span className="event-dot" />{String(event?.event_type || "UNKNOWN").replaceAll("_", " ")}</span>
                  {isBrowser && !compact && <div className="table-subtext">Browser URL assessment</div>}
                </td>
                <td>
                  <strong className="table-entity">{isBrowser ? hostname : eventName(event)}</strong>
                  {isBrowser && (data?.url || event?.url) ? <small className="table-subtext browser-url-text" title={url}>{url}</small> : null}
                  <small className="table-subtext">{event?.event_id || "Event observed"}</small>
                  {isBrowser && <div className="browser-assessment-meta">
                    {riskScore !== undefined && riskScore !== null && <StatusPill tone={String(riskLevel || "unknown").toLowerCase()}>Risk {clamp(riskScore)}/100 · {String(riskLevel || "UNKNOWN").toUpperCase()}</StatusPill>}
                    {decision && <StatusPill tone={String(decision).toLowerCase()}>{String(decision).toUpperCase()}</StatusPill>}
                  </div>}
                  {isBrowser && reasons.length > 0 && <details className="browser-reasons"><summary>Assessment reasons ({reasons.length})</summary><ul>{reasons.map((reason, reasonIndex) => <li key={reasonIndex}>{String(reason)}</li>)}</ul></details>}
                  {isBrowser && !compact && <button type="button" onClick={() => setExpandedBrowserEvent(isExpanded ? null : eventKey)} aria-expanded={isExpanded} style={{ marginTop: 8, padding: "6px 10px", borderRadius: 7, border: "1px solid var(--border, #26384e)", background: isExpanded ? "rgba(57, 220, 207, .14)" : "transparent", color: "var(--text, #e8f2ff)", cursor: "pointer", fontSize: 11, fontWeight: 700 }}>
                    {isExpanded ? "Hide investigation ▲" : "Investigate event ↗"}
                  </button>}
                </td>
                <td><span className="source-tag">{event?.source || "AGENT"}</span></td>
                <td className="time-cell">{formatTime(event?.timestamp || event?.received_at)}</td>
              </tr>
              {isBrowser && isExpanded && !compact && <tr className="browser-investigation-row">
                <td colSpan={4} style={{ padding: "0 14px 18px", background: "rgba(25, 43, 62, .42)" }}>
                  <section aria-label="Browser event investigation" style={{ margin: "8px 0 0", padding: 18, border: "1px solid var(--border, #26384e)", borderRadius: 12, background: "var(--panel, rgba(10, 22, 37, .8))" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", marginBottom: 14 }}>
                      <div><div style={{ fontSize: 10, letterSpacing: "1.5px", color: "var(--muted, #8da7c6)", fontWeight: 800 }}>BROWSER INVESTIGATION</div><h3 style={{ margin: "5px 0 0", fontSize: 16, color: "var(--text, #e8f2ff)" }}>{hostname}</h3></div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                        <StatusPill tone={String(riskLevel || "unknown").toLowerCase()}>{riskLevel || "UNKNOWN"} RISK</StatusPill>
                        <StatusPill tone={String(decision || "monitor").toLowerCase()}>{decision || "MONITOR"}</StatusPill>
                        <button
                          type="button"
                          onClick={() => {
                            const report = buildBrowserInvestigationReport({
                              event, url, hostname, riskScore, riskLevel, decision, reasons,
                              extensionVersion, browserCorrelation, correlatedEndpointEvents,
                              strongCorrelationCount, outsideWindowEndpointEvents,
                            });
                            const safeHost = String(hostname || "browser-event").replace(/[^a-z0-9.-]+/gi, "_").slice(0, 80) || "browser-event";
                            downloadTextFile(`aegis-x-browser-investigation-${safeHost}.json`, JSON.stringify(report, null, 2), "application/json;charset=utf-8");
                          }}
                          style={{ padding: "7px 10px", borderRadius: 7, border: "1px solid var(--border, #26384e)", background: "rgba(57, 220, 207, .1)", color: "var(--text, #e8f2ff)", cursor: "pointer", fontSize: 10, fontWeight: 800 }}
                        >Export JSON report ↓</button>
                        <button
                          type="button"
                          onClick={() => {
                            const report = buildBrowserInvestigationReport({
                              event, url, hostname, riskScore, riskLevel, decision, reasons,
                              extensionVersion, browserCorrelation, correlatedEndpointEvents,
                              strongCorrelationCount, outsideWindowEndpointEvents,
                            });
                            const safeHost = String(hostname || "browser-event").replace(/[^a-z0-9.-]+/gi, "_").slice(0, 80) || "browser-event";
                            openBrowserInvestigationPdf(report, safeHost);
                          }}
                          title="Open a print-ready report; choose Save as PDF in the print dialog"
                          style={{ padding: "7px 10px", borderRadius: 7, border: "1px solid rgba(58, 193, 138, .65)", background: "rgba(58, 193, 138, .12)", color: "var(--text, #e8f2ff)", cursor: "pointer", fontSize: 10, fontWeight: 800 }}
                        >Download PDF report ↓</button>
                      </div>
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 10 }}>
                      {[
                        ["Full URL", url],
                        ["Hostname", hostname],
                        ["Risk score", riskScore === undefined || riskScore === null ? "Not reported" : `${clamp(riskScore)} / 100`],
                        ["Decision", decision || "Not reported"],
                        ["Assessment time", formatDateTime(event?.timestamp || event?.received_at)],
                        ["Extension version", extensionVersion],
                        ["Event ID", event?.event_id || "Not reported"],
                        ["Event source", event?.source || "BROWSER_DEFENSE"],
                      ].map(([label, value]) => <div key={label} style={{ minWidth: 0, padding: 11, borderRadius: 8, border: "1px solid var(--border, #26384e)", background: "rgba(120, 150, 180, .05)" }}>
                        <div style={{ color: "var(--muted, #8da7c6)", fontSize: 10, textTransform: "uppercase", letterSpacing: ".8px", marginBottom: 6 }}>{label}</div>
                        <div title={String(value)} style={{ color: "var(--text, #e8f2ff)", fontSize: 12, lineHeight: 1.5, overflowWrap: "anywhere", fontWeight: 600 }}>{String(value)}</div>
                      </div>)}
                    </div>
                    <div style={{ marginTop: 14, padding: 13, borderRadius: 8, border: "1px solid var(--border, #26384e)" }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap", marginBottom: 8 }}>
                        <h4 style={{ margin: 0, color: "var(--text, #e8f2ff)", fontSize: 12 }}>Endpoint correlation</h4>
                        <span style={{ color: "var(--muted, #8da7c6)", fontSize: 10 }}>{correlatedEndpointEvents.length} candidate{correlatedEndpointEvents.length === 1 ? "" : "s"} · {strongCorrelationCount} strong match{strongCorrelationCount === 1 ? "" : "es"} · ±5 min</span>
                      </div>
                      {correlatedEndpointEvents.length ? <div style={{ display: "grid", gap: 8 }}>
                        {correlatedEndpointEvents.map((entry, correlationIndex) => {
                          const endpointEvent = entry.event;
                          const endpointData = eventPayload(endpointEvent);
                          const endpointType = String(endpointEvent?.event_type || endpointEvent?.type || "ENDPOINT_EVENT").replaceAll("_", " ");
                          const endpointDetail = endpointData.process_name || endpointData.remote_address || endpointData.file_path || endpointData.path || endpointData.ssid || eventName(endpointEvent);
                          const deltaSeconds = Number.isFinite(entry.deltaMs) ? Math.round(Math.abs(entry.deltaMs) / 1000) : null;
                          const relativeTime = deltaSeconds === null ? "time unavailable" : deltaSeconds === 0 ? "same second" : `${deltaSeconds}s ${entry.deltaMs < 0 ? "before" : "after"} browser assessment`;
                          return <div key={`${endpointEvent?.event_id || endpointType}-${correlationIndex}`} style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) auto", gap: 10, padding: 10, borderRadius: 8, border: "1px solid var(--border, #26384e)", background: "rgba(120, 150, 180, .04)" }}>
                            <div style={{ minWidth: 0 }}>
                              <div style={{ color: "var(--text, #e8f2ff)", fontSize: 11, fontWeight: 800 }}>{endpointType}</div>
                              <div title={String(endpointDetail)} style={{ color: "var(--muted, #a6bad2)", fontSize: 11, marginTop: 4, overflowWrap: "anywhere" }}>{String(endpointDetail || "No entity details reported")}</div>
                              <div style={{ color: "var(--muted, #8da7c6)", fontSize: 10, marginTop: 5 }}>{endpointEvent?.source || "AGENT"} · {entry.relationLabel}</div>
                              {entry.relationReasons?.length > 0 && <div style={{ color: "var(--muted, #8da7c6)", fontSize: 10, marginTop: 3 }}>{entry.relationReasons.join("; ")}</div>}
                            </div>
                            <div style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                              <div style={{ color: "var(--text, #e8f2ff)", fontSize: 10, fontWeight: 700 }}>{formatTime(endpointEvent?.timestamp || endpointEvent?.received_at)}</div>
                              <div style={{ color: "var(--muted, #8da7c6)", fontSize: 10, marginTop: 4 }}>{relativeTime}</div>
                            </div>
                          </div>;
                        })}
                      </div> : <p style={{ margin: 0, color: "var(--muted, #a6bad2)", fontSize: 11, lineHeight: 1.6 }}>No endpoint events were found within five minutes of this browser assessment. This does not confirm that the URL is safe. {browserCorrelation.browserHost ? `Hostname used for matching: ${browserCorrelation.browserHost}.` : "The URL hostname was not available for matching."}</p>}
                      {outsideWindowEndpointEvents.length > 0 && <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px dashed var(--border, #26384e)" }}>
                        <h5 style={{ margin: "0 0 7px", color: "var(--muted, #a6bad2)", fontSize: 10, letterSpacing: ".04em", textTransform: "uppercase" }}>Nearest endpoint telemetry — outside window, not correlated</h5>
                        <div style={{ display: "grid", gap: 6 }}>
                          {outsideWindowEndpointEvents.map((entry, outsideIndex) => {
                            const outsideEvent = entry.event;
                            const outsideData = eventPayload(outsideEvent);
                            const outsideType = String(outsideEvent?.event_type || outsideEvent?.type || "ENDPOINT_EVENT").replaceAll("_", " ");
                            const outsideDetail = outsideData.process_name || outsideData.remote_address || outsideData.file_path || outsideData.path || eventName(outsideEvent);
                            const seconds = Math.round(Math.abs(entry.deltaMs) / 1000);
                            const distance = seconds >= 3600 ? `${Math.round(seconds / 3600 * 10) / 10}h` : `${Math.round(seconds / 60)}m`;
                            return <div key={`${outsideEvent?.event_id || outsideType}-${outsideIndex}`} style={{ display: "flex", justifyContent: "space-between", gap: 10, padding: "7px 9px", borderRadius: 7, background: "rgba(120, 150, 180, .04)", fontSize: 10 }}>
                              <span style={{ color: "var(--text, #e8f2ff)", overflowWrap: "anywhere" }}>{outsideType} · {String(outsideDetail || "No entity details")}</span>
                              <span style={{ color: "var(--muted, #8da7c6)", whiteSpace: "nowrap" }}>{distance} {entry.deltaMs < 0 ? "before" : "after"}</span>
                            </div>;
                          })}
                        </div>
                      </div>}
                      <p style={{ margin: "9px 0 0", color: "var(--muted, #8da7c6)", fontSize: 10, lineHeight: 1.5 }}>Correlation uses a strict five-minute window. Strong matches require a shared hostname, IP, process ID, executable path, or remote address when those fields exist. Time-only matches are clearly labelled and do not prove causation. Outside-window telemetry is shown for reference only.</p>
                    </div>
                    <div style={{ marginTop: 14, padding: 13, borderRadius: 8, border: "1px solid var(--border, #26384e)" }}>
                      <h4 style={{ margin: "0 0 8px", color: "var(--text, #e8f2ff)", fontSize: 12 }}>Assessment evidence ({reasons.length})</h4>
                      {reasons.length ? <ul style={{ margin: 0, paddingLeft: 19, color: "var(--muted, #a6bad2)", fontSize: 12, lineHeight: 1.7 }}>{reasons.map((reason, reasonIndex) => <li key={reasonIndex}>{String(reason)}</li>)}</ul> : <p style={{ margin: 0, color: "var(--muted, #a6bad2)", fontSize: 12 }}>No assessment reasons were returned for this event.</p>}
                    </div>
                    <p style={{ margin: "12px 0 0", color: "var(--muted, #8da7c6)", fontSize: 11, lineHeight: 1.6 }}>Interpretation note: this is a heuristic browser-risk assessment, not proof that the site is malicious. Verify the URL and supporting evidence before taking action. A MONITOR decision does not block the page.</p>
                  </section>
                </td>
              </tr>}
            </React.Fragment>;
          })}
        </tbody>
      </table>
    </div>
  );
}

function AlertRiskAnalytics({ alerts }) {
  const items = safeArray(alerts);
  const levels = [
    { key: "CRITICAL", label: "Critical", className: "critical" },
    { key: "HIGH", label: "High", className: "high" },
    { key: "MEDIUM", label: "Medium", className: "medium" },
    { key: "LOW", label: "Low", className: "low" },
  ];
  const counts = levels.reduce((result, level) => {
    result[level.key] = items.filter((alert) => String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase() === level.key).length;
    return result;
  }, {});
  const maxCount = Math.max(1, ...levels.map((level) => counts[level.key]));
  const latest = [...items]
    .sort((a, b) => new Date(b?.timestamp || 0).getTime() - new Date(a?.timestamp || 0).getTime())
    .slice(0, 5);

  return (
    <Panel title="Alert risk analytics" subtitle="Severity mix and highest recent risk scores across the alerts currently returned by the API." className="alert-analytics-panel">
      <div className="alert-analytics-grid">
        <div className="alert-analytics-column">
          <div className="alert-analytics-subhead"><strong>Severity distribution</strong><span>{items.length} total</span></div>
          <div className="severity-distribution-list">
            {levels.map((level) => (
              <div className="severity-distribution-row" key={level.key}>
                <span className={`severity-distribution-label severity-label-${level.className}`}>{level.label}</span>
                <div className="severity-distribution-track" role="img" aria-label={`${level.label}: ${counts[level.key]} alerts`}>
                  <span className={`severity-distribution-fill severity-fill-${level.className}`} style={{ width: `${(counts[level.key] / maxCount) * 100}%` }} />
                </div>
                <strong>{counts[level.key]}</strong>
              </div>
            ))}
          </div>
          <p className="alert-analytics-note">Severity describes alert priority; it is separate from the decision label such as WARN or ASK_USER.</p>
        </div>
        <div className="alert-analytics-column">
          <div className="alert-analytics-subhead"><strong>Recent alert risk</strong><span>Score / 100</span></div>
          {latest.length ? (
            <div className="alert-risk-rank-list">
              {latest.map((alert, index) => {
                const score = clamp(alert?.threat_risk ?? alert?.risk_score ?? alert?.risk ?? 0);
                const scoreClass = score >= 85 ? "critical" : score >= 70 ? "high" : score >= 40 ? "medium" : "low";
                return (
                  <div className="alert-risk-rank-row" key={alertIdentity(alert) || `${alert?.timestamp}-${index}`}>
                    <span className="alert-risk-rank-name" title={String(alert?.event_type || "Security event").replaceAll("_", " ")}>{String(alert?.event_type || "Security event").replaceAll("_", " ")}</span>
                    <div className="alert-risk-rank-track" role="img" aria-label={`Risk score ${score} out of 100`}>
                      <span className={`alert-risk-rank-fill risk-fill-${scoreClass}`} style={{ width: `${score}%` }} />
                    </div>
                    <strong>{score}</strong>
                  </div>
                );
              })}
            </div>
          ) : <EmptyState title="No alert scores yet" detail="Risk comparison will appear when the API returns alerts." />}
        </div>
      </div>
    </Panel>
  );
}

function AlertContextTimeline({ alert, events }) {
  const [relationFilter, setRelationFilter] = useState("ALL");
  const allMatches = getContextEvents(alert, events, 500);
  const counts = allMatches.reduce((summary, item) => {
    summary[item.relationType] = (summary[item.relationType] || 0) + 1;
    return summary;
  }, {});
  const relevantCount = (counts.exact || 0) + (counts.strong || 0) + (counts.entity || 0);
  const filterItems = [
    { key: "ALL", label: "All context", count: allMatches.length },
    { key: "RELEVANT", label: "Relevant matches", count: relevantCount },
    { key: "exact", label: "Exact event", count: counts.exact || 0 },
    { key: "strong", label: "Strong context", count: counts.strong || 0 },
    { key: "entity", label: "Entity match", count: counts.entity || 0 },
    { key: "type", label: "Same type only", count: counts.type || 0 },
    { key: "nearby", label: "Nearby only", count: counts.nearby || 0 },
  ];
  const filteredMatches = allMatches.filter((item) => {
    if (relationFilter === "ALL") return true;
    if (relationFilter === "RELEVANT") {
      return ["exact", "strong", "entity"].includes(item.relationType);
    }
    return item.relationType === relationFilter;
  }).slice(0, 6);

  const emptyMessage = relationFilter === "RELEVANT"
    ? "No exact, strong-context, or entity matches were found. Try All context to inspect weaker clues."
    : relationFilter !== "ALL"
      ? `No ${filterItems.find((item) => item.key === relationFilter)?.label.toLowerCase() || "matching"} events were found in the loaded event window.`
      : "No exact event-ID match or event with a valid timestamp within five minutes was found among the events currently loaded by the dashboard.";

  return (
    <div className="alert-context-timeline">
      <div className="alert-context-timeline-head">
        <div><h3>Event context timeline</h3><p>Filter by relationship strength. Shared identifiers are stronger clues than event type or time alone.</p></div>
        <span>{filteredMatches.length} shown / {allMatches.length} total</span>
      </div>
      <div className="alert-context-filter-bar" aria-label="Filter timeline relationships">
        {filterItems.map((item) => (
          <button
            type="button"
            className={`alert-context-filter-button ${item.key !== "ALL" && item.key !== "RELEVANT" ? `relation-${item.key}` : ""} ${relationFilter === item.key ? "is-active" : ""}`}
            key={item.key}
            onClick={() => setRelationFilter(item.key)}
            aria-pressed={relationFilter === item.key}
          >
            <span>{item.label}</span><b>{item.count}</b>
          </button>
        ))}
      </div>
      {filteredMatches.length ? (
        <ol className="alert-context-timeline-list">
          {filteredMatches.map(({ event, sameEventId, deltaMs, relationType, relationLabel, relationReasons }, index) => {
            const offsetLabel = sameEventId
              ? "Same event ID"
              : (Number.isFinite(deltaMs)
                ? `${Math.round(Math.abs(deltaMs) / 1000)}s ${deltaMs < 0 ? "before" : "after"}`
                : "Time unavailable");
            const rawData = eventPayload(event);
            const dataText = Object.keys(rawData).length
              ? JSON.stringify(rawData)
              : (typeof event?.data === "string" ? event.data : "");
            const preview = dataText.length > 190 ? `${dataText.slice(0, 187)}…` : dataText;
            return (
              <li className={`alert-context-timeline-item relation-row-${relationType}`} key={`${event?.event_id || "event"}-${event?.timestamp || index}-${index}`}>
                <span className={`alert-context-timeline-dot ${sameEventId ? "is-exact-match" : `is-${relationType}`}`} aria-hidden="true" />
                <div className="alert-context-timeline-body">
                  <div className="alert-context-event-head"><strong>{String(event?.event_type || "UNKNOWN EVENT").replaceAll("_", " ")}</strong><span>{formatDateTime(event?.timestamp)}</span></div>
                  <div className="alert-context-event-name">{eventName(event)}</div>
                  <div className={`alert-context-match relation-badge-${relationType}`}>{relationLabel || "Nearby in time only"}</div>
                  {safeArray(relationReasons).length > 0 && <p className="alert-context-relation-reasons">{relationReasons.join(" · ")}</p>}
                  {preview && <p className="alert-context-event-preview">{preview}</p>}
                  {event?.source && <span className="alert-context-event-source">Source: {event.source}</span>}
                </div>
                <span className="alert-context-offset">{offsetLabel}</span>
              </li>
            );
          })}
        </ol>
      ) : (
        <p className="alert-context-empty">{emptyMessage}</p>
      )}
      <p className="alert-context-disclaimer">“Relevant matches” includes exact event-ID, strong identifier, and entity matches. Same event type and nearby timestamps are weaker clues. These labels help triage; they do not prove causation or confirm an attack.</p>
    </div>
  );
}

function AlertList({ alerts, compact = false, acknowledgedIds = [], onToggleAcknowledged = () => {}, investigationNotes = {}, onNoteChange = () => {}, events = [] }) {
  const items = compact ? alerts.slice(0, 4) : alerts;
  if (!items.length) return <EmptyState title="No active security alerts" detail="Alerts appear when the decision engine produces WARN or ASK_USER decisions." />;

  const asEvidenceList = (value) => {
    if (Array.isArray(value)) return value.map((item) => typeof item === "string" ? item : JSON.stringify(item));
    if (value && typeof value === "object") return Object.entries(value).map(([key, item]) => `${key}: ${typeof item === "string" ? item : JSON.stringify(item)}`);
    return value ? [String(value)] : [];
  };

  return (
    <div className="alert-list-new">
      {items.map((alert, index) => {
        const severity = String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase();
        const alertKey = alertIdentity(alert);
        const isAcknowledged = acknowledgedIds.includes(alertKey);
        const trust = alert?.adaptive_trust || {};
        const evidence = asEvidenceList(alert?.evidence);
        const trustReasons = asEvidenceList(alert?.trust_reasons);
        return (
          <article className={`alert-row-card ${!compact && isAcknowledged ? "alert-is-acknowledged" : ""}`} key={alert?.alert_id || alert?.event_id || alertKey || index}>
            <div className={`alert-marker ${levelClass(severity)}`}><Icon name="bell" size={19} /></div>
            <div className="alert-row-main">
              <div className="alert-row-title">
                <strong>{String(alert?.event_type || "SECURITY EVENT").replaceAll("_", " ")}</strong>
                <StatusPill tone={severity.toLowerCase()}>{severity}</StatusPill>
                <StatusPill tone={String(alert?.decision || "WARN").toLowerCase()}>{alert?.decision || "WARN"}</StatusPill>
              </div>
              <p>{alert?.explanation || `${eventName(alert)} requires review based on the current decision.`}</p>
              <div className="alert-row-meta"><span>{eventName(alert)}</span><span>{formatDateTime(alert?.timestamp)}</span></div>
              {!compact && <div className="alert-review-bar"><StatusPill tone={isAcknowledged ? "success" : "warning"} dot>{isAcknowledged ? "REVIEWED" : "PENDING REVIEW"}</StatusPill><button type="button" className={`alert-review-button ${isAcknowledged ? "is-reviewed" : ""}`} onClick={() => onToggleAcknowledged(alertKey)}>{isAcknowledged ? "Reopen alert" : "✓ Mark as reviewed"}</button><button type="button" className="alert-report-button" onClick={() => printIncidentReport(alert, investigationNotes[alertKey] || "", isAcknowledged, events)} title="Open a print-ready incident report">↗ Print report</button></div>}
              {!compact && trustReasons.length > 0 && <div className="evidence-chips">{trustReasons.slice(0, 3).map((reason, i) => <span key={i}>{reason}</span>)}</div>}
              {!compact && (
                <details className="alert-details">
                  <summary>View evidence & context</summary>
                  <div className="alert-detail-grid">
                    <div><span>Detection confidence</span><strong>{alert?.detection_confidence ?? "N/A"}{alert?.detection_confidence !== undefined ? "%" : ""}</strong></div>
                    <div><span>Risk level</span><strong>{alert?.risk_level || severity}</strong></div>
                    <div><span>Entity type</span><strong>{trust?.entity_type || "GENERAL"}</strong></div>
                    <div><span>Trust score</span><strong>{trust?.trust_score !== undefined ? `${trust.trust_score}/100` : "N/A"}</strong></div>
                    <div><span>Trust level</span><strong>{trust?.trust_level || "UNKNOWN"}</strong></div>
                    <div><span>Previously seen</span><strong>{trust?.previously_seen === undefined ? "N/A" : trust.previously_seen ? "YES" : "NO"}</strong></div>
                  </div>
                  {evidence.length > 0 && <div className="alert-evidence-block"><h3>Evidence</h3><ul>{evidence.slice(0, 10).map((item, i) => <li key={i}>{item}</li>)}</ul></div>}
                  {trustReasons.length > 0 && <div className="alert-evidence-block"><h3>Trust reasoning</h3><ul>{trustReasons.slice(0, 10).map((item, i) => <li key={i}>{item}</li>)}</ul></div>}
                  {!evidence.length && !trustReasons.length && <p className="alert-no-evidence">No additional evidence fields were supplied for this alert.</p>}
                  <AlertContextTimeline alert={alert} events={events} />
                  <div className="alert-note-block">
                    <label htmlFor={`alert-note-${index}`}>Investigation notes</label>
                    <textarea
                      id={`alert-note-${index}`}
                      value={investigationNotes[alertKey] || ""}
                      onChange={(event) => onNoteChange(alertKey, event.target.value)}
                      maxLength={2000}
                      rows={3}
                      placeholder="Record your findings, next steps, or why this alert needs follow-up…"
                    />
                    <div className="alert-note-foot"><span>Saved locally in this browser</span><span>{(investigationNotes[alertKey] || "").length}/2000</span></div>
                  </div>
                  {alert?.event_id && <div className="alert-id-line">Event ID: <code>{alert.event_id}</code></div>}
                </details>
              )}
            </div>
            <div className="alert-row-score"><span>Threat risk</span><strong>{alert?.threat_risk ?? 0}<small>/100</small></strong><span>{alert?.decision || "WARN"}</span>{trust.trust_score !== undefined && <em>Trust {trust.trust_score}/100</em>}</div>
          </article>
        );
      })}
    </div>
  );
}

function ResponseTable({ responses, compact = false }) {
  const rows = compact ? responses.slice(0, 5) : responses;
  if (!rows.length) return <EmptyState title="No decisions recorded" detail="Decision and response history appears as events move through the analysis pipeline." />;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Event</th><th>Decision</th><th>Risk</th><th>Trust context</th><th>Mode / Status</th><th>Time</th></tr></thead>
        <tbody>{rows.map((response, index) => {
          const trust = response?.adaptive_trust || {};
          return <tr key={response?.action_id || response?.decision_id || index}>
            <td><strong className="table-entity">{String(response?.event_type || "UNKNOWN EVENT").replaceAll("_", " ")}</strong><small className="table-subtext">{trust.entity_name || eventName(response)}</small></td>
            <td><StatusPill tone={String(response?.decision || response?.requested_action || "monitor").toLowerCase()}>{response?.decision || response?.requested_action || "UNKNOWN"}</StatusPill></td>
            <td><strong className="numeric">{response?.threat_risk ?? 0}<small>/100</small></strong><small className="table-subtext">{response?.risk_level || "UNKNOWN"}</small></td>
            <td>{trust.trust_score !== undefined ? <><strong>{trust.trust_score}/100</strong><small className="table-subtext">{trust.trust_level || "UNKNOWN"} · {trust.entity_type || "ENTITY"}</small></> : <span className="muted-text">Not applicable</span>}</td>
            <td><span className="source-tag">{response?.mode || "DRY_RUN"}</span><small className="table-subtext">{response?.status || "RECORDED"}</small></td>
            <td className="time-cell">{formatTime(response?.timestamp)}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
  );
}

function TrustProfileCard({ profile, type }) {
  const isWifi = type === "wifi";
  const name = isWifi ? profile?.ssid || "Unknown Wi-Fi" : profile?.name || "Unknown Device";
  const score = clamp(profile?.last_trust_score ?? profile?.trust_score ?? 0);
  const confidence = profile?.last_confidence ?? profile?.confidence ?? 0;
  const level = profile?.trust_level || "UNKNOWN";
  const reasons = safeArray(profile?.reasons);
  return (
    <article className="trust-profile-card">
      <div className="trust-profile-head">
        <div className={`trust-entity-icon ${isWifi ? "wifi-entity" : "device-entity"}`}><Icon name={isWifi ? "network" : "shield"} size={20} /></div>
        <div className="trust-entity-name"><strong>{name}</strong><span>{isWifi ? (profile?.authentication || "Wi-Fi network") : (profile?.device_id || "Device profile")}</span></div>
        <StatusPill tone={level.toLowerCase()}>{level}</StatusPill>
      </div>
      <div className="trust-score-line"><span>Trust score</span><strong>{score}<small>/100</small></strong></div>
      <div className="trust-progress"><div className={`trust-progress-fill ${levelClass(level)}`} style={{ width: `${score}%` }} /></div>
      <div className="trust-card-meta"><span>Confidence <b>{confidence}%</b></span><span>Observations <b>{profile?.observations ?? 0}</b></span></div>
      <div className="trust-card-meta"><span>Last seen</span><b>{formatDateTime(profile?.last_seen)}</b></div>
      {reasons.length > 0 && <ul className="trust-reasons">{reasons.slice(0, 3).map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
    </article>
  );
}

function AttackChainCards({ chains, compact = false }) {
  const items = (compact ? chains.slice(-3) : chains.slice(-20)).reverse();
  if (!items.length) return <EmptyState title="No correlated chains yet" detail="Related events will be grouped here when the correlator has enough evidence." />;
  return <div className="chain-grid">{items.map((chain, index) => <article className="chain-card-new" key={chain?.chain_id || index}>
    <div className="chain-card-top"><span className="chain-icon"><Icon name="git-branch" size={18} /></span><StatusPill tone="neutral">{chain?.stage_count ?? safeArray(chain?.stages).length} stages</StatusPill></div>
    <h3>{String(chain?.chain_type || "UNKNOWN CHAIN").replaceAll("_", " ")}</h3>
    <p className="chain-process-name">{chain?.process_name || "Related system activity"}</p>
    <div className="chain-stages-new">{safeArray(chain?.stages).map((stage, stageIndex) => <div className="chain-stage-new" key={`${chain?.chain_id || index}-${stageIndex}`}><span>{stageIndex + 1}</span><div><strong>{String(stage?.type || "EVENT").replaceAll("_", " ")}</strong><p>{stage?.description || "Related event observed"}</p></div></div>)}</div>
    <div className="chain-card-foot"><span>Correlation window</span><span>{formatDateTime(chain?.last_seen || chain?.timestamp)}</span></div>
  </article>)}</div>;
}

function AssessmentDetails({ latestRisk, latestTrajectory, latestResponse }) {
  if (!latestRisk) return <EmptyState title="No assessment available" detail="The risk engine will publish an assessment after an event is analysed." />;
  const riskScore = clamp(latestRisk?.threat_risk ?? latestRisk?.risk_score ?? latestRisk?.risk ?? 0);
  const confidence = clamp(latestRisk?.detection_confidence ?? latestRisk?.confidence ?? 0);
  return <div className="assessment-layout">
    <div className="assessment-score-card"><span className="section-eyebrow">CURRENT THREAT RISK</span><div className="assessment-score-number">{riskScore}<small>/100</small></div><StatusPill tone={String(latestRisk?.risk_level || "LOW").toLowerCase()}>{latestRisk?.risk_level || "UNKNOWN"}</StatusPill><div className="assessment-score-track"><span style={{ width: `${riskScore}%` }} /></div><p>Risk reflects how concerning the observed activity appears; it is not a probability of malware.</p></div>
    <div className="assessment-details-grid">
      <div className="detail-stat"><span>Event type</span><strong>{String(latestRisk?.event_type || "Unknown").replaceAll("_", " ")}</strong></div>
      <div className="detail-stat"><span>Detection confidence</span><strong>{confidence}%</strong><small>Confidence in the current assessment</small></div>
      <div className="detail-stat"><span>Trajectory</span><strong>{latestTrajectory?.trend || latestRisk?.trend || "STABLE"}</strong><small>Recent risk progression</small></div>
      <div className="detail-stat"><span>Trajectory score</span><strong>{latestTrajectory?.trajectory_score ?? "—"}</strong><small>From trajectory engine</small></div>
      <div className="detail-stat"><span>Latest decision</span><strong>{latestResponse?.decision || latestResponse?.requested_action || "—"}</strong><small>{latestResponse?.mode || "Awaiting response record"}</small></div>
      <div className="detail-stat"><span>Assessed at</span><strong>{formatTime(latestRisk?.timestamp)}</strong><small>{formatDateTime(latestRisk?.timestamp)}</small></div>
    </div>
    {(latestRisk?.explanation || latestRisk?.reason || safeArray(latestRisk?.evidence).length > 0) && <div className="assessment-evidence"><h3>Assessment evidence</h3><p>{latestRisk?.explanation || latestRisk?.reason || "Evidence captured by the analysis pipeline."}</p>{safeArray(latestRisk?.evidence).length > 0 && <ul>{latestRisk.evidence.slice(0, 6).map((item, index) => <li key={index}>{typeof item === "string" ? item : JSON.stringify(item)}</li>)}</ul>}</div>}
  </div>;
}

function OverviewPage({ events, risk, alerts, responses, adaptiveTrust, attackChains, latestRisk, latestTrajectory, latestResponse, setPage }) {
  const devices = Object.values(adaptiveTrust?.devices || {});
  const wifi = Object.values(adaptiveTrust?.wifi || {});
  const riskScore = latestRisk ? clamp(latestRisk?.threat_risk ?? latestRisk?.risk_score ?? latestRisk?.risk ?? 0) : 0;
  const confidence = latestRisk ? clamp(latestRisk?.detection_confidence ?? latestRisk?.confidence ?? 0) : 0;
  const trajectory = latestTrajectory?.trend || latestRisk?.trend || "STABLE";
  return <>
    <div className="metrics-grid">
      <MetricCard label="Threat risk" value={riskScore} suffix="/100" hint={latestRisk?.risk_level || "Awaiting assessment"} icon="pulse" accent="cyan"><div className="metric-mini-bar"><span style={{ width: `${riskScore}%` }} /></div></MetricCard>
      <MetricCard label="Detection confidence" value={confidence} suffix="%" hint="Assessment confidence" icon="clipboard" accent="violet"><div className="metric-mini-bar"><span style={{ width: `${confidence}%` }} /></div></MetricCard>
      <MetricCard label="Threat trajectory" value={trajectory} suffix="" hint={`Score ${latestTrajectory?.trajectory_score ?? "—"}`} icon="activity" accent="amber" />
      <MetricCard label="Recent events" value={events.length} suffix="" hint="Loaded event records" icon="network" accent="blue" />
      <MetricCard label="Active alerts" value={alerts.length} suffix="" hint="WARN / ASK_USER" icon="bell" accent={alerts.length ? "red" : "green"} />
    </div>

    <div className="overview-grid overview-grid-top">
      <Panel title="Threat risk history" subtitle="Recent risk assessments, scored from 0 to 100" action={<button className="text-button" onClick={() => setPage("assessment")}>View assessment <Icon name="chevron" size={14} /></button>} className="panel-span-2">
        <RiskChart items={risk} />
      </Panel>
      <Panel title="Latest assessment" subtitle="Most recent risk-engine result" action={<button className="text-button" onClick={() => setPage("assessment")}>Details <Icon name="chevron" size={14} /></button>}>
        {latestRisk ? <div className="latest-brief">
          <div className="latest-brief-score"><strong>{riskScore}</strong><span>/100 risk</span><StatusPill tone={String(latestRisk?.risk_level || "LOW").toLowerCase()}>{latestRisk?.risk_level || "UNKNOWN"}</StatusPill></div>
          <div className="brief-row"><span>Event</span><strong>{String(latestRisk?.event_type || "UNKNOWN").replaceAll("_", " ")}</strong></div>
          <div className="brief-row"><span>Confidence</span><strong>{confidence}%</strong></div>
          <div className="brief-row"><span>Trajectory</span><strong>{trajectory}</strong></div>
          <div className="brief-row"><span>Decision</span><strong>{latestResponse?.decision || latestResponse?.requested_action || "—"}</strong></div>
          <div className="brief-time">Updated {formatDateTime(latestRisk?.timestamp)}</div>
        </div> : <EmptyState title="Waiting for assessment" />}
      </Panel>
    </div>

    <div className="overview-grid">
      <Panel title="Recent security events" subtitle="Latest activity from endpoint collectors" action={<button className="text-button" onClick={() => setPage("events")}>All events <Icon name="chevron" size={14} /></button>} className="panel-span-2">
        <EventTable events={events.slice(0, 6)} compact />
      </Panel>
      <Panel title="Live security alerts" subtitle="Items that may need attention" action={<button className="text-button" onClick={() => setPage("alerts")}>View alerts <Icon name="chevron" size={14} /></button>}>
        <AlertList alerts={alerts} compact />
      </Panel>
    </div>

    <div className="overview-grid">
      <Panel title="Adaptive trust context" subtitle="Known devices and Wi-Fi profiles" action={<button className="text-button" onClick={() => setPage("trust")}>View context <Icon name="chevron" size={14} /></button>} className="panel-span-2">
        <div className="trust-summary-strip">
          <div><span className="summary-icon"><Icon name="shield" size={19} /></span><div><strong>{devices.length}</strong><span>Device profiles</span></div></div>
          <div><span className="summary-icon summary-icon-violet"><Icon name="network" size={19} /></span><div><strong>{wifi.length}</strong><span>Wi-Fi profiles</span></div></div>
          <div><span className="summary-icon summary-icon-green"><Icon name="history" size={19} /></span><div><strong>{devices.reduce((total, item) => total + Number(item?.observations || 0), 0) + wifi.reduce((total, item) => total + Number(item?.observations || 0), 0)}</strong><span>Total observations</span></div></div>
        </div>
        <div className="trust-mini-grid">{wifi.slice(0, 2).map((item, index) => <TrustProfileCard key={`wifi-${item?.ssid || index}`} profile={item} type="wifi" />)}{devices.slice(0, 2).map((item, index) => <TrustProfileCard key={`device-${item?.device_id || index}`} profile={item} type="device" />)}{!wifi.length && !devices.length && <EmptyState title="No trust profiles yet" />}</div>
      </Panel>
      <Panel title="Attack chain activity" subtitle="Recent correlated sequences" action={<button className="text-button" onClick={() => setPage("chains")}>Explore chains <Icon name="chevron" size={14} /></button>}>
        <div className="chain-summary-number"><strong>{attackChains.length}</strong><span>correlated chains saved</span></div>
        <p className="muted-paragraph">AEGIS-X groups related events to provide more context than isolated event logs.</p>
      </Panel>
    </div>
  </>;
}


function GmailNavBadge({ apiBase }) {
  const [count, setCount] = useState(0);
  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const response = await axios.get(`${apiBase}/api/gmail-monitor/alerts`, { timeout: 5000 });
        if (active) setCount(Number(response.data?.count ?? response.data?.alerts?.length ?? 0));
      } catch {
        if (active) setCount(0);
      }
    };
    load();
    const timer = window.setInterval(load, 30000);
    return () => { active = false; window.clearInterval(timer); };
  }, [apiBase]);
  return count > 0 ? <span className="nav-badge">{count > 99 ? "99+" : count}</span> : null;
}

function App() {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = window.localStorage.getItem("aegis-x-theme");
      return ["dark", "light", "ocean"].includes(saved) ? saved : "dark";
    } catch {
      return "dark";
    }
  });
  const [page, setPage] = useState("overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [status, setStatus] = useState(null);
  const [events, setEvents] = useState([]);
  const [risk, setRisk] = useState([]);
  const [trajectory, setTrajectory] = useState(null);
  const [attackChains, setAttackChains] = useState([]);
  const [trustGraph, setTrustGraph] = useState({ nodes: [], links: [] });
  const [adaptiveTrust, setAdaptiveTrust] = useState({ devices: {}, wifi: {} });
  const [alerts, setAlerts] = useState([]);
  const [responses, setResponses] = useState([]);
  const [liveConnected, setLiveConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [globalSearch, setGlobalSearch] = useState("");
  const [eventFilter, setEventFilter] = useState("ALL");
  const [alertSeverityFilter, setAlertSeverityFilter] = useState("ALL");
  const [alertStatusFilter, setAlertStatusFilter] = useState("ALL");
  const [acknowledgedAlertIds, setAcknowledgedAlertIds] = useState(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem("aegis-x-acknowledged-alerts") || "[]");
      return Array.isArray(saved) ? saved.filter((item) => typeof item === "string") : [];
    } catch {
      return [];
    }
  });
  const [investigationNotes, setInvestigationNotes] = useState(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem("aegis-x-investigation-notes-v1") || "{}");
      return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {};
    } catch {
      return {};
    }
  });
  const [lastUpdated, setLastUpdated] = useState(null);

  useEffect(() => {
    try {
      window.localStorage.setItem("aegis-x-theme", theme);
    } catch {
      // The dashboard still works if browser storage is unavailable.
    }
  }, [theme]);

  useEffect(() => {
    try {
      window.localStorage.setItem("aegis-x-acknowledged-alerts", JSON.stringify(acknowledgedAlertIds));
    } catch {
      // Alert review still works for the current page if browser storage is unavailable.
    }
  }, [acknowledgedAlertIds]);

  useEffect(() => {
    try {
      window.localStorage.setItem("aegis-x-investigation-notes-v1", JSON.stringify(investigationNotes));
    } catch {
      // Notes remain usable in memory if browser storage is unavailable.
    }
  }, [investigationNotes]);

  const updateInvestigationNote = useCallback((alertKey, note) => {
    setInvestigationNotes((previous) => ({ ...previous, [alertKey]: note }));
  }, []);

  const toggleAlertAcknowledged = useCallback((alertKey) => {
    setAcknowledgedAlertIds((previous) => previous.includes(alertKey)
      ? previous.filter((key) => key !== alertKey)
      : [...previous, alertKey]);
  }, []);

  const loadDashboard = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const urls = [
        ["status", `${API_BASE}/api/status`],
        ["events", `${API_BASE}/api/events?limit=500`],
        ["risk", `${API_BASE}/api/risk`],
        ["trajectory", `${API_BASE}/api/trajectory`],
        ["chains", `${API_BASE}/api/attack-chains`],
        ["graph", `${API_BASE}/api/trust-graph`],
        ["responses", `${API_BASE}/api/responses`],
        ["trust", `${API_BASE}/api/adaptive-trust`],
        ["alerts", `${API_BASE}/api/alerts?limit=100`],
        ["browserEvents", `${API_BASE}/api/browser-events?limit=100`],
      ];
      const results = await Promise.allSettled(urls.map(([, url]) => axios.get(url, { timeout: 8000 })));
      const payload = {};
      results.forEach((result, index) => {
        if (result.status === "fulfilled") payload[urls[index][0]] = result.value.data;
      });
      if (payload.status) setStatus(payload.status);
      const endpointEvents = payload.events ? safeArray(payload.events?.events || payload.events) : [];
      const browserEvents = payload.browserEvents ? safeArray(payload.browserEvents?.events || payload.browserEvents).map(normalizeBrowserEvent).filter(Boolean) : [];
      if (payload.events || payload.browserEvents) {
        setEvents((previous) => mergeRecentEvents(previous, [...endpointEvents, ...browserEvents], 500));
      }
      if (payload.risk) setRisk(safeArray(payload.risk?.results || payload.risk));
      if (payload.trajectory) setTrajectory(payload.trajectory);
      if (payload.chains) setAttackChains(safeArray(payload.chains?.chains || payload.chains));
      if (payload.graph && (safeArray(payload.graph?.nodes).length || safeArray(payload.graph?.links || payload.graph?.edges).length)) setTrustGraph(payload.graph);
      if (payload.responses) setResponses(safeArray(payload.responses?.responses || payload.responses));
      if (payload.trust) setAdaptiveTrust(payload.trust);
      if (payload.alerts) setAlerts(safeArray(payload.alerts?.alerts || payload.alerts));
      const failed = results.every((result) => result.status === "rejected");
      setError(failed ? "Unable to connect to the AEGIS-X API at 127.0.0.1:8000." : "");
      setLastUpdated(new Date());
      setLoading(false);
    } catch (fetchError) {
      console.error("AEGIS-X dashboard refresh failed:", fetchError);
      setError("Unable to connect to the AEGIS-X API at 127.0.0.1:8000.");
      setLoading(false);
    } finally {
      if (manual) setRefreshing(false);
    }
  }, []);

  // Browser Defense has a separate REST feed. Refresh it independently so
  // browser assessments remain visible when the WebSocket sends endpoint events only.
  const loadBrowserEvents = useCallback(async () => {
    try {
      const response = await axios.get(`${API_BASE}/api/browser-events?limit=100`, { timeout: 8000 });
      const rawRecords = response?.data?.events ?? response?.data;
      const browserEvents = safeArray(rawRecords).map(normalizeBrowserEvent).filter(Boolean);
      if (browserEvents.length) {
        setEvents((previous) => mergeRecentEvents(previous, browserEvents, 500));
      }
    } catch (browserError) {
      console.debug("AEGIS-X Browser Defense endpoint is unavailable:", browserError?.message || browserError);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
    loadBrowserEvents();
    const browserRefreshTimer = window.setInterval(loadBrowserEvents, 10000);
    let websocket;
    let reconnectTimer;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      websocket = new WebSocket("ws://127.0.0.1:8000/ws/dashboard");
      websocket.onopen = () => { setLiveConnected(true); setError(""); };
      websocket.onmessage = (message) => {
        try {
          const payload = JSON.parse(message.data);
          if (payload?.type !== "snapshot") return;
          const data = payload.data || {};
          if (data.status) setStatus(data.status);
          if (Array.isArray(data.events)) {
            const normalizedSnapshotEvents = data.events.map((event) => isBrowserEvent(event) ? normalizeBrowserEvent(event) : event).filter(Boolean);
            setEvents((previous) => mergeRecentEvents(previous, normalizedSnapshotEvents, 500));
          }
          const streamedBrowserEvents = data.browser_events ?? data.browserEvents;
          if (Array.isArray(streamedBrowserEvents)) {
            const normalizedBrowserEvents = streamedBrowserEvents.map(normalizeBrowserEvent).filter(Boolean);
            setEvents((previous) => mergeRecentEvents(previous, normalizedBrowserEvents, 500));
          }
          if (Array.isArray(data.risk)) setRisk(data.risk);
          if (data.trajectory) setTrajectory(data.trajectory);
          if (Array.isArray(data.attack_chains)) setAttackChains(data.attack_chains);
          if (data.trust_graph && (safeArray(data.trust_graph.nodes).length || safeArray(data.trust_graph.links || data.trust_graph.edges).length)) setTrustGraph(data.trust_graph);
          if (data.adaptive_trust) setAdaptiveTrust(data.adaptive_trust);
          if (Array.isArray(data.responses)) setResponses(data.responses);
          if (Array.isArray(data.alerts)) setAlerts(data.alerts);
          setLastUpdated(new Date());
          setLoading(false);
        } catch (parseError) {
          console.warn("Invalid AEGIS-X WebSocket snapshot:", parseError);
        }
      };
      websocket.onerror = () => setLiveConnected(false);
      websocket.onclose = () => {
        if (stopped) return;
        setLiveConnected(false);
        reconnectTimer = setTimeout(connect, 5000);
      };
    };
    connect();
    return () => {
      stopped = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      window.clearInterval(browserRefreshTimer);
      if (websocket && websocket.readyState < WebSocket.CLOSING) websocket.close();
    };
  }, [loadDashboard, loadBrowserEvents]);

  const latestRisk = risk.length ? risk[risk.length - 1] : null;
  const trajectoryResults = trajectory?.latest_results ? Object.values(trajectory.latest_results) : [];
  const latestTrajectory = trajectoryResults.length ? trajectoryResults[trajectoryResults.length - 1] : (trajectory?.latest || null);
  const latestResponse = responses.length ? [...responses].sort((a, b) => new Date(b?.timestamp || 0) - new Date(a?.timestamp || 0))[0] : null;
  const search = globalSearch.trim().toLowerCase();
  const filteredEvents = useMemo(() => events.filter((event) => {
    const family = eventFamily(event);
    const data = eventPayload(event);
    const matchesType = eventFilter === "ALL" || family === eventFilter;
    const haystack = `${event?.event_type || event?.type || ""} ${eventName(event)} ${event?.source || ""} ${event?.event_id || ""} ${event?.url || data?.url || ""} ${event?.hostname || data?.hostname || ""} ${JSON.stringify(data)}`.toLowerCase();
    return matchesType && (!search || haystack.includes(search));
  }), [events, eventFilter, search]);
  const filteredAlerts = useMemo(() => alerts.filter((alert) => {
    const haystack = `${alert?.event_type || ""} ${eventName(alert)} ${alert?.explanation || ""} ${alert?.decision || ""} ${alert?.risk_level || ""}`.toLowerCase();
    const severity = String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase();
    const isAcknowledged = acknowledgedAlertIds.includes(alertIdentity(alert));
    const matchesSearch = !search || haystack.includes(search);
    const matchesSeverity = alertSeverityFilter === "ALL" || severity === alertSeverityFilter;
    const matchesStatus = alertStatusFilter === "ALL" || (alertStatusFilter === "ACKNOWLEDGED" ? isAcknowledged : !isAcknowledged);
    return matchesSearch && matchesSeverity && matchesStatus;
  }), [alerts, search, alertSeverityFilter, alertStatusFilter, acknowledgedAlertIds]);

  const alertStatusCounts = useMemo(() => {
    const acknowledged = alerts.filter((alert) => acknowledgedAlertIds.includes(alertIdentity(alert))).length;
    return { ALL: alerts.length, PENDING: alerts.length - acknowledged, ACKNOWLEDGED: acknowledged };
  }, [alerts, acknowledgedAlertIds]);

  const alertSeverityCounts = useMemo(() => {
    const counts = { ALL: alerts.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    alerts.forEach((alert) => {
      const severity = String(alert?.severity || alert?.risk_level || "MEDIUM").toUpperCase();
      if (Object.prototype.hasOwnProperty.call(counts, severity)) counts[severity] += 1;
    });
    return counts;
  }, [alerts]);
  const filteredResponses = useMemo(() => responses.filter((item) => !search || `${item?.event_type || ""} ${eventName(item)} ${item?.decision || ""} ${item?.explanation || ""}`.toLowerCase().includes(search)), [responses, search]);
  const currentMeta = PAGE_META[page] || PAGE_META.overview;
  const agentLabel = String(status?.status || "UNKNOWN").toUpperCase();
  const moduleFiles = status?.data_files || {};
  const trustProfilesCount = Object.keys(adaptiveTrust?.devices || {}).length + Object.keys(adaptiveTrust?.wifi || {}).length;

  const selectPage = (nextPage) => { setPage(nextPage); setSidebarOpen(false); };

  const exportAlerts = (format) => {
    const now = new Date();
    const stamp = now.toISOString().replace(/[:.]/g, "-").replace(/Z$/, "Z");
    const records = filteredAlerts.map((alert) => ({
      ...exportAlertSummary(alert, acknowledgedAlertIds),
      analyst_notes: investigationNotes[alertIdentity(alert)] || "",
      original_alert: alert,
    }));
    const filters = {
      search: globalSearch.trim(),
      severity: alertSeverityFilter,
      review_status: alertStatusFilter,
    };
    if (format === "json") {
      const report = {
        product: "AEGIS-X",
        report_type: "Security Alert Export",
        exported_at: now.toISOString(),
        note: "Review status is local browser metadata. Exported alert records reflect data currently returned by the configured AEGIS-X API.",
        filters,
        matching_alert_count: records.length,
        alerts: records,
      };
      downloadTextFile(`aegis-x-alerts-${stamp}.json`, JSON.stringify(report, null, 2), "application/json;charset=utf-8");
      return;
    }
    const columns = ["alert_id", "timestamp", "severity", "risk_level", "event_type", "entity", "decision", "risk_score", "confidence", "trust_score", "review_status", "analyst_notes", "explanation", "evidence"];
    const lines = [columns.join(",")];
    records.forEach((record) => {
      lines.push(columns.map((column) => csvCell(record[column])).join(","));
    });
    downloadTextFile(`aegis-x-alerts-${stamp}.csv`, `\uFEFF${lines.join("\r\n")}`, "text/csv;charset=utf-8");
  };

  return <div className="aegis-app" data-theme={theme}>
    <div className={`mobile-scrim ${sidebarOpen ? "is-visible" : ""}`} onClick={() => setSidebarOpen(false)} />
    <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
      <div className="brand-row"><div className="brand-mark"><Icon name="shield" size={24} /></div><div className="brand-copy"><strong>AEGIS<span>-X</span></strong><small>ENDPOINT DEFENSE</small></div><button className="mobile-close" onClick={() => setSidebarOpen(false)} aria-label="Close navigation">×</button></div>
      <div className="sidebar-divider" />
      <div className="workspace-label">WORKSPACE <span className="workspace-dot" /></div>
      <nav className="side-nav" aria-label="Main navigation">
        {NAV_GROUPS.map((group) => <div className="nav-group" key={group.label}>
          <div className="nav-group-label">{group.label}</div>
          {group.items.map((item) => <button type="button" key={item.id} className={`nav-item ${page === item.id ? "nav-item-active" : ""}`} onClick={() => selectPage(item.id)}>
            <Icon name={item.icon} size={18} /><span>{item.label}</span>
            {item.badgeKey === "alerts" && alerts.length > 0 && <span className="nav-badge">{alerts.length > 99 ? "99+" : alerts.length}</span>}
            {item.badgeKey === "gmail-alerts" && <GmailNavBadge apiBase={API_BASE} />}
            {page === item.id && <span className="nav-active-edge" />}
          </button>)}
        </div>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="sidebar-health"><span className={`health-light ${liveConnected ? "health-on" : "health-off"}`} /><div><strong>{liveConnected ? "Live connection" : "Connecting"}</strong><span>{liveConnected ? "WebSocket connected" : "Trying to reconnect"}</span></div></div>
        <div className="sidebar-version"><span>AEGIS-X</span><span>v0.1.0</span></div>
      </div>
    </aside>

    <div className="main-shell">
      <header className="topbar-new">
        <div className="topbar-leading"><button className="mobile-menu" onClick={() => setSidebarOpen(true)} aria-label="Open navigation">☰</button><div className="breadcrumb"><span>AEGIS-X</span><Icon name="chevron" size={13} /><strong>{currentMeta[0]}</strong></div></div>
        <div className="topbar-actions">
          <label className="global-search"><Icon name="search" size={17} /><input value={globalSearch} onChange={(event) => setGlobalSearch(event.target.value)} placeholder="Search events, alerts…" aria-label="Search dashboard" /><kbd>⌘ K</kbd></label>
          <StatusPill tone={liveConnected ? "success" : "warning"} dot>{liveConnected ? "LIVE STREAM" : "RECONNECTING"}</StatusPill>
          <label className="theme-control" title="Choose dashboard color mode">
            <span>Theme</span>
            <select
              value={theme}
              onChange={(event) => setTheme(event.target.value)}
              aria-label="Dashboard color mode"
            >
              <option value="dark">Dark</option>
              <option value="light">Light</option>
              <option value="ocean">Ocean</option>
            </select>
          </label>
          <button className={`refresh-button ${refreshing ? "is-refreshing" : ""}`} onClick={() => loadDashboard(true)} disabled={refreshing} title="Refresh data"><Icon name="refresh" size={17} /> <span>{refreshing ? "Refreshing" : "Refresh"}</span></button>
        </div>
      </header>

      <main className="page-content">
        <div className="page-heading"><div><div className="page-eyebrow"><span className="eyebrow-dot" /> LOCAL SECURITY CONSOLE</div><h1>{currentMeta[0]}</h1><p>{currentMeta[1]}</p></div><div className="page-heading-meta"><span className="agent-state-dot" /><div><span>AGENT STATUS</span><strong>{agentLabel}</strong></div></div></div>
        {error && <div className="error-banner"><Icon name="bell" size={18} /><div><strong>Backend connection issue</strong><span>{error} Confirm that Terminal 2 is running Uvicorn on port 8000.</span></div><button onClick={() => loadDashboard(true)}>Retry</button></div>}
        {loading && !events.length && !risk.length && <div className="loading-banner"><span className="spinner" /> Connecting to the AEGIS-X security pipeline…</div>}

        {page === "overview" && <OverviewPage events={events} risk={risk} alerts={alerts} responses={responses} adaptiveTrust={adaptiveTrust} attackChains={attackChains} latestRisk={latestRisk} latestTrajectory={latestTrajectory} latestResponse={latestResponse} setPage={selectPage} />}

{page === "email-phishing" && <EmailPhishing />}
        {page === "gmail-alerts" && <GmailAlerts apiBase={API_BASE} />}
        {page === "events" && <>
          <div className="filter-toolbar"><div className="filter-tabs">{["ALL", "PROCESS", "FILE", "NETWORK", "DEVICE", "WIFI", "BROWSER"].map((filter) => <button key={filter} className={eventFilter === filter ? "filter-tab-active" : ""} onClick={() => setEventFilter(filter)}>{filter === "ALL" ? "All events" : filter}</button>)}</div><span className="result-count">{filteredEvents.length} event{filteredEvents.length === 1 ? "" : "s"}</span></div>
          <Panel title="Event stream" subtitle="Collected endpoint and browser events, newest first"><EventTable events={filteredEvents} allEvents={events} /></Panel>
        </>}

        {page === "alerts" && <>
          <div className="metrics-grid metrics-grid-four alert-metrics-grid">
            <MetricCard label="Total alerts" value={alerts.length} icon="bell" accent="cyan" hint="Currently returned by the API" />
            <MetricCard label="Pending review" value={alertStatusCounts.PENDING} icon="clipboard" accent="red" hint="Not marked reviewed" />
            <MetricCard label="Reviewed" value={alertStatusCounts.ACKNOWLEDGED} icon="check-circle" accent="green" hint="Saved in this browser" />
            <MetricCard label="Critical / High" value={alertSeverityCounts.CRITICAL + alertSeverityCounts.HIGH} icon="pulse" accent="amber" hint="Highest-priority alerts" />
          </div>
          <AlertRiskAnalytics alerts={alerts} />
          <div className="filter-toolbar alert-filter-toolbar">
            <div className="filter-tabs">
              {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((severity) => (
                <button type="button" key={severity} className={alertSeverityFilter === severity ? "filter-tab-active" : ""} onClick={() => setAlertSeverityFilter(severity)}>
                  {severity === "ALL" ? "All alerts" : severity}
                  <span className="filter-tab-count">{alertSeverityCounts[severity] ?? 0}</span>
                </button>
              ))}
            </div>
            <span className="result-count">{filteredAlerts.length} shown</span>
          </div>
          <div className="filter-toolbar alert-status-toolbar">
            <div className="filter-tabs">
              {[["ALL", "All status"], ["PENDING", "Pending review"], ["ACKNOWLEDGED", "Reviewed"]].map(([filter, label]) => (
                <button type="button" key={filter} className={alertStatusFilter === filter ? "filter-tab-active" : ""} onClick={() => setAlertStatusFilter(filter)}>
                  {label}<span className="filter-tab-count">{alertStatusCounts[filter]}</span>
                </button>
              ))}
            </div>
            <span className="result-count">{filteredAlerts.length} matching</span>
          </div>
          <div className="alert-export-toolbar">
            <div className="alert-export-copy"><strong>Export investigation data</strong><span>Exports the {filteredAlerts.length} alert{filteredAlerts.length === 1 ? "" : "s"} matching your current search and filters.</span></div>
            <div className="alert-export-actions">
              <button type="button" className="alert-export-button" onClick={() => exportAlerts("csv")} disabled={!filteredAlerts.length} title="Download matching alerts as CSV">↓ Export CSV</button>
              <button type="button" className="alert-export-button alert-export-button-primary" onClick={() => exportAlerts("json")} disabled={!filteredAlerts.length} title="Download matching alerts with original fields as JSON">↓ Export JSON</button>
            </div>
          </div>
          <Panel title="Security alert queue" subtitle="Mark alerts reviewed after inspecting evidence. Review status is stored locally in this browser." action={<StatusPill tone={alertStatusCounts.PENDING ? "warning" : "success"}>{alertStatusCounts.PENDING ? `${alertStatusCounts.PENDING} PENDING` : "ALL REVIEWED"}</StatusPill>}>
            <AlertList
              alerts={filteredAlerts}
              acknowledgedIds={acknowledgedAlertIds}
              onToggleAcknowledged={toggleAlertAcknowledged}
              investigationNotes={investigationNotes}
              onNoteChange={updateInvestigationNote}
              events={events}
            />
          </Panel>
        </>}

        {page === "responses" && <><div className="metrics-grid metrics-grid-four"><MetricCard label="Response records" value={responses.length} icon="history" accent="cyan" hint="All recorded decisions" /><MetricCard label="Warnings" value={responses.filter((item) => String(item?.decision).toUpperCase() === "WARN").length} icon="bell" accent="amber" hint="Decision = WARN" /><MetricCard label="User review" value={responses.filter((item) => String(item?.decision).toUpperCase() === "ASK_USER").length} icon="clipboard" accent="violet" hint="Decision = ASK_USER" /><MetricCard label="Dry-run responses" value={responses.filter((item) => String(item?.mode || "").toUpperCase().includes("DRY_RUN")).length} icon="shield" accent="green" hint="No destructive action" /></div><Panel title="Decision audit log" subtitle="Risk, adaptive trust, mode and response outcome for recent events"><ResponseTable responses={filteredResponses} /></Panel></>}

        {page === "trust" && <>
          <div className="metrics-grid metrics-grid-four"><MetricCard label="Device profiles" value={Object.keys(adaptiveTrust?.devices || {}).length} icon="shield" accent="violet" hint="Known device identities" /><MetricCard label="Wi-Fi profiles" value={Object.keys(adaptiveTrust?.wifi || {}).length} icon="network" accent="cyan" hint="Observed networks" /><MetricCard label="Total observations" value={Object.values(adaptiveTrust?.devices || {}).concat(Object.values(adaptiveTrust?.wifi || {})).reduce((total, profile) => total + Number(profile?.observations || 0), 0)} icon="activity" accent="blue" hint="Across trust profiles" /><MetricCard label="Profiles stored" value={trustProfilesCount} icon="history" accent="green" hint="Persistent trust history" /></div>
          <Panel title="Wi-Fi trust" subtitle="Contextual trust is history-based and does not guarantee that a network is safe"><div className="trust-profiles-grid">{Object.values(adaptiveTrust?.wifi || {}).length ? Object.values(adaptiveTrust.wifi).sort((a, b) => new Date(b?.last_seen || 0) - new Date(a?.last_seen || 0)).map((profile, index) => <TrustProfileCard key={`${profile?.ssid}-${profile?.bssid}-${index}`} profile={profile} type="wifi" />) : <EmptyState title="No Wi-Fi profiles yet" />}</div></Panel>
          <Panel title="Device trust" subtitle="Profiles and observations for USB/Bluetooth devices"><div className="trust-profiles-grid">{Object.values(adaptiveTrust?.devices || {}).length ? Object.values(adaptiveTrust.devices).sort((a, b) => new Date(b?.last_seen || 0) - new Date(a?.last_seen || 0)).map((profile, index) => <TrustProfileCard key={`${profile?.device_id}-${index}`} profile={profile} type="device" />) : <EmptyState title="No device profiles yet" />}</div></Panel>
        </>}

        {page === "chains" && <Panel title="Correlated activity" subtitle="Each chain groups events linked by the attack-chain correlator"><AttackChainCards chains={attackChains} /></Panel>}

        {page === "graph" && <Panel title="Entity relationship graph" subtitle="Select a node to inspect its relationships. Graph data is supplied by the local agent."><div className="trust-graph-shell"><TrustGraph graphData={trustGraph} events={events} /></div></Panel>}

        {page === "assessment" && <><div className="metrics-grid metrics-grid-four"><MetricCard label="Threat risk" value={latestRisk ? clamp(latestRisk?.threat_risk ?? latestRisk?.risk_score ?? latestRisk?.risk ?? 0) : "—"} suffix={latestRisk ? "/100" : ""} icon="pulse" accent="cyan" hint={latestRisk?.risk_level || "Awaiting risk result"} /><MetricCard label="Confidence" value={latestRisk ? clamp(latestRisk?.detection_confidence ?? latestRisk?.confidence ?? 0) : "—"} suffix={latestRisk ? "%" : ""} icon="clipboard" accent="violet" hint="Assessment reliability" /><MetricCard label="Trajectory" value={latestTrajectory?.trend || latestRisk?.trend || "STABLE"} icon="activity" accent="amber" hint="Recent progression" /><MetricCard label="Current decision" value={latestResponse?.decision || "—"} icon="shield" accent="green" hint={latestResponse?.mode || "No response record"} /></div><Panel title="Assessment breakdown" subtitle="Latest risk result, trajectory and decision context"><AssessmentDetails latestRisk={latestRisk} latestTrajectory={latestTrajectory} latestResponse={latestResponse} /></Panel></>}

        {page === "system" && <>
          <div className="metrics-grid metrics-grid-four"><MetricCard label="Agent" value={agentLabel} icon="shield" accent="cyan" hint="Reported by status API" /><MetricCard label="WebSocket" value={liveConnected ? "CONNECTED" : "OFFLINE"} icon="activity" accent={liveConnected ? "green" : "amber"} hint="Live snapshot channel" /><MetricCard label="Trust profiles" value={trustProfilesCount} icon="network" accent="violet" hint="Device + Wi-Fi" /><MetricCard label="Last refresh" value={lastUpdated ? formatTime(lastUpdated) : "—"} icon="history" accent="blue" hint="Local browser time" /></div>
          <Panel title="Intelligence modules" subtitle="File availability reported by FastAPI"><div className="module-status-list">{[["Personal Security DNA", moduleFiles.security_dna], ["Trust Graph", moduleFiles.trust_graph], ["Attack Chains", moduleFiles.attack_chains], ["Threat Memory", moduleFiles.threat_memory], ["Risk History", moduleFiles.risk_history], ["Response History", moduleFiles.response_history], ["Adaptive Trust", moduleFiles.adaptive_trust || trustProfilesCount > 0]].map(([name, exists]) => <div className="module-status-row" key={name}><div className="module-status-icon"><Icon name="shield" size={17} /></div><span>{name}</span><StatusPill tone={exists ? "success" : "warning"} dot>{exists ? "AVAILABLE" : "NOT FOUND / WAITING"}</StatusPill></div>)}</div></Panel>
          <Panel title="Connection details" subtitle="Local services used by the dashboard"><div className="connection-grid"><div className="connection-card"><span>REST API</span><strong>http://127.0.0.1:8000</strong><StatusPill tone={error ? "danger" : "success"} dot>{error ? "CHECK CONNECTION" : "REQUESTED"}</StatusPill></div><div className="connection-card"><span>WebSocket</span><strong>ws://127.0.0.1:8000/ws/dashboard</strong><StatusPill tone={liveConnected ? "success" : "warning"} dot>{liveConnected ? "CONNECTED" : "RECONNECTING"}</StatusPill></div></div></Panel>
        </>}

        <footer className="app-footer"><span>AEGIS-X <b>·</b> Predictive & Autonomous Personal Cyber Defense</span><span>{lastUpdated ? `Updated ${formatTime(lastUpdated)}` : "Waiting for telemetry"} <i className={liveConnected ? "footer-live" : ""} /></span></footer>
      </main>
    </div>
  </div>;
}

export default App;
