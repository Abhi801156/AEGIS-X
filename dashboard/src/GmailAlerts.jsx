import React, { useCallback, useEffect, useState } from "react";
import axios from "axios";

const styles = {
  page: { display: "grid", gap: 18 },
  metrics: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 12 },
  metric: { padding: 18, border: "1px solid var(--border, #334155)", borderRadius: 12, background: "var(--panel, rgba(15,23,42,.55))" },
  label: { fontSize: 12, opacity: .7, textTransform: "uppercase", letterSpacing: ".08em" },
  value: { fontSize: 28, fontWeight: 750, marginTop: 8 },
  panel: { border: "1px solid var(--border, #334155)", borderRadius: 12, padding: 18, background: "var(--panel, rgba(15,23,42,.55))", minWidth: 0 },
  toolbar: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap", marginBottom: 14 },
  button: { border: "1px solid var(--border, #475569)", borderRadius: 8, padding: "8px 12px", background: "transparent", color: "inherit", cursor: "pointer" },
  tableWrap: { overflowX: "auto" },
  table: { width: "100%", borderCollapse: "collapse", fontSize: 13 },
  th: { textAlign: "left", padding: "11px 10px", borderBottom: "1px solid var(--border, #334155)", opacity: .7, whiteSpace: "nowrap" },
  td: { padding: "12px 10px", borderBottom: "1px solid var(--border, #263244)", verticalAlign: "top" },
  muted: { opacity: .68, fontSize: 13 },
  error: { border: "1px solid #b45309", borderRadius: 8, padding: 12, color: "#fbbf24" },
};

function riskColor(level) {
  const value = String(level || "").toUpperCase();
  if (value.includes("HIGH") || value.includes("CRITICAL")) return "#fb7185";
  if (value.includes("MEDIUM") || value.includes("REVIEW")) return "#fbbf24";
  return "#34d399";
}

export default function GmailAlerts({ apiBase = "http://127.0.0.1:8000" }) {
  const [status, setStatus] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const [filter, setFilter] = useState("ALL");

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const [statusResponse, alertsResponse] = await Promise.all([
        axios.get(`${apiBase}/api/gmail-monitor/status`, { timeout: 7000 }),
        axios.get(`${apiBase}/api/gmail-monitor/alerts?limit=100`, { timeout: 7000 }),
      ]);
      setStatus(statusResponse.data || {});
      const rows = Array.isArray(alertsResponse.data?.alerts) ? alertsResponse.data.alerts : [];
      setAlerts(rows);
      setError("");
      setLastUpdated(new Date());
    } catch (err) {
      setError(err?.response?.data?.detail || err.message || "Unable to contact the Gmail monitor API.");
    } finally {
      setLoading(false);
    }
  }, [apiBase]);

  useEffect(() => {
    load();
    const timer = window.setInterval(() => load(true), 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const filteredAlerts = alerts.filter((item) => {
    if (filter === "ALL") return true;
    const level = String(item.risk_level || item.decision || "").toUpperCase();
    if (filter === "HIGH") return level.includes("HIGH") || level.includes("CRITICAL") || Number(item.risk_score) >= 70;
    if (filter === "MEDIUM") return level.includes("MEDIUM") || level.includes("REVIEW") || (Number(item.risk_score) >= 30 && Number(item.risk_score) < 70);
    return true;
  });

  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), count: filteredAlerts.length, alerts: filteredAlerts }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "aegis-x-gmail-alerts.json";
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div style={styles.page}>
      <div style={{display:"flex", alignItems:"flex-start", justifyContent:"space-between", gap:12, flexWrap:"wrap"}}>
        <div>
          <h2 style={{margin:"0 0 6px"}}>Gmail Phishing Alerts</h2>
          <p style={{margin:0, ...styles.muted}}>Read-only Gmail monitor results. No messages are moved, deleted, or replied to.</p>
        </div>
        <button style={styles.button} onClick={() => load()} disabled={loading}>{loading ? "Refreshing…" : "↻ Refresh"}</button>
      </div>

      {error && <div style={styles.error}><strong>API connection issue:</strong> {error}<div style={{marginTop:6}}>Check that FastAPI is running and both Gmail monitor endpoints return JSON.</div></div>}

      <div style={styles.metrics}>
        <div style={styles.metric}><div style={styles.label}>Monitor database</div><div style={{...styles.value, fontSize:20, color:status?.connected_database ? "#34d399" : "#fbbf24"}}>{status?.connected_database ? "CONNECTED" : loading ? "CHECKING…" : "NOT FOUND"}</div></div>
        <div style={styles.metric}><div style={styles.label}>Records stored</div><div style={styles.value}>{status?.total_records ?? "—"}</div></div>
        <div style={styles.metric}><div style={styles.label}>Scanned messages</div><div style={styles.value}>{status?.scanned_messages ?? "—"}</div></div>
        <div style={styles.metric}><div style={styles.label}>Current alerts</div><div style={{...styles.value, color:alerts.length ? "#fb7185" : "#34d399"}}>{status?.alert_count ?? alerts.length}</div></div>
      </div>

      <section style={styles.panel}>
        <div style={styles.toolbar}>
          <div><h3 style={{margin:"0 0 5px"}}>Detected messages</h3><div style={styles.muted}>{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : "Waiting for first response"} · Refreshes every 15 seconds</div></div>
          <div style={{display:"flex", gap:8, flexWrap:"wrap"}}>
            <select style={styles.button} value={filter} onChange={(event)=>setFilter(event.target.value)} aria-label="Filter Gmail alerts">
              <option value="ALL">All risk levels</option><option value="HIGH">High / critical</option><option value="MEDIUM">Medium / review</option>
            </select>
            <button style={styles.button} onClick={exportJson} disabled={!filteredAlerts.length}>Export JSON</button>
          </div>
        </div>
        {loading && !status ? <p style={styles.muted}>Loading Gmail monitor data…</p> :
          filteredAlerts.length === 0 ? <div style={{padding:"28px 12px", textAlign:"center"}}><div style={{fontSize:24, marginBottom:8}}>✓</div><strong>No qualifying Gmail alerts</strong><p style={styles.muted}>This means the API currently returned no messages matching its alert criteria. It does not prove the inbox is risk-free.</p></div> :
          <div style={styles.tableWrap}><table style={styles.table}><thead><tr><th style={styles.th}>Risk</th><th style={styles.th}>Email</th><th style={styles.th}>Sender</th><th style={styles.th}>Decision</th><th style={styles.th}>Reasons</th><th style={styles.th}>Received</th></tr></thead><tbody>
            {filteredAlerts.map((item, index) => <tr key={item.message_id || `${item.analyzed_at}-${index}`}>
              <td style={styles.td}><strong style={{color:riskColor(item.risk_level)}}>{item.risk_score ?? "—"}/100</strong><div style={{fontSize:11, marginTop:4, color:riskColor(item.risk_level)}}>{item.risk_level || "UNKNOWN"}</div></td>
              <td style={{...styles.td, minWidth:180}}><strong>{item.subject || "(No subject)"}</strong><div style={{...styles.muted, marginTop:4}}>{item.message_id || ""}</div></td>
              <td style={{...styles.td, minWidth:160, overflowWrap:"anywhere"}}>{item.sender || "Unknown sender"}</td>
              <td style={styles.td}>{item.decision || "REVIEW"}</td>
              <td style={{...styles.td, minWidth:220}}>{Array.isArray(item.reasons) && item.reasons.length ? <ul style={{margin:0,paddingLeft:18}}>{item.reasons.map((reason, i)=><li key={i}>{String(reason)}</li>)}</ul> : <span style={styles.muted}>No reasons supplied</span>}</td>
              <td style={{...styles.td, whiteSpace:"nowrap"}}>{item.received_at ? new Date(item.received_at).toLocaleString() : item.analyzed_at ? new Date(item.analyzed_at).toLocaleString() : "—"}</td>
            </tr>)}
          </tbody></table></div>}
      </section>
      <p style={styles.muted}>Risk scores are heuristic indicators, not proof of malicious activity. Verify suspicious messages independently; this panel does not automatically open links or modify email.</p>
    </div>
  );
}
