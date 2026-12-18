import React, { useMemo, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";
const styles = {
  wrap: { padding: 22, color: "var(--text, #e8edf5)", maxWidth: 1100, margin: "0 auto" },
  card: { background: "var(--panel, #111827)", border: "1px solid var(--border, #293548)", borderRadius: 14, padding: 18, marginBottom: 16 },
  label: { display: "block", fontSize: 13, opacity: .8, marginBottom: 7 },
  input: { width: "100%", boxSizing: "border-box", padding: 11, borderRadius: 9, border: "1px solid var(--border, #293548)", background: "var(--input-bg, #0b1220)", color: "inherit", marginBottom: 14 },
  button: { border: 0, borderRadius: 9, padding: "11px 16px", fontWeight: 700, cursor: "pointer", background: "#3b82f6", color: "white" },
};
export default function EmailPhishing() {
  const [subject, setSubject] = useState("");
  const [sender, setSender] = useState("");
  const [body, setBody] = useState("");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [api, setApi] = useState("http://127.0.0.1:8000");

  const riskColor = result?.risk_level === "HIGH" ? "#ef4444" : result?.risk_level === "MEDIUM" ? "#f59e0b" : "#22c55e";
  async function analyze(e) {
    e?.preventDefault();
    setBusy(true); setError(""); setResult(null);
    try {
      const response = await fetch(`${api.replace(/\/$/, "")}/api/email-phishing/analyze`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subject, sender, body, source: "manual-dashboard" })
      });
      if (!response.ok) throw new Error(`API returned HTTP ${response.status}`);
      setResult(await response.json());
    } catch (err) {
      setError(`${err.message}. Check that FastAPI is running and the email-phishing router is mounted.`);
    } finally { setBusy(false); }
  }
  function downloadJson() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob); const a = document.createElement("a");
    a.href = url; a.download = `${result.analysis_id || "aegis-email-analysis"}.json`; a.click(); URL.revokeObjectURL(url);
  }
  return <main style={styles.wrap}>
    <header style={{marginBottom:18}}>
      <h1 style={{margin:"0 0 8px"}}>Email Phishing Analysis</h1>
      <p style={{opacity:.75, margin:0}}>Analyze pasted email content and links using AEGIS-X transparent heuristics.</p>
    </header>
    <form onSubmit={analyze} style={styles.card}>
      <label style={styles.label}>FastAPI base URL</label>
      <input style={styles.input} value={api} onChange={e=>setApi(e.target.value)} />
      <label style={styles.label}>Email subject</label>
      <input style={styles.input} value={subject} onChange={e=>setSubject(e.target.value)} maxLength={500} placeholder="e.g. Urgent: verify your account" />
      <label style={styles.label}>Sender address / display name</label>
      <input style={styles.input} value={sender} onChange={e=>setSender(e.target.value)} maxLength={500} placeholder="e.g. Security Team <security@example.com>" />
      <label style={styles.label}>Email body (plain text)</label>
      <textarea style={{...styles.input,minHeight:190,resize:"vertical"}} value={body} onChange={e=>setBody(e.target.value)} maxLength={100000} required placeholder="Paste the email body here. Remove private information first." />
      <div style={{display:"flex",gap:10,flexWrap:"wrap"}}>
        <button style={styles.button} type="submit" disabled={busy || !body.trim()}>{busy ? "Analyzing…" : "Analyze email"}</button>
        <button style={{...styles.button,background:"#475569"}} type="button" onClick={()=>{setSubject("");setSender("");setBody("");setResult(null);setError("");}}>Clear</button>
      </div>
      {error && <p role="alert" style={{color:"#f87171",marginTop:14}}>{error}</p>}
    </form>
    {result && <section style={styles.card} aria-live="polite">
      <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",gap:14,flexWrap:"wrap"}}>
        <div><h2 style={{margin:"0 0 6px"}}>Analysis result</h2><div style={{opacity:.7,fontSize:13}}>ID: {result.analysis_id}</div></div>
        <div style={{border:`1px solid ${riskColor}`,borderRadius:12,padding:"10px 14px",minWidth:115,textAlign:"center"}}>
          <div style={{fontSize:26,fontWeight:800,color:riskColor}}>{result.risk_score}/100</div><b style={{color:riskColor}}>{result.risk_level} · {result.decision}</b>
        </div>
      </div>
      <div style={{height:8,background:"#293548",borderRadius:99,overflow:"hidden",margin:"18px 0"}}><div style={{width:`${result.risk_score}%`,height:"100%",background:riskColor}} /></div>
      <h3>Reasons</h3><ul>{result.reasons.map((r,i)=><li key={i} style={{marginBottom:6}}>{r}</li>)}</ul>
      <h3>Links found ({result.links?.length || 0})</h3>
      {result.links?.length ? <div style={{overflowX:"auto"}}><table style={{width:"100%",borderCollapse:"collapse"}}><thead><tr><th align="left">Hostname</th><th align="left">Score</th><th align="left">Indicators</th></tr></thead><tbody>{result.links.map((l,i)=><tr key={i} style={{borderTop:"1px solid var(--border, #293548)"}}><td style={{padding:"9px 6px",overflowWrap:"anywhere"}}>{l.hostname || l.url}</td><td style={{padding:"9px 6px"}}>{l.risk_score}/100</td><td style={{padding:"9px 6px"}}>{l.reasons.join(", ") || "No configured indicators"}</td></tr>)}</tbody></table></div> : <p>No URLs were extracted from the pasted body.</p>}
      <h3>Limitations</h3><ul>{result.limitations.map((x,i)=><li key={i}>{x}</li>)}</ul>
      <button style={{...styles.button,background:"#475569"}} onClick={downloadJson}>Download JSON report</button>
    </section>}
    <p style={{fontSize:12,opacity:.7}}>Privacy: analysis is sent to your configured local FastAPI server. Avoid pasting passwords, OTPs, confidential business data, or personal information. This is triage, not a guarantee of safety.</p>
  </main>;
}
