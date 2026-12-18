import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

from api.browser_defense import router as browser_defense_router
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from api.email_phishing import router as email_phishing_router
from api.gmail_alerts import router as gmail_alerts_router

from agent.config.settings import (
    AGENT_NAME,
    AGENT_VERSION,
    DATABASE_PATH,
    SECURITY_DNA_PATH,
    TRUST_GRAPH_PATH,
    ATTACK_CHAIN_PATH,
    THREAT_TRAJECTORY_PATH,
    RISK_HISTORY_PATH,
    RESPONSE_HISTORY_PATH,
    VERIFICATION_HISTORY_PATH,
    THREAT_MEMORY_PATH,
    ADAPTIVE_TRUST_PATH,
)


app = FastAPI(
    title=AGENT_NAME,
    version=AGENT_VERSION,
    description="AEGIS-X local cybersecurity agent API",
)

app.include_router(email_phishing_router)
app.include_router(gmail_alerts_router)


# =========================================================
# CORS
# =========================================================
# The React dashboard runs on localhost:5173. Keep both host
# spellings because localhost and 127.0.0.1 are different origins.
# The Chrome extension origin is also allowed for local API calls.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "chrome-extension://hifdbldhhnangbbhelnkabalnlpchdmn",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(browser_defense_router)


# =========================================================
# Helper functions
# =========================================================


def load_json_file(path: Path, default: Any):
    """Load a JSON file safely and return a default on read errors."""
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return default


def load_recent_events(limit: int = 50):
    """Load recent security events from SQLite."""
    if not DATABASE_PATH.exists():
        return []

    connection = None
    try:
        connection = sqlite3.connect(str(DATABASE_PATH))
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT event_id, timestamp, event_type, source, data
            FROM events
            ORDER BY ROWID DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        events = []
        for row in rows:
            data = row["data"]
            try:
                parsed_data = json.loads(data)
            except (TypeError, json.JSONDecodeError):
                parsed_data = data

            events.append(
                {
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "source": row["source"],
                    "data": parsed_data,
                }
            )
        return events
    except sqlite3.Error:
        return []
    finally:
        if connection is not None:
            connection.close()


# =========================================================
# Alert helpers
# =========================================================


def _get_decision(record: dict) -> str:
    if not isinstance(record, dict):
        return ""
    value = (
        record.get("decision")
        or record.get("requested_action")
        or record.get("action")
        or record.get("recommended_action")
        or ""
    )
    return str(value).upper()


def _get_event_id(record: dict) -> str:
    if not isinstance(record, dict):
        return ""
    return str(record.get("event_id") or "")


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _get_alert_severity(
    decision: str,
    threat_risk: int,
    risk_level: str | None = None,
) -> str:
    """Use a recognized Risk Engine level, then fall back to the score.

    Severity is classification metadata; it does not change the decision.
    """
    normalized_level = str(risk_level or "").strip().upper()
    if normalized_level in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return normalized_level

    if threat_risk >= 85:
        return "CRITICAL"
    if threat_risk >= 70:
        return "HIGH"
    if threat_risk >= 40:
        return "MEDIUM"
    return "LOW"


def _record_key(record: dict) -> str:
    """Stable key used to deduplicate alert and rolling response records."""
    for field in ("action_id", "response_id", "decision_id"):
        value = record.get(field)
        if value:
            return f"{field}:{value}"
    return "fallback:" + "|".join(
        str(record.get(field) or "")
        for field in ("timestamp", "event_id", "event_type", "decision")
    )


def _build_alerts(limit: int = 20):
    """Build recent alerts from durable alert history and legacy responses.

    Response history is rolling (500 rows). Qualifying decisions are also
    saved in alert_history.json so they can outlive the rolling response log.
    """
    alert_history_path = RESPONSE_HISTORY_PATH.with_name("alert_history.json")
    stored_alerts = load_json_file(alert_history_path, [])
    responses = load_json_file(RESPONSE_HISTORY_PATH, [])

    if not isinstance(stored_alerts, list):
        stored_alerts = []
    if not isinstance(responses, list):
        responses = []

    unique_records = {}
    # Add durable alerts first, then recent responses as a fallback.
    for record in stored_alerts + responses:
        if not isinstance(record, dict):
            continue
        decision = _get_decision(record)
        if decision not in {"WARN", "ASK_USER"}:
            continue
        unique_records[_record_key(record)] = record

    ordered_records = sorted(
        unique_records.values(),
        key=lambda row: str(row.get("timestamp") or ""),
        reverse=True,
    )

    alerts = []
    for record in ordered_records:
        decision = _get_decision(record)
        risk = _safe_int(
            record.get(
                "threat_risk",
                record.get("risk", record.get("risk_score", 0)),
            )
        )
        confidence = _safe_int(
            record.get("detection_confidence", record.get("confidence", 0))
        )
        risk_level = str(record.get("risk_level") or "UNKNOWN").upper()

        adaptive_trust = record.get("adaptive_trust", {})
        if not isinstance(adaptive_trust, dict):
            adaptive_trust = {}

        evidence = record.get("evidence") or []
        if not isinstance(evidence, list):
            evidence = [str(evidence)]
        trust_reasons = record.get("trust_reasons") or []
        if not isinstance(trust_reasons, list):
            trust_reasons = [str(trust_reasons)]

        alerts.append(
            {
                "alert_id": (
                    record.get("response_id")
                    or record.get("decision_id")
                    or record.get("action_id")
                    or f"ALERT-{len(alerts) + 1}"
                ),
                "timestamp": record.get("timestamp") or "",
                "event_id": _get_event_id(record),
                "event_type": record.get("event_type") or "UNKNOWN",
                "decision": decision,
                "severity": _get_alert_severity(decision, risk, risk_level),
                "threat_risk": risk,
                "detection_confidence": confidence,
                "risk_level": risk_level,
                "adaptive_trust": {
                    "entity_type": adaptive_trust.get("entity_type") or "",
                    "entity_name": (
                        adaptive_trust.get("entity_name")
                        or adaptive_trust.get("name")
                        or adaptive_trust.get("ssid")
                        or ""
                    ),
                    "trust_score": adaptive_trust.get("trust_score"),
                    "confidence": adaptive_trust.get("confidence"),
                    "trust_level": adaptive_trust.get("trust_level") or "",
                    "previously_seen": bool(
                        adaptive_trust.get("previously_seen", False)
                    ),
                },
                "explanation": record.get("explanation") or "",
                "evidence": evidence,
                "trust_reasons": trust_reasons,
            }
        )
        if len(alerts) >= limit:
            break

    return alerts


# =========================================================
# Root / status / files
# =========================================================


@app.get("/")
def root():
    return {"name": AGENT_NAME, "version": AGENT_VERSION, "status": "online"}


@app.get("/api/status")
def get_status():
    return {
        "agent": AGENT_NAME,
        "version": AGENT_VERSION,
        "status": "online",
        "data_files": {
            "database": DATABASE_PATH.exists(),
            "security_dna": SECURITY_DNA_PATH.exists(),
            "trust_graph": TRUST_GRAPH_PATH.exists(),
            "attack_chains": ATTACK_CHAIN_PATH.exists(),
            "threat_trajectory": THREAT_TRAJECTORY_PATH.exists(),
            "risk_history": RISK_HISTORY_PATH.exists(),
            "response_history": RESPONSE_HISTORY_PATH.exists(),
            "alert_history": RESPONSE_HISTORY_PATH.with_name("alert_history.json").exists(),
            "verification_history": VERIFICATION_HISTORY_PATH.exists(),
            "threat_memory": THREAT_MEMORY_PATH.exists(),
            "adaptive_trust": ADAPTIVE_TRUST_PATH.exists(),
        },
    }


@app.get("/api/files")
def get_data_files():
    paths = {
        "database": DATABASE_PATH,
        "security_dna": SECURITY_DNA_PATH,
        "trust_graph": TRUST_GRAPH_PATH,
        "attack_chains": ATTACK_CHAIN_PATH,
        "threat_trajectory": THREAT_TRAJECTORY_PATH,
        "risk_history": RISK_HISTORY_PATH,
        "response_history": RESPONSE_HISTORY_PATH,
        "alert_history": RESPONSE_HISTORY_PATH.with_name("alert_history.json"),
        "verification_history": VERIFICATION_HISTORY_PATH,
        "threat_memory": THREAT_MEMORY_PATH,
        "adaptive_trust": ADAPTIVE_TRUST_PATH,
    }
    return {
        name: {"path": str(path), "exists": path.exists()}
        for name, path in paths.items()
    }


# =========================================================
# Events and security data
# =========================================================


@app.get("/api/events")
def get_events(limit: int = 50):
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    events = load_recent_events(limit)
    return {"count": len(events), "events": events}


@app.get("/api/security-dna")
def get_security_dna():
    return load_json_file(SECURITY_DNA_PATH, {})


@app.get("/api/trust-graph")
def get_trust_graph():
    data = load_json_file(TRUST_GRAPH_PATH, {})
    if not isinstance(data, dict):
        data = {}
    nodes = data.get("nodes", [])
    links = data.get("links")
    if links is None:
        links = data.get("edges", [])

    normalized_links = []
    if isinstance(links, list):
        for link in links:
            if not isinstance(link, dict):
                continue
            source = link.get("source")
            target = link.get("target")
            if source is None or target is None:
                continue
            normalized_links.append(
                {
                    "source": source,
                    "target": target,
                    "relationship": link.get("relationship", ""),
                }
            )
    return {
        "nodes": nodes if isinstance(nodes, list) else [],
        "links": normalized_links,
    }


@app.get("/api/attack-chains")
def get_attack_chains():
    data = load_json_file(ATTACK_CHAIN_PATH, [])
    if not isinstance(data, list):
        data = []
    return {"count": len(data), "chains": data}


@app.get("/api/trajectory")
def get_trajectory():
    return load_json_file(THREAT_TRAJECTORY_PATH, {})


@app.get("/api/risk")
def get_risk():
    data = load_json_file(RISK_HISTORY_PATH, [])
    if not isinstance(data, list):
        data = []
    return {"count": len(data), "results": data}


@app.get("/api/responses")
def get_responses():
    data = load_json_file(RESPONSE_HISTORY_PATH, [])
    if not isinstance(data, list):
        data = []
    return {"count": len(data), "responses": data}


@app.get("/api/verifications")
def get_verifications():
    data = load_json_file(VERIFICATION_HISTORY_PATH, [])
    if not isinstance(data, list):
        data = []
    return {"count": len(data), "verifications": data}


@app.get("/api/memory")
def get_memory():
    data = load_json_file(THREAT_MEMORY_PATH, [])
    if not isinstance(data, list):
        data = []
    return {"count": len(data), "records": data}


@app.get("/api/adaptive-trust")
def get_adaptive_trust():
    data = load_json_file(ADAPTIVE_TRUST_PATH, {"devices": {}, "wifi": {}})
    if not isinstance(data, dict):
        data = {}
    devices = data.get("devices", {})
    wifi = data.get("wifi", {})
    if not isinstance(devices, dict):
        devices = {}
    if not isinstance(wifi, dict):
        wifi = {}
    return {"devices": devices, "wifi": wifi}


# =========================================================
# Live alerts
# =========================================================


@app.get("/api/alerts")
def get_alerts(limit: int = 20):
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 100")
    alerts = _build_alerts(limit)
    return {"count": len(alerts), "alerts": alerts}


@app.get("/api/alerts/count")
def get_alert_count():
    return {"count": len(_build_alerts(100))}


# =========================================================
# WebSocket live dashboard
# =========================================================


def build_dashboard_snapshot():
    risk_data = load_json_file(RISK_HISTORY_PATH, [])
    if not isinstance(risk_data, list):
        risk_data = []

    attack_chain_data = load_json_file(ATTACK_CHAIN_PATH, [])
    if not isinstance(attack_chain_data, list):
        attack_chain_data = []

    trajectory_data = load_json_file(THREAT_TRAJECTORY_PATH, {})
    adaptive_trust_data = load_json_file(
        ADAPTIVE_TRUST_PATH, {"devices": {}, "wifi": {}}
    )
    if not isinstance(adaptive_trust_data, dict):
        adaptive_trust_data = {"devices": {}, "wifi": {}}

    response_data = load_json_file(RESPONSE_HISTORY_PATH, [])
    if not isinstance(response_data, list):
        response_data = []

    return {
        "status": get_status(),
        "events": load_recent_events(20),
        "risk": risk_data[-30:],
        "trajectory": trajectory_data,
        "attack_chains": attack_chain_data,
        "adaptive_trust": {
            "devices": adaptive_trust_data.get("devices", {}),
            "wifi": adaptive_trust_data.get("wifi", {}),
        },
        "responses": response_data[-10:],
        "alerts": _build_alerts(20),
    }


@app.websocket("/ws/dashboard")
async def dashboard_websocket(websocket: WebSocket):
    """Send a fresh dashboard snapshot every three seconds."""
    await websocket.accept()
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "message": "AEGIS-X live dashboard stream connected.",
            }
        )
        while True:
            await websocket.send_json(
                {"type": "snapshot", "data": build_dashboard_snapshot()}
            )
            await asyncio.sleep(3)
    except WebSocketDisconnect:
        print("AEGIS-X dashboard WebSocket disconnected.")
    except Exception as error:
        print(
            "AEGIS-X dashboard WebSocket error: "
            f"{type(error).__name__}: {error}"
        )
