"""Local-only browser event intake for AEGIS-X Phase 1.

Mount this router in api/main.py. It saves noteworthy URL-risk assessments
as JSON and, when the existing SQLite events table is available, as events
so they can be viewed through the current /api/events endpoint.
"""

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, validator

from agent.config.settings import DATABASE_PATH

router = APIRouter(tags=["Browser Defense"])
PROJECT_ROOT = Path(__file__).resolve().parents[1]
BROWSER_EVENTS_PATH = PROJECT_ROOT / "data" / "browser_events.json"
_FILE_LOCK = threading.Lock()


class BrowserAssessmentIn(BaseModel):
    event_id: str = Field(default_factory=lambda: f"BROWSER-{uuid.uuid4()}", max_length=100)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), max_length=80)
    url: str = Field(min_length=1, max_length=2048)
    hostname: str = Field(min_length=1, max_length=253)
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    decision: Literal["ALLOW", "MONITOR", "WARN"]
    reasons: list[str] = Field(default_factory=list, max_length=20)
    extension_version: str = Field(default="0.1.0", max_length=40)

    @validator("url")
    def validate_and_sanitize_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("url must be an absolute HTTP or HTTPS URL")
        # Never persist credentials, query strings, or fragments.
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _read_history() -> list[dict]:
    try:
        if not BROWSER_EVENTS_PATH.exists():
            return []
        with BROWSER_EVENTS_PATH.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _write_history(records: list[dict]) -> None:
    BROWSER_EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp_path = BROWSER_EVENTS_PATH.with_suffix(".tmp")
    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(records[-1000:], handle, indent=2)
    temp_path.replace(BROWSER_EVENTS_PATH)


def _insert_database_event(record: dict) -> bool:
    """Best-effort insertion into the existing events table."""
    try:
        db_path = Path(DATABASE_PATH)
        if not db_path.exists():
            return False
        event_type = "BROWSER_THREAT_WARNING" if record["decision"] == "WARN" else "BROWSER_URL_ASSESSED"
        data = json.dumps(record, ensure_ascii=False)
        with sqlite3.connect(str(db_path), timeout=3) as connection:
            connection.execute(
                """INSERT INTO events (event_id, timestamp, event_type, source, data)
                   VALUES (?, ?, ?, ?, ?)""",
                (record["event_id"], record["timestamp"], event_type, "BROWSER_DEFENSE", data),
            )
            connection.commit()
        return True
    except (sqlite3.Error, OSError, TypeError, ValueError):
        return False


@router.post("/api/browser-events")
def ingest_browser_event(payload: BrowserAssessmentIn):
    record = payload.dict()
    record["received_at"] = datetime.now(timezone.utc).isoformat()

    with _FILE_LOCK:
        records = _read_history()
        records.append(record)
        try:
            _write_history(records)
        except OSError as error:
            raise HTTPException(status_code=500, detail=f"Could not persist browser event: {error}") from error

    database_saved = _insert_database_event(record)
    return {
        "ok": True,
        "event_id": record["event_id"],
        "saved_records": min(len(records), 1000),
        "database_event_saved": database_saved,
        "note": "URL assessment stored. Heuristic assessment is not proof of a malicious site.",
    }


@router.get("/api/browser-events")
def list_browser_events(limit: int = Query(default=50, ge=1, le=500)):
    records = _read_history()
    selected = list(reversed(records[-limit:]))
    return {"count": len(selected), "events": selected}


@router.get("/api/browser-defense/status")
def browser_defense_status():
    records = _read_history()
    return {
        "enabled": True,
        "saved_records": len(records),
        "history_file_exists": BROWSER_EVENTS_PATH.exists(),
        "history_file": str(BROWSER_EVENTS_PATH),
        "database_path_exists": Path(DATABASE_PATH).exists(),
    }
