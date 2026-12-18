
import sqlite3
from pathlib import Path

from fastapi import APIRouter, Query

router = APIRouter(prefix="/api/gmail-monitor", tags=["Gmail Monitor"])

# api/gmail_alerts.py -> project root / gmail_alerts.db
DB_PATH = Path(__file__).resolve().parent.parent / "gmail_alerts.db"


@router.get("/status")
def gmail_monitor_status():
    if not DB_PATH.exists():
        return {
            "connected_database": False,
            "message": "Scanner database not found. Start gmail_scanner.py first.",
        }

    with sqlite3.connect(DB_PATH) as db:
        total = db.execute(
            "SELECT COUNT(*) FROM gmail_messages"
        ).fetchone()[0]

        scanned = db.execute(
            """SELECT COUNT(*) FROM gmail_messages
               WHERE decision != 'BASELINE'"""
        ).fetchone()[0]

        alerts = db.execute(
            """SELECT COUNT(*) FROM gmail_messages
               WHERE decision != 'BASELINE'
               AND (risk_score >= 30 OR UPPER(decision) IN
                    ('BLOCK', 'BLOCKED', 'REVIEW', 'SUSPICIOUS'))"""
        ).fetchone()[0]

    return {
        "connected_database": True,
        "total_records": total,
        "scanned_messages": scanned,
        "alert_count": alerts,
    }


@router.get("/alerts")
def gmail_alerts(limit: int = Query(default=50, ge=1, le=200)):
    if not DB_PATH.exists():
        return {"alerts": [], "count": 0}

    with sqlite3.connect(DB_PATH) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            """SELECT message_id, subject, sender, received_at,
                      risk_score, risk_level, decision, reasons, analyzed_at
               FROM gmail_messages
               WHERE decision != 'BASELINE'
                 AND (risk_score >= 30 OR UPPER(decision) IN
                      ('BLOCK', 'BLOCKED', 'REVIEW', 'SUSPICIOUS'))
               ORDER BY analyzed_at DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()

    import json

    alerts = []
    for row in rows:
        item = dict(row)
        try:
            item["reasons"] = json.loads(item["reasons"] or "[]")
        except (ValueError, TypeError):
            item["reasons"] = []
        alerts.append(item)

    return {"alerts": alerts, "count": len(alerts)}
