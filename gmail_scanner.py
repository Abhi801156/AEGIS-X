
import base64
import json
import sqlite3
import time
from email.utils import parseaddr
from pathlib import Path

import requests

from gmail_oauth import get_gmail_service

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "gmail_alerts.db"

ANALYZER_URL = "http://127.0.0.1:8000/api/email-phishing/analyze"
POLL_SECONDS = 60
MAX_MESSAGES_PER_CHECK = 20


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS gmail_messages (
                message_id TEXT PRIMARY KEY,
                subject TEXT,
                sender TEXT,
                received_at TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                decision TEXT,
                reasons TEXT,
                analyzed_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def header_value(headers, name):
    for item in headers:
        if item.get("name", "").lower() == name.lower():
            return item.get("value", "")
    return ""


def decode_part(data):
    if not data:
        return ""
    try:
        decoded = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        return decoded.decode("utf-8", errors="replace")
    except Exception:
        return ""


def extract_body(payload):
    """Extract readable plain-text content from a Gmail message."""
    plain_parts = []
    html_parts = []

    def walk(part):
        mime = part.get("mimeType", "")
        body = part.get("body", {}).get("data", "")

        if mime == "text/plain" and body:
            plain_parts.append(decode_part(body))
        elif mime == "text/html" and body:
            html_parts.append(decode_part(body))

        for child in part.get("parts", []):
            walk(child)

    walk(payload)

    # Prefer plain text. HTML is a fallback; analyzer treats it as text.
    return "\n".join(plain_parts or html_parts)[:30000]


def analyze_message(service, message_id):
    message = service.users().messages().get(
        userId="me",
        id=message_id,
        format="full",
    ).execute()

    payload = message.get("payload", {})
    headers = payload.get("headers", [])

    subject = header_value(headers, "Subject")
    raw_sender = header_value(headers, "From")
    sender_name, sender_email = parseaddr(raw_sender)
    sender = sender_email or raw_sender
    received_at = header_value(headers, "Date")
    body = extract_body(payload)

    # Keep this request aligned with the existing analyzer API schema.
    response = requests.post(
        ANALYZER_URL,
        json={
            "subject": subject,
            "sender": sender,
            "body": body,
        },
        timeout=30,
    )
    response.raise_for_status()
    result = response.json()

    score = result.get("risk_score", result.get("score", 0))
    level = result.get("risk_level", result.get("level", "UNKNOWN"))
    decision = result.get("decision", "REVIEW")
    reasons = result.get("reasons", [])

    try:
        score = int(score)
    except (ValueError, TypeError):
        score = 0

    with sqlite3.connect(DB_PATH) as db:
        db.execute("""
            INSERT OR REPLACE INTO gmail_messages
            (message_id, subject, sender, received_at, risk_score,
             risk_level, decision, reasons)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            message_id,
            subject,
            sender,
            received_at,
            score,
            str(level),
            str(decision),
            json.dumps(reasons),
        ))

    if score >= 30 or str(decision).upper() in {
        "BLOCK", "BLOCKED", "REVIEW", "SUSPICIOUS"
    }:
        print(f"\n[PHISHING ALERT] {subject or '(no subject)'}")
        print(f"From: {sender}")
        print(f"Risk: {score}/100 | {level} | {decision}")
        print(f"Reasons: {reasons}")
    else:
        print(f"[SCANNED] {subject or '(no subject)'} — score {score}")


def get_recent_ids(service):
    result = service.users().messages().list(
        userId="me",
        labelIds=["INBOX"],
        maxResults=MAX_MESSAGES_PER_CHECK,
    ).execute()
    return [item["id"] for item in result.get("messages", [])]


def already_processed(message_id):
    with sqlite3.connect(DB_PATH) as db:
        row = db.execute(
            "SELECT 1 FROM gmail_messages WHERE message_id = ?",
            (message_id,),
        ).fetchone()
    return row is not None


def main():
    init_db()
    service = get_gmail_service()

    print("AEGIS-X Gmail monitor connected.")
    print("Read-only mode. Checking inbox every 60 seconds.")
    print("Existing inbox messages are used as the initial baseline.")

    # Establish a baseline so startup does not rescan old inbox messages.
    baseline_ids = get_recent_ids(service)
    print(f"Initial baseline: {len(baseline_ids)} recent inbox messages.")

    # Persist baseline IDs as already seen, without analyzing old messages.
    with sqlite3.connect(DB_PATH) as db:
        db.executemany(
            """INSERT OR IGNORE INTO gmail_messages
               (message_id, subject, sender, risk_score, risk_level, decision)
               VALUES (?, '', '', 0, 'NOT_SCANNED', 'BASELINE')""",
            [(message_id,) for message_id in baseline_ids],
        )

    while True:
        try:
            for message_id in get_recent_ids(service):
                if already_processed(message_id):
                    continue

                try:
                    analyze_message(service, message_id)
                except requests.RequestException as exc:
                    print(f"[ANALYZER ERROR] Message {message_id}: {exc}")
                    # Do not mark failed messages as processed; retry next cycle.
                except Exception as exc:
                    print(f"[MESSAGE ERROR] Message {message_id}: {exc}")

        except Exception as exc:
            print(f"[MONITOR ERROR] {exc}")

        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAEGIS-X Gmail monitor stopped.")
