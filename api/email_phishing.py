"""
AEGIS-X Email Phishing Analyzer
Mount in FastAPI with:
    from api.email_phishing import router as email_phishing_router
    app.include_router(email_phishing_router)
"""
from __future__ import annotations

import html
import re
from urllib.parse import urlparse
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/email-phishing", tags=["Email Phishing"])

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'`]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"'`]*)?)""")
URGENT_PHRASES = [
    ("urgent", "Urgent or time-pressured wording"),
    ("immediately", "Urgent or time-pressured wording"),
    ("within 24 hours", "Urgent or time-pressured wording"),
    ("account will be suspended", "Threat of account suspension"),
    ("account has been suspended", "Threat of account suspension"),
    ("verify your account", "Request to verify an account"),
    ("confirm your password", "Request for credentials"),
    ("password", "Password-related wording"),
    ("one-time password", "OTP-related wording"),
    (" otp", "OTP-related wording"),
    ("security alert", "Security-alert wording"),
    ("unusual activity", "Claim of unusual account activity"),
    ("payment failed", "Payment-related pressure"),
    ("wire transfer", "Financial transfer request"),
    ("gift card", "Gift-card payment request"),
    ("click here", "Generic call-to-action link"),
    ("reset your account", "Account-reset wording"),
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "buff.ly"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".work", ".support", ".country"}

class EmailAnalysisRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    sender: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=100_000)
    source: str = Field(default="manual", max_length=50)
    links: list[str] = Field(default_factory=list, max_length=200)

def _extract_urls(text: str) -> list[str]:
    found = []
    for match in URL_RE.findall(text or ""):
        value = match.rstrip(".,;:!?)]}")
        if value.lower().startswith("www."):
            value = "http://" + value
        elif not re.match(r"(?i)^https?://", value):
            value = "http://" + value
        if value not in found:
            found.append(value)
    return found[:200]

def _host(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""

def analyze_email(payload: EmailAnalysisRequest) -> dict[str, Any]:
    subject = payload.subject.strip()
    sender = payload.sender.strip()
    body = payload.body.strip()
    combined = f"{subject}\n{sender}\n{body}".lower()
    reasons: list[str] = []
    score = 0

    # This is transparent heuristic triage, not a trained classifier or a verdict.
    for phrase, reason in URGENT_PHRASES:
        if phrase in combined and reason not in reasons:
            reasons.append(reason)
            score += 8 if phrase in {"password", " otp", "one-time password", "wire transfer", "gift card"} else 5

    sender_host = ""
    sender_match = re.search(r"<([^<>]+)>", sender)
    sender_email = sender_match.group(1) if sender_match else sender
    if "@" in sender_email:
        sender_host = sender_email.rsplit("@", 1)[-1].strip(" >.,;").lower()
        if sender_host.startswith("xn--") or ".xn--" in sender_host:
            reasons.append("Sender uses an internationalized/punycode domain")
            score += 18
        if sender_host in {"gmail.com", "outlook.com", "yahoo.com"} and re.search(r"(?i)(bank|microsoft|google|apple|paypal|amazon|support|security)", subject + " " + body):
            reasons.append("Free-mail sender paired with a claimed organization")
            score += 12

    urls = list(dict.fromkeys(_extract_urls(body) + [_normalize_url(x) for x in payload.links if x.strip()]))
    link_details = []
    for url in urls[:100]:
        host = _host(url)
        link_reasons = []
        points = 0
        if host in SHORTENERS:
            link_reasons.append("URL shortener hides final destination")
            points += 15
        if "@" in urlparse(url).netloc:
            link_reasons.append("URL contains user-info syntax")
            points += 20
        if host and (host.startswith("xn--") or ".xn--" in host):
            link_reasons.append("Punycode domain")
            points += 18
        if host and any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            link_reasons.append("Domain uses a TLD often seen in abuse (not proof)")
            points += 8
        if host and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
            link_reasons.append("Link uses a raw IP address")
            points += 18
        if host.count("-") >= 3:
            link_reasons.append("Domain contains many hyphens")
            points += 7
        if len(url) > 120:
            link_reasons.append("Unusually long URL")
            points += 4
        link_details.append({"url": url, "hostname": host, "risk_score": min(points, 100), "reasons": link_reasons})
        if link_reasons:
            reasons.extend(r for r in link_reasons if r not in reasons)
            score += min(points, 20)

    if not reasons:
        reasons.append("No configured heuristic indicators found; this does not prove the email is safe.")
    score = max(0, min(int(score), 100))
    level = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    decision = "WARN" if score >= 60 else "REVIEW" if score >= 30 else "MONITOR"
    return {
        "analysis_id": f"email-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}",
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "source": payload.source,
        "subject": subject,
        "sender": sender,
        "risk_score": score,
        "risk_level": level,
        "decision": decision,
        "reasons": reasons,
        "links": link_details,
        "summary": {
            "link_count": len(link_details),
            "sender_domain": sender_host or None,
        },
        "method": "transparent-rule-heuristics-v1",
        "limitations": [
            "This is heuristic triage, not a trained ML model or a definitive verdict.",
            "A low score does not prove the message is safe; verify the sender through a trusted channel.",
            "The analyzer does not download or execute attachments and does not verify live domain reputation.",
        ],
    }

def _normalize_url(value: str) -> str:
    value = value.strip().rstrip(".,;:!?)]}")
    if value.lower().startswith("www."):
        return "http://" + value
    if value and not re.match(r"(?i)^https?://", value):
        return "http://" + value
    return value

@router.post("/analyze")
def analyze_email_endpoint(payload: EmailAnalysisRequest):
    return analyze_email(payload)

@router.get("/status")
def email_phishing_status():
    return {"ok": True, "module": "email-phishing", "method": "transparent-rule-heuristics-v1"}
