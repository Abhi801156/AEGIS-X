import re
from datetime import datetime, timezone

from agent.events.event_model import SecurityEvent


class DecisionEngine:
    """
    Converts Risk Engine and Adaptive Trust results
    into a safe, explainable response decision.

    This component does not execute remediation.
    """

    def __init__(self, logger):
        self.logger = logger

    def decide(
        self,
        event: SecurityEvent,
        risk_result: dict,
        adaptive_trust: dict | None = None,
    ) -> dict:
        """Produce a context-aware response decision."""

        risk = self._safe_int(
            risk_result.get("threat_risk", 0)
        )

        confidence = self._safe_int(
            risk_result.get("detection_confidence", 0)
        )

        risk_level = str(
            risk_result.get("risk_level", "LOW")
        ).upper()

        raw_evidence = risk_result.get("evidence", [])

        if isinstance(raw_evidence, str):
            evidence = [raw_evidence]
        elif isinstance(raw_evidence, (list, tuple)):
            evidence = [str(item) for item in raw_evidence]
        else:
            evidence = []

        trend = str(
            risk_result.get("trend", "STABLE")
        ).upper()

        adaptive_trust = (
            adaptive_trust
            if isinstance(adaptive_trust, dict)
            else {}
        )

        trust_score = self._safe_int(
            adaptive_trust.get("trust_score", 50)
        )

        trust_confidence = self._safe_int(
            adaptive_trust.get("confidence", 0)
        )

        trust_level = adaptive_trust.get(
            "trust_level", "UNKNOWN"
        )

        entity_type = adaptive_trust.get("entity_type", "")

        entity_name = (
            adaptive_trust.get("name")
            or adaptive_trust.get("ssid")
            or "Unknown"
        )

        previously_seen = bool(
            adaptive_trust.get("previously_seen", False)
        )

        trust_reasons = adaptive_trust.get("reasons", [])

        if not isinstance(trust_reasons, (list, tuple)):
            trust_reasons = [str(trust_reasons)]

        decision = self._determine_action(
            risk=risk,
            confidence=confidence,
            trust_score=trust_score,
            trust_confidence=trust_confidence,
            previously_seen=previously_seen,
            trend=trend,
            evidence=evidence,
        )

        explanation = self._build_explanation(
            event=event,
            risk=risk,
            confidence=confidence,
            risk_level=risk_level,
            evidence=evidence,
            decision=decision,
            trust_score=trust_score,
            trust_confidence=trust_confidence,
            trust_level=trust_level,
            entity_type=entity_type,
            entity_name=entity_name,
            previously_seen=previously_seen,
            trust_reasons=trust_reasons,
            trend=trend,
        )

        result = {
            "decision_id": self._generate_id(),
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "event_id": event.event_id,
            "event_type": event.event_type,
            "threat_risk": risk,
            "detection_confidence": confidence,
            "risk_level": risk_level,
            "trend": trend,
            "adaptive_trust": {
                "entity_type": entity_type,
                "entity_name": entity_name,
                "trust_score": trust_score,
                "confidence": trust_confidence,
                "trust_level": trust_level,
                "previously_seen": previously_seen,
            },
            "decision": decision,
            "explanation": explanation,
            "evidence": evidence,
            "trust_reasons": list(trust_reasons),
        }

        self.logger.info(
            "Decision Engine: "
            f"{event.event_type} | "
            f"Risk={risk} | "
            f"Confidence={confidence}% | "
            f"Trend={trend} | "
            f"Trust={trust_score}/100 | "
            f"Decision={decision}"
        )

        return result

    # ======================================================
    # DECISION LOGIC
    # ======================================================

    def _determine_action(
        self,
        risk: int,
        confidence: int,
        trust_score: int,
        trust_confidence: int,
        previously_seen: bool,
        trend: str = "STABLE",
        evidence: list | None = None,
    ) -> str:
        """
        Risk remains the primary signal.
        Corroborating evidence can escalate a moderate-risk
        event to WARN.

        No destructive action is performed here.
        """

        evidence = evidence or []

        evidence_text = " ".join(
            str(item) for item in evidence
        ).casefold()

        # A strong high-risk result requires user review.
        if risk >= 85 and confidence >= 80:
            return "ASK_USER"

        # High risk and low trust.
        if (
            risk >= 70
            and confidence >= 70
            and trust_score < 50
        ):
            return "ASK_USER"

        # High risk with uncertain trust assessment.
        if (
            risk >= 70
            and confidence >= 70
            and trust_confidence < 60
        ):
            return "ASK_USER"

        # High risk with adequate detection confidence.
        if risk >= 70 and confidence >= 70:
            return "WARN"

        # --------------------------------------------------
        # CONTEXTUAL MODERATE-RISK ALERT
        # --------------------------------------------------
        # Escalate only if moderate risk is accompanied by
        # strong confidence, an escalating trajectory, and
        # corroborating behavioral/network evidence.

        trajectory_escalating = (
            trend == "ESCALATING"
            or "threat trajectory is escalating"
            in evidence_text
        )

        unseen_network_destination = (
            "previously unseen network destination"
            in evidence_text
        )

        behavioral_deviation_score = 0

        match = re.search(
            r"behavioral deviation score:\s*"
            r"(\d+(?:\.\d+)?)\s*/\s*100",
            evidence_text,
        )

        if match:
            behavioral_deviation_score = float(
                match.group(1)
            )

        corroborating_evidence = (
            unseen_network_destination
            or behavioral_deviation_score >= 25
        )

        if (
            40 <= risk < 70
            and confidence >= 75
            and trajectory_escalating
            and corroborating_evidence
        ):
            return "WARN"

        # Existing moderate-risk + low-trust rule.
        if risk >= 40 and trust_score < 50:
            return "WARN"

        # Moderate risk without enough corroboration.
        if risk >= 40:
            return "MONITOR"

        # Low risk with an unfamiliar, insufficiently trusted
        # entity should be monitored rather than blocked.
        if (
            risk < 40
            and not previously_seen
            and trust_score < 60
        ):
            return "MONITOR"

        return "ALLOW"

    # ======================================================
    # EXPLANATION
    # ======================================================

    def _build_explanation(
        self,
        event,
        risk,
        confidence,
        risk_level,
        evidence,
        decision,
        trust_score,
        trust_confidence,
        trust_level,
        entity_type,
        entity_name,
        previously_seen,
        trust_reasons,
        trend="STABLE",
    ) -> str:
        """Build a human-readable explanation."""

        lines = [
            f"Event: {event.event_type}",
            f"Threat Risk: {risk}/100",
            f"Detection Confidence: {confidence}%",
            f"Risk Level: {risk_level}",
            f"Threat Trend: {trend}",
        ]

        if entity_type:
            lines.extend([
                f"Adaptive Trust Entity: {entity_type}",
                f"Entity: {entity_name}",
                f"Trust Score: {trust_score}/100",
                f"Trust Confidence: {trust_confidence}%",
                f"Trust Level: {trust_level}",
                (
                    "Previously Seen: "
                    f"{'YES' if previously_seen else 'NO'}"
                ),
            ])

        lines.append(f"Recommended Decision: {decision}")

        if evidence:
            lines.extend([
                "",
                "Supporting Risk Evidence:",
            ])

            for item in evidence:
                lines.append(f"- {item}")

        if trust_reasons:
            lines.extend([
                "",
                "Adaptive Trust Evidence:",
            ])

            for reason in trust_reasons:
                lines.append(f"- {reason}")

        lines.append("")

        if decision == "ASK_USER":
            lines.append(
                "High risk or uncertain trust requires "
                "user review before a high-impact action."
            )

        elif decision == "WARN":
            lines.append(
                "Elevated risk or corroborating contextual "
                "evidence warrants a security warning. "
                "This decision does not execute remediation."
            )

        elif decision == "MONITOR":
            lines.append(
                "The available evidence does not justify "
                "an immediate warning. Continue monitoring "
                "for additional context."
            )

        else:
            lines.append(
                "Current risk and contextual trust do not "
                "justify immediate intervention."
            )

        return "\n".join(lines)

    # ======================================================
    # HELPERS
    # ======================================================

    @staticmethod
    def _safe_int(value) -> int:
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return 0

    @staticmethod
    def _generate_id() -> str:
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d%H%M%S%f")

        return f"DECISION-{timestamp}"