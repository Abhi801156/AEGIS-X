import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ResponseEngine:
    """Record safety-controlled responses and preserve alert history.

    The current implementation is safe by default: it operates in DRY_RUN
    mode and never performs destructive system actions. WARN and ASK_USER
    records are also saved separately so they remain available after the
    rolling response history drops older records.
    """

    ALLOWED_ACTIONS = {
        "ALLOW",
        "MONITOR",
        "WARN",
        "ASK_USER",
        "QUARANTINE",
        "TERMINATE",
    }
    ALERT_DECISIONS = {"WARN", "ASK_USER"}
    RESPONSE_HISTORY_LIMIT = 500
    ALERT_HISTORY_LIMIT = 2000

    def __init__(
        self,
        history_path: Path,
        logger,
        dry_run: bool = True,
        alert_history_path: Path | None = None,
    ):
        self.history_path = Path(history_path)
        self.alert_history_path = (
            Path(alert_history_path)
            if alert_history_path is not None
            else self.history_path.with_name("alert_history.json")
        )
        self.logger = logger
        self.dry_run = dry_run
        self.history: list[dict[str, Any]] = []
        self.alert_history: list[dict[str, Any]] = []

        self._load()
        self._load_alert_history()

    # ==========================================================
    # EXECUTION
    # ==========================================================

    def execute(self, event, decision_result):
        """Record the selected response; destructive actions stay disabled."""
        if not isinstance(decision_result, dict):
            decision_result = {}

        decision = str(decision_result.get("decision", "ALLOW")).upper()
        if decision not in self.ALLOWED_ACTIONS:
            decision = "MONITOR"

        action = {
            "action_id": self._generate_id(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_id": getattr(event, "event_id", ""),
            "event_type": getattr(event, "event_type", "UNKNOWN"),
            "requested_action": decision,
            "mode": "DRY_RUN" if self.dry_run else "ACTIVE",
            "status": "PENDING",
            "message": "",
        }
        action.update(self._extract_decision_context(decision_result))

        if decision == "ALLOW":
            action["status"] = "NO_ACTION"
            action["message"] = "Activity allowed. No intervention required."
        elif decision == "MONITOR":
            action["status"] = "MONITORING"
            action["message"] = "Activity will continue to be monitored."
        elif decision == "WARN":
            action["status"] = "USER_WARNING"
            action["message"] = "User warning should be displayed."
        elif decision == "ASK_USER":
            action["status"] = "AWAITING_USER"
            action["message"] = (
                "User approval is required before a high-impact action."
            )
        elif decision == "QUARANTINE":
            action = self._handle_quarantine(event, action)
        elif decision == "TERMINATE":
            action = self._handle_terminate(event, action)

        # Keep the ordinary response log rolling to a bounded size.
        self.history.append(action)
        self.history = self.history[-self.RESPONSE_HISTORY_LIMIT :]
        self._save_response_history()

        # Preserve alert-producing decisions independently of response history.
        if decision in self.ALERT_DECISIONS:
            self._remember_alert(action)

        self.logger.info(
            "Response Engine: "
            f"Action={action['requested_action']} | "
            f"Status={action['status']} | "
            f"Mode={action['mode']}"
        )
        return action

    # ==========================================================
    # DECISION CONTEXT
    # ==========================================================

    @staticmethod
    def _extract_decision_context(decision_result):
        """Preserve risk and adaptive-trust information without rescoring."""
        risk = ResponseEngine._safe_int(
            decision_result.get("threat_risk", 0)
        )
        confidence = ResponseEngine._safe_int(
            decision_result.get("detection_confidence", 0)
        )
        risk_level = decision_result.get("risk_level") or "UNKNOWN"

        evidence = decision_result.get("evidence", [])
        if not isinstance(evidence, list):
            evidence = [str(evidence)]

        trust_reasons = decision_result.get("trust_reasons", [])
        if not isinstance(trust_reasons, list):
            trust_reasons = [str(trust_reasons)]

        adaptive_trust = decision_result.get("adaptive_trust", {})
        if not isinstance(adaptive_trust, dict):
            adaptive_trust = {}

        trust_score = adaptive_trust.get("trust_score")
        if trust_score is not None:
            trust_score = ResponseEngine._safe_int(trust_score)

        trust_confidence = adaptive_trust.get("confidence")
        if trust_confidence is not None:
            trust_confidence = ResponseEngine._safe_int(trust_confidence)

        normalized_adaptive_trust = {
            "entity_type": adaptive_trust.get("entity_type") or "",
            "entity_name": (
                adaptive_trust.get("entity_name")
                or adaptive_trust.get("name")
                or adaptive_trust.get("ssid")
                or ""
            ),
            "trust_score": trust_score,
            "confidence": trust_confidence,
            "trust_level": adaptive_trust.get("trust_level") or "UNKNOWN",
            "previously_seen": bool(
                adaptive_trust.get("previously_seen", False)
            ),
        }

        return {
            "threat_risk": risk,
            "detection_confidence": confidence,
            "risk_level": risk_level,
            "decision": str(
                decision_result.get("decision") or "ALLOW"
            ).upper(),
            "decision_id": decision_result.get("decision_id"),
            "explanation": decision_result.get("explanation") or "",
            "evidence": evidence,
            "adaptive_trust": normalized_adaptive_trust,
            "trust_reasons": trust_reasons,
            "trend": decision_result.get("trend") or "",
        }

    # ==========================================================
    # QUARANTINE / TERMINATION (DRY-RUN SAFE)
    # ==========================================================

    def _handle_quarantine(self, event, action):
        if self.dry_run:
            action["status"] = "SIMULATED"
            action["message"] = (
                "Quarantine simulated. No file was moved or deleted."
            )
        else:
            action["status"] = "NOT_IMPLEMENTED"
            action["message"] = (
                "Active quarantine is disabled in the current prototype."
            )
        return action

    def _handle_terminate(self, event, action):
        if self.dry_run:
            action["status"] = "SIMULATED"
            action["message"] = (
                "Process termination simulated. No process was terminated."
            )
        else:
            action["status"] = "NOT_IMPLEMENTED"
            action["message"] = (
                "Active process termination is disabled in the current prototype."
            )
        return action

    # ==========================================================
    # ALERT HISTORY
    # ==========================================================

    def _remember_alert(self, action: dict) -> None:
        """Upsert a WARN/ASK_USER record into persistent alert history."""
        action_id = str(action.get("action_id") or "")
        if action_id:
            self.alert_history = [
                row
                for row in self.alert_history
                if str(row.get("action_id") or "") != action_id
            ]
        self.alert_history.append(dict(action))
        self.alert_history = self.alert_history[-self.ALERT_HISTORY_LIMIT :]
        self._save_alert_history()

    def _load_alert_history(self) -> None:
        """Load persistent alerts; migrate qualifying legacy responses once."""
        if self.alert_history_path.exists():
            try:
                with self.alert_history_path.open("r", encoding="utf-8") as file:
                    data = json.load(file)
                if isinstance(data, list):
                    self.alert_history = [
                        row
                        for row in data
                        if isinstance(row, dict)
                        and self._record_decision(row) in self.ALERT_DECISIONS
                    ][-self.ALERT_HISTORY_LIMIT :]
                else:
                    self.alert_history = []
                return
            except (OSError, json.JSONDecodeError) as error:
                self.logger.error(
                    f"Failed to load alert history: {error}"
                )
                self.alert_history = []
                return

        # First-run migration: preserve any qualifying records still present
        # in the old rolling response-history file.
        self.alert_history = [
            dict(row)
            for row in self.history
            if isinstance(row, dict)
            and self._record_decision(row) in self.ALERT_DECISIONS
        ][-self.ALERT_HISTORY_LIMIT :]
        if self.alert_history:
            self._save_alert_history()

    def _save_alert_history(self) -> None:
        self._write_json(self.alert_history_path, self.alert_history, "alert")

    def _save_response_history(self) -> None:
        self._write_json(self.history_path, self.history, "response")

    def _write_json(self, path: Path, data, label: str) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8") as file:
                json.dump(data, file, indent=4)
        except OSError as error:
            self.logger.error(
                f"Failed to save {label} history: {error}"
            )

    # ==========================================================
    # HELPERS / RESPONSE HISTORY
    # ==========================================================

    @staticmethod
    def _record_decision(record: dict) -> str:
        return str(
            record.get("decision")
            or record.get("requested_action")
            or record.get("action")
            or ""
        ).upper()

    @staticmethod
    def _safe_int(value) -> int:
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return 0

    @staticmethod
    def _generate_id() -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
        return f"RESPONSE-{timestamp}"

    def _load(self) -> None:
        if not self.history_path.exists():
            self.logger.info("No existing Response history found.")
            return
        try:
            with self.history_path.open("r", encoding="utf-8") as file:
                data = json.load(file)
            self.history = data[-self.RESPONSE_HISTORY_LIMIT :] if isinstance(data, list) else []
            self.logger.info("Response history loaded.")
        except (OSError, json.JSONDecodeError) as error:
            self.logger.error(f"Failed to load response history: {error}")
            self.history = []
