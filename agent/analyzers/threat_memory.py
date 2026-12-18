import json
from datetime import datetime, timezone
from pathlib import Path


class ThreatMemory:
    """
    Stores the complete security analysis history
    for AEGIS-X.

    Threat Memory records observations, analysis,
    risk, decisions, responses, and verification.
    """

    def __init__(
        self,
        memory_path: Path,
        logger,
        max_records: int = 1000,
    ):
        self.memory_path = Path(memory_path)
        self.logger = logger
        self.max_records = max_records

        self.records = []

        self._load()

    def record(
        self,
        event,
        shadow_result,
        trajectory_result,
        risk_result,
        decision_result,
        response_result,
        verification_result,
    ):
        """
        Store the complete lifecycle of one security event.
        """

        record = {
            "memory_id": self._generate_id(),

            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "event": {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "source": event.source,
                "timestamp": event.timestamp.isoformat(),
                "data": event.data,
            },

            "security_shadow": shadow_result,

            "threat_trajectory": trajectory_result,

            "risk": risk_result,

            "decision": decision_result,

            "response": response_result,

            "verification": verification_result,
        }

        self.records.append(record)

        # Keep only recent history.
        self.records = self.records[
            -self.max_records:
        ]

        self._save()

        self.logger.info(
            "Threat Memory: "
            f"Record stored | "
            f"Memory ID={record['memory_id']}"
        )

        return record

    def get_recent(
        self,
        limit: int = 20,
    ):
        """
        Return the most recent security records.
        """

        return self.records[-limit:]

    def get_by_event_id(
        self,
        event_id: str,
    ):
        """
        Find memory records associated with an event.
        """

        matches = []

        for record in self.records:

            event = record.get(
                "event",
                {}
            )

            if event.get("event_id") == event_id:
                matches.append(record)

        return matches

    def get_summary(self):
        """
        Return basic Threat Memory statistics.
        """

        total = len(self.records)

        high_risk = 0
        critical_risk = 0
        escalations = 0

        for record in self.records:

            risk = record.get(
                "risk",
                {},
            )

            risk_level = risk.get(
                "risk_level",
                "LOW",
            )

            if risk_level == "HIGH":
                high_risk += 1

            elif risk_level == "CRITICAL":
                critical_risk += 1

            trajectory = record.get(
                "threat_trajectory",
                {},
            )

            if trajectory.get(
                "trend"
            ) == "ESCALATING":
                escalations += 1

        return {
            "total_records": total,
            "high_risk_records": high_risk,
            "critical_risk_records": critical_risk,
            "escalating_records": escalations,
        }

    # ==========================================
    # Persistence
    # ==========================================

    def _save(self):

        self.memory_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with open(
                self.memory_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    self.records,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                f"Failed to save Threat Memory: {error}"
            )

    def _load(self):

        if not self.memory_path.exists():
            self.logger.info(
                "No existing Threat Memory found."
            )
            return

        try:
            with open(
                self.memory_path,
                "r",
                encoding="utf-8",
            ) as file:

                self.records = json.load(file)

            self.logger.info(
                "Threat Memory loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:

            self.logger.error(
                f"Failed to load Threat Memory: {error}"
            )

    @staticmethod
    def _generate_id():

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d%H%M%S%f")

        return f"MEMORY-{timestamp}"