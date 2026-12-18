from pathlib import Path
import json

from agent.events.event_model import SecurityEvent


class RiskEngine:
    """
    Combines security signals into a contextual threat-risk score.

    Threat Risk and Detection Confidence are separate values.
    """

    def __init__(self, history_path: Path, logger):
        self.history_path = Path(history_path)
        self.logger = logger

        self.history = []

        self._load()

    def evaluate(
        self,
        event: SecurityEvent,
        shadow_result: dict,
        trajectory_result: dict,
        graph_summary: dict,
    ) -> dict:
        """
        Calculate contextual risk for an event.
        """

        shadow_score = int(
            shadow_result.get(
                "deviation_score",
                0,
            )
        )

        trajectory_score = int(
            trajectory_result.get(
                "trajectory_score",
                0,
            )
        )

        trend = trajectory_result.get(
            "trend",
            "STABLE",
        )

        chain_signal = self._get_chain_signal(
            event
        )

        graph_signal = self._get_graph_signal(
            graph_summary
        )

        novelty_signal = self._get_novelty_signal(
            shadow_result
        )

        # --------------------------------
        # Weighted contextual risk
        # --------------------------------

        risk = (
            shadow_score * 0.35
            + trajectory_score * 0.35
            + chain_signal * 0.15
            + graph_signal * 0.05
            + novelty_signal * 0.10
        )

        # Escalation adjustment
        if trend == "ESCALATING":
            risk += 10

        elif trend == "INCREASING":
            risk += 5

        risk = int(
            max(
                0,
                min(100, round(risk)),
            )
        )

        confidence = self._calculate_confidence(
            shadow_result,
            trajectory_result,
            graph_summary,
        )

        level = self._risk_level(risk)

        evidence = self._build_evidence(
            event,
            shadow_result,
            trajectory_result,
            risk,
            level,
        )

        result = {
            "event_id": event.event_id,
            "timestamp": event.timestamp.isoformat(),
            "event_type": event.event_type,
            "threat_risk": risk,
            "risk_level": level,
            "detection_confidence": confidence,
            "trend": trend,
            "evidence": evidence,
        }

        self.history.append(result)

        # Keep recent history manageable.
        self.history = self.history[-500:]

        self._save()

        self.logger.info(
            "Risk Engine: "
            f"{event.event_type} | "
            f"Risk={risk} | "
            f"Level={level} | "
            f"Confidence={confidence}%"
        )

        return result

    # ==========================================
    # Supporting signals
    # ==========================================

    def _get_chain_signal(
        self,
        event: SecurityEvent,
    ) -> int:

        if event.event_type == "NETWORK_CONNECTION":
            return 60

        if event.event_type == "PROCESS_STARTED":
            return 40

        if event.event_type.startswith("FILE_"):
            return 45

        if event.event_type.startswith("DEVICE_"):
            return 25

        if event.event_type.startswith("WIFI_"):
            return 20

        return 10

    def _get_graph_signal(
        self,
        graph_summary: dict,
    ) -> int:

        edges = int(
            graph_summary.get(
                "edges",
                0,
            )
        )

        # More relationships mean more context is available,
        # not necessarily more malicious activity.
        if edges >= 100:
            return 40

        if edges >= 50:
            return 30

        if edges >= 20:
            return 20

        return 10

    def _get_novelty_signal(
        self,
        shadow_result: dict,
    ) -> int:

        signals = shadow_result.get(
            "signals",
            [],
        )

        for signal in signals:

            if "unseen" in signal.lower():
                return 70

        return 10

    # ==========================================
    # Confidence
    # ==========================================

    def _calculate_confidence(
        self,
        shadow_result: dict,
        trajectory_result: dict,
        graph_summary: dict,
    ) -> int:

        shadow_level = shadow_result.get(
            "deviation_level",
            "LOW",
        )

        trajectory_confidence = int(
            trajectory_result.get(
                "confidence",
                45,
            )
        )

        evidence_count = len(
            shadow_result.get(
                "signals",
                [],
            )
        )

        confidence = trajectory_confidence

        if shadow_level == "HIGH":
            confidence += 5

        elif shadow_level == "MEDIUM":
            confidence += 2

        if evidence_count >= 2:
            confidence += 5

        return max(
            0,
            min(100, confidence),
        )

    # ==========================================
    # Risk classification
    # ==========================================

    @staticmethod
    def _risk_level(
        risk: int,
    ) -> str:

        if risk >= 80:
            return "CRITICAL"

        if risk >= 60:
            return "HIGH"

        if risk >= 30:
            return "MEDIUM"

        return "LOW"

    # ==========================================
    # Evidence
    # ==========================================

    def _build_evidence(
        self,
        event,
        shadow_result,
        trajectory_result,
        risk,
        level,
    ):

        evidence = []

        deviation = shadow_result.get(
            "deviation_score",
            0,
        )

        trajectory_score = trajectory_result.get(
            "trajectory_score",
            0,
        )

        trend = trajectory_result.get(
            "trend",
            "STABLE",
        )

        if deviation >= 30:
            evidence.append(
                f"Behavioral deviation score: "
                f"{deviation}/100."
            )

        if trajectory_score >= 30:
            evidence.append(
                f"Threat trajectory score: "
                f"{trajectory_score}/100."
            )

        if trend in {
            "INCREASING",
            "ESCALATING",
        }:
            evidence.append(
                f"Threat trajectory is "
                f"{trend.lower()}."
            )

        for signal in shadow_result.get(
            "signals",
            [],
        ):
            evidence.append(signal)

        if not evidence:
            evidence.append(
                "No strong contextual risk "
                "signals were observed."
            )

        return evidence

    # ==========================================
    # Persistence
    # ==========================================

    def _save(self):

        self.history_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with open(
                self.history_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    self.history,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                f"Failed to save risk history: {error}"
            )

    def _load(self):

        if not self.history_path.exists():
            self.logger.info(
                "No existing Risk Engine history found."
            )
            return

        try:
            with open(
                self.history_path,
                "r",
                encoding="utf-8",
            ) as file:

                self.history = json.load(file)

            self.logger.info(
                "Risk Engine history loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:

            self.logger.error(
                f"Failed to load risk history: {error}"
            )