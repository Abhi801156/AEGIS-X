import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from agent.events.event_model import SecurityEvent


class ThreatTrajectory:
    """
    Tracks how security risk changes over time.

    This is an explainable, deterministic first version.
    It does not declare an event malicious.
    """

    def __init__(
        self,
        trajectory_path: Path,
        logger,
        window_seconds: int = 300,
        history_size: int = 50,
    ):
        self.trajectory_path = Path(trajectory_path)
        self.logger = logger

        self.window_seconds = window_seconds
        self.history_size = history_size

        # Activity history grouped by entity/process.
        self.histories = defaultdict(
            lambda: deque(maxlen=history_size)
        )

        # Latest trajectory result for each entity.
        self.latest_results = {}

        self._load()

    def process_event(
        self,
        event: SecurityEvent,
        shadow_result: dict | None = None,
    ) -> dict:
        """
        Process an event and calculate its trajectory.

        Returns:
            {
                "entity": ...,
                "trajectory_score": ...,
                "trend": ...,
                "velocity": ...,
                "confidence": ...,
                "evidence": [...]
            }
        """

        now = datetime.now(timezone.utc)

        entity = self._get_entity(event)

        deviation = 0

        if shadow_result:
            deviation = int(
                shadow_result.get(
                    "deviation_score",
                    0,
                )
            )

        chain_signal = self._get_chain_signal(event)

        novelty_signal = self._get_novelty_signal(
            event
        )

        event_weight = self._get_event_weight(
            event.event_type
        )

        current_score = min(
            100,
            (
                deviation
                + chain_signal
                + novelty_signal
                + event_weight
            ),
        )

        record = {
            "timestamp": now.isoformat(),
            "event_id": event.event_id,
            "event_type": event.event_type,
            "score": current_score,
            "deviation": deviation,
            "chain_signal": chain_signal,
            "novelty_signal": novelty_signal,
            "event_weight": event_weight,
        }

        self.histories[entity].append(record)

        self._remove_old_records(
            entity,
            now,
        )

        history = list(
            self.histories[entity]
        )

        score = self._calculate_trajectory_score(
            history
        )

        velocity = self._calculate_velocity(
            history
        )

        trend = self._calculate_trend(
            history,
            velocity,
        )

        confidence = self._calculate_confidence(
            history
        )

        evidence = self._build_evidence(
            event,
            history,
            deviation,
            chain_signal,
            novelty_signal,
            velocity,
            trend,
        )

        result = {
            "entity": entity,
            "trajectory_score": score,
            "trend": trend,
            "velocity": velocity,
            "confidence": confidence,
            "evidence": evidence,
            "event_id": event.event_id,
            "timestamp": now.isoformat(),
        }

        self.latest_results[entity] = result

        self._save()

        self.logger.info(
            "Threat Trajectory: "
            f"{event.event_type} | "
            f"Entity={entity} | "
            f"Score={score} | "
            f"Trend={trend} | "
            f"Velocity={velocity}"
        )

        return result

    # ==========================================
    # Entity identification
    # ==========================================

    def _get_entity(
        self,
        event: SecurityEvent,
    ) -> str:

        data = event.data or {}

        if event.event_type == "PROCESS_STARTED":
            pid = data.get("pid")

            if pid is not None:
                return f"process:{pid}"

            return (
                f"process:"
                f"{data.get('process_name', 'unknown')}"
            )

        if event.event_type == "NETWORK_CONNECTION":
            pid = data.get("pid")

            if pid is not None:
                return f"process:{pid}"

            address = data.get(
                "remote_address",
                "unknown",
            )

            return f"network:{address}"

        if event.event_type.startswith("FILE_"):
            return (
                f"file:"
                f"{data.get('path', 'unknown')}"
            )

        if event.event_type.startswith("DEVICE_"):
            return (
                f"device:"
                f"{data.get('instance_id', 'unknown')}"
            )

        if event.event_type.startswith("WIFI_"):
            current = data.get("current")

            if isinstance(current, dict):
                return (
                    f"wifi:"
                    f"{current.get('ssid', 'unknown')}"
                )

        return f"event:{event.event_type}"

    # ==========================================
    # Signals
    # ==========================================

    def _get_chain_signal(
        self,
        event: SecurityEvent,
    ) -> int:

        if event.event_type == "NETWORK_CONNECTION":
            return 15

        if event.event_type == "PROCESS_STARTED":
            return 10

        if event.event_type.startswith("FILE_"):
            return 10

        if event.event_type.startswith("DEVICE_"):
            return 5

        if event.event_type.startswith("WIFI_"):
            return 5

        return 0

    def _get_novelty_signal(
        self,
        event: SecurityEvent,
    ) -> int:

        history = list(
            self.histories[
                self._get_entity(event)
            ]
        )

        if not history:
            return 10

        return 0

    def _get_event_weight(
        self,
        event_type: str,
    ) -> int:

        weights = {
            "PROCESS_STARTED": 5,
            "NETWORK_CONNECTION": 5,
            "FILE_CREATED": 5,
            "FILE_MODIFIED": 4,
            "FILE_DELETED": 2,
            "FILE_MOVED": 4,
            "DEVICE_CONNECTED": 4,
            "DEVICE_DISCONNECTED": 1,
            "WIFI_CONNECTED": 3,
            "WIFI_CHANGED": 4,
            "WIFI_DISCONNECTED": 1,
        }

        return weights.get(
            event_type,
            1,
        )

    # ==========================================
    # Score calculation
    # ==========================================

    def _calculate_trajectory_score(
        self,
        history,
    ) -> int:

        if not history:
            return 0

        recent = history[-5:]

        weighted_total = 0
        weight_sum = 0

        for index, record in enumerate(recent):
            weight = index + 1

            weighted_total += (
                record["score"] * weight
            )

            weight_sum += weight

        score = (
            weighted_total // weight_sum
            if weight_sum
            else 0
        )

        return max(
            0,
            min(100, score),
        )

    def _calculate_velocity(
        self,
        history,
    ) -> int:

        if len(history) < 2:
            return 0

        previous = history[-2]["score"]
        current = history[-1]["score"]

        return current - previous

    def _calculate_trend(
        self,
        history,
        velocity,
    ) -> str:

        if len(history) < 2:
            return "STABLE"

        recent_scores = [
            record["score"]
            for record in history[-5:]
        ]

        if len(recent_scores) >= 3:
            increasing = all(
                recent_scores[i]
                <= recent_scores[i + 1]
                for i in range(
                    len(recent_scores) - 1
                )
            )

            decreasing = all(
                recent_scores[i]
                >= recent_scores[i + 1]
                for i in range(
                    len(recent_scores) - 1
                )
            )

            if increasing and velocity >= 15:
                return "ESCALATING"

            if increasing:
                return "INCREASING"

            if decreasing:
                return "DECREASING"

        if velocity > 0:
            return "INCREASING"

        if velocity < 0:
            return "DECREASING"

        return "STABLE"

    def _calculate_confidence(
        self,
        history,
    ) -> int:

        count = len(history)

        if count >= 10:
            return 95

        if count >= 6:
            return 88

        if count >= 3:
            return 75

        if count >= 2:
            return 65

        return 45

    # ==========================================
    # Evidence
    # ==========================================

    def _build_evidence(
        self,
        event,
        history,
        deviation,
        chain_signal,
        novelty_signal,
        velocity,
        trend,
    ):

        evidence = []

        if deviation >= 30:
            evidence.append(
                "Security Shadow reports "
                "significant deviation."
            )

        if novelty_signal > 0:
            evidence.append(
                "Activity is new for this entity."
            )

        if chain_signal > 0:
            evidence.append(
                "Event contributes to correlated "
                "activity."
            )

        if len(history) >= 3:
            evidence.append(
                "Multiple related observations "
                "are present."
            )

        if velocity > 0:
            evidence.append(
                f"Recent trajectory increased "
                f"by {velocity} points."
            )

        if trend == "ESCALATING":
            evidence.append(
                "Recent activity shows an "
                "escalating trajectory."
            )

        if not evidence:
            evidence.append(
                "No significant escalation evidence."
            )

        return evidence

    # ==========================================
    # History cleanup
    # ==========================================

    def _remove_old_records(
        self,
        entity,
        now,
    ):

        history = self.histories[entity]

        while history:

            timestamp = datetime.fromisoformat(
                history[0]["timestamp"]
            )

            age = (
                now - timestamp
            ).total_seconds()

            if age <= self.window_seconds:
                break

            history.popleft()

    # ==========================================
    # Persistence
    # ==========================================

    def _save(self):

        self.trajectory_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        data = {
            "histories": {
                entity: list(records)
                for entity, records
                in self.histories.items()
            },
            "latest_results": self.latest_results,
        }

        try:
            with open(
                self.trajectory_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    data,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                "Failed to save Threat "
                f"Trajectory: {error}"
            )

    def _load(self):

        if not self.trajectory_path.exists():
            self.logger.info(
                "No existing Threat Trajectory "
                "history found."
            )
            return

        try:
            with open(
                self.trajectory_path,
                "r",
                encoding="utf-8",
            ) as file:

                data = json.load(file)

            for entity, records in data.get(
                "histories",
                {},
            ).items():

                self.histories[entity] = deque(
                    records,
                    maxlen=self.history_size,
                )

            self.latest_results = data.get(
                "latest_results",
                {},
            )

            self.logger.info(
                "Threat Trajectory history loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:

            self.logger.error(
                "Failed to load Threat "
                f"Trajectory: {error}"
            )