from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from pathlib import Path

from agent.events.event_model import SecurityEvent


class AttackChainCorrelator:
    """
    Correlates related security events into activity chains.

    This component does NOT decide whether activity is malicious.
    It identifies related events and produces chain evidence
    for later risk and trajectory analysis.
    """

    def __init__(
        self,
        chain_path: Path,
        logger,
        window_seconds: int = 300,
    ):
        self.chain_path = Path(chain_path)
        self.logger = logger
        self.window_seconds = window_seconds

        # Recent events grouped by process PID.
        self.process_events = defaultdict(
            lambda: deque(maxlen=50)
        )

        # Recent file activity.
        self.file_events = deque(maxlen=100)

        # Generated chains.
        self.chains = []

        self._load()

    def process_event(self, event: SecurityEvent):
        """
        Process one event and attempt to correlate it
        with recent activity.
        """

        data = event.data or {}

        try:
            if event.event_type == "PROCESS_STARTED":
                self._process_started(event)

            elif event.event_type == "NETWORK_CONNECTION":
                self._network_connection(event)

            elif event.event_type in {
                "FILE_CREATED",
                "FILE_MODIFIED",
                "FILE_DELETED",
                "FILE_MOVED",
            }:
                self._file_activity(event)

            self._remove_old_events()
            self._save()

        except Exception as error:
            self.logger.error(
                f"Attack Chain processing error: {error}"
            )

    # ==========================================
    # Process events
    # ==========================================

    def _process_started(self, event: SecurityEvent):
        data = event.data

        pid = data.get("pid")
        parent_pid = data.get("parent_pid")
        process_name = data.get("process_name")

        if pid is None:
            return

        process_record = {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "timestamp": event.timestamp.isoformat(),
            "pid": pid,
            "parent_pid": parent_pid,
            "process_name": process_name,
        }

        self.process_events[pid].append(
            process_record
        )

        # Check whether this process is a child of
        # another recently observed process.
        if parent_pid is not None:
            if parent_pid in self.process_events:

                parent_events = list(
                    self.process_events[parent_pid]
                )

                if parent_events:
                    parent = parent_events[-1]

                    self._create_chain(
                        chain_type="PARENT_CHILD_ACTIVITY",
                        root_pid=parent_pid,
                        process_name=parent.get(
                            "process_name"
                        ),
                        stages=[
                            {
                                "type": "PROCESS_STARTED",
                                "description": (
                                    "Parent process observed"
                                ),
                                "event_id": parent.get(
                                    "event_id"
                                ),
                            },
                            {
                                "type": "CHILD_PROCESS_STARTED",
                                "description": (
                                    "Child process observed"
                                ),
                                "event_id": event.event_id,
                            },
                        ],
                    )

    # ==========================================
    # Network events
    # ==========================================

    def _network_connection(
        self,
        event: SecurityEvent,
    ):
        data = event.data

        pid = data.get("pid")

        if pid is None:
            return

        # Keep the network event with the PID.
        self.process_events[pid].append(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "timestamp": event.timestamp.isoformat(),
                "pid": pid,
                "remote_address": data.get(
                    "remote_address"
                ),
                "remote_port": data.get(
                    "remote_port"
                ),
            }
        )

        recent = list(
            self.process_events[pid]
        )

        process_event = None

        for item in reversed(recent):
            if item["event_type"] == "PROCESS_STARTED":
                process_event = item
                break

        if process_event is None:
            return

        self._create_chain(
            chain_type="PROCESS_TO_NETWORK",
            root_pid=pid,
            process_name=data.get(
                "process_name"
            ),
            stages=[
                {
                    "type": "PROCESS_STARTED",
                    "description": (
                        "Process started"
                    ),
                    "event_id": process_event[
                        "event_id"
                    ],
                },
                {
                    "type": "NETWORK_CONNECTION",
                    "description": (
                        "Process established "
                        "a network connection"
                    ),
                    "event_id": event.event_id,
                },
            ],
        )

    # ==========================================
    # File events
    # ==========================================

    def _file_activity(
        self,
        event: SecurityEvent,
    ):
        """
        File activity is currently tracked as related
        environmental activity because our current
        File Collector does not identify the process
        responsible for the file operation.
        """

        self.file_events.append(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "timestamp": event.timestamp.isoformat(),
                "path": event.data.get("path"),
            }
        )

        self.logger.info(
            f"Attack Chain: file activity recorded | "
            f"{event.event_type}"
        )

    # ==========================================
    # Chain creation
    # ==========================================

    def _create_chain(
        self,
        chain_type,
        root_pid,
        process_name,
        stages,
    ):
        """
        Create a correlated activity chain.
        """

        # Avoid creating the same chain repeatedly.
        event_ids = tuple(
            stage.get("event_id")
            for stage in stages
        )

        for existing in self.chains:
            existing_ids = tuple(
                stage.get("event_id")
                for stage in existing["stages"]
            )

            if event_ids == existing_ids:
                return

        chain = {
            "chain_id": self._generate_chain_id(),
            "created_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "chain_type": chain_type,
            "root_pid": root_pid,
            "process_name": process_name,
            "stage_count": len(stages),
            "stages": stages,
        }

        self.chains.append(chain)

        # Keep only the most recent chains.
        self.chains = self.chains[-200:]

        self.logger.info(
            f"Attack Chain detected: "
            f"{chain_type} | "
            f"PID={root_pid} | "
            f"Stages={len(stages)}"
        )

    # ==========================================
    # Maintenance
    # ==========================================

    def _remove_old_events(self):
        """
        Remove old process activity outside the
        correlation window.
        """

        now = datetime.now(timezone.utc)

        for pid in list(
            self.process_events.keys()
        ):
            events = self.process_events[pid]

            while events:

                timestamp = datetime.fromisoformat(
                    events[0]["timestamp"]
                )

                age = (
                    now - timestamp
                ).total_seconds()

                if age <= self.window_seconds:
                    break

                events.popleft()

            if not events:
                del self.process_events[pid]

        while self.file_events:

            timestamp = datetime.fromisoformat(
                self.file_events[0]["timestamp"]
            )

            age = (
                now - timestamp
            ).total_seconds()

            if age <= self.window_seconds:
                break

            self.file_events.popleft()

    @staticmethod
    def _generate_chain_id():
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d%H%M%S%f")

        return f"CHAIN-{timestamp}"

    # ==========================================
    # Persistence
    # ==========================================

    def _save(self):
        """Save correlated chains."""

        self.chain_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with open(
                self.chain_path,
                "w",
                encoding="utf-8",
            ) as file:

                json.dump(
                    self.chains,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                f"Failed to save attack chains: {error}"
            )

    def _load(self):
        """Load previous correlated chains."""

        if not self.chain_path.exists():
            self.logger.info(
                "No existing Attack Chain history found."
            )
            return

        try:
            with open(
                self.chain_path,
                "r",
                encoding="utf-8",
            ) as file:

                self.chains = json.load(file)

            self.logger.info(
                "Attack Chain history loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:

            self.logger.error(
                f"Failed to load attack chains: {error}"
            )