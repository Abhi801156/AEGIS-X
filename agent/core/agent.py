import threading
from queue import Empty

from agent.collectors.process_collector import ProcessCollector
from agent.collectors.file_collector import FileCollector
from agent.collectors.network_collector import NetworkCollector
from agent.collectors.device_collector import DeviceCollector
from agent.collectors.wifi_collector import WifiCollector

from agent.analyzers.security_dna import SecurityDNA
from agent.analyzers.security_shadow import SecurityShadow
from agent.analyzers.trust_graph import TrustGraph
from agent.analyzers.attack_chain import AttackChainCorrelator
from agent.analyzers.threat_trajectory import ThreatTrajectory
from agent.analyzers.risk_engine import RiskEngine
from agent.analyzers.decision_engine import DecisionEngine
from agent.analyzers.response_engine import ResponseEngine
from agent.analyzers.verification_engine import VerificationEngine
from agent.analyzers.threat_memory import ThreatMemory
from agent.analyzers.adaptive_trust import AdaptiveTrustEngine

from agent.config.settings import (
    AGENT_NAME,
    AGENT_VERSION,
    FILE_MONITOR_PATHS,
    WIFI_SCAN_INTERVAL,
    SECURITY_DNA_PATH,
    TRUST_GRAPH_PATH,
    ATTACK_CHAIN_PATH,
    ATTACK_CHAIN_WINDOW_SECONDS,
    THREAT_TRAJECTORY_PATH,
    THREAT_TRAJECTORY_WINDOW_SECONDS,
    RISK_HISTORY_PATH,
    RESPONSE_HISTORY_PATH,
    RESPONSE_DRY_RUN,
    VERIFICATION_HISTORY_PATH,
    THREAT_MEMORY_PATH,
    THREAT_MEMORY_MAX_RECORDS,
    ADAPTIVE_TRUST_PATH,
)

from agent.core.logger import setup_logger
from agent.core.queue import EventQueue
from agent.storage.database import Database


class AegisAgent:
    """
    Main controller for the AEGIS-X security agent.
    """

    def __init__(self):
        # ==========================================
        # Core components
        # ==========================================

        self.logger = setup_logger()
        self.event_queue = EventQueue()
        self.database = Database()

        # ==========================================
        # Security DNA
        # ==========================================

        self.security_dna = SecurityDNA(
            SECURITY_DNA_PATH,
            self.logger,
        )

        # ==========================================
        # Security Shadow
        # ==========================================

        self.security_shadow = SecurityShadow(
            self.security_dna,
            self.logger,
        )

        # ==========================================
        # Trust Graph
        # ==========================================

        self.trust_graph = TrustGraph(
            TRUST_GRAPH_PATH,
            self.logger,
        )

        # ==========================================
        # Attack Chain Correlator
        # ==========================================

        self.attack_chain = AttackChainCorrelator(
            ATTACK_CHAIN_PATH,
            self.logger,
            ATTACK_CHAIN_WINDOW_SECONDS,
        )

        # ==========================================
        # Threat Trajectory
        # ==========================================

        self.threat_trajectory = ThreatTrajectory(
            THREAT_TRAJECTORY_PATH,
            self.logger,
            THREAT_TRAJECTORY_WINDOW_SECONDS,
        )

        # ==========================================
        # Risk Engine
        # ==========================================

        self.risk_engine = RiskEngine(
            RISK_HISTORY_PATH,
            self.logger,
        )

        # ==========================================
        # Decision Engine
        # ==========================================

        self.decision_engine = DecisionEngine(
            self.logger,
        )

        # ==========================================
        # Response Engine
        # ==========================================

        self.response_engine = ResponseEngine(
            RESPONSE_HISTORY_PATH,
            self.logger,
            RESPONSE_DRY_RUN,
        )

        # ==========================================
        # Verification Engine
        # ==========================================

        self.verification_engine = VerificationEngine(
            VERIFICATION_HISTORY_PATH,
            self.logger,
        )

        # ==========================================
        # Threat Memory
        # ==========================================

        self.threat_memory = ThreatMemory(
            THREAT_MEMORY_PATH,
            self.logger,
            THREAT_MEMORY_MAX_RECORDS,
        )

        # ==========================================
        # Adaptive Trust Engine
        # ==========================================

        self.adaptive_trust = AdaptiveTrustEngine(
            ADAPTIVE_TRUST_PATH,
            self.logger,
        )

        # ==========================================
        # Process Collector
        # ==========================================

        self.process_collector = ProcessCollector(
            self.event_queue,
            self.logger,
        )

        # ==========================================
        # File Collector
        # ==========================================

        self.file_collector = FileCollector(
            self.event_queue,
            self.logger,
            FILE_MONITOR_PATHS,
        )

        # ==========================================
        # Network Collector
        # ==========================================

        self.network_collector = NetworkCollector(
            self.event_queue,
            self.logger,
        )

        # ==========================================
        # Device Collector
        # ==========================================

        self.device_collector = DeviceCollector(
            self.event_queue,
            self.logger,
        )

        # ==========================================
        # Wi-Fi Collector
        # ==========================================

        self.wifi_collector = WifiCollector(
            self.event_queue,
            self.logger,
            WIFI_SCAN_INTERVAL,
        )

        # ==========================================
        # Thread references
        # ==========================================

        self.worker_thread = None
        self.collector_thread = None
        self.file_collector_thread = None
        self.network_collector_thread = None
        self.device_collector_thread = None
        self.wifi_collector_thread = None

        # ==========================================
        # Agent state
        # ==========================================

        self.running = False

    def start(self):
        """Start the AEGIS-X agent."""

        if self.running:
            self.logger.warning(
                "Agent is already running."
            )
            return

        self.running = True

        self.logger.info(
            f"{AGENT_NAME} v{AGENT_VERSION} starting..."
        )

        # ==========================================
        # Event Processing Worker
        # ==========================================

        self.logger.info(
            "Event queue initialized."
        )

        self.logger.info(
            "Database initialized."
        )

        self.worker_thread = threading.Thread(
            target=self._event_worker,
            daemon=True,
            name="AEGIS-Event-Worker",
        )

        self.worker_thread.start()

        self.logger.info(
            "Event processing worker started."
        )

        # ==========================================
        # Process Collector
        # ==========================================

        self.collector_thread = threading.Thread(
            target=self.process_collector.start,
            daemon=True,
            name="AEGIS-Process-Collector",
        )

        self.collector_thread.start()

        self.logger.info(
            "Process collector worker started."
        )

        # ==========================================
        # File Collector
        # ==========================================

        self.file_collector_thread = threading.Thread(
            target=self.file_collector.start,
            daemon=True,
            name="AEGIS-File-Collector",
        )

        self.file_collector_thread.start()

        self.logger.info(
            "File collector worker started."
        )

        # ==========================================
        # Network Collector
        # ==========================================

        self.network_collector_thread = threading.Thread(
            target=self.network_collector.start,
            daemon=True,
            name="AEGIS-Network-Collector",
        )

        self.network_collector_thread.start()

        self.logger.info(
            "Network collector worker started."
        )

        # ==========================================
        # Device Collector
        # ==========================================

        self.device_collector_thread = threading.Thread(
            target=self.device_collector.start,
            daemon=True,
            name="AEGIS-Device-Collector",
        )

        self.device_collector_thread.start()

        self.logger.info(
            "Device collector worker started."
        )

        # ==========================================
        # Wi-Fi Collector
        # ==========================================

        self.wifi_collector_thread = threading.Thread(
            target=self.wifi_collector.start,
            daemon=True,
            name="AEGIS-WiFi-Collector",
        )

        self.wifi_collector_thread.start()

        self.logger.info(
            "Wi-Fi collector worker started."
        )

        # ==========================================
        # Agent Running
        # ==========================================

        self.logger.info(
            "AEGIS-X agent is running."
        )

    def _event_worker(self):
        """
        Process events from the central event queue.

        Pipeline:

        Event
          ↓
        Database
          ↓
        Security Shadow
          ↓
        Trust Graph
          ↓
        Attack Chain
          ↓
        Threat Trajectory
          ↓
        Risk Engine
          ↓
        Adaptive Trust (device/Wi-Fi events)
          ↓
        Decision Engine
          ↓
        Response Engine
          ↓
        Verification Engine
          ↓
        Threat Memory
          ↓
        Security DNA
        """

        while self.running:

            try:
                event = self.event_queue.get(
                    timeout=1
                )

                # ==================================
                # Store raw event
                # ==================================

                self.logger.info(
                    f"Processing event: "
                    f"{event.event_type}"
                )

                self.database.save_event(event)

                # ==================================
                # Security Shadow
                # ==================================

                shadow_result = (
                    self.security_shadow.evaluate(
                        event
                    )
                )

                # ==================================
                # Trust Graph
                # ==================================

                self.trust_graph.process_event(
                    event
                )

                # ==================================
                # Attack Chain
                # ==================================

                self.attack_chain.process_event(
                    event
                )

                # ==================================
                # Threat Trajectory
                # ==================================

                trajectory_result = (
                    self.threat_trajectory.process_event(
                        event,
                        shadow_result,
                    )
                )

                # ==================================
                # Trust Graph Summary
                # ==================================

                graph_summary = (
                    self.trust_graph.get_summary()
                )

                # ==================================
                # Risk Engine
                # ==================================

                risk_result = (
                    self.risk_engine.evaluate(
                        event,
                        shadow_result,
                        trajectory_result,
                        graph_summary,
                    )
                )

                # ==================================
                # Extract current risk
                # ==================================

                current_risk = self._extract_risk(
                    risk_result
                )

                # ==================================
                # Adaptive Trust
                #
                # Only evaluate devices and Wi-Fi.
                # ==================================

                adaptive_trust_result = None

                event_type = str(
                    event.event_type
                ).upper()

                if event_type.startswith(
                    "DEVICE_"
                ):
                    adaptive_trust_result = (
                        self.adaptive_trust.evaluate_device(
                            event,
                            current_risk,
                        )
                    )

                    self.logger.info(
                        "Adaptive Trust Result: "
                        f"DEVICE | "
                        f"{adaptive_trust_result['name']} | "
                        f"Trust="
                        f"{adaptive_trust_result['trust_score']}/100 | "
                        f"Confidence="
                        f"{adaptive_trust_result['confidence']}% | "
                        f"Level="
                        f"{adaptive_trust_result['trust_level']}"
                    )

                elif event_type.startswith(
                    "WIFI_"
                ):
                    adaptive_trust_result = (
                        self.adaptive_trust.evaluate_wifi(
                            event,
                            current_risk,
                        )
                    )

                    self.logger.info(
                        "Adaptive Trust Result: "
                        f"WIFI | "
                        f"{adaptive_trust_result['ssid']} | "
                        f"Trust="
                        f"{adaptive_trust_result['trust_score']}/100 | "
                        f"Confidence="
                        f"{adaptive_trust_result['confidence']}% | "
                        f"Level="
                        f"{adaptive_trust_result['trust_level']}"
                    )

                # ==================================
                # Decision Engine
                # ==================================

                decision_result = (
                    self.decision_engine.decide(
                        event,
                        risk_result,
                        adaptive_trust_result,
                    )
                )

                # ==================================
                # Response Engine
                # ==================================

                response_result = (
                    self.response_engine.execute(
                        event,
                        decision_result,
                    )
                )

                # ==================================
                # Verification Engine
                # ==================================

                verification_result = (
                    self.verification_engine.verify(
                        event,
                        response_result,
                    )
                )

                # ==================================
                # Threat Memory
                # ==================================

                self.threat_memory.record(
                    event,
                    shadow_result,
                    trajectory_result,
                    risk_result,
                    decision_result,
                    response_result,
                    verification_result,
                )

                # ==================================
                # Security DNA
                # ==================================

                self.security_dna.update(
                    event
                )

                # ==================================
                # Complete Event
                # ==================================

                self.event_queue.task_done()

                self.logger.info(
                    f"Event stored: "
                    f"{event.event_id}"
                )

            except Empty:
                # ==================================
                # Normal queue timeout
                # ==================================
                # No event arrived within the
                # timeout period. This is normal.
                # Do not log it as an error.
                continue

            except Exception:
                # ==================================
                # Real processing error
                # ==================================
                # Print the complete traceback so
                # the actual problem can be found.
                self.logger.exception(
                    "Event worker failed while "
                    "processing an event."
                )

                # Continue processing future events.
                continue

    @staticmethod
    def _extract_risk(
        risk_result,
    ) -> int:
        """
        Safely extract the current threat risk
        from the Risk Engine result.
        """

        if not isinstance(
            risk_result,
            dict,
        ):
            return 0

        possible_keys = (
            "threat_risk",
            "risk",
            "risk_score",
            "score",
        )

        for key in possible_keys:
            value = risk_result.get(key)

            if value is None:
                continue

            try:
                return max(
                    0,
                    min(
                        100,
                        int(float(value)),
                    ),
                )
            except (
                TypeError,
                ValueError,
            ):
                continue

        return 0

    def stop(self):
        """Stop the AEGIS-X agent safely."""

        if not self.running:
            return

        self.logger.info(
            "Stopping AEGIS-X agent..."
        )

        # ==========================================
        # Stop collectors
        # ==========================================

        self.process_collector.stop()
        self.file_collector.stop()
        self.network_collector.stop()
        self.device_collector.stop()
        self.wifi_collector.stop()

        # ==========================================
        # Stop agent loop
        # ==========================================

        self.running = False

        # ==========================================
        # Wait for threads
        # ==========================================

        if self.worker_thread:
            self.worker_thread.join(
                timeout=3
            )

        if self.collector_thread:
            self.collector_thread.join(
                timeout=3
            )

        if self.file_collector_thread:
            self.file_collector_thread.join(
                timeout=3
            )

        if self.network_collector_thread:
            self.network_collector_thread.join(
                timeout=3
            )

        if self.device_collector_thread:
            self.device_collector_thread.join(
                timeout=3
            )

        if self.wifi_collector_thread:
            self.wifi_collector_thread.join(
                timeout=3
            )

        self.logger.info(
            "AEGIS-X agent stopped."
        )