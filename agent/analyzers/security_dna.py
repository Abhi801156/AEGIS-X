import json
from collections import Counter
from pathlib import Path

from agent.events.event_model import SecurityEvent


class SecurityDNA:
    """
    Learns a baseline of normal activity for this computer.

    Security DNA is a baseline/profile component.
    It does not determine whether an event is malicious.
    """

    def __init__(self, profile_path: Path, logger):
        self.profile_path = Path(profile_path)
        self.logger = logger

        self.processes = Counter()
        self.executable_paths = Counter()
        self.network_destinations = Counter()
        self.network_ports = Counter()
        self.wifi_networks = Counter()
        self.devices = Counter()
        self.event_types = Counter()

        self.learning_enabled = True

        self._load()

    def update(self, event: SecurityEvent):
        """
        Learn from an observed event.
        """

        if not self.learning_enabled:
            return

        self.event_types[event.event_type] += 1

        data = event.data or {}

        # -----------------------------
        # Process events
        # -----------------------------

        if event.event_type == "PROCESS_STARTED":
            process_name = data.get("process_name")
            executable_path = data.get("executable_path")

            if process_name:
                self.processes[process_name] += 1

            if executable_path:
                self.executable_paths[executable_path] += 1

        # -----------------------------
        # Network events
        # -----------------------------

        elif event.event_type == "NETWORK_CONNECTION":
            remote_address = data.get("remote_address")
            remote_port = data.get("remote_port")

            if remote_address:
                self.network_destinations[remote_address] += 1

            if remote_port is not None:
                self.network_ports[str(remote_port)] += 1

        # -----------------------------
        # Wi-Fi events
        # -----------------------------

        elif event.event_type in {
            "WIFI_CONNECTED",
            "WIFI_CHANGED",
        }:
            current = data.get("current")

            if isinstance(current, dict):
                ssid = current.get("ssid")

                if ssid:
                    self.wifi_networks[ssid] += 1

        # -----------------------------
        # Device events
        # -----------------------------

        elif event.event_type in {
            "DEVICE_CONNECTED",
            "DEVICE_DISCONNECTED",
        }:
            friendly_name = data.get("friendly_name")

            if friendly_name:
                self.devices[friendly_name] += 1

        self.save()

    def save(self):
        """Persist the Security DNA profile."""

        profile = {
            "processes": dict(self.processes),
            "executable_paths": dict(self.executable_paths),
            "network_destinations": dict(
                self.network_destinations
            ),
            "network_ports": dict(self.network_ports),
            "wifi_networks": dict(self.wifi_networks),
            "devices": dict(self.devices),
            "event_types": dict(self.event_types),
        }

        self.profile_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with open(
                self.profile_path,
                "w",
                encoding="utf-8",
            ) as file:
                json.dump(
                    profile,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                f"Failed to save Security DNA: {error}"
            )

    def _load(self):
        """Load an existing Security DNA profile."""

        if not self.profile_path.exists():
            self.logger.info(
                "No existing Security DNA profile found."
            )
            return

        try:
            with open(
                self.profile_path,
                "r",
                encoding="utf-8",
            ) as file:
                profile = json.load(file)

            self.processes.update(
                profile.get("processes", {})
            )

            self.executable_paths.update(
                profile.get("executable_paths", {})
            )

            self.network_destinations.update(
                profile.get(
                    "network_destinations",
                    {},
                )
            )

            self.network_ports.update(
                profile.get(
                    "network_ports",
                    {},
                )
            )

            self.wifi_networks.update(
                profile.get(
                    "wifi_networks",
                    {},
                )
            )

            self.devices.update(
                profile.get(
                    "devices",
                    {},
                )
            )

            self.event_types.update(
                profile.get(
                    "event_types",
                    {},
                )
            )

            self.logger.info(
                "Security DNA profile loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:
            self.logger.error(
                f"Failed to load Security DNA: {error}"
            )

    def get_summary(self):
        """Return a compact summary of the baseline."""

        return {
            "known_processes": len(self.processes),
            "known_executable_paths": len(
                self.executable_paths
            ),
            "known_network_destinations": len(
                self.network_destinations
            ),
            "known_network_ports": len(
                self.network_ports
            ),
            "known_wifi_networks": len(
                self.wifi_networks
            ),
            "known_devices": len(self.devices),
            "event_types_seen": len(self.event_types),
        }