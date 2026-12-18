import re
import subprocess
import time

from agent.events.event_model import SecurityEvent


class WifiCollector:
    """
    Monitors the currently connected Wi-Fi network on Windows.

    The collector:
    - detects Wi-Fi connection and disconnection
    - detects changes between SSIDs/BSSIDs
    - captures signal/channel/authentication information
    - emits an initial WIFI_CONNECTED event when the agent
      starts while a Wi-Fi connection already exists
    """

    def __init__(
        self,
        event_queue,
        logger,
        scan_interval=10,
    ):
        self.event_queue = event_queue
        self.logger = logger
        self.scan_interval = scan_interval

        self.running = False
        self.previous_state = None

    def start(self):
        """Start Wi-Fi monitoring."""

        self.running = True

        # --------------------------------------------------
        # Initial Wi-Fi state
        # --------------------------------------------------

        initial_state = self._get_wifi_state()

        self.previous_state = initial_state

        if initial_state:
            ssid = initial_state.get("ssid") or "Unknown Wi-Fi"

            self.logger.info(
                f"Wi-Fi collector started. "
                f"Connected to: {ssid}"
            )

            # Important:
            # Emit the current connection immediately so that
            # Adaptive Trust and the dashboard know which
            # network is active even if the Wi-Fi was connected
            # before AEGIS-X started.
            self._emit_wifi_event(
                event_type="WIFI_CONNECTED",
                previous=None,
                current=initial_state,
            )

        else:
            self.logger.info(
                "Wi-Fi collector started. "
                "No active Wi-Fi connection detected."
            )

        # --------------------------------------------------
        # Continuous monitoring
        # --------------------------------------------------

        while self.running:
            try:
                current_state = self._get_wifi_state()

                if self._connection_changed(
                    self.previous_state,
                    current_state,
                ):
                    self._handle_state_change(
                        self.previous_state,
                        current_state,
                    )

                # Always keep the latest state.
                #
                # This allows signal/channel information to
                # remain current without creating a new
                # security event for every signal fluctuation.
                self.previous_state = current_state

                time.sleep(self.scan_interval)

            except Exception as error:
                self.logger.error(
                    f"Wi-Fi collector error: {error}"
                )

                time.sleep(self.scan_interval)

    def stop(self):
        """Stop Wi-Fi monitoring."""

        self.running = False

        self.logger.info(
            "Wi-Fi collector stopped."
        )

    # ======================================================
    # Wi-Fi State Detection
    # ======================================================

    def _get_wifi_state(self):
        """
        Read the current Wi-Fi connection information
        using Windows netsh.
        """

        try:
            result = subprocess.run(
                [
                    "netsh",
                    "wlan",
                    "show",
                    "interfaces",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=10,
            )

            if result.returncode != 0:
                return None

            output = result.stdout

            if not output.strip():
                return None

            # --------------------------------------------------
            # State
            # --------------------------------------------------

            state_match = re.search(
                r"^\s*State\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            if not state_match:
                return None

            state = (
                state_match
                .group(1)
                .strip()
            )

            if state.lower() != "connected":
                return None

            # --------------------------------------------------
            # SSID
            # --------------------------------------------------

            ssid_match = re.search(
                r"^\s*SSID\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # BSSID
            # --------------------------------------------------

            bssid_match = re.search(
                r"^\s*BSSID\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # Signal
            # --------------------------------------------------

            signal_match = re.search(
                r"^\s*Signal\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # Channel
            # --------------------------------------------------

            channel_match = re.search(
                r"^\s*Channel\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # Authentication
            # --------------------------------------------------

            authentication_match = re.search(
                r"^\s*Authentication\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # Radio Type
            # --------------------------------------------------

            radio_match = re.search(
                r"^\s*Radio type\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            # --------------------------------------------------
            # Profile
            # --------------------------------------------------

            profile_match = re.search(
                r"^\s*Profile\s*:\s*(.+)$",
                output,
                re.MULTILINE,
            )

            ssid = (
                ssid_match.group(1).strip()
                if ssid_match
                else None
            )

            bssid = (
                bssid_match.group(1).strip()
                if bssid_match
                else None
            )

            return {
                "state": state,
                "ssid": ssid,
                "bssid": bssid,
                "signal": (
                    signal_match.group(1).strip()
                    if signal_match
                    else None
                ),
                "channel": (
                    channel_match.group(1).strip()
                    if channel_match
                    else None
                ),
                "authentication": (
                    authentication_match.group(1).strip()
                    if authentication_match
                    else None
                ),
                "radio_type": (
                    radio_match.group(1).strip()
                    if radio_match
                    else None
                ),
                "profile": (
                    profile_match.group(1).strip()
                    if profile_match
                    else None
                ),
            }

        except subprocess.TimeoutExpired:
            self.logger.error(
                "Wi-Fi query timed out."
            )

            return None

        except Exception as error:
            self.logger.error(
                f"Failed to query Wi-Fi state: {error}"
            )

            return None

    # ======================================================
    # Connection Identity
    # ======================================================

    def _connection_key(self, state):
        """
        Return the fields that identify the actual Wi-Fi
        connection.

        Signal, channel, and radio type are intentionally
        excluded because they can change while staying on
        the same network.
        """

        if not state:
            return None

        return (
            state.get("state"),
            state.get("ssid"),
            state.get("bssid"),
        )

    def _connection_changed(
        self,
        previous,
        current,
    ):
        """
        Determine whether the actual Wi-Fi connection
        changed.
        """

        return (
            self._connection_key(previous)
            != self._connection_key(current)
        )

    # ======================================================
    # Event Handling
    # ======================================================

    def _handle_state_change(
        self,
        previous,
        current,
    ):
        """Generate an event when the Wi-Fi connection changes."""

        # --------------------------------------------------
        # Disconnected → Connected
        # --------------------------------------------------

        if previous is None and current is not None:
            event_type = "WIFI_CONNECTED"

        # --------------------------------------------------
        # Connected → Disconnected
        # --------------------------------------------------

        elif previous is not None and current is None:
            event_type = "WIFI_DISCONNECTED"

        # --------------------------------------------------
        # One Wi-Fi → Another Wi-Fi
        # --------------------------------------------------

        else:
            event_type = "WIFI_CHANGED"

        self._emit_wifi_event(
            event_type=event_type,
            previous=previous,
            current=current,
        )

    # ======================================================
    # Event Creation
    # ======================================================

    def _emit_wifi_event(
        self,
        event_type,
        previous,
        current,
    ):
        """Create and enqueue a Wi-Fi security event."""

        data = {
            "previous": previous,
            "current": current,

            # Convenience fields.
            #
            # These make it easier for Adaptive Trust,
            # the API and the dashboard to identify the
            # active Wi-Fi without repeatedly traversing
            # nested structures.
            "ssid": (
                current.get("ssid")
                if current
                else None
            ),
            "bssid": (
                current.get("bssid")
                if current
                else None
            ),
            "signal": (
                current.get("signal")
                if current
                else None
            ),
            "channel": (
                current.get("channel")
                if current
                else None
            ),
            "authentication": (
                current.get("authentication")
                if current
                else None
            ),
            "radio_type": (
                current.get("radio_type")
                if current
                else None
            ),
            "profile": (
                current.get("profile")
                if current
                else None
            ),
        }

        event = SecurityEvent(
            event_type=event_type,
            source="WIFI_COLLECTOR",
            data=data,
        )

        self.event_queue.put(event)

        # --------------------------------------------------
        # Logging
        # --------------------------------------------------

        if event_type == "WIFI_CONNECTED":
            ssid = (
                current.get("ssid")
                if current
                else "Unknown Wi-Fi"
            )

            self.logger.info(
                f"Wi-Fi connected: {ssid}"
            )

        elif event_type == "WIFI_DISCONNECTED":
            previous_ssid = (
                previous.get("ssid")
                if previous
                else "Unknown Wi-Fi"
            )

            self.logger.info(
                f"Wi-Fi disconnected: {previous_ssid}"
            )

        else:
            old_ssid = (
                previous.get("ssid")
                if previous
                else "None"
            )

            new_ssid = (
                current.get("ssid")
                if current
                else "None"
            )

            self.logger.info(
                f"Wi-Fi changed: "
                f"{old_ssid} → {new_ssid}"
            )