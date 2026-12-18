import json
import subprocess
import time

from agent.config.settings import DEVICE_SCAN_INTERVAL
from agent.events.event_model import SecurityEvent


class DeviceCollector:
    """
    Monitors connected USB and Bluetooth devices on Windows.
    """

    def __init__(self, event_queue, logger):
        self.event_queue = event_queue
        self.logger = logger

        self.running = False
        self.known_devices = {}

    def start(self):
        """Start device monitoring."""

        self.running = True

        # Establish the initial baseline.
        self.known_devices = self._get_current_devices()

        self.logger.info(
            f"Device collector started. "
            f"Tracking {len(self.known_devices)} devices."
        )

        while self.running:
            try:
                current_devices = self._get_current_devices()

                # Newly detected devices
                for device_id, device in current_devices.items():
                    if device_id not in self.known_devices:
                        self._handle_device_event(
                            "DEVICE_CONNECTED",
                            device,
                        )

                # Devices no longer present
                for device_id, device in self.known_devices.items():
                    if device_id not in current_devices:
                        self._handle_device_event(
                            "DEVICE_DISCONNECTED",
                            device,
                        )

                self.known_devices = current_devices

                time.sleep(DEVICE_SCAN_INTERVAL)

            except Exception as error:
                self.logger.error(
                    f"Device collector error: {error}"
                )

                time.sleep(DEVICE_SCAN_INTERVAL)

    def stop(self):
        """Stop device monitoring."""

        self.running = False

        self.logger.info(
            "Device collector stopped."
        )

    def _get_current_devices(self):
        """
        Get currently present USB and Bluetooth devices
        using Windows Plug-and-Play information.
        """

        command = (
            "Get-PnpDevice -PresentOnly | "
            "Where-Object { "
            "$_.Class -eq 'USB' -or "
            "$_.Class -eq 'Bluetooth' -or "
            "$_.InstanceId -like 'USB\\*' -or "
            "$_.InstanceId -like 'BTH\\*' "
            "} | "
            "Select-Object Status,Class,FriendlyName,InstanceId | "
            "ConvertTo-Json -Compress"
        )

        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    command,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode != 0:
                self.logger.error(
                    f"Device query failed: "
                    f"{result.stderr.strip()}"
                )
                return {}

            output = result.stdout.strip()

            if not output:
                return {}

            parsed = json.loads(output)

            # PowerShell returns a dictionary instead of
            # a list when there is only one device.
            if isinstance(parsed, dict):
                parsed = [parsed]

            devices = {}

            for device in parsed:
                instance_id = device.get("InstanceId")

                if not instance_id:
                    continue

                devices[instance_id] = {
                    "status": device.get("Status"),
                    "class": device.get("Class"),
                    "friendly_name": device.get("FriendlyName"),
                    "instance_id": instance_id,
                }

            return devices

        except subprocess.TimeoutExpired:
            self.logger.error(
                "Device query timed out."
            )
            return {}

        except json.JSONDecodeError:
            self.logger.error(
                "Could not parse Windows device information."
            )
            return {}

        except Exception as error:
            self.logger.error(
                f"Failed to query devices: {error}"
            )
            return {}

    def _handle_device_event(self, event_type, device):
        """Create and queue a device security event."""

        event = SecurityEvent(
            event_type=event_type,
            source="DEVICE_COLLECTOR",
            data=device,
        )

        self.event_queue.put(event)

        self.logger.info(
            f"Device event detected: "
            f"{event_type} | "
            f"{device.get('friendly_name')}"
        )