from agent.events.event_model import SecurityEvent


class SecurityShadow:
    """
    Represents the expected/known state of the system
    using the Security DNA baseline.

    The Security Shadow detects deviation from learned
    behavior. It does not determine whether something
    is malicious.
    """

    def __init__(self, security_dna, logger):
        self.security_dna = security_dna
        self.logger = logger

    def evaluate(self, event: SecurityEvent) -> dict:
        """
        Evaluate an event against the current Security DNA.

        Returns a structured deviation report.
        """

        data = event.data or {}

        result = {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "deviation_score": 0,
            "deviation_level": "NORMAL",
            "signals": [],
        }

        # --------------------------------
        # Process
        # --------------------------------

        if event.event_type == "PROCESS_STARTED":

            process_name = data.get("process_name")
            executable_path = data.get("executable_path")

            process_known = (
                process_name in self.security_dna.processes
                if process_name
                else False
            )

            path_known = (
                executable_path
                in self.security_dna.executable_paths
                if executable_path
                else False
            )

            if not process_known:
                result["deviation_score"] += 35
                result["signals"].append(
                    "Previously unseen process"
                )

            if executable_path and not path_known:
                result["deviation_score"] += 25
                result["signals"].append(
                    "Previously unseen executable path"
                )

        # --------------------------------
        # Network
        # --------------------------------

        elif event.event_type == "NETWORK_CONNECTION":

            remote_address = data.get(
                "remote_address"
            )

            remote_port = data.get(
                "remote_port"
            )

            address_known = (
                remote_address
                in self.security_dna.network_destinations
                if remote_address
                else False
            )

            port_known = (
                str(remote_port)
                in self.security_dna.network_ports
                if remote_port is not None
                else False
            )

            if remote_address and not address_known:
                result["deviation_score"] += 30
                result["signals"].append(
                    "Previously unseen network destination"
                )

            if remote_port is not None and not port_known:
                result["deviation_score"] += 10
                result["signals"].append(
                    "Previously unseen network port"
                )

        # --------------------------------
        # Wi-Fi
        # --------------------------------

        elif event.event_type in {
            "WIFI_CONNECTED",
            "WIFI_CHANGED",
        }:

            current = data.get("current")

            if isinstance(current, dict):

                ssid = current.get("ssid")

                if (
                    ssid
                    and ssid not in self.security_dna.wifi_networks
                ):
                    result["deviation_score"] += 30
                    result["signals"].append(
                        "Previously unseen Wi-Fi network"
                    )

        # --------------------------------
        # Device
        # --------------------------------

        elif event.event_type == "DEVICE_CONNECTED":

            friendly_name = data.get(
                "friendly_name"
            )

            if (
                friendly_name
                and friendly_name
                not in self.security_dna.devices
            ):
                result["deviation_score"] += 30
                result["signals"].append(
                    "Previously unseen device"
                )

        # --------------------------------
        # File
        # --------------------------------

        elif event.event_type in {
            "FILE_CREATED",
            "FILE_MODIFIED",
            "FILE_DELETED",
            "FILE_MOVED",
        }:

            # File events currently provide path-level
            # context. Deeper file baselining will be
            # added later.
            result["signals"].append(
                "File activity observed"
            )

        # --------------------------------
        # Classify deviation
        # --------------------------------

        score = min(
            result["deviation_score"],
            100,
        )

        result["deviation_score"] = score

        if score >= 60:
            result["deviation_level"] = "HIGH"

        elif score >= 30:
            result["deviation_level"] = "MEDIUM"

        else:
            result["deviation_level"] = "LOW"

        self.logger.info(
            f"Security Shadow: "
            f"{event.event_type} | "
            f"Deviation={score} | "
            f"Level={result['deviation_level']}"
        )

        return result