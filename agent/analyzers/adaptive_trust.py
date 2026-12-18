import json
from datetime import datetime, timezone
from pathlib import Path


class AdaptiveTrustEngine:
    """
    Maintains contextual trust profiles for devices
    and Wi-Fi networks.

    The engine is explainable and history-based.
    It does not block, disconnect, delete, or perform
    destructive actions.
    """

    def __init__(
        self,
        profile_path: Path,
        logger,
    ):
        self.profile_path = Path(profile_path)
        self.logger = logger

        self.profiles = {
            "devices": {},
            "wifi": {},
        }

        self._load()

    # ==========================================================
    # DEVICE TRUST
    # ==========================================================

    def evaluate_device(
        self,
        event,
        current_risk: int = 0,
    ) -> dict:
        data = event.data or {}

        name = self._first_value(
            data,
            [
                "device_name",
                "name",
                "friendly_name",
                "description",
            ],
            default="Unknown Device",
        )

        device_id = self._first_value(
            data,
            [
                "device_id",
                "device_key",
                "hardware_id",
                "instance_id",
                "id",
            ],
            default=name,
        )

        profile_key = str(device_id)

        profile = self.profiles["devices"].get(
            profile_key
        )

        previously_seen = profile is not None

        if profile is None:
            profile = {
                "name": name,
                "device_id": profile_key,
                "first_seen": self._now(),
                "last_seen": self._now(),
                "observations": 0,
                "allowed_count": 0,
                "risk_history": [],
            }

        profile["name"] = name
        profile["device_id"] = profile_key
        profile["last_seen"] = self._now()

        profile["observations"] = (
            int(profile.get("observations", 0)) + 1
        )

        if event.event_type == "DEVICE_CONNECTED":
            profile["allowed_count"] = (
                int(
                    profile.get(
                        "allowed_count",
                        0,
                    )
                )
                + 1
            )

        if "risk_history" not in profile:
            profile["risk_history"] = []

        profile["risk_history"].append(
            int(current_risk)
        )

        profile["risk_history"] = (
            profile["risk_history"][-20:]
        )

        trust_score = 50
        reasons = []

        # Previously seen device
        if previously_seen:
            trust_score += 25
            reasons.append(
                "Device has been observed before."
            )
        else:
            trust_score -= 10
            reasons.append(
                "Device is newly observed."
            )

        # Observation history
        observation_bonus = min(
            profile["observations"] * 3,
            15,
        )

        trust_score += observation_bonus

        if observation_bonus:
            reasons.append(
                "Observation history contributes "
                f"+{observation_bonus} trust."
            )

        # Current threat risk
        risk_penalty = min(
            int(current_risk * 0.30),
            30,
        )

        trust_score -= risk_penalty

        if risk_penalty:
            reasons.append(
                "Current security risk reduces "
                f"trust by {risk_penalty}."
            )

        trust_score = max(
            0,
            min(
                100,
                round(trust_score),
            ),
        )

        confidence = self._confidence(
            profile["observations"]
        )

        trust_level = self._trust_level(
            trust_score
        )

        profile["last_trust_score"] = (
            trust_score
        )

        profile["last_confidence"] = (
            confidence
        )

        profile["trust_level"] = (
            trust_level
        )

        self.profiles["devices"][
            profile_key
        ] = profile

        self._save()

        result = {
            "entity_type": "DEVICE",
            "entity_id": profile_key,
            "name": name,
            "trust_score": trust_score,
            "confidence": confidence,
            "trust_level": trust_level,
            "previously_seen": previously_seen,
            "is_current": profile.get(
                "is_current",
                False,
            ),
            "last_seen": profile.get(
                "last_seen"
            ),
            "observations": profile[
                "observations"
            ],
            "reasons": reasons,
        }

        self.logger.info(
            "Adaptive Trust: "
            f"DEVICE | {name} | "
            f"Trust={trust_score}/100 | "
            f"Confidence={confidence}% | "
            f"Level={trust_level}"
        )

        return result

    # ==========================================================
    # WIFI TRUST
    # ==========================================================

    def evaluate_wifi(
        self,
        event,
        current_risk: int = 0,
    ) -> dict:
        data = event.data or {}

        # ------------------------------------------------------
        # Extract Wi-Fi information.
        #
        # The Wi-Fi collector may store information directly:
        #
        #   data["ssid"]
        #
        # or inside nested structures such as:
        #
        #   data["current"]["ssid"]
        #   data["wifi"]["ssid"]
        #   data["details"]["ssid"]
        #
        # This method checks all of them.
        # ------------------------------------------------------

        ssid = self._extract_wifi_value(
            data,
            [
                "ssid",
                "network_name",
                "wifi_name",
                "network",
                "name",
            ],
            default="Unknown Wi-Fi",
        )

        bssid = self._extract_wifi_value(
            data,
            [
                "bssid",
                "mac",
                "mac_address",
                "access_point",
                "access_point_mac",
            ],
            default="",
        )

        authentication = self._extract_wifi_value(
            data,
            [
                "authentication",
                "auth",
                "security",
                "security_type",
                "encryption",
            ],
            default="",
        )

        # ------------------------------------------------------
        # Normalize values
        # ------------------------------------------------------

        ssid = self._clean_string(
            ssid,
            default="Unknown Wi-Fi",
        )

        bssid = self._clean_string(
            bssid,
            default="",
        )

        authentication = self._clean_string(
            authentication,
            default="",
        )

        # ------------------------------------------------------
        # Create stable profile key
        # ------------------------------------------------------

        profile_key = (
            f"{ssid}|{bssid}"
            if bssid
            else str(ssid)
        )

        profile = self.profiles["wifi"].get(
            profile_key
        )

        previously_seen = profile is not None

        if profile is None:
            profile = {
                "ssid": ssid,
                "bssid": bssid,
                "authentication": authentication,
                "first_seen": self._now(),
                "last_seen": self._now(),
                "observations": 0,
                "risk_history": [],
            }

        # ------------------------------------------------------
        # Update profile
        # ------------------------------------------------------

        profile["ssid"] = ssid
        profile["bssid"] = bssid

        if authentication:
            profile["authentication"] = (
                authentication
            )

        profile["last_seen"] = self._now()

        profile["observations"] = (
            int(profile.get("observations", 0))
            + 1
        )

        if "risk_history" not in profile:
            profile["risk_history"] = []

        profile["risk_history"].append(
            int(current_risk)
        )

        profile["risk_history"] = (
            profile["risk_history"][-20:]
        )

        # ======================================================
        # TRUST CALCULATION
        # ======================================================

        trust_score = 50
        reasons = []

        # Previously observed network
        if previously_seen:
            trust_score += 25

            reasons.append(
                "Wi-Fi network has been "
                "observed before."
            )
        else:
            trust_score -= 10

            reasons.append(
                "Wi-Fi network is newly observed."
            )

        # Authentication
        auth_upper = authentication.upper()

        if auth_upper:
            if "WPA3" in auth_upper:
                trust_score += 10

                reasons.append(
                    "WPA3 authentication was reported."
                )

            elif "WPA2" in auth_upper:
                trust_score += 5

                reasons.append(
                    "WPA2 authentication was reported."
                )

            elif (
                "OPEN" in auth_upper
                or "NONE" in auth_upper
            ):
                trust_score -= 15

                reasons.append(
                    "Open authentication was reported."
                )

        # Observation history
        observation_bonus = min(
            profile["observations"] * 3,
            15,
        )

        trust_score += observation_bonus

        if observation_bonus:
            reasons.append(
                "Observation history contributes "
                f"+{observation_bonus} trust."
            )

        # Current threat risk
        risk_penalty = min(
            int(current_risk * 0.30),
            30,
        )

        trust_score -= risk_penalty

        if risk_penalty:
            reasons.append(
                "Current security risk reduces "
                f"trust by {risk_penalty}."
            )

        # Clamp score
        trust_score = max(
            0,
            min(
                100,
                round(trust_score),
            ),
        )

        confidence = self._confidence(
            profile["observations"]
        )

        trust_level = self._trust_level(
            trust_score
        )

        profile["last_trust_score"] = (
            trust_score
        )

        profile["last_confidence"] = (
            confidence
        )

        profile["trust_level"] = (
            trust_level
        )

        # ------------------------------------------------------
        # Current network state
        # ------------------------------------------------------

        # A Wi-Fi profile represents a network observed over time.
        # Track which profile is currently active without deleting
        # historical profiles.
        if event.event_type in (
            "WIFI_CONNECTED",
            "WIFI_CHANGED",
        ):
            for existing_profile in self.profiles["wifi"].values():
                if isinstance(existing_profile, dict):
                    existing_profile["is_current"] = False

            profile["is_current"] = True

        elif event.event_type == "WIFI_DISCONNECTED":
            profile["is_current"] = False

        profile["last_seen"] = self._now()

        # ------------------------------------------------------
        # Save profile
        # ------------------------------------------------------

        self.profiles["wifi"][
            profile_key
        ] = profile

        # Keep the most recently observed Wi-Fi profiles first.
        # This is important because the dashboard displays the
        # first six profiles.
        self.profiles["wifi"] = dict(
            sorted(
                self.profiles["wifi"].items(),
                key=lambda item: (
                    item[1].get("last_seen", "")
                    if isinstance(item[1], dict)
                    else ""
                ),
                reverse=True,
            )
        )

        self._save()

        # ------------------------------------------------------
        # Result returned to agent
        # ------------------------------------------------------

        result = {
            "entity_type": "WIFI",
            "entity_id": profile_key,
            "ssid": ssid,
            "bssid": bssid,
            "authentication": authentication,
            "trust_score": trust_score,
            "confidence": confidence,
            "trust_level": trust_level,
            "previously_seen": previously_seen,
            "observations": profile[
                "observations"
            ],
            "reasons": reasons,
        }

        self.logger.info(
            "Adaptive Trust: "
            f"WIFI | {ssid} | "
            f"BSSID={bssid or 'N/A'} | "
            f"Trust={trust_score}/100 | "
            f"Confidence={confidence}% | "
            f"Level={trust_level}"
        )

        return result

    # ==========================================================
    # PROFILE ACCESS
    # ==========================================================

    def get_device_profiles(self):
        return self.profiles["devices"]

    def get_wifi_profiles(self):
        return self.profiles["wifi"]

    # ==========================================================
    # WIFI EXTRACTION
    # ==========================================================

    def _extract_wifi_value(
        self,
        data: dict,
        keys: list,
        default=None,
    ):
        """
        Search for Wi-Fi values both at the top level
        and inside commonly used nested event structures.
        """

        # First check top-level values
        value = self._first_value(
            data,
            keys,
            default=None,
        )

        if value not in (
            None,
            "",
        ):
            return value

        # Check common nested structures
        nested_candidates = [
            data.get("current"),
            data.get("wifi"),
            data.get("network"),
            data.get("details"),
            data.get("connection"),
            data.get("wifi_info"),
            data.get("network_info"),
        ]

        for nested in nested_candidates:
            if not isinstance(nested, dict):
                continue

            value = self._first_value(
                nested,
                keys,
                default=None,
            )

            if value not in (
                None,
                "",
            ):
                return value

        return default

    # ==========================================================
    # HELPERS
    # ==========================================================

    def _confidence(
        self,
        observations: int,
    ) -> int:
        return min(
            95,
            50 + int(observations) * 5,
        )

    @staticmethod
    def _trust_level(
        score: int,
    ) -> str:
        if score >= 80:
            return "HIGH"

        if score >= 60:
            return "MEDIUM"

        if score >= 40:
            return "LOW"

        return "VERY_LOW"

    @staticmethod
    def _first_value(
        data: dict,
        keys: list,
        default=None,
    ):
        if not isinstance(data, dict):
            return default

        for key in keys:
            value = data.get(key)

            if value not in (
                None,
                "",
            ):
                return value

        return default

    @staticmethod
    def _clean_string(
        value,
        default="",
    ):
        if value is None:
            return default

        value = str(value).strip()

        if not value:
            return default

        return value

    @staticmethod
    def _now():
        return datetime.now(
            timezone.utc
        ).isoformat()

    # ==========================================================
    # STORAGE
    # ==========================================================

    def _save(self):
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
                    self.profiles,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                "Failed to save adaptive trust "
                f"profiles: {error}"
            )

    def _load(self):
        if not self.profile_path.exists():
            self.logger.info(
                "No existing Adaptive Trust "
                "profiles found."
            )
            return

        try:
            with open(
                self.profile_path,
                "r",
                encoding="utf-8",
            ) as file:
                data = json.load(file)

            if isinstance(data, dict):
                devices = data.get(
                    "devices",
                    {},
                )

                wifi = data.get(
                    "wifi",
                    {},
                )

                if isinstance(devices, dict):
                    self.profiles["devices"] = (
                        devices
                    )

                if isinstance(wifi, dict):
                    self.profiles["wifi"] = dict(
                        sorted(
                            wifi.items(),
                            key=lambda item: (
                                item[1].get("last_seen", "")
                                if isinstance(item[1], dict)
                                else ""
                            ),
                            reverse=True,
                        )
                    )

            self.logger.info(
                "Adaptive Trust profiles loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:
            self.logger.error(
                "Failed to load adaptive trust "
                f"profiles: {error}"
            )