import json
from datetime import datetime, timezone
from pathlib import Path

import psutil


class VerificationEngine:
    """
    Verifies the outcome of a response action.

    The initial version verifies supported,
    observable outcomes without modifying the system.
    """

    def __init__(
        self,
        history_path: Path,
        logger,
    ):
        self.history_path = Path(history_path)
        self.logger = logger

        self.history = []

        self._load()

    def verify(
        self,
        event,
        response_result,
    ):
        action = response_result.get(
            "requested_action",
            "ALLOW",
        )

        status = response_result.get(
            "status",
            "UNKNOWN",
        )

        result = {
            "verification_id": self._generate_id(),
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "event_id": event.event_id,
            "action": action,
            "response_status": status,
            "verification_status": "NOT_REQUIRED",
            "checks": [],
        }

        if action == "ALLOW":
            result["verification_status"] = "CONFIRMED"

            result["checks"].append(
                {
                    "check": "No intervention",
                    "status": "CONFIRMED",
                }
            )

        elif action == "MONITOR":
            result["verification_status"] = "CONFIRMED"

            result["checks"].append(
                {
                    "check": "Monitoring continued",
                    "status": "CONFIRMED",
                }
            )

        elif action == "WARN":
            result["verification_status"] = "RECORDED"

            result["checks"].append(
                {
                    "check": "Warning decision recorded",
                    "status": "RECORDED",
                }
            )

        elif action == "ASK_USER":
            result["verification_status"] = "PENDING"

            result["checks"].append(
                {
                    "check": "User approval",
                    "status": "PENDING",
                }
            )

        elif action == "TERMINATE":
            result = self._verify_termination(
                event,
                response_result,
                result,
            )

        elif action == "QUARANTINE":
            result["verification_status"] = (
                "PENDING"
            )

            result["checks"].append(
                {
                    "check": "Quarantine result",
                    "status": "PENDING",
                }
            )

        self.history.append(result)
        self.history = self.history[-500:]

        self._save()

        self.logger.info(
            "Verification Engine: "
            f"Action={action} | "
            f"Status={result['verification_status']}"
        )

        return result

    def _verify_termination(
        self,
        event,
        response_result,
        result,
    ):
        """
        Verify whether a process is no longer running.

        In DRY_RUN mode, no process was actually
        terminated, so the result remains simulated.
        """

        data = event.data or {}

        pid = data.get("pid")

        if response_result.get("mode") == "DRY_RUN":
            result["verification_status"] = "SIMULATED"

            result["checks"].append(
                {
                    "check": "Process termination",
                    "status": (
                        "NOT EXECUTED "
                        "(DRY_RUN)"
                    ),
                    "pid": pid,
                }
            )

            return result

        if pid is None:
            result["verification_status"] = (
                "UNVERIFIABLE"
            )

            result["checks"].append(
                {
                    "check": "Process PID",
                    "status": "MISSING",
                }
            )

            return result

        try:
            exists = psutil.pid_exists(pid)

            if exists:
                result["verification_status"] = (
                    "FAILED"
                )

                result["checks"].append(
                    {
                        "check": "Process no longer running",
                        "status": "FAILED",
                        "pid": pid,
                    }
                )

            else:
                result["verification_status"] = (
                    "SUCCESS"
                )

                result["checks"].append(
                    {
                        "check": "Process no longer running",
                        "status": "PASSED",
                        "pid": pid,
                    }
                )

        except Exception as error:
            result["verification_status"] = (
                "ERROR"
            )

            result["checks"].append(
                {
                    "check": "Process verification",
                    "status": "ERROR",
                    "error": str(error),
                }
            )

        return result

    @staticmethod
    def _generate_id():
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d%H%M%S%f")

        return f"VERIFY-{timestamp}"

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
                f"Failed to save verification history: {error}"
            )

    def _load(self):
        if not self.history_path.exists():
            self.logger.info(
                "No existing Verification history found."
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
                "Verification history loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:
            self.logger.error(
                f"Failed to load verification history: {error}"
            )