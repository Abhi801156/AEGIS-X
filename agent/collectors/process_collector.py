import time
import psutil

from agent.config.settings import PROCESS_SCAN_INTERVAL
from agent.events.event_model import SecurityEvent


class ProcessCollector:
    """
    Monitors running processes and generates events
    when new processes are detected.
    """

    def __init__(self, event_queue, logger):
        self.event_queue = event_queue
        self.logger = logger

        self.running = False
        self.known_processes = set()

    def start(self):
        """Start process monitoring."""

        self.running = True

        self.known_processes = self._get_current_processes()

        self.logger.info(
            f"Process collector started. "
            f"Tracking {len(self.known_processes)} processes."
        )

        while self.running:
            try:
                current_processes = self._get_current_processes()

                new_processes = (
                    current_processes - self.known_processes
                )

                for pid in new_processes:
                    self._handle_new_process(pid)

                self.known_processes = current_processes

                time.sleep(PROCESS_SCAN_INTERVAL)

            except Exception as error:
                self.logger.error(
                    f"Process collector error: {error}"
                )

                time.sleep(PROCESS_SCAN_INTERVAL)

    def stop(self):
        """Stop process monitoring."""

        self.running = False

        self.logger.info(
            "Process collector stopped."
        )

    def _get_current_processes(self):
        """Get currently running process IDs."""

        processes = set()

        for process in psutil.process_iter(["pid"]):
            try:
                pid = process.info["pid"]

                if pid is not None:
                    processes.add(pid)

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
            ):
                continue

        return processes

    def _handle_new_process(self, pid):
        """Collect detailed information about a new process."""

        try:
            process = psutil.Process(pid)

            # -----------------------------
            # Basic information
            # -----------------------------

            process_name = self._safe_get(
                lambda: process.name()
            )

            executable_path = self._safe_get(
                lambda: process.exe()
            )

            parent_pid = self._safe_get(
                lambda: process.ppid()
            )

            # -----------------------------
            # Command line
            # -----------------------------

            command_line = self._safe_get(
                lambda: process.cmdline()
            )

            # -----------------------------
            # User
            # -----------------------------

            username = self._safe_get(
                lambda: process.username()
            )

            # -----------------------------
            # Creation time
            # -----------------------------

            creation_time = self._safe_get(
                lambda: process.create_time()
            )

            # -----------------------------
            # CPU usage
            # -----------------------------

            cpu_percent = self._safe_get(
                lambda: process.cpu_percent(
                    interval=0.1
                )
            )

            # -----------------------------
            # Memory usage
            # -----------------------------

            memory_info = self._safe_get(
                lambda: process.memory_info()
            )

            memory_rss = None

            if memory_info is not None:
                memory_rss = memory_info.rss

            # -----------------------------
            # Create security event
            # -----------------------------

            event = SecurityEvent(
                event_type="PROCESS_STARTED",
                source="PROCESS_COLLECTOR",
                data={
                    "process_name": process_name,
                    "pid": pid,
                    "parent_pid": parent_pid,
                    "executable_path": executable_path,
                    "command_line": command_line,
                    "username": username,
                    "creation_time": creation_time,
                    "cpu_percent": cpu_percent,
                    "memory_rss": memory_rss,
                },
            )

            # Send event to central queue
            self.event_queue.put(event)

            self.logger.info(
                f"New process detected: "
                f"{process_name} (PID: {pid})"
            )

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            # Process may have ended before we
            # could collect its information.
            return

        except Exception as error:
            self.logger.error(
                f"Failed to inspect process "
                f"{pid}: {error}"
            )

    @staticmethod
    def _safe_get(function):
        """
        Safely retrieve process information.

        Some Windows processes restrict access to
        certain information.
        """

        try:
            return function()

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            return None

        except Exception:
            return None