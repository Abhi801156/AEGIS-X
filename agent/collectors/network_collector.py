import time

import psutil

from agent.config.settings import PROCESS_SCAN_INTERVAL
from agent.events.event_model import SecurityEvent


class NetworkCollector:
    """
    Monitors active network connections and generates
    AEGIS-X security events.
    """

    def __init__(self, event_queue, logger):
        self.event_queue = event_queue
        self.logger = logger

        self.running = False
        self.known_connections = set()

    def start(self):
        """Start network monitoring."""

        self.running = True

        self.known_connections = self._get_current_connections()

        self.logger.info(
            f"Network collector started. "
            f"Tracking {len(self.known_connections)} connections."
        )

        while self.running:
            try:
                current_connections = self._get_current_connections()

                new_connections = (
                    current_connections - self.known_connections
                )

                for connection in new_connections:
                    self._handle_new_connection(connection)

                self.known_connections = current_connections

                time.sleep(PROCESS_SCAN_INTERVAL)

            except Exception as error:
                self.logger.error(
                    f"Network collector error: {error}"
                )

                time.sleep(PROCESS_SCAN_INTERVAL)

    def stop(self):
        """Stop network monitoring."""

        self.running = False

        self.logger.info(
            "Network collector stopped."
        )

    def _get_current_connections(self):
        """
        Return a set containing currently active
        network connection information.
        """

        connections = set()

        for connection in psutil.net_connections(
            kind="inet"
        ):
            try:
                if not connection.raddr:
                    continue

                local_address = (
                    connection.laddr.ip
                    if connection.laddr
                    else None
                )

                local_port = (
                    connection.laddr.port
                    if connection.laddr
                    else None
                )

                remote_address = (
                    connection.raddr.ip
                    if connection.raddr
                    else None
                )

                remote_port = (
                    connection.raddr.port
                    if connection.raddr
                    else None
                )

                connection_key = (
                    connection.pid,
                    local_address,
                    local_port,
                    remote_address,
                    remote_port,
                    connection.status,
                )

                connections.add(connection_key)

            except Exception:
                continue

        return connections

    def _handle_new_connection(self, connection):
        """Create an event for a newly detected connection."""

        try:
            (
                pid,
                local_address,
                local_port,
                remote_address,
                remote_port,
                status,
            ) = connection

            process_name = None

            if pid is not None:
                try:
                    process_name = psutil.Process(pid).name()

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                ):
                    process_name = None

            event = SecurityEvent(
                event_type="NETWORK_CONNECTION",
                source="NETWORK_COLLECTOR",
                data={
                    "pid": pid,
                    "process_name": process_name,
                    "local_address": local_address,
                    "local_port": local_port,
                    "remote_address": remote_address,
                    "remote_port": remote_port,
                    "status": status,
                },
            )

            self.event_queue.put(event)

            self.logger.info(
                f"Network connection detected: "
                f"{process_name} "
                f"({local_address}:{local_port} -> "
                f"{remote_address}:{remote_port})"
            )

        except Exception as error:
            self.logger.error(
                f"Failed to process network connection: "
                f"{error}"
            )