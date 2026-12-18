import json
from pathlib import Path

import networkx as nx

from agent.events.event_model import SecurityEvent


class TrustGraph:
    """
    Builds a relationship graph from AEGIS-X security events.

    The graph represents relationships between:
    processes, files, network destinations,
    devices, and Wi-Fi networks.

    It does not make a threat decision.
    """

    def __init__(self, graph_path: Path, logger):
        self.graph_path = Path(graph_path)
        self.logger = logger

        self.graph = nx.DiGraph()

        self._load()

    def process_event(self, event: SecurityEvent):
        """
        Convert a security event into graph nodes
        and relationships.
        """

        data = event.data or {}

        try:
            if event.event_type == "PROCESS_STARTED":
                self._process_process_event(data)

            elif event.event_type == "NETWORK_CONNECTION":
                self._process_network_event(data)

            elif event.event_type in {
                "FILE_CREATED",
                "FILE_MODIFIED",
                "FILE_DELETED",
                "FILE_MOVED",
            }:
                self._process_file_event(
                    event.event_type,
                    data,
                )

            elif event.event_type in {
                "DEVICE_CONNECTED",
                "DEVICE_DISCONNECTED",
            }:
                self._process_device_event(
                    event.event_type,
                    data,
                )

            elif event.event_type in {
                "WIFI_CONNECTED",
                "WIFI_DISCONNECTED",
                "WIFI_CHANGED",
            }:
                self._process_wifi_event(
                    event.event_type,
                    data,
                )

            self.save()

        except Exception as error:
            self.logger.error(
                f"Trust Graph processing error: {error}"
            )

    # ==========================================
    # Process
    # ==========================================

    def _process_process_event(self, data):
        process_name = data.get("process_name")
        pid = data.get("pid")
        parent_pid = data.get("parent_pid")
        executable_path = data.get("executable_path")

        if not process_name or pid is None:
            return

        process_id = f"process:{pid}"

        self._add_node(
            process_id,
            "process",
            name=process_name,
            pid=pid,
            executable_path=executable_path,
        )

        # Parent-child relationship
        if parent_pid is not None:
            parent_id = f"process:{parent_pid}"

            self._add_node(
                parent_id,
                "process",
                pid=parent_pid,
            )

            self._add_edge(
                parent_id,
                process_id,
                "PARENT_OF",
            )

        # Process -> executable
        if executable_path:
            file_id = f"file:{executable_path}"

            self._add_node(
                file_id,
                "file",
                path=executable_path,
                role="executable",
            )

            self._add_edge(
                process_id,
                file_id,
                "EXECUTES",
            )

    # ==========================================
    # Network
    # ==========================================

    def _process_network_event(self, data):
        pid = data.get("pid")
        process_name = data.get("process_name")

        remote_address = data.get(
            "remote_address"
        )

        remote_port = data.get(
            "remote_port"
        )

        if not remote_address:
            return

        network_id = (
            f"network:{remote_address}:{remote_port}"
        )

        self._add_node(
            network_id,
            "network",
            address=remote_address,
            port=remote_port,
        )

        if pid is not None:
            process_id = f"process:{pid}"

            self._add_node(
                process_id,
                "process",
                name=process_name,
                pid=pid,
            )

            self._add_edge(
                process_id,
                network_id,
                "CONNECTS_TO",
            )

    # ==========================================
    # File
    # ==========================================

    def _process_file_event(self, event_type, data):
        path = data.get("path")

        if not path:
            return

        file_id = f"file:{path}"

        self._add_node(
            file_id,
            "file",
            path=path,
        )

        operation = event_type.replace(
            "FILE_",
            "",
        )

        self._add_edge(
            f"event:{event_type}",
            file_id,
            operation,
        )

    # ==========================================
    # Device
    # ==========================================

    def _process_device_event(self, event_type, data):
        instance_id = data.get(
            "instance_id"
        )

        friendly_name = data.get(
            "friendly_name"
        )

        if not instance_id:
            return

        device_id = f"device:{instance_id}"

        self._add_node(
            device_id,
            "device",
            friendly_name=friendly_name,
            instance_id=instance_id,
            device_class=data.get("class"),
            status=data.get("status"),
        )

        event_node = (
            f"event:{event_type}:{instance_id}"
        )

        self._add_node(
            event_node,
            "device_event",
            event_type=event_type,
        )

        self._add_edge(
            event_node,
            device_id,
            event_type,
        )

    # ==========================================
    # Wi-Fi
    # ==========================================

    def _process_wifi_event(self, event_type, data):
        current = data.get("current")

        if not isinstance(current, dict):
            return

        ssid = current.get("ssid")

        if not ssid:
            return

        wifi_id = f"wifi:{ssid}"

        self._add_node(
            wifi_id,
            "wifi",
            ssid=ssid,
            bssid=current.get("bssid"),
            signal=current.get("signal"),
            authentication=current.get(
                "authentication"
            ),
            radio_type=current.get(
                "radio_type"
            ),
        )

        event_node = (
            f"event:{event_type}:{ssid}"
        )

        self._add_node(
            event_node,
            "wifi_event",
            event_type=event_type,
        )

        self._add_edge(
            event_node,
            wifi_id,
            event_type,
        )

    # ==========================================
    # Graph helpers
    # ==========================================

    def _add_node(self, node_id, node_type, **attributes):
        attributes["type"] = node_type

        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                **attributes,
            )
        else:
            self.graph.nodes[node_id].update(
                attributes
            )

    def _add_edge(
        self,
        source,
        target,
        relationship,
    ):
        if self.graph.has_edge(
            source,
            target,
        ):
            self.graph[source][target][
                "relationship"
            ] = relationship

        else:
            self.graph.add_edge(
                source,
                target,
                relationship=relationship,
            )

    # ==========================================
    # Persistence
    # ==========================================

    def save(self):
        """
        Save the graph in a simple JSON format.
        """

        self.graph_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        graph_data = nx.node_link_data(
            self.graph,
        )

        try:
            with open(
                self.graph_path,
                "w",
                encoding="utf-8",
            ) as file:
                json.dump(
                    graph_data,
                    file,
                    indent=4,
                )

        except OSError as error:
            self.logger.error(
                f"Failed to save Trust Graph: {error}"
            )

    def _load(self):
        """
        Load an existing Trust Graph.
        """

        if not self.graph_path.exists():
            self.logger.info(
                "No existing Trust Graph found."
            )
            return

        try:
            with open(
                self.graph_path,
                "r",
                encoding="utf-8",
            ) as file:
                graph_data = json.load(file)

            self.graph = nx.node_link_graph(
                graph_data,
                directed=True,
            )

            self.logger.info(
                "Trust Graph loaded."
            )

        except (
            OSError,
            json.JSONDecodeError,
        ) as error:
            self.logger.error(
                f"Failed to load Trust Graph: {error}"
            )

    def get_summary(self):
        """Return basic graph statistics."""

        return {
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges(),
            "process_nodes": self._count_type(
                "process"
            ),
            "file_nodes": self._count_type(
                "file"
            ),
            "network_nodes": self._count_type(
                "network"
            ),
            "device_nodes": self._count_type(
                "device"
            ),
            "wifi_nodes": self._count_type(
                "wifi"
            ),
        }

    def _count_type(self, node_type):
        return sum(
            1
            for _, attributes in self.graph.nodes(
                data=True
            )
            if attributes.get("type") == node_type
        )