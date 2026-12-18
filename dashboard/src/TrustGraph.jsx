import { memo, useEffect, useMemo, useRef, useState } from "react";
import ForceGraph2D from "react-force-graph-2d";

const TYPE_COLORS = {
  process: "#22d3ee",
  file: "#4ade80",
  network: "#fb923c",
  device: "#c084fc",
  wifi: "#f472b6",
  user: "#f8fafc",
  unknown: "#94a3b8",
};

const LEGEND = [
  ["process", "Processes / applications"],
  ["file", "Files"],
  ["network", "Network endpoints"],
  ["device", "USB / Bluetooth devices"],
  ["wifi", "Wi-Fi networks"],
  ["user", "Users"],
  ["unknown", "Other / unknown entities"],
];

const getType = (node) => String(node?.type || node?.entity_type || node?.category || "unknown").toLowerCase();
const getName = (node) => String(
  node?.friendly_name || node?.friendlyName || node?.process_name || node?.filename ||
  node?.device_name || node?.ssid || node?.remote_address || node?.address ||
  node?.name || node?.label || node?.title || node?.id || "Unknown"
);
const prettyKey = (key) => String(key).replaceAll("_", " ").replace(/\b\w/g, (char) => char.toUpperCase());
const isLongTechnicalId = (value) => String(value ?? "").length > 64 || /^(device:|network:|process:|file:)/i.test(String(value ?? ""));
const firstPresent = (node, keys) => {
  for (const key of keys) {
    const value = node?.[key];
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return undefined;
};
const getId = (node) => String(node?.id || node?.node_id || node?.entity_id || `${getType(node)}:${getName(node)}`);
const endpointId = (value) => value && typeof value === "object" ? value.id : value;
const OMIT_DETAIL_KEYS = new Set(["x", "y", "vx", "vy", "fx", "fy", "index", "__indexColor"]);

function TrustGraph({ graphData, events = [] }) {
  const graphRef = useRef(null);
  const canvasRef = useRef(null);
  const [canvasSize, setCanvasSize] = useState({ width: 800, height: 560 });
  const [selectedId, setSelectedId] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");
  const [relationshipSearch, setRelationshipSearch] = useState("");

  const graph = useMemo(() => {
    const sourceNodes = Array.isArray(graphData?.nodes) ? graphData.nodes : [];
    const sourceLinks = Array.isArray(graphData?.links) ? graphData.links : Array.isArray(graphData?.edges) ? graphData.edges : [];
    const nodes = sourceNodes.map((node) => ({ ...node, id: getId(node), graphType: getType(node), displayName: getName(node) }));
    const validIds = new Set(nodes.map((node) => String(node.id)));
    const links = sourceLinks.map((link, index) => ({
      ...link,
      id: link?.id || `link-${index}`,
      source: String(endpointId(link?.source) ?? ""),
      target: String(endpointId(link?.target) ?? ""),
      relation: link?.relation || link?.relationship || link?.type || "RELATION",
    })).filter((link) => validIds.has(link.source) && validIds.has(link.target));
    return { nodes, links };
  }, [graphData]);

  useEffect(() => {
    const element = canvasRef.current;
    if (!element) return undefined;
    const updateSize = () => {
      const rect = element.getBoundingClientRect();
      if (rect.width > 0) {
        setCanvasSize({ width: Math.floor(rect.width), height: Math.max(460, Math.floor(rect.height)) });
      }
    };
    updateSize();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", updateSize);
      return () => window.removeEventListener("resize", updateSize);
    }
    const observer = new ResizeObserver(updateSize);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!graph.nodes.length) {
      setSelectedId(null);
      return;
    }
    setSelectedId((previous) => graph.nodes.some((node) => String(node.id) === String(previous)) ? previous : String(graph.nodes.find((node) => node.graphType === "process")?.id || graph.nodes[0].id));
  }, [graph.nodes]);

  const selectedNode = useMemo(() => graph.nodes.find((node) => String(node.id) === String(selectedId)) || null, [graph.nodes, selectedId]);

  const relatedEvents = useMemo(() => {
    if (!selectedNode || !Array.isArray(events)) return [];
    const candidates = [
      selectedNode.displayName,
      selectedNode.id,
      selectedNode.friendly_name,
      selectedNode.process_name,
      selectedNode.filename,
      selectedNode.device_name,
      selectedNode.ssid,
      selectedNode.remote_address,
      selectedNode.address,
      selectedNode.path,
      selectedNode.executable,
    ].filter((value) => typeof value === "string" && value.trim().length >= 4)
      .map((value) => value.trim().toLowerCase());
    if (!candidates.length) return [];
    return events.filter((event) => {
      const serialized = JSON.stringify(event || {}).toLowerCase();
      return candidates.some((candidate) => serialized.includes(candidate));
    }).slice(0, 12);
  }, [events, selectedNode]);

  const relationships = useMemo(() => {
    if (!selectedNode) return [];
    const id = String(selectedNode.id);
    return graph.links.filter((link) => String(link.source?.id ?? link.source) === id || String(link.target?.id ?? link.target) === id).map((link) => {
      const sourceId = String(link.source?.id ?? link.source);
      const targetId = String(link.target?.id ?? link.target);
      const outgoing = sourceId === id;
      const otherId = outgoing ? targetId : sourceId;
      return { ...link, direction: outgoing ? "OUTGOING" : "INCOMING", otherNode: graph.nodes.find((node) => String(node.id) === otherId) };
    });
  }, [graph.links, graph.nodes, selectedNode]);

  const filteredRelationships = useMemo(() => {
    const query = relationshipSearch.trim().toLowerCase();
    if (!query) return relationships;
    return relationships.filter((item) =>
      String(item.relation || "").toLowerCase().includes(query) ||
      String(item.otherNode?.displayName || "").toLowerCase().includes(query) ||
      String(item.otherNode?.graphType || "").toLowerCase().includes(query)
    );
  }, [relationships, relationshipSearch]);

  const focusNode = (node) => {
    if (!node) return;
    setSelectedId(String(node.id));
    setActiveTab("overview");
    if (Number.isFinite(node.x) && Number.isFinite(node.y)) {
      graphRef.current?.centerAt?.(node.x, node.y, 450);
      graphRef.current?.zoom?.(2.5, 450);
    }
  };
  const zoomIn = () => graphRef.current?.zoom?.((graphRef.current.zoom?.() || 1) * 1.25, 180);
  const zoomOut = () => graphRef.current?.zoom?.((graphRef.current.zoom?.() || 1) / 1.25, 180);
  const fit = () => graphRef.current?.zoomToFit?.(450, 55);

  if (!graph.nodes.length) {
    return <div className="trust-graph-wrapper"><div className="trust-graph-empty">No trust graph entities available yet. Keep the AEGIS-X agent running while it collects activity.</div></div>;
  }

  const detailEntries = selectedNode ? Object.entries(selectedNode).filter(([key, value]) =>
    !OMIT_DETAIL_KEYS.has(key) && !["id", "graphType", "displayName", "x", "y"].includes(key) &&
    value !== null && value !== undefined && typeof value !== "object" &&
    !["name", "label", "title", "friendly_name", "friendlyName", "process_name", "filename", "device_name", "ssid"].includes(key)
  ) : [];
  const riskValue = firstPresent(selectedNode, ["risk_score", "risk", "threat_risk", "risk_level"]);
  const trustValue = firstPresent(selectedNode, ["trust_score", "trust", "adaptive_trust", "trust_level"]);
  const friendlyName = firstPresent(selectedNode, ["friendly_name", "friendlyName", "process_name", "filename", "device_name", "ssid", "name", "label", "title"]);
  const technicalId = String(selectedNode?.id ?? "");

  return (
    <div className="trust-graph-wrapper">
      <div className="trust-graph-legend" aria-label="Trust graph color legend">
        {LEGEND.map(([type, label]) => <span className="trust-legend-item" key={type}><i style={{ backgroundColor: TYPE_COLORS[type] }} />{label}</span>)}
      </div>
      <p className="trust-graph-help">Click a node to focus and zoom in. Use + / − to adjust zoom or FIT to show the full graph. Select a node to inspect its metadata and relationships.</p>
      <div className="trust-graph-layout">
        <div className="trust-graph-canvas" ref={canvasRef}>
          <div className="trust-graph-controls">
            <button type="button" onClick={zoomIn} aria-label="Zoom in">+</button>
            <button type="button" onClick={zoomOut} aria-label="Zoom out">−</button>
            <button type="button" onClick={fit}>FIT</button>
          </div>
          <ForceGraph2D
            ref={graphRef}
            graphData={graph}
            width={canvasSize.width}
            height={canvasSize.height}
            backgroundColor="transparent"
            nodeColor={(node) => TYPE_COLORS[node.graphType] || TYPE_COLORS.unknown}
            nodeLabel={(node) => `${String(node.graphType || "unknown").toUpperCase()}: ${node.displayName}`}
            nodeRelSize={5}
            linkColor={() => "rgba(148,163,184,0.32)"}
            linkWidth={1}
            linkDirectionalArrowLength={4}
            linkDirectionalArrowRelPos={1}
            linkDistance={75}
            cooldownTicks={100}
            enableZoomInteraction={true}
            enablePanInteraction={true}
            enableNodeDrag={true}
            onNodeClick={focusNode}
          />
        </div>
        <aside className="trust-graph-details">
          <div className="trust-selected-title">SELECTED ENTITY</div>
          {selectedNode ? <>
            <div className="trust-selected-type" style={{ color: TYPE_COLORS[selectedNode.graphType] || TYPE_COLORS.unknown }}>{selectedNode.graphType.toUpperCase()}</div>
            <div className="trust-selected-name">{String(friendlyName || selectedNode.displayName)}</div>
            {(riskValue !== undefined || trustValue !== undefined) && <div className="trust-node-score-grid">
              {riskValue !== undefined && <div className="trust-node-score"><span>Risk</span><strong>{String(riskValue)}{typeof riskValue === "number" && riskValue <= 100 ? "/100" : ""}</strong></div>}
              {trustValue !== undefined && <div className="trust-node-score"><span>Trust</span><strong>{String(trustValue)}{typeof trustValue === "number" && trustValue <= 100 ? "/100" : ""}</strong></div>}
            </div>}
            <div className="trust-investigation-tabs" role="tablist" aria-label="Node investigation sections">
              <button type="button" className={activeTab === "overview" ? "is-active" : ""} onClick={() => setActiveTab("overview")}>Overview</button>
              <button type="button" className={activeTab === "relationships" ? "is-active" : ""} onClick={() => setActiveTab("relationships")}>Links <span>{relationships.length}</span></button>
              <button type="button" className={activeTab === "events" ? "is-active" : ""} onClick={() => setActiveTab("events")}>Events <span>{relatedEvents.length}</span></button>
            </div>

            {activeTab === "overview" && <>
              <div className="trust-relationship-title">ENTITY DETAILS</div>
              {detailEntries.length ? <dl className="trust-node-metadata">{detailEntries.map(([key, value]) => <div className="trust-metadata-row" key={key}><dt>{prettyKey(key)}</dt><dd>{String(value)}</dd></div>)}</dl> : <div className="trust-no-relations">No additional metadata was supplied for this node.</div>}
              <details className="trust-technical-details">
                <summary>Technical Details</summary>
                <div className="trust-technical-id-label">Entity ID</div>
                <code>{technicalId}</code>
              </details>
              <div className="trust-investigation-note">Risk and trust scores are shown only when supplied by the backend.</div>
            </>}

            {activeTab === "relationships" && <>
              <div className="trust-relationship-title">CONNECTED ENTITIES ({relationships.length})</div>
              <input className="trust-relationship-search" value={relationshipSearch} onChange={(event) => setRelationshipSearch(event.target.value)} placeholder="Filter relationships…" aria-label="Filter relationships" />
              {filteredRelationships.length === 0 ? <div className="trust-no-relations">No matching relationships found.</div> : <div className="trust-relationship-list">{filteredRelationships.slice(0, 40).map((item, index) => <button type="button" className="trust-relationship-card trust-relationship-button" key={`${item.id}-${index}`} onClick={() => focusNode(item.otherNode)}>
                <div className="trust-direction">{item.direction}</div>
                <div className="trust-relation">{String(item.relation).toUpperCase()}</div>
                <div className="trust-other-entity"><i style={{ backgroundColor: TYPE_COLORS[item.otherNode?.graphType || "unknown"] || TYPE_COLORS.unknown }} />{item.otherNode?.displayName || "Unknown entity"}</div>
                {item.otherNode?.id && <div className="trust-relationship-id">{String(item.otherNode.id).length > 54 ? `${String(item.otherNode.id).slice(0, 51)}…` : String(item.otherNode.id)}</div>}
                <div className="trust-relationship-hint">Click to investigate this entity ↗</div>
              </button>)}</div>}
            </>}

            {activeTab === "events" && <>
              <div className="trust-relationship-title">RELATED SECURITY EVENTS</div>
              <p className="trust-investigation-note">Events are matched against the selected entity's available names and identifiers. A match is a clue, not proof of malicious activity.</p>
              {relatedEvents.length === 0 ? <div className="trust-no-relations">No matching events found in the events currently loaded by the dashboard.</div> : <div className="trust-related-events">{relatedEvents.map((event, index) => {
                const eventType = event.event_type || event.type || event.name || "Security event";
                const timestamp = event.timestamp || event.created_at || event.time;
                const eventId = event.event_id || event.id || index;
                const source = event.source || event.collector || event.data?.source;
                return <div className="trust-related-event" key={`${eventId}-${index}`}>
                  <div className="trust-related-event-top"><strong>{String(eventType).replaceAll("_", " ")}</strong>{timestamp && <time>{String(timestamp).replace("T", " ").slice(0, 19)}</time>}</div>
                  {source && <div className="trust-related-event-source">{String(source)}</div>}
                  <details><summary>View event data</summary><pre>{JSON.stringify(event.data || event, null, 2)}</pre></details>
                </div>;
              })}</div>}
            </>}
          </> : <div className="trust-no-relations">Select a graph entity.</div>}
        </aside>
      </div>
    </div>
  );
}

export default memo(TrustGraph);
