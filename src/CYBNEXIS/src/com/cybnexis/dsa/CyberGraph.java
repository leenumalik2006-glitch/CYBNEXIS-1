package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Custom undirected/directed graph using adjacency lists.
 * Nodes are labelled String IDs (IP addresses, event IDs, host names).
 * Edges carry an optional String label (shared port, signature, time proximity).
 *
 * Used by AttackGraphBuilder and BFS/DFS traversals.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 */
public class CyberGraph {

    // ── Edge ─────────────────────────────────────────────────
    public static class Edge {
        public final String from;
        public final String to;
        public final String label;    // e.g. "PORT:22", "SIG:union", "TIME"

        public Edge(String from, String to, String label) {
            this.from  = from;
            this.to    = to;
            this.label = label;
        }

        @Override public String toString() {
            return from + " --[" + label + "]--> " + to;
        }
    }

    // ── Node metadata ────────────────────────────────────────
    public static class NodeInfo {
        public final String id;
        public final String type;       // "IP", "EVENT", "HOST"
        public final String detail;     // display label
        public NodeInfo(String id, String type, String detail) {
            this.id = id; this.type = type; this.detail = detail;
        }
    }

    private final HashMap<String, NodeInfo>     nodes    = new HashMap<>();
    private final HashMap<String, List<Edge>>   adjList  = new HashMap<>();
    private final boolean directed;
    private int edgeCount;

    public CyberGraph(boolean directed) {
        this.directed = directed;
    }

    // ── Nodes ────────────────────────────────────────────────
    public void addNode(String id, String type, String detail) {
        Objects.requireNonNull(id, "id");
        nodes.putIfAbsent(id, new NodeInfo(id, type, detail));
        adjList.putIfAbsent(id, new ArrayList<>());
    }

    public boolean hasNode(String id) { return nodes.containsKey(id); }

    public NodeInfo getNode(String id) { return nodes.get(id); }

    public Map<String, NodeInfo> getNodes() {
        return Collections.unmodifiableMap(new HashMap<>(nodes));
    }

    // ── Edges ────────────────────────────────────────────────
    public void addEdge(String from, String to, String label) {
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        // Auto-create missing nodes
        addNode(from, "UNKNOWN", from);
        addNode(to,   "UNKNOWN", to);

        adjList.get(from).add(new Edge(from, to, label));
        if (!directed) {
            adjList.get(to).add(new Edge(to, from, label));
        }
        edgeCount++;
    }

    public List<Edge> getEdges(String nodeId) {
        List<Edge> edges = adjList.get(nodeId);
        return edges == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(edges));
    }

    public List<String> getNeighbours(String nodeId) {
        List<String> neighbours = new ArrayList<>();
        for (Edge e : getEdges(nodeId)) neighbours.add(e.to);
        return neighbours;
    }

    public List<Edge> getAllEdges() {
        List<Edge> all = new ArrayList<>();
        for (List<Edge> edges : adjList.values()) all.addAll(edges);
        return all;
    }

    // ── Utility ──────────────────────────────────────────────
    public int nodeCount() { return nodes.size(); }
    public int edgeCount() { return edgeCount; }
    public void clear()    { nodes.clear(); adjList.clear(); edgeCount = 0; }
    public boolean isDirected() { return directed; }
}
