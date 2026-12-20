package com.cybnexis.intelligence;

import com.cybnexis.dsa.BFSTraversal;
import com.cybnexis.dsa.CyberGraph;
import com.cybnexis.dsa.DFSTraversal;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;

import java.util.List;

/**
 * Builds an attack relationship graph from detections and events.
 * Graph nodes: IP addresses, event IDs, target hosts.
 * Graph edges: shared port, matched signature, time proximity.
 *
 * BFS and DFS traversals are exposed for the GraphAnalysisPanel.
 *
 * NOTE: A graph connection is a lead for the analyst, not proof of
 *       coordinated attacker activity.
 */
public class AttackGraphBuilder {

    private CyberGraph graph = new CyberGraph(false); // undirected

    // ── Build from detections ─────────────────────────────────
    public void addDetection(Detection detection, NetworkEvent event) {
        String srcNode  = "IP:" + detection.getSourceIp();
        String dstNode  = event != null ? "HOST:" + event.getDestIp() : "HOST:UNKNOWN";
        String evtNode  = "EVT:" + detection.getId();

        // Add nodes
        graph.addNode(srcNode, "IP",    detection.getSourceIp());
        graph.addNode(dstNode, "HOST",  dstNode.substring(5));
        graph.addNode(evtNode, "EVENT", detection.getDetectorType());

        // Source IP → detection event
        graph.addEdge(srcNode, evtNode, detection.getDetectorType());
        // Detection event → destination host
        graph.addEdge(evtNode, dstNode, "PORT:" + (event != null ? event.getDestPort() : "?"));

        // Link IPs sharing same matched signature
        if (detection.getMatchedSignature() != null) {
            String sigNode = "SIG:" + detection.getMatchedSignature().hashCode();
            graph.addNode(sigNode, "SIGNATURE", detection.getMatchedSignature());
            graph.addEdge(srcNode, sigNode, "MATCHED_SIG");
        }
    }

    public void addEvents(List<Detection> detections, List<NetworkEvent> events) {
        for (int i = 0; i < detections.size(); i++) {
            Detection d = detections.get(i);
            NetworkEvent e = i < events.size() ? events.get(i) : null;
            addDetection(d, e);
        }
        // Connect IPs that share destination ports (time-proximity heuristic)
        linkSharedPorts(events);
    }

    private void linkSharedPorts(List<NetworkEvent> events) {
        for (int i = 0; i < events.size(); i++) {
            for (int j = i + 1; j < events.size() && j < i + 20; j++) {
                NetworkEvent a = events.get(i);
                NetworkEvent b = events.get(j);
                if (a.getDestPort() == b.getDestPort()
                        && !a.getSourceIp().equals(b.getSourceIp())) {
                    graph.addEdge("IP:" + a.getSourceIp(), "IP:" + b.getSourceIp(),
                                  "SHARED_PORT:" + a.getDestPort());
                }
            }
        }
    }

    // ── Traversals ────────────────────────────────────────────
    public BFSTraversal.BFSResult runBFS(String startNodeId, int maxDepth) {
        return new BFSTraversal(graph).run(startNodeId, maxDepth);
    }

    public DFSTraversal.DFSResult runDFS(String startNodeId) {
        return new DFSTraversal(graph).run(startNodeId);
    }

    public List<List<String>> findPaths(String from, String to) {
        return new DFSTraversal(graph).findAllPaths(from, to);
    }

    // ── Graph access ──────────────────────────────────────────
    public CyberGraph getGraph() { return graph; }

    public void clear() { graph.clear(); }

    public int nodeCount() { return graph.nodeCount(); }
    public int edgeCount() { return graph.edgeCount(); }

    /** Build a node ID string for a source IP (for UI use) */
    public static String ipNodeId(String ip) { return "IP:" + ip; }
}
