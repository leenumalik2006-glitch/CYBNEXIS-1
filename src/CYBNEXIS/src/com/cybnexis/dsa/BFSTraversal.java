package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Breadth-First Search on a CyberGraph.
 * Uses the custom CyberQueue as the frontier.
 *
 * Used in GraphAnalysisPanel to show level-by-level neighbours
 * starting from a chosen source IP.
 */
public class BFSTraversal {

    public static class BFSResult {
        public final List<String>         visitOrder;   // nodes in BFS visit order
        public final Map<String, Integer> levelMap;     // node → distance from source
        public final Map<String, String>  parentMap;    // node → parent in BFS tree
        public final String               source;

        BFSResult(String source) {
            this.source    = source;
            this.visitOrder = new ArrayList<>();
            this.levelMap   = new HashMap<>();
            this.parentMap  = new HashMap<>();
        }
    }

    private final CyberGraph graph;

    public BFSTraversal(CyberGraph graph) {
        this.graph = graph;
    }

    /**
     * Run BFS from startNode.
     * @param startNode  starting node id
     * @param maxDepth   maximum levels to explore (use Integer.MAX_VALUE for unlimited)
     * @return BFSResult with visit order, levels and parent map
     */
    public BFSResult run(String startNode, int maxDepth) {
        if (maxDepth < 0) throw new IllegalArgumentException("maxDepth must not be negative");
        BFSResult result = new BFSResult(startNode);

        if (!graph.hasNode(startNode)) return result;

        // Track visited using a simple HashMap<String, Boolean>
        HashMap<String, Boolean> visited = new HashMap<>();

        CyberQueue<String> frontier = new CyberQueue<>();

        visited.put(startNode, true);
        result.levelMap.put(startNode, 0);
        result.parentMap.put(startNode, null);
        frontier.enqueue(startNode);

        while (!frontier.isEmpty()) {
            String current = frontier.dequeue();
            result.visitOrder.add(current);

            int currentLevel = result.levelMap.get(current);
            if (currentLevel >= maxDepth) continue;

            for (String neighbour : graph.getNeighbours(current)) {
                if (!visited.containsKey(neighbour)) {
                    visited.put(neighbour, true);
                    result.levelMap.put(neighbour, currentLevel + 1);
                    result.parentMap.put(neighbour, current);
                    frontier.enqueue(neighbour);
                }
            }
        }

        return result;
    }

    /** Convenience: unlimited depth BFS */
    public BFSResult run(String startNode) {
        return run(startNode, Integer.MAX_VALUE);
    }
}
