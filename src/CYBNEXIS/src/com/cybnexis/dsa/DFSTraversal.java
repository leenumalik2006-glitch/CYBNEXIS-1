package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

/**
 * Depth-First Search on a CyberGraph.
 * Uses the custom CyberStack (iterative) so the stack depth is explicit
 * and visible during the academic demonstration.
 *
 * Used in GraphAnalysisPanel to follow deep chains of related events/IPs.
 */
public class DFSTraversal {

    public static class DFSResult {
        public final List<String>         visitOrder;   // nodes in DFS discovery order
        public final HashMap<String, String> parentMap; // node → parent
        public final List<List<String>>   paths;        // all complete paths from source to leaves
        public final String               source;

        DFSResult(String source) {
            this.source     = source;
            this.visitOrder = new ArrayList<>();
            this.parentMap  = new HashMap<>();
            this.paths      = new ArrayList<>();
        }
    }

    private final CyberGraph graph;

    public DFSTraversal(CyberGraph graph) {
        this.graph = graph;
    }

    private static class Frame {
        final String node;
        final List<String> neighbours;
        int nextNeighbour;

        Frame(String node, List<String> neighbours) {
            this.node = node;
            this.neighbours = neighbours;
        }
    }

    /**
     * Run iterative DFS from startNode.
     * @return DFSResult with discovery order and parent map
     */
    public DFSResult run(String startNode) {
        DFSResult result = new DFSResult(startNode);
        if (!graph.hasNode(startNode)) return result;

        HashMap<String, Boolean> visited = new HashMap<>();
        HashMap<String, Integer> childCounts = new HashMap<>();
        CyberStack<Frame> stack = new CyberStack<>();
        visited.put(startNode, true);
        result.parentMap.put(startNode, null);
        result.visitOrder.add(startNode);
        stack.push(new Frame(startNode, graph.getNeighbours(startNode)));

        while (!stack.isEmpty()) {
            Frame frame = stack.peek();
            if (frame.nextNeighbour >= frame.neighbours.size()) {
                if (childCounts.getOrDefault(frame.node, 0) == 0) {
                    result.paths.add(pathToRoot(frame.node, result.parentMap));
                }
                stack.pop();
                continue;
            }

            String neighbour = frame.neighbours.get(frame.nextNeighbour++);
            if (!visited.containsKey(neighbour)) {
                visited.put(neighbour, true);
                result.parentMap.put(neighbour, frame.node);
                childCounts.put(frame.node, childCounts.getOrDefault(frame.node, 0) + 1);
                result.visitOrder.add(neighbour);
                stack.push(new Frame(neighbour, graph.getNeighbours(neighbour)));
            }
        }

        return result;
    }

    private List<String> pathToRoot(String node, HashMap<String, String> parentMap) {
        CyberStack<String> reversePath = new CyberStack<>();
        String current = node;
        while (current != null) {
            reversePath.push(current);
            current = parentMap.get(current);
        }
        List<String> path = new ArrayList<>(reversePath.size());
        while (!reversePath.isEmpty()) path.add(reversePath.pop());
        return path;
    }

    /**
     * Find all paths from source to target using DFS.
     * @return list of paths (each path is a list of node ids)
     */
    public List<List<String>> findAllPaths(String source, String target) {
        return findAllPaths(source, target, Integer.MAX_VALUE);
    }

    /**
     * Enumerate up to maxPaths simple paths, avoiding recursion-stack overflow.
     * Use a finite limit when traversing large or highly connected graphs.
     */
    public List<List<String>> findAllPaths(String source, String target, int maxPaths) {
        if (maxPaths <= 0) throw new IllegalArgumentException("maxPaths must be positive");
        List<List<String>> allPaths = new ArrayList<>();
        if (!graph.hasNode(source) || !graph.hasNode(target)) return allPaths;

        HashMap<String, Boolean> visited = new HashMap<>();
        List<String> currentPath = new ArrayList<>();
        CyberStack<Frame> stack = new CyberStack<>();
        visited.put(source, true);
        currentPath.add(source);
        stack.push(new Frame(source, graph.getNeighbours(source)));

        while (!stack.isEmpty() && allPaths.size() < maxPaths) {
            Frame frame = stack.peek();
            if (frame.node.equals(target)) {
                allPaths.add(new ArrayList<>(currentPath));
                popPathFrame(stack, frame, visited, currentPath);
            } else if (frame.nextNeighbour >= frame.neighbours.size()) {
                popPathFrame(stack, frame, visited, currentPath);
            } else {
                String neighbour = frame.neighbours.get(frame.nextNeighbour++);
                if (!visited.containsKey(neighbour)) {
                    visited.put(neighbour, true);
                    currentPath.add(neighbour);
                    stack.push(new Frame(neighbour, graph.getNeighbours(neighbour)));
                }
            }
        }
        return allPaths;
    }

    private void popPathFrame(CyberStack<Frame> stack, Frame frame,
                              HashMap<String, Boolean> visited, List<String> currentPath) {
        stack.pop();
        visited.remove(frame.node);
        currentPath.remove(currentPath.size() - 1);
    }
}
