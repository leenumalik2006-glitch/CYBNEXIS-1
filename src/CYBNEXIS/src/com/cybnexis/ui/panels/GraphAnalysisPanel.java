package com.cybnexis.ui.panels;

import com.cybnexis.dsa.BFSTraversal;
import com.cybnexis.dsa.CyberGraph;
import com.cybnexis.dsa.DFSTraversal;
import com.cybnexis.intelligence.AttackGraphBuilder;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralDomainAdapter;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.event.CentralEventPage;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.repository.DetectionRepository;
import com.cybnexis.repository.NetworkEventRepository;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.*;
import java.util.*;
import java.util.List;

/**
 * Attack Relationship Graph panel.
 * Draws IP, EVENT, HOST, and SIGNATURE nodes with Java 2D.
 * BFS and DFS traversal results are highlighted on the canvas.
 *
 * NOTE: connections are leads for the analyst — not proof of coordination.
 */
public class GraphAnalysisPanel extends JPanel {

    private final AttackGraphBuilder   graphBuilder;
    private final DetectionRepository  detectionRepo;
    private final NetworkEventRepository eventRepo;
    private final CentralEventService centralEventService;
    private final BackendModeRouter backendModeRouter;

    private GraphCanvas canvas;
    private CyberGraph activeGraph;
    private JTextField  startNodeField;
    private JTextArea   resultArea;
    private JLabel      statsLabel;
    private long loadGeneration;

    public GraphAnalysisPanel(DetectionRepository detectionRepo,
                               NetworkEventRepository eventRepo) {
        this(detectionRepo, eventRepo, null, null);
    }

    public GraphAnalysisPanel(CentralEventService centralEventService,
                              BackendModeRouter backendModeRouter) {
        this(null, null, centralEventService, backendModeRouter);
    }

    private GraphAnalysisPanel(DetectionRepository detectionRepo,
                               NetworkEventRepository eventRepo,
                               CentralEventService centralEventService,
                               BackendModeRouter backendModeRouter) {
        this.detectionRepo  = detectionRepo;
        this.eventRepo      = eventRepo;
        this.graphBuilder   = new AttackGraphBuilder();
        this.centralEventService = centralEventService;
        this.backendModeRouter = backendModeRouter;

        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        canvas = new GraphCanvas();

        add(buildHeader(),  BorderLayout.NORTH);
        add(buildCenter(),  BorderLayout.CENTER);
        add(buildControls(),BorderLayout.EAST);
    }

    // ── Layout ────────────────────────────────────────────────
    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0,0,UITheme.PAD_SM,0));

        JLabel title = UITheme.iconLabel("Attack Relationship Graph", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.GRAPH);
        JLabel sub   = UITheme.label(backendModeRouter != null
                ? "Central event and detection records · BFS/DFS relationships are investigative leads, not proof"
                : "BFS explores neighbours level-by-level · DFS follows deep chains · Connections are analyst leads, not confirmed coordination",
                                     UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        statsLabel   = UITheme.label("Nodes: 0  Edges: 0", UITheme.FONT_SMALL, UITheme.ACCENT_CYAN);

        JPanel left = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(statsLabel);

        p.add(left, BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private JPanel buildCenter() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_SECONDARY);
        p.setBorder(BorderFactory.createLineBorder(UITheme.BORDER_COLOR));
        p.add(canvas, BorderLayout.CENTER);
        p.add(buildGraphLegend(), BorderLayout.SOUTH);
        return p;
    }

    private JPanel buildGraphLegend() {
        JPanel legend = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_LG, 8));
        legend.setBackground(UITheme.BG_SECONDARY);
        legend.setBorder(BorderFactory.createMatteBorder(
                1, 0, 0, 0, UITheme.BORDER_COLOR));
        legend.add(legendItem("IP", new Color(0x1A, 0x2A, 0x4A)));
        legend.add(legendItem("Host", new Color(0x1A, 0x3A, 0x2A)));
        legend.add(legendItem("Event", new Color(0x3A, 0x1A, 0x2A)));
        legend.add(legendItem("Signature", new Color(0x2A, 0x2A, 0x1A)));
        legend.add(legendItem("BFS path", UITheme.ACCENT_CYAN));
        legend.add(legendItem("DFS path", UITheme.SEV_MEDIUM));
        return legend;
    }

    private JLabel legendItem(String label, Color color) {
        JLabel item = UITheme.label(label, UITheme.FONT_SMALL, UITheme.TEXT_SECONDARY);
        item.setIcon(new GraphCanvas.LegendDot(color));
        item.setIconTextGap(6);
        return item;
    }

    private JPanel buildControls() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(UITheme.BG_CARD);
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_MD, UITheme.PAD_MD, UITheme.PAD_MD, UITheme.PAD_MD)));
        p.setPreferredSize(new Dimension(240, 0));

        p.add(UITheme.label("Controls", UITheme.FONT_HEADING, UITheme.TEXT_PRIMARY));
        p.add(Box.createVerticalStrut(UITheme.PAD_MD));

        JButton buildBtn = UITheme.primaryButton("Build Graph", UIIcons.Name.GRAPH);
        buildBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        buildBtn.setMaximumSize(new Dimension(200, 36));
        buildBtn.addActionListener(e -> buildGraph());

        JButton clearBtn = UITheme.ghostButton("Clear Graph", UIIcons.Name.CLEAR);
        clearBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        clearBtn.setMaximumSize(new Dimension(200, 36));
        clearBtn.addActionListener(e -> {
            graphBuilder.clear();
            if (activeGraph != null) activeGraph.clear();
            activeGraph = null;
            canvas.setGraph(null, null, null);
            statsLabel.setText("Nodes: 0  Edges: 0");
            resultArea.setText("Graph cleared.");
        });

        p.add(buildBtn); p.add(Box.createVerticalStrut(8)); p.add(clearBtn);
        p.add(Box.createVerticalStrut(UITheme.PAD_MD));
        p.add(new JSeparator());
        p.add(Box.createVerticalStrut(UITheme.PAD_MD));

        // Traversal controls
        p.add(UITheme.label("Start Node (IP:x.x.x.x)", UITheme.FONT_SUBHEADING, UITheme.TEXT_SECONDARY));
        p.add(Box.createVerticalStrut(4));
        startNodeField = new JTextField("IP:203.0.113.42");
        startNodeField.setBackground(UITheme.BG_SECONDARY);
        startNodeField.setForeground(UITheme.TEXT_PRIMARY);
        startNodeField.setFont(UITheme.FONT_MONO);
        startNodeField.setToolTipText("Enter a node ID, e.g. IP:203.0.113.42 or HOST:10.0.0.1");
        startNodeField.setMaximumSize(new Dimension(200, 32));
        p.add(startNodeField);
        p.add(Box.createVerticalStrut(8));

        JButton bfsBtn = UITheme.primaryButton("Run BFS", UIIcons.Name.PLAY);
        bfsBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        bfsBtn.setMaximumSize(new Dimension(200, 36));
        bfsBtn.addActionListener(e -> runBFS());

        JButton dfsBtn = UITheme.ghostButton("Run DFS", UIIcons.Name.PLAY);
        dfsBtn.setAlignmentX(Component.CENTER_ALIGNMENT);
        dfsBtn.setMaximumSize(new Dimension(200, 36));
        dfsBtn.addActionListener(e -> runDFS());

        p.add(bfsBtn); p.add(Box.createVerticalStrut(8)); p.add(dfsBtn);
        p.add(Box.createVerticalStrut(UITheme.PAD_MD));
        p.add(new JSeparator());
        p.add(Box.createVerticalStrut(UITheme.PAD_MD));

        p.add(UITheme.label("Traversal Result", UITheme.FONT_SUBHEADING, UITheme.TEXT_SECONDARY));
        p.add(Box.createVerticalStrut(4));
        resultArea = new JTextArea(12, 18);
        resultArea.setEditable(false);
        resultArea.setFont(UITheme.FONT_MONO);
        resultArea.setBackground(UITheme.BG_PRIMARY);
        resultArea.setForeground(UITheme.GREEN_OK);
        resultArea.setLineWrap(true);
        JScrollPane rsp = new JScrollPane(resultArea);
        rsp.setMaximumSize(new Dimension(200, 200));
        p.add(rsp);

        p.add(Box.createVerticalGlue());
        p.add(UITheme.label("Connections are leads, not proof of coordination.", UITheme.FONT_SMALL, UITheme.TEXT_MUTED));
        return p;
    }

    // ── Build graph ───────────────────────────────────────────
    private void buildGraph() {
        long generation = ++loadGeneration;
        new SwingWorker<CyberGraph, Void>() {
            List<Detection> detections;
            List<NetworkEvent> events;

            @Override protected CyberGraph doInBackground() throws Exception {
                if (backendModeRouter != null && !backendModeRouter.isLegacy()) {
                    backendModeRouter.requireCentralOperation();
                    if (centralEventService == null) {
                        throw new IllegalStateException("Central event service is unavailable.");
                    }
                    return buildCentralGraph();
                }
                detections = detectionRepo.findRecent(50);
                events     = eventRepo.findRecent(50);
                graphBuilder.clear();
                graphBuilder.addEvents(detections, events);
                return graphBuilder.getGraph();
            }
            @Override protected void done() {
                if (generation != loadGeneration) return;
                try {
                    activeGraph = get();
                    CyberGraph g = activeGraph;
                    statsLabel.setText("Nodes: " + g.nodeCount() + "  Edges: " + g.edgeCount());
                    canvas.setGraph(g, null, null);
                    StringBuilder sb = new StringBuilder();
                    sb.append("Graph built from service records: ").append(g.nodeCount())
                      .append(" nodes, ").append(g.edgeCount()).append(" edges.\n\nAvailable nodes:\n");
                    int shown = 0;
                    for (String id : g.getNodes().keySet()) {
                        if (shown++ >= 20) {
                            sb.append("  ... (").append(g.nodeCount() - 20).append(" more)\n");
                            break;
                        }
                        sb.append("  ").append(id).append("\n");
                    }
                    sb.append("\nEnter a node ID above and click BFS or DFS.");
                    resultArea.setText(sb.toString());
                } catch (Exception ex) {
                    showGraphError(ex);
                }
            }
        }.execute();
    }

    public void clearCentralData() {
        if (backendModeRouter == null || backendModeRouter.isLegacy()) return;
        loadGeneration++;
        if (activeGraph != null) activeGraph.clear();
        activeGraph = null;
        canvas.setGraph(null, null, null);
        statsLabel.setText("Nodes: 0  Edges: 0");
        resultArea.setText("Sign in to Central to load graph records.");
    }

    private CyberGraph buildCentralGraph() throws CentralApiException {
        CyberGraph graph = new CyberGraph(false);
        Long cursor = null;
        int pages = 0;
        List<NetworkEvent> events = new ArrayList<>();
        while (++pages <= 5) {
            CentralEventPage page = centralEventService.list(cursor, 100);
            for (CentralEventDto dto : page.events()) {
                var adapted = CentralDomainAdapter.toCentralNetworkEvent(dto);
                if (adapted == null) continue;
                NetworkEvent event = adapted.legacyView();
                events.add(event);
                String eventNode = "EVT:" + dto.id();
                String source = usable(event.getSourceIp()) ? "IP:" + event.getSourceIp() : null;
                String destination = usable(event.getDestIp()) ? "HOST:" + event.getDestIp() : null;
                graph.addNode(eventNode, "EVENT",
                        usable(event.getEventType()) ? event.getEventType() : "Central event");
                if (source != null) {
                    graph.addNode(source, "IP", event.getSourceIp());
                    graph.addEdge(source, eventNode, "CENTRAL_EVENT");
                }
                if (destination != null) {
                    graph.addNode(destination, "HOST", event.getDestIp());
                    graph.addEdge(eventNode, destination, "DESTINATION");
                }
                if (dto.detections() != null) {
                    int detectionIndex = 0;
                    for (var detection : dto.detections()) {
                        String detectionNode = "DET:" + dto.id() + ":" + detectionIndex++;
                        String label = usable(detection.ruleCode())
                                ? detection.ruleCode() : "Detection";
                        graph.addNode(detectionNode, "SIGNATURE", label);
                        graph.addEdge(eventNode, detectionNode, "CENTRAL_DETECTION");
                        if (source != null && usable(detection.matchedSignature())) {
                            String signatureNode = "SIG:" + detection.matchedSignature().hashCode();
                            graph.addNode(signatureNode, "SIGNATURE", detection.matchedSignature());
                            graph.addEdge(source, signatureNode, "MATCHED_SIGNATURE");
                        }
                    }
                }
            }
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        for (int i = 0; i < events.size(); i++) {
            NetworkEvent a = events.get(i);
            if (a.getDestPort() <= 0 || !usable(a.getSourceIp())) continue;
            for (int j = i + 1; j < events.size() && j < i + 20; j++) {
                NetworkEvent b = events.get(j);
                if (a.getDestPort() == b.getDestPort()
                        && usable(b.getSourceIp())
                        && !a.getSourceIp().equals(b.getSourceIp())) {
                    graph.addEdge("IP:" + a.getSourceIp(), "IP:" + b.getSourceIp(),
                            "SHARED_DESTINATION_PORT:" + a.getDestPort());
                }
            }
        }
        return graph;
    }

    private static boolean usable(String value) {
        return value != null && !value.isBlank();
    }

    // ── BFS ───────────────────────────────────────────────────
    private void runBFS() {
        String start = startNodeField.getText().trim();
        if (start.isEmpty()) { JOptionPane.showMessageDialog(this, "Enter a start node (e.g. IP:203.0.113.42)"); return; }
        CyberGraph graph = activeGraph;
        if (graph == null || graph.nodeCount() == 0) { JOptionPane.showMessageDialog(this, "Build the graph first using the 'Build Graph' button."); return; }
        BFSTraversal.BFSResult result = new BFSTraversal(graph).run(start, 5);
        StringBuilder sb = new StringBuilder("BFS from: " + start + "\n");
        sb.append("Visit order:\n");
        int i = 1;
        for (String n : result.visitOrder) {
            sb.append(i++).append(". ").append(n)
              .append(" (level ").append(result.levelMap.getOrDefault(n, -1)).append(")\n");
        }
        resultArea.setText(sb.toString());
        canvas.setGraph(graph, result.visitOrder, null);
    }

    // ── DFS ───────────────────────────────────────────────────
    private void runDFS() {
        String start = startNodeField.getText().trim();
        if (start.isEmpty()) { JOptionPane.showMessageDialog(this, "Enter a start node (e.g. IP:203.0.113.42)"); return; }
        CyberGraph graph = activeGraph;
        if (graph == null || graph.nodeCount() == 0) { JOptionPane.showMessageDialog(this, "Build the graph first using the 'Build Graph' button."); return; }
        DFSTraversal.DFSResult result = new DFSTraversal(graph).run(start);
        StringBuilder sb = new StringBuilder("DFS from: " + start + "\n");
        sb.append("Discovery order:\n");
        int i = 1;
        for (String n : result.visitOrder) sb.append(i++).append(". ").append(n).append("\n");
        resultArea.setText(sb.toString());
        canvas.setGraph(graph, null, result.visitOrder);
    }

    private void showGraphError(Exception exception) {
        Throwable cause = exception.getCause() == null ? exception : exception.getCause();
        String message = cause instanceof CentralApiException apiException
                ? com.cybnexis.integration.DesktopApiErrorMapper.map(apiException).safeMessage()
                : "Central graph records could not be loaded.";
        JOptionPane.showMessageDialog(this, message, "Graph Load Failed",
                JOptionPane.ERROR_MESSAGE);
    }

    // ══ Inner class: Graph Canvas ═════════════════════════════
    static class GraphCanvas extends JPanel {

        private CyberGraph      graph;
        private List<String>    bfsHighlight;
        private List<String>    dfsHighlight;

        // Layout: map nodeId → Point
        private final Map<String, Point> positions = new HashMap<>();
        private static final int NODE_R = 24;
        private int layoutWidth = -1;
        private int layoutHeight = -1;

        public GraphCanvas() {
            setBackground(UITheme.BG_PRIMARY);
            setPreferredSize(new Dimension(600, 500));
        }

        public void setGraph(CyberGraph g, List<String> bfs, List<String> dfs) {
            this.graph        = g;
            this.bfsHighlight = bfs;
            this.dfsHighlight = dfs;
            if (g != null) layoutNodes(g);
            repaint();
        }

        private void layoutNodes(CyberGraph g) {
            positions.clear();
            List<String> ids = new ArrayList<>(g.getNodes().keySet());
            int n    = ids.size();
            if (n == 0) return;
            int cx   = getWidth()  > 0 ? getWidth()  / 2 : 300;
            int cy   = getHeight() > 0 ? getHeight() / 2 : 250;
            int r    = Math.max(32, Math.min(cx, cy) - NODE_R - 28);
            layoutWidth = getWidth();
            layoutHeight = getHeight();

            for (int i = 0; i < n; i++) {
                double angle = 2 * Math.PI * i / n;
                int x = cx + (int)(r * Math.cos(angle));
                int y = cy + (int)(r * Math.sin(angle));
                positions.put(ids.get(i), new Point(x, y));
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g;
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            if (graph == null || graph.nodeCount() == 0) {
                g2.setColor(UITheme.TEXT_MUTED);
                g2.setFont(UITheme.FONT_BODY);
                String msg = "Click 'Build Graph' to load attack relationship data";
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString(msg, (getWidth() - fm.stringWidth(msg)) / 2, getHeight() / 2);
                return;
            }

            if (positions.isEmpty() || positions.size() != graph.nodeCount()
                    || layoutWidth != getWidth() || layoutHeight != getHeight()) {
                layoutNodes(graph);
            }

            // Draw edges
            g2.setStroke(new BasicStroke(1.5f));
            for (CyberGraph.Edge edge : graph.getAllEdges()) {
                Point from = positions.get(edge.from);
                Point to   = positions.get(edge.to);
                if (from == null || to == null) continue;
                g2.setColor(UITheme.BORDER_LIGHT);
                g2.drawLine(from.x, from.y, to.x, to.y);
                // Edge label
                g2.setFont(UITheme.FONT_MONO.deriveFont(10f));
                g2.setColor(UITheme.TEXT_MUTED);
                g2.drawString(edge.label, (from.x + to.x)/2, (from.y + to.y)/2);
            }

            // Draw nodes
            for (Map.Entry<String, CyberGraph.NodeInfo> entry : graph.getNodes().entrySet()) {
                String nodeId = entry.getKey();
                CyberGraph.NodeInfo info = entry.getValue();
                Point p = positions.get(nodeId);
                if (p == null) continue;

                boolean inBFS = bfsHighlight != null && bfsHighlight.contains(nodeId);
                boolean inDFS = dfsHighlight != null && dfsHighlight.contains(nodeId);

                Color fill = nodeColor(info.type);
                Color border = inBFS ? UITheme.ACCENT_CYAN
                             : inDFS ? UITheme.SEV_MEDIUM
                             : UITheme.BORDER_LIGHT;

                g2.setColor(fill);
                g2.fillOval(p.x - NODE_R, p.y - NODE_R, NODE_R*2, NODE_R*2);
                g2.setColor(border);
                g2.setStroke(new BasicStroke(inBFS || inDFS ? 3f : 1.5f));
                g2.drawOval(p.x - NODE_R, p.y - NODE_R, NODE_R*2, NODE_R*2);

                // Label
                String label = info.detail.length() > 15 ? info.detail.substring(0,13)+"…" : info.detail;
                g2.setFont(new Font("Segoe UI", Font.PLAIN, 10));
                g2.setColor(UITheme.TEXT_PRIMARY);
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString(label, p.x - fm.stringWidth(label)/2, p.y + NODE_R + 12);

                // Type tag
                g2.setFont(UITheme.FONT_BADGE);
                g2.setColor(UITheme.TEXT_MUTED);
                g2.drawString(info.type, p.x - fm.stringWidth(info.type)/2, p.y + 4);
            }
        }

        private Color nodeColor(String type) {
            switch (type) {
                case "IP":        return new Color(0x1A, 0x2A, 0x4A);
                case "HOST":      return new Color(0x1A, 0x3A, 0x2A);
                case "EVENT":     return new Color(0x3A, 0x1A, 0x2A);
                case "SIGNATURE": return new Color(0x2A, 0x2A, 0x1A);
                default:          return UITheme.BG_CARD;
            }
        }

        private static final class LegendDot implements Icon {
            private final Color color;

            private LegendDot(Color color) {
                this.color = color;
            }

            @Override public int getIconWidth() { return 10; }
            @Override public int getIconHeight() { return 10; }

            @Override
            public void paintIcon(Component component, Graphics graphics, int x, int y) {
                graphics.setColor(color);
                graphics.fillOval(x, y, 9, 9);
                graphics.setColor(UITheme.BORDER_LIGHT);
                graphics.drawOval(x, y, 9, 9);
            }
        }
    }
}
