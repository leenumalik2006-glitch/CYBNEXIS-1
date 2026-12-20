package com.cybnexis.ui.panels;

import com.cybnexis.model.NetworkEvent;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiError;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.dto.CentralProvenance;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.dto.CentralProtocolContextDto;
import com.cybnexis.integration.CentralDomainAdapter;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.repository.NetworkEventRepository;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Live network event monitor — shows the event stream from the generator.
 * Updated on each DetectionEngine tick via addEvent() callback.
 */
public class NetworkMonitorPanel extends JPanel {

    private final NetworkEventRepository eventRepo;
    private final CentralEventService centralEventService;
    private final BackendModeRouter backendModeRouter;

    private final String[] COLUMNS = {"Time","Source IP","Source Port","Dest IP","Dest Port","Protocol","Event Type","Source","Detail"};
    private final DefaultTableModel model = new DefaultTableModel(COLUMNS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    private final CyberTable table;
    private final JTextArea detailsArea = new JTextArea();
    private final List<CentralEventDto> centralRows = new ArrayList<>();
    private JLabel countLabel;
    private JButton refreshButton;
    private JTextField searchField;
    private long loadGeneration;
    private static final int MAX_ROWS = 300;

    public NetworkMonitorPanel(NetworkEventRepository eventRepo) {
        this(eventRepo, null);
    }

    public NetworkMonitorPanel(NetworkEventRepository eventRepo,
                               CentralEventService centralEventService) {
        this(eventRepo, centralEventService, null);
    }

    public NetworkMonitorPanel(NetworkEventRepository eventRepo,
                               CentralEventService centralEventService,
                               BackendModeRouter backendModeRouter) {
        this.eventRepo = eventRepo;
        this.centralEventService = centralEventService;
        this.backendModeRouter = backendModeRouter;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage(backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Sign in to Central to load event records."
                : "No event records are available.");
        searchField = UITheme.searchField("Search network events");
        table.attachQuickFilter(searchField);
        table.getColumnModel().getColumn(0).setPreferredWidth(120);
        table.getColumnModel().getColumn(1).setPreferredWidth(110);
        table.getColumnModel().getColumn(3).setPreferredWidth(110);
        table.getColumnModel().getColumn(8).setPreferredWidth(300);
        detailsArea.setEditable(false);
        detailsArea.setLineWrap(true);
        detailsArea.setWrapStyleWord(true);
        detailsArea.setFont(UITheme.FONT_MONO);
        detailsArea.setForeground(UITheme.TEXT_PRIMARY);
        detailsArea.setBackground(UITheme.BG_SECONDARY);
        detailsArea.setBorder(new EmptyBorder(UITheme.PAD_MD, UITheme.PAD_MD,
                UITheme.PAD_MD, UITheme.PAD_MD));
        detailsArea.setText("Select an event to inspect its stored details.");
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) showSelectedDetails();
        });

        add(buildHeader(),       BorderLayout.NORTH);
        JSplitPane splitPane = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                table.inScrollPane(),
                new JScrollPane(detailsArea));
        splitPane.setResizeWeight(0.65);
        splitPane.setBorder(BorderFactory.createEmptyBorder());
        add(splitPane, BorderLayout.CENTER);

        if (backendModeRouter == null || backendModeRouter.isLegacy()
                || backendModeRouter.isCentralOperational()) {
            loadRecent();
        }
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0, 0, UITheme.PAD_SM, 0));

        JLabel title = UITheme.iconLabel("Network Traffic Monitor", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.NETWORK);
        String description = backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Central records only; provenance is shown per event. No live-source availability is implied."
                : "Simulation events are labeled; real telemetry collection is not implemented.";
        JLabel sub = UITheme.label(description, UITheme.FONT_SMALL, UITheme.TEXT_MUTED);

        JPanel left = new JPanel(new GridLayout(2, 1));
        left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        countLabel = UITheme.label("Events: 0", UITheme.FONT_BODY, UITheme.TEXT_SECONDARY);
        refreshButton = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refreshButton.setEnabled(backendModeRouter == null
                || backendModeRouter.isLegacy()
                || backendModeRouter.isCentralOperational());
        refreshButton.addActionListener(e -> refreshRecent());
        JButton clearBtn = UITheme.ghostButton("Clear View", UIIcons.Name.CLEAR);
        clearBtn.addActionListener(e -> clearView());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
        right.add(countLabel);
        right.add(refreshButton);
        right.add(clearBtn);

        p.add(left, BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private void loadRecent() {
        long generation = ++loadGeneration;
        if (refreshButton != null) refreshButton.setEnabled(false);
        table.setEmptyMessage("Loading event records...");
        new SwingWorker<EventRows, Void>() {
            @Override protected EventRows doInBackground() throws Exception {
                if (useCentral()) {
                    java.util.ArrayList<NetworkEvent> events =
                            new java.util.ArrayList<>();
                    java.util.ArrayList<CentralEventDto> centralEvents =
                            new java.util.ArrayList<>();
                    Long cursor = null;
                    int pageCount = 0;
                    while (true) {
                        if (++pageCount > 10) break;
                        var page = centralEventService.list(cursor, 50);
                        for (var dto : page.events()) {
                            var central =
                                    CentralDomainAdapter.toCentralNetworkEvent(dto);
                            if (central != null) {
                                events.add(central.legacyView());
                                centralEvents.add(dto);
                            }
                        }

                        if (page.nextCursor() == null
                                || page.nextCursor().equals(cursor)) break;
                        cursor = page.nextCursor();
                    }
                    return new EventRows(events, centralEvents);
                }
                List<NetworkEvent> events = eventRepo.findRecent(100);
                return new EventRows(events, new ArrayList<>());
            }
            @Override protected void done() {
                if (isCancelled() || generation != loadGeneration) return;
                try {
                    EventRows rows = get();
                    model.setRowCount(0);
                    table.setEmptyMessage("No event records were returned.");
                    centralRows.clear();
                    detailsArea.setText("Select an event to inspect its stored details.");
                    for (int i = rows.events().size() - 1; i >= 0; i--) {
                        CentralEventDto dto = rows.centralEvents().size() == rows.events().size()
                                ? rows.centralEvents().get(i) : null;
                        addRow(rows.events().get(i), dto);
                    }
                    countLabel.setText("Events: " + model.getRowCount());
                } catch (Exception ex) {
                    showCentralError(ex);
                } finally {
                    if (refreshButton != null) {
                        refreshButton.setEnabled(backendModeRouter == null
                                || backendModeRouter.isLegacy()
                                || backendModeRouter.isCentralOperational());
                    }
                }
            }
        }.execute();
    }

    public void refreshRecent() {
        if (backendModeRouter != null && !backendModeRouter.isLegacy()
                && !backendModeRouter.isCentralOperational()) {
            return;
        }
        if (refreshButton != null) refreshButton.setEnabled(true);
        loadRecent();
    }

    public void clearCentralData() {
        clearView();
        detailsArea.setText("Sign in to Central to load event records.");
        table.setEmptyMessage("Sign in to Central to load event records.");
        if (refreshButton != null && backendModeRouter != null
                && backendModeRouter.isCentralRequested()) {
            refreshButton.setEnabled(false);
        }
    }

    private void clearView() {
        loadGeneration++;
        model.setRowCount(0);
        table.setEmptyMessage("Event view cleared.");
        centralRows.clear();
        table.clearSelection();
        detailsArea.setText("Select an event to inspect its stored details.");
        countLabel.setText("Events: 0");
    }

    /** Called from DetectionEngine listener — thread-safe. */
    public void addEvent(NetworkEvent event) {
        SwingUtilities.invokeLater(() -> {
            addRow(event, null);
            if (model.getRowCount() > MAX_ROWS) {
                model.removeRow(0);
                centralRows.remove(0);
            }
            int count = model.getRowCount();
            countLabel.setText("Events: " + count);
        });
    }

    private void addRow(NetworkEvent e, CentralEventDto dto) {
        String sourceLabel = dto == null
                ? (e.isSimulated() ? "SIMULATION" : "UNKNOWN")
                : CentralProvenance.from(dto.provenance()).tableLabel();
        CentralDomainAdapter.HostFlowSummary hostFlow =
                CentralDomainAdapter.extractHostFlowSummary(dto);
        Object sourceIpCell = hostFlow != null ? hostFlow.localIp() : e.getSourceIp();
        Object sourcePortCell = hostFlow != null
                ? hostFlow.localPort() : Integer.valueOf(e.getSourcePort());
        Object destIpCell = hostFlow != null ? hostFlow.remoteIp() : e.getDestIp();
        Object destPortCell = hostFlow != null
                ? hostFlow.remotePort() : Integer.valueOf(e.getDestPort());
        Object protocolCell = hostFlow != null && hostFlow.protocol() != null
                ? hostFlow.protocol() : e.getProtocol();
        String detailCell = e.getRequestDetail();
        if (hostFlow != null
                && dto.protocolContext() instanceof CentralProtocolContextDto.Syslog syslog
                && syslog.originalMessage() != null
                && !syslog.originalMessage().isBlank()) {
            detailCell = "HOST_TCP_CONN: " + syslog.originalMessage().trim();
        }
        model.addRow(new Object[]{
            e.getTimestamp() != null ? e.getTimestamp().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS")) : "",
            sourceIpCell,
            sourcePortCell,
            destIpCell,
            destPortCell,
            protocolCell,
            e.getEventType(),
            sourceLabel,
            truncate(detailCell, 80)
        });
        centralRows.add(dto);
        // Auto-scroll to bottom
        int last = model.getRowCount() - 1;
        if (last >= 0) table.scrollRectToVisible(table.getCellRect(last, 0, true));
    }

    void addCentralEvent(CentralEventDto dto) {
        var adapted = CentralDomainAdapter.toCentralNetworkEvent(dto);
        if (adapted == null) return;
        addRow(adapted.legacyView(), dto);
        if (model.getRowCount() > MAX_ROWS) {
            model.removeRow(0);
            centralRows.remove(0);
        }
        countLabel.setText("Events: " + model.getRowCount());
    }

    JTable eventTable() {
        return table;
    }

    JTextArea detailsArea() {
        return detailsArea;
    }

    private void showSelectedDetails() {
        int selected = table.getSelectedRow();
        if (selected < 0) {
            detailsArea.setText("Select an event to inspect its stored details.");
            return;
        }
        int row = table.convertRowIndexToModel(selected);
        CentralEventDto dto = row < centralRows.size() ? centralRows.get(row) : null;
        detailsArea.setText(formatDetails(dto));
        detailsArea.setCaretPosition(0);
    }

    static String formatDetails(CentralEventDto event) {
        if (event == null) return "No stored central event context is available.";
        StringBuilder text = new StringBuilder("COMMON EVENT\n");
        line(text, "Event ID", event.eventId());
        line(text, "Type", event.eventType());
        line(text, "Status", event.status());
        line(text, "Provenance",
                CentralProvenance.from(event.provenance()).displayLabel());
        line(text, "Occurred", event.occurredAt());
        line(text, "Received", event.receivedAt());
        line(text, "Source", endpoint(event.sourceAddress(), event.sourcePort()));
        line(text, "Destination", endpoint(event.destinationAddress(), event.destinationPort()));
        line(text, "Transport", event.protocol());
        line(text, "Packets", event.packetCount());
        line(text, "Bytes", event.byteCount());
        line(text, "Collector", event.collectorId());
        line(text, "Correlation ID", event.correlationId());

        if (!event.detectionDetailsAvailable()) {
            text.append("\nDETECTION DETAILS\nUnavailable for this account.\n");
        } else if (event.detections().isEmpty()) {
            text.append("\nDETECTION DETAILS\nNo detections recorded.\n");
        } else {
            text.append("\nDETECTION DETAILS\n");
            for (var detection : event.detections()) {
                line(text, "Rule", detection.ruleCode());
                line(text, "Severity", detection.severity());
                line(text, "Score", detection.score());
                line(text, "Signature", detection.matchedSignature());
                line(text, "Description", detection.description());
                line(text, "Detected", detection.detectedAt());
                text.append('\n');
            }
        }

        CentralProtocolContextDto context = event.protocolContext();
        if (context instanceof CentralProtocolContextDto.Ipfix ipfix) {
            text.append("\nIPFIX INVESTIGATION CONTEXT\n");
            line(text, "Exporter", ipfix.exporterIdentity());
            line(text, "Exporter address", ipfix.exporterAddress());
            line(text, "Observation domain ID", ipfix.observationDomainId());
            line(text, "Sequence", ipfix.exporterSequence());
            line(text, "Interfaces", ipfix.interfaceMetadata());
            line(text, "Sampling", ipfix.samplingMetadata());
            line(text, "Export metadata", ipfix.exportMetadata());
        } else if (context instanceof CentralProtocolContextDto.NetflowV9 flow) {
            text.append("\nNETFLOW V9 INVESTIGATION CONTEXT\n");
            line(text, "Exporter", flow.exporterIdentity());
            line(text, "Exporter address", flow.exporterAddress());
            line(text, "Source ID", flow.sourceId());
            line(text, "Sequence", flow.exporterSequence());
            line(text, "Interfaces", flow.interfaceMetadata());
            line(text, "Sampling", flow.samplingMetadata());
            line(text, "Export metadata", flow.exportMetadata());
        } else if (context instanceof CentralProtocolContextDto.Syslog syslog) {
            text.append("\nSYSLOG INVESTIGATION CONTEXT\n");
            line(text, "Exporter", syslog.exporterIdentity());
            line(text, "Exporter address", syslog.exporterAddress());
            line(text, "Hostname", syslog.hostname());
            line(text, "Application", syslog.applicationName());
            line(text, "Process ID", syslog.processId());
            line(text, "Message ID", syslog.messageId());
            line(text, "Original timestamp", syslog.originalTimestamp());
            line(text, "Timestamp fallback", syslog.timestampFallback());
            line(text, "Facility", syslog.facility());
            line(text, "Protocol severity", syslog.protocolSeverity());
            line(text, "Original message", syslog.originalMessage());
            line(text, "Structured data", syslog.structuredData());
            line(text, "Protocol metadata", syslog.protocolMetadata());
        } else {
            text.append("\nPROTOCOL CONTEXT\nUnavailable for this event.\n");
        }
        return text.toString();
    }

    private static String endpoint(String address, Object port) {
        if (address == null && port == null) return null;
        return (address == null ? "[Not available]" : address) + ":"
                + (port == null ? "[Not available]" : port);
    }

    private static void line(StringBuilder text, String label, Object value) {
        text.append(label).append(": ")
                .append(value == null ? "[Not available]" : value)
                .append('\n');
    }

    private record EventRows(
            List<NetworkEvent> events, List<CentralEventDto> centralEvents) {}

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    private boolean useCentral() throws CentralApiException {
        if (backendModeRouter == null) return false;
        if (backendModeRouter.isLegacy()) return false;
        backendModeRouter.requireCentralOperation();
        if (centralEventService == null) {
            throw new CentralApiException("CENTRAL_SERVICE_UNAVAILABLE",
                    "The central event service is unavailable.", null);
        }
        return true;
    }

    private void showCentralError(Throwable throwable) {
        table.setEmptyMessage("Event records are unavailable. Check the connection and retry.");
        if (throwable instanceof com.cybnexis.integration.CentralApiException
                centralException) {
            var error =
                    com.cybnexis.integration.DesktopApiErrorMapper
                            .map(centralException);
            JOptionPane.showMessageDialog(this,
                    error.safeMessage(),
                    error.title(),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        JOptionPane.showMessageDialog(this,
                "Central event history could not be loaded.",
                "Event Load Failed",
                JOptionPane.ERROR_MESSAGE);
    }
}
