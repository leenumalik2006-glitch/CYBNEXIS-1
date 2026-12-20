package com.cybnexis.ui.panels;

import com.cybnexis.model.Alert;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.service.AlertService;
import com.cybnexis.service.IncidentService;
import com.cybnexis.config.AppSession;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiError;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.alert.CentralAlertService;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.incident.CentralIncidentService;
import com.cybnexis.integration.dto.CentralAlertDto;
import com.cybnexis.integration.dto.CentralProvenance;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.util.DateUtil;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Alert management panel.
 * Displays all alerts with severity-coloured rows.
 * Actions: Acknowledge, Link to Incident, Close.
 * Also shows the DSA heap state (highest-priority alert).
 */
public class AlertsPanel extends JPanel {

    private final AlertService alertService;
    private final IncidentService incidentService;
    private final CentralAlertService centralAlertService;
    private final CentralEventService centralEventService;
    private final CentralIncidentService centralIncidentService;
    private final BackendModeRouter backendModeRouter;

    private final String[] COLS = {
            "ID", "Source IP", "Title", "Severity", "Status", "Created",
            "Source Event", "Provenance", "Incidents"};
    private final DefaultTableModel model = new DefaultTableModel(COLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    private final CyberTable table;
    private final Map<Long, CentralAlertDto> centralAlertsById = new LinkedHashMap<>();
    private JLabel heapInfoLabel;
    private JLabel oldestLabel;
    private JComboBox<String> filterBox;
    private JTextField searchField;
    private long loadGeneration;

    public AlertsPanel(AlertService alertService, IncidentService incidentService) {
        this(alertService, incidentService, null);
    }

    public AlertsPanel(AlertService alertService, IncidentService incidentService,
                       CentralAlertService centralAlertService) {
        this(alertService, incidentService, centralAlertService, null);
    }

    public AlertsPanel(AlertService alertService, IncidentService incidentService,
                       CentralAlertService centralAlertService,
                       BackendModeRouter backendModeRouter) {
        this(alertService, incidentService, centralAlertService,
                null, null, backendModeRouter);
    }

    public AlertsPanel(AlertService alertService, IncidentService incidentService,
                       CentralAlertService centralAlertService,
                       CentralEventService centralEventService,
                       CentralIncidentService centralIncidentService,
                       BackendModeRouter backendModeRouter) {
        this.alertService = alertService;
        this.incidentService = incidentService;
        this.centralAlertService = centralAlertService;
        this.centralEventService = centralEventService;
        this.centralIncidentService = centralIncidentService;
        this.backendModeRouter = backendModeRouter;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage(backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Sign in to Central to load alerts."
                : "No alerts are available.");
        searchField = UITheme.searchField("Search alerts");
        table.attachQuickFilter(searchField);
        // Severity column coloured renderer
        table.getColumnModel().getColumn(3).setCellRenderer(new CyberTable.SeverityRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(50);
        table.getColumnModel().getColumn(2).setPreferredWidth(350);
        table.getColumnModel().getColumn(5).setPreferredWidth(140);
        table.getColumnModel().getColumn(6).setPreferredWidth(150);
        table.getColumnModel().getColumn(8).setPreferredWidth(120);

        add(buildHeader(),           BorderLayout.NORTH);
        add(table.inScrollPane(),     BorderLayout.CENTER);
        add(buildActionBar(),         BorderLayout.SOUTH);

        if (backendModeRouter == null || backendModeRouter.isLegacy()
                || backendModeRouter.isCentralOperational()) {
            loadAlerts();
        }
    }

    public void refreshCentralData() {
        if (backendModeRouter != null
                && backendModeRouter.isCentralOperational()) {
            loadAlerts();
        }
    }

    public void clearCentralData() {
        loadGeneration++;
        centralAlertsById.clear();
        model.setRowCount(0);
        table.clearSelection();
        table.setEmptyMessage("Sign in to Central to load alerts.");
        heapInfoLabel.setText("Central alert stream: sign-in required");
        oldestLabel.setText("Central data cleared");
    }

    // ── Header ────────────────────────────────────────────────
    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout(0, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0, 0, UITheme.PAD_SM, 0));

        JLabel title = UITheme.iconLabel("Alert Management", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.ALERT);
        String description = backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Central alerts with source-event and provenance context where available."
                : "MaxHeap serves highest severity · MinHeap surfaces oldest unacknowledged";
        JLabel sub = UITheme.label(description,
                                     UITheme.FONT_SMALL, UITheme.TEXT_MUTED);

        JPanel left = new JPanel(new GridLayout(2, 1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        // Filter + refresh
        String[] filters = {"All Alerts","NEW","ACKNOWLEDGED","LINKED","CLOSED"};
        filterBox = new JComboBox<>(filters);
        UITheme.styleComboBox(filterBox);
        filterBox.addActionListener(e -> loadAlerts());

        JButton refresh = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refresh.addActionListener(e -> loadAlerts());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
        right.add(filterBox);
        right.add(refresh);

        p.add(left,  BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);

        // DSA info cards
        p.add(buildDsaBar(), BorderLayout.SOUTH);
        return p;
    }

    private JPanel buildDsaBar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_MD, 0));
        bar.setBackground(UITheme.BG_SECONDARY);
        bar.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(6, UITheme.PAD_MD, 6, UITheme.PAD_MD)));

        JLabel dsaTag = UITheme.label("DSA:", UITheme.FONT_BADGE, UITheme.ACCENT_CYAN);
        heapInfoLabel = UITheme.label("MaxHeap top: —", UITheme.FONT_SMALL, UITheme.TEXT_SECONDARY);
        oldestLabel   = UITheme.label("MinHeap oldest: —", UITheme.FONT_SMALL, UITheme.TEXT_SECONDARY);

        bar.add(dsaTag);
        bar.add(Box.createHorizontalStrut(8));
        bar.add(heapInfoLabel);
        bar.add(Box.createHorizontalStrut(UITheme.PAD_LG));
        bar.add(oldestLabel);
        return bar;
    }

    // ── Action bar ────────────────────────────────────────────
    private JPanel buildActionBar() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_SM, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_SECONDARY);
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_MD, UITheme.PAD_SM, UITheme.PAD_MD)));

        JButton ackBtn    = UITheme.ghostButton("Acknowledge", UIIcons.Name.CHECK);
        JButton linkBtn   = UITheme.primaryButton("Link to Incident", UIIcons.Name.LINK);
        JButton closeBtn  = UITheme.dangerButton("Close Alert", UIIcons.Name.CLOSE);
        JButton sourceBtn = UITheme.ghostButton("View Source Event", UIIcons.Name.EYE);
        JButton incidentBtn = UITheme.ghostButton("View Linked Incident", UIIcons.Name.ARROW);

        ackBtn.addActionListener(e   -> actOnSelected(AlertStatus.ACKNOWLEDGED));
        closeBtn.addActionListener(e -> actOnSelected(AlertStatus.CLOSED));
        linkBtn.addActionListener(e  -> showLinkDialog());
        sourceBtn.addActionListener(e -> showSourceEvent());
        incidentBtn.addActionListener(e -> showLinkedIncident());

        p.add(ackBtn); p.add(linkBtn); p.add(closeBtn);
        p.add(sourceBtn); p.add(incidentBtn);
        return p;
    }

    // ── Data loading ──────────────────────────────────────────
    private void loadAlerts() {
        String filter = (String) filterBox.getSelectedItem();
        long generation = ++loadGeneration;
        table.setEmptyMessage("Loading alerts...");
        new SwingWorker<AlertRows, Void>() {
            @Override protected AlertRows doInBackground() throws Exception {
                if (useCentral()) {
                    AlertStatus centralFilter =
                            filter == null || filter.equals("All Alerts")
                                    ? null : AlertStatus.valueOf(filter);
                    java.util.ArrayList<Alert> alerts = new java.util.ArrayList<>();
                    Map<Long, CentralAlertDto> details = new LinkedHashMap<>();
                    Long cursor = null;
                    while (true) {
                        var page = centralAlertService.list(
                                centralFilter, cursor, 50);
                        for (CentralAlertDto dto : page.alerts()) {
                            Alert alert =
                                    com.cybnexis.integration.CentralDomainAdapter
                                            .toLegacyAlert(dto);
                            if (alert != null) {
                                alerts.add(alert);
                                details.put(alert.getId(), dto);
                            }
                        }
                        if (page.nextCursor() == null
                                || page.nextCursor().equals(cursor)) break;
                        cursor = page.nextCursor();
                    }
                    return new AlertRows(alerts, details);
                }
                List<Alert> alerts = filter == null || filter.equals("All Alerts")
                        ? alertService.getAll()
                        : alertService.getByStatus(AlertStatus.valueOf(filter));
                return new AlertRows(alerts, Map.of());
            }
            @Override protected void done() {
                if (isCancelled() || generation != loadGeneration) return;
                try {
                    AlertRows rows = get();
                    centralAlertsById.clear();
                    centralAlertsById.putAll(rows.centralDetails());
                    model.setRowCount(0);
                    table.setEmptyMessage("No alerts were returned.");
                    for (Alert a : rows.alerts()) {
                        CentralAlertDto dto = centralAlertsById.get(a.getId());
                        model.addRow(new Object[]{
                            a.getId(), a.getSourceIp(), a.getTitle(),
                            a.getSeverity().name(), a.getStatus().name(),
                            DateUtil.format(a.getCreatedAt()),
                            dto == null ? "-" : display(dto.eventId()),
                            dto == null ? "UNKNOWN"
                                    : CentralProvenance.from(dto.provenance()).tableLabel(),
                            dto == null || dto.incidentIds().isEmpty()
                                    ? "-" : joinIds(dto.incidentIds())
                        });
                    }
                    updateDsaLabels();
                } catch (Exception ex) {
                    table.setEmptyMessage("Alert records are unavailable. Check the connection and retry.");
                    showCentralOrLegacyError(ex, "Alerts could not be loaded.",
                            "Load Failed");
                }
            }
        }.execute();
    }

    private void updateDsaLabels() {
        if (backendModeRouter != null
                && backendModeRouter.isCentralOperational()) {
            heapInfoLabel.setText("Central alert stream: source-separated");
            oldestLabel.setText("Legacy heap state not used");
            return;
        }
        Alert top = alertService.peekHighestSeverity();
        Alert oldest = alertService.peekOldest();

        heapInfoLabel.setText("MaxHeap top: " + (top != null
            ? top.getSeverity() + " — " + top.getTitle() : "empty"));
        oldestLabel.setText("MinHeap oldest: " + (oldest != null
            ? DateUtil.formatShort(oldest.getCreatedAt()) + " — " + oldest.getTitle() : "empty"));
    }

    // ── Actions ───────────────────────────────────────────────
    private void actOnSelected(AlertStatus newStatus) {
        int row = table.getSelectedRow();
        if (row < 0) { showNoSelection(); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (useCentral()) {
                    centralAlertService.updateStatus(id, newStatus);
                    return null;
                }
                switch (newStatus) {
                    case ACKNOWLEDGED: alertService.acknowledge(id); break;
                    case CLOSED:       alertService.close(id);       break;
                    default: break;
                }
                return null;
            }
            @Override protected void done() {
                try { get(); loadAlerts(); }
                catch (Exception ex) {
                    showCentralOrLegacyError(ex,
                            "The alert operation failed.", "Operation Failed");
                }
            }
        }.execute();
    }

    private void showLinkDialog() {
        int row = table.getSelectedRow();
        if (row < 0) { showNoSelection(); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long alertId = ((Number) model.getValueAt(modelRow, 0)).longValue();
        String incIdStr = JOptionPane.showInputDialog(this,
                "Enter Incident ID to link this alert to:", "Link Alert to Incident",
                JOptionPane.QUESTION_MESSAGE);
        if (incIdStr == null || incIdStr.isBlank()) return;
        final long incidentId;
        try {
            incidentId = Long.parseLong(incIdStr.trim());
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Enter a valid incident ID.",
                    "Invalid ID", JOptionPane.ERROR_MESSAGE);
            return;
        }

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (useCentral()) {
                    centralAlertService.linkToIncident(incidentId, alertId);
                    return null;
                }
                incidentService.linkAlert(incidentId, alertId,
                        AppSession.getInstance().getCurrentUser());
                return null;
            }
            @Override protected void done() {
                try {
                    get();
                    if (backendModeRouter == null
                            || !backendModeRouter.isCentralOperational()) {
                        alertService.removeFromHeaps(alertId);
                    }
                    JOptionPane.showMessageDialog(AlertsPanel.this,
                            "Alert linked to incident " + incidentId + ".");
                    loadAlerts();
                } catch (Exception ex) {
                    showCentralOrLegacyError(ex,
                            "The alert operation failed.", "Operation Failed");
                }
            }
        }.execute();
    }

    private void showSourceEvent() {
        CentralAlertDto alert = selectedCentralAlert();
        if (alert == null) return;
        if (alert.eventRecordId() == null || centralEventService == null) {
            showCentralOrLegacyError(null,
                    "The selected alert has no retrievable central source event.",
                    "Source Event Unavailable");
            return;
        }
        new SwingWorker<com.cybnexis.integration.dto.CentralEventDto, Void>() {
            @Override
            protected com.cybnexis.integration.dto.CentralEventDto doInBackground()
                    throws Exception {
                return centralEventService.get(alert.eventRecordId());
            }

            @Override
            protected void done() {
                try {
                    JTextArea details = new JTextArea(
                            NetworkMonitorPanel.formatDetails(get()), 24, 72);
                    details.setEditable(false);
                    details.setLineWrap(true);
                    details.setWrapStyleWord(true);
                    JOptionPane.showMessageDialog(
                            AlertsPanel.this, new JScrollPane(details),
                            "Alert Source Event", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showCentralOrLegacyError(ex,
                            "The source event could not be loaded.",
                            "Source Event Failed");
                }
            }
        }.execute();
    }

    private void showLinkedIncident() {
        CentralAlertDto alert = selectedCentralAlert();
        if (alert == null) return;
        if (alert.incidentIds().isEmpty() || centralIncidentService == null) {
            showCentralOrLegacyError(null,
                    "The selected alert has no linked central incident.",
                    "Incident Unavailable");
            return;
        }
        Object selected = JOptionPane.showInputDialog(
                this, "Select a linked incident ID:", "Linked Incidents",
                JOptionPane.QUESTION_MESSAGE, null,
                alert.incidentIds().toArray(), alert.incidentIds().get(0));
        if (selected == null) return;
        long incidentId = ((Number) selected).longValue();
        new SwingWorker<com.cybnexis.integration.dto.CentralIncidentDto, Void>() {
            @Override
            protected com.cybnexis.integration.dto.CentralIncidentDto doInBackground()
                    throws Exception {
                return centralIncidentService.getDto(incidentId);
            }

            @Override
            protected void done() {
                try {
                    var incident = get();
                    String text = "Incident ID: " + incident.id()
                            + "\nTitle: " + display(incident.title())
                            + "\nSeverity: " + display(incident.severity())
                            + "\nStatus: " + display(incident.status())
                            + "\nLinked alerts: " + joinIds(incident.linkedAlertIds());
                    JOptionPane.showMessageDialog(
                            AlertsPanel.this, text, "Linked Incident",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showCentralOrLegacyError(ex,
                            "The linked incident could not be loaded.",
                            "Incident Read Failed");
                }
            }
        }.execute();
    }

    private CentralAlertDto selectedCentralAlert() {
        int row = table.getSelectedRow();
        if (row < 0) {
            showNoSelection();
            return null;
        }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();
        return centralAlertsById.get(id);
    }

    private String joinIds(List<Long> ids) {
        return ids.stream().map(String::valueOf)
                .collect(java.util.stream.Collectors.joining(", "));
    }

    private String display(String value) {
        return value == null || value.isBlank() ? "[Not available]" : value;
    }

    private record AlertRows(
            List<Alert> alerts, Map<Long, CentralAlertDto> centralDetails) {}

    private void showServiceError() {
        showCentralOrLegacyError(null,
                "The alert operation failed.", "Operation Failed");
    }

    private boolean useCentral() throws CentralApiException {
        if (backendModeRouter == null) return false;
        if (backendModeRouter.isLegacy()) return false;
        backendModeRouter.requireCentralOperation();
        if (centralAlertService == null) {
            throw new CentralApiException("CENTRAL_SERVICE_UNAVAILABLE",
                    "The central alert service is unavailable.", null);
        }
        return true;
    }

    private void showCentralOrLegacyError(Throwable throwable,
                                          String legacyMessage,
                                          String legacyTitle) {
        if (throwable instanceof CentralApiException centralException) {
            DesktopApiError error =
                    DesktopApiErrorMapper.map(centralException);
            JOptionPane.showMessageDialog(this,
                    error.safeMessage(),
                    error.title(),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        JOptionPane.showMessageDialog(this,
                legacyMessage,
                legacyTitle, JOptionPane.ERROR_MESSAGE);
    }

    private void showNoSelection() {
        JOptionPane.showMessageDialog(this, "Please select an alert first.", "No Selection", JOptionPane.WARNING_MESSAGE);
    }

    /** Called from DetectionEngine listener — thread-safe */
    public void onNewAlert(Alert alert) {
        SwingUtilities.invokeLater(() -> {
            String filter = (String) filterBox.getSelectedItem();
            if (filter == null || filter.equals("All Alerts") || filter.equals("NEW")) {
                model.insertRow(0, new Object[]{
                    alert.getId(), alert.getSourceIp(), alert.getTitle(),
                    alert.getSeverity().name(), alert.getStatus().name(),
                    DateUtil.format(alert.getCreatedAt()),
                    "-", "UNKNOWN", "-"
                });
                if (model.getRowCount() > 500) model.removeRow(model.getRowCount() - 1);
            }
            updateDsaLabels();
        });
    }
}
