package com.cybnexis.ui.panels;
import java.util.ArrayList;

import com.cybnexis.config.AppSession;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiError;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.incident.CentralIncidentService;
import com.cybnexis.integration.alert.CentralAlertService;
import com.cybnexis.integration.dto.CentralIncidentDto;
import com.cybnexis.integration.dto.CentralProvenance;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.model.Incident;
import com.cybnexis.model.enums.IncidentStatus;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.service.IncidentService;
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

public class IncidentsPanel extends JPanel {

    private final IncidentService incidentService;
    private final CentralIncidentService centralIncidentService;
    private final CentralAlertService centralAlertService;
    private final BackendModeRouter backendModeRouter;

    private final String[] COLS = {
            "ID", "Title", "Severity", "Status", "Investigator ID",
            "Created", "Updated", "Linked Alerts"};
    private final DefaultTableModel model = new DefaultTableModel(COLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    private final CyberTable table;
    private final Map<Long, CentralIncidentDto> centralIncidentsById =
            new LinkedHashMap<>();
    private JComboBox<String> filterBox;
    private JTextField searchField;
    private long loadGeneration;

    public IncidentsPanel(IncidentService incidentService) {
        this(incidentService, null);
    }

    public IncidentsPanel(IncidentService incidentService,
                          CentralIncidentService centralIncidentService) {
        this(incidentService, centralIncidentService, null);
    }

    public IncidentsPanel(IncidentService incidentService,
                          CentralIncidentService centralIncidentService,
                          BackendModeRouter backendModeRouter) {
        this(incidentService, centralIncidentService, null, backendModeRouter);
    }

    public IncidentsPanel(IncidentService incidentService,
                          CentralIncidentService centralIncidentService,
                          CentralAlertService centralAlertService,
                          BackendModeRouter backendModeRouter) {
        this.incidentService = incidentService;
        this.centralIncidentService = centralIncidentService;
        this.centralAlertService = centralAlertService;
        this.backendModeRouter = backendModeRouter;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage(backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Sign in to Central to load incidents."
                : "No incidents are available.");
        searchField = UITheme.searchField("Search incidents");
        table.attachQuickFilter(searchField);
        table.getColumnModel().getColumn(2).setCellRenderer(new CyberTable.SeverityRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(50);
        table.getColumnModel().getColumn(1).setPreferredWidth(320);

        add(buildHeader(),           BorderLayout.NORTH);
        add(table.inScrollPane(),     BorderLayout.CENTER);
        add(buildActionBar(),         BorderLayout.SOUTH);

        if (backendModeRouter == null || backendModeRouter.isLegacy()
                || backendModeRouter.isCentralOperational()) {
            loadIncidents();
        }
    }

    public void refreshCentralData() {
        if (backendModeRouter != null
                && backendModeRouter.isCentralOperational()) {
            loadIncidents();
        }
    }

    public void clearCentralData() {
        loadGeneration++;
        centralIncidentsById.clear();
        model.setRowCount(0);
        table.clearSelection();
        table.setEmptyMessage("Sign in to Central to load incidents.");
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0, 0, UITheme.PAD_SM, 0));

        JLabel title = UITheme.iconLabel("Incident Management", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.INCIDENT);
        JLabel sub   = UITheme.label("Create, investigate and resolve security incidents", UITheme.FONT_SMALL, UITheme.TEXT_MUTED);

        JPanel left = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        String[] filters = {"All","OPEN","INVESTIGATING","RESOLVED","CLOSED"};
        filterBox = new JComboBox<>(filters);
        UITheme.styleComboBox(filterBox);
        filterBox.addActionListener(e -> loadIncidents());

        JButton refresh = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refresh.addActionListener(e -> loadIncidents());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
        right.add(filterBox);
        right.add(refresh);

        p.add(left,  BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private JPanel buildActionBar() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_SM, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_SECONDARY);
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_MD, UITheme.PAD_SM, UITheme.PAD_MD)));

        JButton createBtn     = UITheme.primaryButton("New Incident", UIIcons.Name.ADD);
        JButton investigateBtn= UITheme.ghostButton("Investigate", UIIcons.Name.ARROW);
        JButton resolveBtn    = UITheme.ghostButton("Resolve", UIIcons.Name.CHECK);
        JButton closeBtn      = UITheme.dangerButton("Close", UIIcons.Name.CLOSE);
        JButton detailBtn     = UITheme.ghostButton("View Detail", UIIcons.Name.EYE);
        JButton linkedAlertBtn = UITheme.ghostButton("View Linked Alert", UIIcons.Name.LINK);

        createBtn.addActionListener(e      -> showCreateDialog());
        investigateBtn.addActionListener(e -> updateSelected(IncidentStatus.INVESTIGATING, null));
        resolveBtn.addActionListener(e     -> showResolveDialog());
        closeBtn.addActionListener(e       -> showCloseDialog());
        detailBtn.addActionListener(e      -> showDetail());
        linkedAlertBtn.addActionListener(e -> showLinkedAlert());

        p.add(createBtn); p.add(investigateBtn); p.add(resolveBtn);
        p.add(closeBtn);  p.add(detailBtn); p.add(linkedAlertBtn);
        return p;
    }

    // ── Data ──────────────────────────────────────────────────
    private void loadIncidents() {
        String filter = (String) filterBox.getSelectedItem();
        long generation = ++loadGeneration;
        table.setEmptyMessage("Loading incidents...");
        new SwingWorker<IncidentRows, Void>() {
            @Override protected IncidentRows doInBackground() throws Exception {
                if (useCentral()) {
                    IncidentStatus centralFilter =
                            filter == null || filter.equals("All")
                                    ? null : IncidentStatus.valueOf(filter);
                    java.util.ArrayList<Incident> incidents = new java.util.ArrayList<>();
                    Map<Long, CentralIncidentDto> details = new LinkedHashMap<>();
                    Long cursor = null;
                    while (true) {
                        var page = centralIncidentService.list(
                                centralFilter, cursor, 50);
                        for (CentralIncidentDto dto : page.incidents()) {
                            Incident incident =
                                    com.cybnexis.integration.CentralDomainAdapter
                                            .toLegacyIncident(dto);
                            if (incident != null) {
                                incidents.add(incident);
                                details.put(incident.getId(), dto);
                            }
                        }
                        if (page.nextCursor() == null
                                || page.nextCursor().equals(cursor)) break;
                        cursor = page.nextCursor();
                    }
                    return new IncidentRows(incidents, details);
                }
                List<Incident> all = incidentService.getAll();
                if (filter == null || filter.equals("All")) {
                    return new IncidentRows(all, Map.of());
                }
                IncidentStatus fs = IncidentStatus.valueOf(filter);
                List<Incident> filtered = new java.util.ArrayList<>();
                for (Incident i : all) if (i.getStatus() == fs) filtered.add(i);
                return new IncidentRows(filtered, Map.of());
            }
            @Override protected void done() {
                if (isCancelled() || generation != loadGeneration) return;
                try {
                    IncidentRows rows = get();
                    centralIncidentsById.clear();
                    centralIncidentsById.putAll(rows.centralDetails());
                    model.setRowCount(0);
                    table.setEmptyMessage("No incidents were returned.");
                    for (Incident inc : rows.incidents()) {
                        CentralIncidentDto dto = centralIncidentsById.get(inc.getId());
                        model.addRow(new Object[]{
                            inc.getId(), inc.getTitle(),
                            inc.getSeverity().name(), inc.getStatus().name(),
                            inc.getInvestigatorId() != null ? inc.getInvestigatorId() : "-",
                            DateUtil.format(inc.getCreatedAt()),
                            DateUtil.format(inc.getUpdatedAt()),
                            dto == null || dto.linkedAlertIds().isEmpty()
                                    ? "-" : joinIds(dto.linkedAlertIds())
                        });
                    }
                } catch (Exception ex) {
                    table.setEmptyMessage(
                            "Incident records are unavailable. Check the connection and retry.");
                    showServiceError(ex);
                }
            }
        }.execute();
    }

    // ── Actions ───────────────────────────────────────────────
    private void showCreateDialog() {
        JTextField titleField = new JTextField(30);
        JTextArea descArea    = new JTextArea(4, 30);
        descArea.setLineWrap(true);
        JComboBox<Severity> sevBox = new JComboBox<>(Severity.values());

        JPanel form = new JPanel(new GridLayout(0, 1, 0, 6));
        form.add(new JLabel("Title:"));      form.add(titleField);
        form.add(new JLabel("Description:")); form.add(new JScrollPane(descArea));
        form.add(new JLabel("Severity:"));   form.add(sevBox);

        int r = JOptionPane.showConfirmDialog(this, form,
            "Create New Incident", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (r != JOptionPane.OK_OPTION) return;

        String t = titleField.getText().trim();
        if (t.isEmpty()) { JOptionPane.showMessageDialog(this, "Title is required."); return; }
        String description = descArea.getText().trim();
        Severity severity = (Severity) sevBox.getSelectedItem();
        var user = AppSession.getInstance().getCurrentUser();

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (useCentral()) {
                    centralIncidentService.create(t, description, severity);
                    return null;
                }
                incidentService.create(t, description, severity, user != null ? user.getId() : 0, user);
                return null;
            }
            @Override protected void done() {
                try { get(); loadIncidents(); }
                catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void showResolveDialog() {
        int row = table.getSelectedRow();
        if (row < 0) { noSelection(); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();

        String notes = JOptionPane.showInputDialog(this,
            "Enter resolution notes:", "Resolve Incident", JOptionPane.QUESTION_MESSAGE);
        if (notes == null) return;

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (useCentral()) {
                    centralIncidentService.updateStatus(id, IncidentStatus.RESOLVED, notes);
                    return null;
                }
                incidentService.updateStatus(id, IncidentStatus.RESOLVED, notes,
                        AppSession.getInstance().getCurrentUser());
                return null;
            }
            @Override protected void done() {
                try { get(); loadIncidents(); }
                catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void showCloseDialog() {
        String notes = JOptionPane.showInputDialog(this,
                "Enter closure notes:", "Close Incident", JOptionPane.QUESTION_MESSAGE);
        if (notes != null) updateSelected(IncidentStatus.CLOSED, notes);
    }

    private void updateSelected(IncidentStatus status, String notes) {
        int row = table.getSelectedRow();
        if (row < 0) { noSelection(); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                if (useCentral()) {
                    centralIncidentService.updateStatus(id, status, notes);
                    return null;
                }
                incidentService.updateStatus(id, status, notes,
                        AppSession.getInstance().getCurrentUser());
                return null;
            }
            @Override protected void done() {
                try { get(); loadIncidents(); }
                catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void showDetail() {
        int row = table.getSelectedRow();
        if (row < 0) { noSelection(); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();

        new SwingWorker<IncidentDetails, Void>() {
            @Override protected IncidentDetails doInBackground() throws Exception {
                if (useCentral()) {
                    CentralIncidentDto dto = centralIncidentService.getDto(id);
                    return new IncidentDetails(
                            com.cybnexis.integration.CentralDomainAdapter
                                    .toLegacyIncident(dto),
                            dto.linkedAlertIds());
                }
                return new IncidentDetails(incidentService.getById(id), List.of());
            }
            @Override protected void done() {
                try {
                    IncidentDetails details = get();
                    Incident inc = details.incident();
                    if (inc == null) return;
                    String msg = "<html><b>ID:</b> " + inc.getId() + "<br>"
                        + "<b>Title:</b> " + UITheme.escapeHtml(inc.getTitle()) + "<br>"
                        + "<b>Severity:</b> " + inc.getSeverity() + "<br>"
                        + "<b>Status:</b> " + inc.getStatus() + "<br>"
                        + "<b>Created:</b> " + DateUtil.format(inc.getCreatedAt()) + "<br>"
                        + "<b>Description:</b> " + UITheme.escapeHtml(inc.getDescription()) + "<br>"
                        + "<b>Linked alert IDs:</b> "
                        + UITheme.escapeHtml(details.linkedAlertIds().isEmpty()
                                ? "-" : joinIds(details.linkedAlertIds())) + "<br>"
                        + "<b>Resolution Notes:</b> " + UITheme.escapeHtml(inc.getResolutionNotes() != null ? inc.getResolutionNotes() : "-")
                        + "</html>";
                    JOptionPane.showMessageDialog(IncidentsPanel.this, msg,
                        "Incident Detail", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void showLinkedAlert() {
        int row = table.getSelectedRow();
        if (row < 0) {
            noSelection();
            return;
        }
        int modelRow = table.convertRowIndexToModel(row);
        long incidentId = ((Number) model.getValueAt(modelRow, 0)).longValue();
        CentralIncidentDto incident = centralIncidentsById.get(incidentId);
        if (incident == null || incident.linkedAlertIds().isEmpty()
                || centralAlertService == null) {
            showServiceError();
            return;
        }
        Object selected = JOptionPane.showInputDialog(
                this, "Select a linked alert ID:", "Linked Alerts",
                JOptionPane.QUESTION_MESSAGE, null,
                incident.linkedAlertIds().toArray(),
                incident.linkedAlertIds().get(0));
        if (selected == null) return;
        long alertId = ((Number) selected).longValue();
        new SwingWorker<com.cybnexis.integration.dto.CentralAlertDto, Void>() {
            @Override
            protected com.cybnexis.integration.dto.CentralAlertDto doInBackground()
                    throws Exception {
                return centralAlertService.getDto(alertId);
            }

            @Override
            protected void done() {
                try {
                    var alert = get();
                    String text = "Alert ID: " + alert.id()
                            + "\nRule / title: " + display(alert.title())
                            + "\nSeverity: " + display(alert.severity())
                            + "\nStatus: " + display(alert.status())
                            + "\nEvent ID: " + display(alert.eventId())
                            + "\nProvenance: "
                            + CentralProvenance.from(alert.provenance()).displayLabel();
                    JOptionPane.showMessageDialog(
                            IncidentsPanel.this, text, "Linked Alert",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showServiceError(ex);
                }
            }
        }.execute();
    }

    private String joinIds(List<Long> ids) {
        return ids.stream().map(String::valueOf)
                .collect(java.util.stream.Collectors.joining(", "));
    }

    private String display(String value) {
        return value == null || value.isBlank() ? "[Not available]" : value;
    }

    private record IncidentRows(
            List<Incident> incidents,
            Map<Long, CentralIncidentDto> centralDetails) {}

    private record IncidentDetails(Incident incident, List<Long> linkedAlertIds) {}

    private boolean useCentral() throws CentralApiException {
        if (backendModeRouter == null) return false;
        if (backendModeRouter.isLegacy()) return false;
        backendModeRouter.requireCentralOperation();
        if (centralIncidentService == null) {
            throw new CentralApiException("CENTRAL_SERVICE_UNAVAILABLE",
                    "The central incident service is unavailable.", null);
        }
        return true;
    }

    private void noSelection() {
        JOptionPane.showMessageDialog(this, "Please select an incident first.",
            "No Selection", JOptionPane.WARNING_MESSAGE);
    }

    private void showServiceError() {
        showServiceError(null);
    }

    private void showServiceError(Throwable throwable) {
        if (throwable instanceof CentralApiException centralException) {
            DesktopApiError error = DesktopApiErrorMapper.map(centralException);
            JOptionPane.showMessageDialog(this,
                    error.safeMessage(),
                    error.title(),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        JOptionPane.showMessageDialog(this,
                "The incident operation failed. Check database availability.",
                "Operation Failed", JOptionPane.ERROR_MESSAGE);
    }
}
