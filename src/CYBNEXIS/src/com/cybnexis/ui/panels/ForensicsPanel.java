package com.cybnexis.ui.panels;

import com.cybnexis.config.AppSession;
import com.cybnexis.config.AppConfig;
import com.cybnexis.forensics.IntegrityVerifier;
import com.cybnexis.forensics.CentralEvidenceExporter;
import com.cybnexis.forensics.TimelineBuilder;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.event.CentralEventPage;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.model.Evidence;
import com.cybnexis.service.EvidenceService;
import com.cybnexis.service.IncidentService;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.util.DateUtil;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ForensicsPanel extends JPanel {

    private record EvidenceVerification(Evidence evidence,
                                        IntegrityVerifier.VerificationResult result) {}

    private final EvidenceService  evidenceService;
    private final IncidentService  incidentService;
    private final IntegrityVerifier verifier = new IntegrityVerifier();
    private final TimelineBuilder  timeline = new TimelineBuilder();
    private final CentralEventService centralEventService;
    private final BackendModeRouter backendModeRouter;
    private final Map<Long, CentralEventDto> centralEventsById = new LinkedHashMap<>();
    private long centralLoadGeneration;

    private final DefaultTableModel model;
    private final boolean centralMode;
    private final String[] localColumns = {"ID","Incident","Title","SHA-256 Hash","Collected At","Collected By","File Path"};
    private final String[] centralColumns = {"Event ID","Correlation","Event Type","SHA-256 Hash","Observed At","Collector","Evidence File"};
    private JTextField incidentIdField;
    private JTextField searchField;

    private final DefaultTableModel createTableModel() {
        return new DefaultTableModel(centralMode ? centralColumns : localColumns, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
        };
    }

    private final CyberTable table;
    private JTextArea  timelineArea;

    public ForensicsPanel(EvidenceService evidenceService, IncidentService incidentService) {
        this(evidenceService, incidentService, null, null);
    }

    public ForensicsPanel(CentralEventService centralEventService,
                          BackendModeRouter backendModeRouter) {
        this(null, null, centralEventService, backendModeRouter);
    }

    private ForensicsPanel(EvidenceService evidenceService,
                           IncidentService incidentService,
                           CentralEventService centralEventService,
                           BackendModeRouter backendModeRouter) {
        this.evidenceService = evidenceService;
        this.incidentService = incidentService;
        this.centralEventService = centralEventService;
        this.backendModeRouter = backendModeRouter;
        this.centralMode = backendModeRouter != null && !backendModeRouter.isLegacy();
        this.model = createTableModel();

        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage(centralMode
                ? "Sign in to Central to load event evidence."
                : "Load evidence for an incident to begin.");
        searchField = UITheme.searchField("Search investigation evidence");
        table.attachQuickFilter(searchField);
        table.getColumnModel().getColumn(0).setPreferredWidth(50);
        table.getColumnModel().getColumn(3).setPreferredWidth(200);
        table.getColumnModel().getColumn(6).setPreferredWidth(250);

        add(buildHeader(),        BorderLayout.NORTH);
        add(buildCenter(),        BorderLayout.CENTER);
        add(buildActionBar(),     BorderLayout.SOUTH);
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0,0,UITheme.PAD_SM,0));

        JLabel title = UITheme.iconLabel(
                centralMode ? "Central Event Evidence" : "Digital Forensics & Evidence",
                UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.FILE);
        JLabel sub   = UITheme.label(centralMode
                ? "Retrieve immutable Central event records, export a local snapshot and verify its SHA-256 sidecar"
                : "SHA-256 integrity verification · Timeline reconstruction (MergeSort) · Investigation steps (Stack) — integrity only, not legal admissibility",
                                     UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        JPanel left = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        // Incident filter
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
        if (centralMode) {
            JButton loadBtn = UITheme.ghostButton("Load Central Events", UIIcons.Name.REFRESH);
            loadBtn.addActionListener(e -> loadEvidence());
            right.add(loadBtn);
        } else {
            right.add(UITheme.label("Incident ID:", UITheme.FONT_BODY, UITheme.TEXT_SECONDARY));
            incidentIdField = new JTextField("", 8);
            incidentIdField.setBackground(UITheme.BG_CARD);
            incidentIdField.setForeground(UITheme.TEXT_PRIMARY);
            JButton loadBtn = UITheme.ghostButton("Load Evidence");
            loadBtn.addActionListener(e -> loadEvidence());
            right.add(incidentIdField); right.add(loadBtn);
        }

        p.add(left, BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private JSplitPane buildCenter() {
        JScrollPane tablePane = table.inScrollPane();

        // Timeline panel
        JPanel timelinePanel = new JPanel(new BorderLayout(0, UITheme.PAD_SM));
        timelinePanel.setBackground(UITheme.BG_CARD);
        timelinePanel.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_SM, UITheme.PAD_SM, UITheme.PAD_SM)));

        JLabel tlTitle = UITheme.iconLabel("Investigation Timeline (MergeSort by timestamp)", UITheme.FONT_SUBHEADING, UITheme.ACCENT_CYAN, UIIcons.Name.TIMELINE);
        timelineArea = new JTextArea();
        timelineArea.setEditable(false);
        timelineArea.setFont(UITheme.FONT_MONO);
        timelineArea.setBackground(UITheme.BG_PRIMARY);
        timelineArea.setForeground(UITheme.TEXT_SECONDARY);
        timelineArea.setText(centralMode
                ? "Load Central events. Exported snapshots are stored locally with SHA-256 sidecars."
                : "Load evidence for an incident to see its timeline.");

        timelinePanel.add(tlTitle, BorderLayout.NORTH);
        timelinePanel.add(new JScrollPane(timelineArea), BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tablePane, timelinePanel);
        split.setDividerLocation(300);
        split.setBackground(UITheme.BG_PRIMARY);
        return split;
    }

    private JPanel buildActionBar() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_SM, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_SECONDARY);
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_MD, UITheme.PAD_SM, UITheme.PAD_MD)));

        if (centralMode) {
            JButton exportBtn = UITheme.primaryButton("Export Selected Event", UIIcons.Name.ADD);
            JButton verifyBtn = UITheme.ghostButton("Verify Exported Evidence", UIIcons.Name.VERIFY);
            exportBtn.addActionListener(e -> exportCentralEvent());
            verifyBtn.addActionListener(e -> verifyCentralExport());
            p.add(exportBtn);
            p.add(verifyBtn);
        } else {
            JButton collectBtn = UITheme.primaryButton("Collect Text Evidence", UIIcons.Name.ADD);
            JButton verifyBtn  = UITheme.ghostButton("Verify SHA-256", UIIcons.Name.VERIFY);
            JButton stepBtn    = UITheme.ghostButton("Add Investigation Step", UIIcons.Name.EDIT);
            JButton timelineBtn= UITheme.ghostButton("Build Timeline", UIIcons.Name.TIMELINE);

            collectBtn.addActionListener(e -> collectTextEvidence());
            verifyBtn.addActionListener(e  -> verifySelected());
            stepBtn.addActionListener(e    -> addStep());
            timelineBtn.addActionListener(e-> buildTimeline());

            p.add(collectBtn); p.add(verifyBtn); p.add(stepBtn); p.add(timelineBtn);
        }
        return p;
    }

    // ── Data ──────────────────────────────────────────────────
    private void loadEvidence() {
        if (centralMode) {
            loadCentralEvents();
            return;
        }
        String idStr = incidentIdField.getText().trim();
        if (idStr.isEmpty()) { JOptionPane.showMessageDialog(this, "Enter an Incident ID."); return; }
        long incId;
        try { incId = Long.parseLong(idStr); }
        catch (NumberFormatException ex) { JOptionPane.showMessageDialog(this, "Invalid incident ID."); return; }

        table.setEmptyMessage("Loading evidence records...");
        new SwingWorker<List<Evidence>, Void>() {
            @Override protected List<Evidence> doInBackground() throws Exception {
                return evidenceService.getForIncident(incId);
            }
            @Override protected void done() {
                try {
                    model.setRowCount(0);
                    List<Evidence> records = get();
                    table.setEmptyMessage("No evidence records were returned.");
                    for (Evidence e : records) {
                        model.addRow(new Object[]{
                            e.getId(), e.getIncidentId(), e.getTitle(),
                            e.getSha256Hash() != null ? e.getSha256Hash().substring(0, 16) + "…" : "—",
                            DateUtil.format(e.getCollectedAt()),
                            e.getCollectedBy() != null ? e.getCollectedBy() : "—",
                            e.getFilePath() != null ? e.getFilePath() : "—"
                        });
                    }
                } catch (Exception ex) {
                    table.setEmptyMessage(
                            "Evidence records are unavailable. Check the connection and retry.");
                    showServiceError();
                }
            }
        }.execute();
    }

    private void loadCentralEvents() {
        long generation = ++centralLoadGeneration;
        table.setEmptyMessage("Loading Central event evidence...");
        new SwingWorker<List<CentralEventDto>, Void>() {
            @Override protected List<CentralEventDto> doInBackground() throws Exception {
                backendModeRouter.requireCentralOperation();
                if (centralEventService == null) {
                    throw new IllegalStateException("Central event service is unavailable.");
                }
                List<CentralEventDto> events = new ArrayList<>();
                Long cursor = null;
                int pages = 0;
                while (++pages <= 5) {
                    CentralEventPage page = centralEventService.list(cursor, 100);
                    events.addAll(page.events());
                    if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
                    cursor = page.nextCursor();
                }
                return events;
            }
            @Override protected void done() {
                if (generation != centralLoadGeneration) return;
                try {
                    centralEventsById.clear();
                    model.setRowCount(0);
                    List<CentralEventDto> events = get();
                    table.setEmptyMessage("No Central event records were returned.");
                    for (CentralEventDto event : events) {
                        centralEventsById.put(event.id(), event);
                        model.addRow(new Object[]{
                                event.id(),
                                event.correlationId() == null ? "—" : event.correlationId(),
                                event.eventType() == null ? "—" : event.eventType(),
                                "Not exported",
                                firstNonBlank(event.normalizedAt(), event.occurredAt(), event.receivedAt()),
                                event.collectorId() == null ? "—" : event.collectorId(),
                                "—"
                        });
                    }
                    timelineArea.setText("Loaded " + centralEventsById.size()
                            + " Central event record(s). Select an event to export a local evidence snapshot.");
                } catch (Exception ex) {
                    table.setEmptyMessage(
                            "Central evidence is unavailable. Check the connection and retry.");
                    showCentralOperationError(ex, "Central event records could not be loaded.");
                }
            }
        }.execute();
    }

    public void refreshCentralData() {
        if (centralMode && backendModeRouter.isCentralOperational()) loadCentralEvents();
    }

    public void clearCentralData() {
        if (!centralMode) return;
        centralLoadGeneration++;
        centralEventsById.clear();
        model.setRowCount(0);
        table.clearSelection();
        table.setEmptyMessage("Sign in to Central to load event evidence.");
        timelineArea.setText("Sign in to Central to load event records.");
    }

    private void exportCentralEvent() {
        CentralEventDto selected = selectedCentralEvent();
        if (selected == null) return;
        new SwingWorker<EvidenceExport, Void>() {
            @Override protected EvidenceExport doInBackground() throws Exception {
                backendModeRouter.requireCentralOperation();
                CentralEventDto fullEvent = centralEventService.get(selected.id());
                Path directory = Path.of(AppConfig.getInstance().getEvidenceDir())
                        .toAbsolutePath().normalize();
                Files.createDirectories(directory);
                String base = "central-event-" + fullEvent.id() + "-"
                        + java.time.Instant.now().toEpochMilli();
                Path evidenceFile = directory.resolve(base + ".json");
                CentralEvidenceExporter.ExportedEvidence exported =
                        CentralEvidenceExporter.export(evidenceFile, fullEvent);
                return new EvidenceExport(fullEvent.id(), exported.file(),
                        exported.sha256());
            }
            @Override protected void done() {
                try {
                    EvidenceExport exported = get();
                    int row = findCentralRow(exported.eventId());
                    if (row >= 0) {
                        model.setValueAt(exported.hash(), row, 3);
                        model.setValueAt(exported.path().toString(), row, 6);
                    }
                    timelineArea.setText("Central event " + exported.eventId()
                            + " exported to " + exported.path()
                            + "\nSHA-256: " + exported.hash()
                            + "\nThe evidence snapshot is stored locally; the Central service record is unchanged.");
                } catch (Exception ex) {
                    showCentralOperationError(ex, "Central event evidence could not be exported.");
                }
            }
        }.execute();
    }

    private void verifyCentralExport() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(this, "Select an exported event evidence row first.");
            return;
        }
        int row = table.convertRowIndexToModel(viewRow);
        Object pathValue = model.getValueAt(row, 6);
        if (!(pathValue instanceof String pathText) || pathText.equals("—")) {
            JOptionPane.showMessageDialog(this,
                    "Export the selected Central event before verifying its evidence file.");
            return;
        }
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                Path evidenceFile = Path.of(pathText);
                return CentralEvidenceExporter.verify(evidenceFile)
                        ? "PASS — the exported evidence matches its SHA-256 sidecar."
                        : "FAIL — the evidence file does not match its SHA-256 sidecar.";
            }
            @Override protected void done() {
                try {
                    String result = get();
                    JOptionPane.showMessageDialog(ForensicsPanel.this, result,
                            "Evidence Integrity Verification",
                            result.startsWith("PASS") ? JOptionPane.INFORMATION_MESSAGE
                                    : JOptionPane.WARNING_MESSAGE);
                } catch (Exception ex) {
                    showCentralOperationError(ex, "Evidence integrity could not be verified.");
                }
            }
        }.execute();
    }

    private CentralEventDto selectedCentralEvent() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            JOptionPane.showMessageDialog(this, "Select a Central event first.");
            return null;
        }
        long id = ((Number) model.getValueAt(table.convertRowIndexToModel(viewRow), 0)).longValue();
        CentralEventDto event = centralEventsById.get(id);
        if (event == null) JOptionPane.showMessageDialog(this,
                "The selected Central event is no longer available. Reload the records.");
        return event;
    }

    private int findCentralRow(long eventId) {
        for (int row = 0; row < model.getRowCount(); row++) {
            if (((Number) model.getValueAt(row, 0)).longValue() == eventId) return row;
        }
        return -1;
    }

    private record EvidenceExport(long eventId, Path path, String hash) {}

    private static String firstNonBlank(String... values) {
        for (String value : values) if (value != null && !value.isBlank()) return value;
        return "—";
    }

    private void showCentralOperationError(Exception exception, String fallback) {
        Throwable cause = exception.getCause() == null ? exception : exception.getCause();
        if (cause instanceof CentralApiException apiException) {
            var error = DesktopApiErrorMapper.map(apiException);
            JOptionPane.showMessageDialog(this, error.safeMessage(),
                    error.title(), JOptionPane.ERROR_MESSAGE);
        } else {
            JOptionPane.showMessageDialog(this, fallback, "Operation Failed",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    // ── Actions ───────────────────────────────────────────────
    private void collectTextEvidence() {
        String idStr = incidentIdField.getText().trim();
        if (idStr.isEmpty()) { JOptionPane.showMessageDialog(this, "Enter an Incident ID first."); return; }
        long incId;
        try { incId = Long.parseLong(idStr); }
        catch (NumberFormatException ex) { JOptionPane.showMessageDialog(this, "Invalid incident ID."); return; }

        JTextField titleFld = new JTextField(25);
        JTextArea contentArea = new JTextArea(6, 25);
        contentArea.setLineWrap(true);
        JPanel form = new JPanel(new GridLayout(0,1,0,6));
        form.add(new JLabel("Evidence Title:")); form.add(titleFld);
        form.add(new JLabel("Content/Notes:")); form.add(new JScrollPane(contentArea));

        int r = JOptionPane.showConfirmDialog(this, form, "Collect Text Evidence", JOptionPane.OK_CANCEL_OPTION);
        if (r != JOptionPane.OK_OPTION) return;
        String t = titleFld.getText().trim();
        String c = contentArea.getText().trim();
        if (t.isEmpty() || c.isEmpty()) { JOptionPane.showMessageDialog(this, "Title and content are required."); return; }

        long finalIncId = incId;
        var user = AppSession.getInstance().getCurrentUser();
        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                evidenceService.collectTextEvidence(c, finalIncId, t, "Analyst note", user);
                return null;
            }
            @Override protected void done() {
                try { get(); loadEvidence(); }
                catch (Exception ex) { showServiceError(); }
            }
        }.execute();
    }

    private void verifySelected() {
        int row = table.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(this, "Select an evidence record first."); return; }
        int modelRow = table.convertRowIndexToModel(row);
        long id = ((Number) model.getValueAt(modelRow, 0)).longValue();

        new SwingWorker<EvidenceVerification, Void>() {
            @Override protected EvidenceVerification doInBackground() throws Exception {
                Evidence evidence = evidenceService.getById(id);
                return evidence == null ? null
                        : new EvidenceVerification(evidence, verifier.verifyDetailed(evidence));
            }
            @Override protected void done() {
                try {
                    EvidenceVerification verification = get();
                    if (verification == null) return;
                    Evidence ev = verification.evidence();
                    IntegrityVerifier.VerificationResult result = verification.result();
                    String msg  = verifier.getResultMessage(result);
                    String hash = ev.getSha256Hash() != null ? ev.getSha256Hash() : "none";
                    JOptionPane.showMessageDialog(ForensicsPanel.this,
                        msg + "\n\nStored hash: " + hash + "\nSHA-256 verifies integrity only — not authenticity or legal admissibility.",
                        "Integrity Verification",
                        result == IntegrityVerifier.VerificationResult.PASS
                            ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE);
                } catch (Exception ex) { showServiceError(); }
            }
        }.execute();
    }

    private void addStep() {
        String step = JOptionPane.showInputDialog(this, "Enter investigation step:", "Add Step", JOptionPane.PLAIN_MESSAGE);
        if (step != null && !step.isBlank()) {
            timeline.pushStep(step);
            JOptionPane.showMessageDialog(this, "Step added to investigation stack.", "Step Added", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void buildTimeline() {
        String idText = incidentIdField.getText().trim();
        if (idText.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Enter an Incident ID first.");
            return;
        }
        final long incidentId;
        try {
            incidentId = Long.parseLong(idText);
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Invalid incident ID.");
            return;
        }
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                List<Evidence> evidence = evidenceService.getForIncident(incidentId);
                List<TimelineBuilder.TimelineEntry> entries = timeline.build(evidence, List.of());
                StringBuilder output = new StringBuilder();
                for (TimelineBuilder.TimelineEntry entry : entries) {
                    output.append("[").append(entry.timestamp).append("] ")
                            .append(entry.type).append(": ").append(entry.summary).append("\n");
                }
                return output.length() == 0 ? "No timeline entries yet." : output.toString();
            }
            @Override protected void done() {
                try {
                    timelineArea.setText(get());
                } catch (Exception ex) { showServiceError(); }
            }
        }.execute();
    }

    private void showServiceError() {
        JOptionPane.showMessageDialog(this,
                "The evidence operation failed. Check database and file availability.",
                "Operation Failed", JOptionPane.ERROR_MESSAGE);
    }
}
