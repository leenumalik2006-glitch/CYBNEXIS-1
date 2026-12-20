package com.cybnexis.ui.panels;

import com.cybnexis.detection.DetectionEngine;
import com.cybnexis.detection.EventGenerator;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralDomainAdapter;
import com.cybnexis.integration.alert.CentralAlertPage;
import com.cybnexis.integration.alert.CentralAlertService;
import com.cybnexis.integration.event.CentralEventPage;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.incident.CentralIncidentPage;
import com.cybnexis.integration.incident.CentralIncidentService;
import com.cybnexis.model.Incident;
import com.cybnexis.model.Alert;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.IncidentStatus;
import com.cybnexis.service.AlertService;
import com.cybnexis.service.IncidentService;
import com.cybnexis.ui.components.MetricCard;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Main dashboard — local simulation summaries or central-mode guidance.
 */
public class DashboardPanel extends JPanel {

    private final AlertService     alertService;
    private final IncidentService  incidentService;
    private final DetectionEngine  engine;
    private final boolean centralModeRequested;
    private final BackendModeRouter backendModeRouter;
    private final CentralEventService centralEventService;
    private final CentralAlertService centralAlertService;
    private final CentralIncidentService centralIncidentService;
    private long centralLoadGeneration;

    private MetricCard cardEvents;
    private MetricCard cardAlerts;
    private MetricCard cardCritical;
    private MetricCard cardIncidents;

    private JLabel topAlertLabel;
    private JLabel engineStatusLabel;
    private JLabel queueLabel;
    private JButton startStopBtn;
    private JComboBox<EventGenerator.Scenario> scenarioBox;
    private JTextArea logArea;

    private Timer refreshTimer;

    private record DashboardSnapshot(long events, long openAlerts, long criticalAlerts,
                                     long openIncidents, Alert topAlert) {}

    public DashboardPanel(AlertService alertService,
                          IncidentService incidentService,
                          DetectionEngine engine) {
        this(alertService, incidentService, engine, null);
    }

    public DashboardPanel(AlertService alertService,
                          IncidentService incidentService,
                          DetectionEngine engine,
                          BackendModeRouter backendModeRouter) {
        this(alertService, incidentService, engine, backendModeRouter,
                null, null, null);
    }

    public DashboardPanel(AlertService alertService,
                          IncidentService incidentService,
                          DetectionEngine engine,
                          BackendModeRouter backendModeRouter,
                          CentralEventService centralEventService,
                          CentralAlertService centralAlertService,
                          CentralIncidentService centralIncidentService) {
        this.alertService    = alertService;
        this.incidentService = incidentService;
        this.engine          = engine;
        this.backendModeRouter = backendModeRouter;
        this.centralEventService = centralEventService;
        this.centralAlertService = centralAlertService;
        this.centralIncidentService = centralIncidentService;
        this.centralModeRequested = backendModeRouter != null
                && backendModeRouter.isCentralRequested();
        buildUI();
        if (!centralModeRequested) startRefresh();
    }

    private void buildUI() {
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        add(buildHeader(),  BorderLayout.NORTH);
        add(buildContent(), BorderLayout.CENTER);
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0, 0, UITheme.PAD_MD, 0));

        JLabel title = UITheme.label("Security Operations Dashboard", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY);
        String description = centralModeRequested
                ? "CENTRAL selected; local simulation is disabled. Use Events, Alerts and Incidents for central records."
                : "Local simulation only; this dashboard is not a verified live telemetry feed.";
        JLabel sub = UITheme.label(description, UITheme.FONT_SMALL, UITheme.TEXT_MUTED);

        JPanel left = new JPanel(new GridLayout(2, 1));
        left.setBackground(UITheme.BG_PRIMARY);
        left.add(title);
        left.add(sub);

        // Engine controls
        JPanel ctrl = buildEngineControls();

        p.add(left, BorderLayout.WEST);
        p.add(ctrl, BorderLayout.EAST);
        return p;
    }

    private JPanel buildEngineControls() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        p.setBackground(UITheme.BG_PRIMARY);

        scenarioBox = new JComboBox<>(EventGenerator.Scenario.values());
        scenarioBox.setBackground(UITheme.BG_CARD);
        scenarioBox.setForeground(UITheme.TEXT_PRIMARY);
        scenarioBox.setFont(UITheme.FONT_BODY);
        scenarioBox.addActionListener(e -> {
            EventGenerator.Scenario s = (EventGenerator.Scenario) scenarioBox.getSelectedItem();
            if (s != null) engine.setScenario(s);
        });

        startStopBtn = UITheme.primaryButton(
                centralModeRequested ? "Simulation Disabled" : "Start Simulation",
                UIIcons.Name.PLAY);
        startStopBtn.addActionListener(e -> toggleEngine());

        engineStatusLabel = UITheme.iconLabel(
                centralModeRequested ? "CENTRAL | SIMULATION DISABLED"
                        : "SIMULATION STOPPED",
                UITheme.FONT_SUBHEADING,
                centralModeRequested ? UITheme.TEXT_MUTED : UITheme.SEV_CRITICAL,
                UIIcons.Name.STOP);
        queueLabel = UITheme.label(
                centralModeRequested ? "Simulation queue: disabled" : "Queue: 0",
                UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        scenarioBox.setEnabled(!centralModeRequested);
        startStopBtn.setEnabled(!centralModeRequested);

        p.add(queueLabel);
        p.add(engineStatusLabel);
        p.add(scenarioBox);
        p.add(startStopBtn);
        return p;
    }

    private JPanel buildContent() {
        JPanel p = new JPanel(new BorderLayout(0, UITheme.PAD_MD));
        p.setBackground(UITheme.BG_PRIMARY);

        p.add(buildMetricRow(), BorderLayout.NORTH);
        p.add(buildMiddle(),    BorderLayout.CENTER);
        return p;
    }

    private JPanel buildMetricRow() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_MD, 0));
        p.setBackground(UITheme.BG_PRIMARY);

        String initialValue = centralModeRequested ? "N/A" : "0";
        cardEvents    = new MetricCard(UIIcons.Name.NETWORK,
                centralModeRequested ? "Central Events" : "Events Processed",
                initialValue, UITheme.ACCENT_CYAN);
        cardAlerts    = new MetricCard(UIIcons.Name.ALERT,
                centralModeRequested ? "Open Central Alerts" : "Open Alerts",
                initialValue, UITheme.SEV_MEDIUM);
        cardCritical  = new MetricCard(UIIcons.Name.SHIELD, "Critical Alerts", initialValue, UITheme.SEV_CRITICAL);
        cardIncidents = new MetricCard(UIIcons.Name.INCIDENT, "Open Incidents", initialValue, UITheme.ACCENT_BLUE);

        p.add(cardEvents);
        p.add(cardAlerts);
        p.add(cardCritical);
        p.add(cardIncidents);
        return p;
    }

    private JPanel buildMiddle() {
        JPanel p = new JPanel(new GridLayout(1, 2, UITheme.PAD_MD, 0));
        p.setBackground(UITheme.BG_PRIMARY);
        p.add(buildTopAlertCard());
        p.add(buildLiveLog());
        return p;
    }

    private JPanel buildTopAlertCard() {
        JPanel card = UITheme.card();
        card.setLayout(new BorderLayout(0, UITheme.PAD_SM));

        JLabel heading = UITheme.iconLabel("Highest Priority Alert", UITheme.FONT_HEADING, UITheme.TEXT_PRIMARY, UIIcons.Name.ALERT);
        topAlertLabel = UITheme.label(
                centralModeRequested
                        ? "Central alert details are available in the Alerts tab."
                        : "No local simulation alerts yet.",
                UITheme.FONT_BODY, UITheme.TEXT_MUTED);
        topAlertLabel.setVerticalAlignment(SwingConstants.TOP);

        card.add(heading,       BorderLayout.NORTH);
        card.add(topAlertLabel, BorderLayout.CENTER);
        return card;
    }

    private JPanel buildLiveLog() {
        JPanel card = UITheme.card();
        card.setLayout(new BorderLayout(0, UITheme.PAD_SM));

        JLabel heading = UITheme.iconLabel(
                centralModeRequested ? "Central Event Readback" : "Live Detection Log",
                UITheme.FONT_HEADING, UITheme.TEXT_PRIMARY, UIIcons.Name.NETWORK);
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(UITheme.FONT_MONO);
        logArea.setBackground(UITheme.BG_PRIMARY);
        logArea.setForeground(UITheme.GREEN_OK);
        logArea.setRows(10);
        if (centralModeRequested) {
            logArea.setText(
                    "Central records are available in Network Monitor. "
                            + "No live feed is implied by this dashboard.");
            logArea.setForeground(UITheme.TEXT_MUTED);
        }

        JScrollPane sp = new JScrollPane(logArea);
        sp.setBorder(BorderFactory.createLineBorder(UITheme.BORDER_COLOR));
        sp.getViewport().setBackground(UITheme.BG_PRIMARY);

        card.add(heading, BorderLayout.NORTH);
        card.add(sp,      BorderLayout.CENTER);
        return card;
    }

    // ── Engine toggle ─────────────────────────────────────────
    private void toggleEngine() {
        if (centralModeRequested) return;
        if (engine.isRunning()) {
            engine.stop();
            startStopBtn.setText("Start Simulation");
            startStopBtn.setIcon(UIIcons.of(UIIcons.Name.PLAY, Color.WHITE, 16));
            startStopBtn.setBackground(UITheme.ACCENT_BLUE);
            engineStatusLabel.setText("SIMULATION STOPPED");
            engineStatusLabel.setIcon(UIIcons.of(UIIcons.Name.STOP, UITheme.SEV_CRITICAL, 16));
            engineStatusLabel.setForeground(UITheme.SEV_CRITICAL);
        } else {
            try {
                engine.start();
                startStopBtn.setText("Stop Simulation");
                startStopBtn.setIcon(UIIcons.of(UIIcons.Name.STOP, Color.WHITE, 16));
                startStopBtn.setBackground(UITheme.SEV_CRITICAL);
                engineStatusLabel.setText("SIMULATION RUNNING");
                engineStatusLabel.setIcon(UIIcons.of(UIIcons.Name.PLAY, UITheme.GREEN_OK, 16));
                engineStatusLabel.setForeground(UITheme.GREEN_OK);
            } catch (RuntimeException ex) {
                showEngineError("Simulation could not start. Check the generator configuration.");
            }
        }
    }

    public void showEngineError(String message) {
        SwingUtilities.invokeLater(() -> {
            engineStatusLabel.setText("SIMULATION ERROR");
            engineStatusLabel.setIcon(UIIcons.of(UIIcons.Name.ALERT, UITheme.SEV_CRITICAL, 16));
            engineStatusLabel.setForeground(UITheme.SEV_CRITICAL);
            startStopBtn.setText("Retry Simulation");
            startStopBtn.setIcon(UIIcons.of(UIIcons.Name.REFRESH, Color.WHITE, 16));
            startStopBtn.setBackground(UITheme.ACCENT_BLUE);
            appendLog("[ENGINE ERROR] " + message);
        });
    }

    // ── Live log callback (called from DetectionEngine listener) ──
    public void appendLog(String message) {
        SwingUtilities.invokeLater(() -> {
            String ts = LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss"));
            logArea.append("[" + ts + "] " + message + "\n");
            // Keep last 200 lines
            String text = logArea.getText();
            String[] lines = text.split("\n");
            if (lines.length > 200) {
                String[] kept = java.util.Arrays.copyOfRange(lines, lines.length - 200, lines.length);
                logArea.setText(String.join("\n", kept));
            }
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    // ── Refresh timer ─────────────────────────────────────────
    private void startRefresh() {
        int intervalMs = com.cybnexis.config.AppConfig.getInstance().getDashboardRefreshMs();
        refreshTimer = new Timer(intervalMs, e -> refreshMetrics());
        refreshTimer.start();
    }

    private void refreshMetrics() {
        new SwingWorker<DashboardSnapshot, Void>() {
            @Override protected DashboardSnapshot doInBackground() throws Exception {
                long open   = alertService.countNew();
                long crit   = alertService.countBySeverity(com.cybnexis.model.enums.Severity.CRITICAL);
                long openInc= incidentService.countByStatus(IncidentStatus.OPEN)
                             + incidentService.countByStatus(IncidentStatus.INVESTIGATING);
                return new DashboardSnapshot(engine.getEventsProcessed(), open, crit, openInc,
                        alertService.peekHighestSeverity());
            }
            @Override protected void done() {
                try {
                    DashboardSnapshot snapshot = get();
                    cardEvents.setValue(String.valueOf(snapshot.events()));
                    cardAlerts.setValue(String.valueOf(snapshot.openAlerts()));
                    cardCritical.setValue(String.valueOf(snapshot.criticalAlerts()));
                    cardIncidents.setValue(String.valueOf(snapshot.openIncidents()));
                    queueLabel.setText("Queue: " + engine.getQueueSize());

                    Alert top = snapshot.topAlert();
                    if (top != null) {
                        String sevColor = UITheme.severityColor(top.getSeverity().name()) != null
                            ? String.format("#%02x%02x%02x",
                                UITheme.severityColor(top.getSeverity().name()).getRed(),
                                UITheme.severityColor(top.getSeverity().name()).getGreen(),
                                UITheme.severityColor(top.getSeverity().name()).getBlue())
                            : "#EF4444";
                        topAlertLabel.setText("<html>"
                            + "<b style='color:" + sevColor + "'>[" + top.getSeverity() + "]</b> "
                            + UITheme.escapeHtml(top.getTitle()) + "<br>"
                            + "<font color='#8A9BBF'>" + UITheme.escapeHtml(top.getSourceIp())
                            + " &nbsp;·&nbsp; " + com.cybnexis.util.DateUtil.format(top.getCreatedAt())
                            + "</font></html>");
                    }
                } catch (Exception ex) {
                    cardEvents.setValue("N/A");
                    cardAlerts.setValue("N/A");
                    cardCritical.setValue("N/A");
                    cardIncidents.setValue("N/A");
                    topAlertLabel.setText("Dashboard metrics are unavailable. Check service connectivity.");
                    topAlertLabel.setForeground(UITheme.SEV_MEDIUM);
                }
            }
        }.execute();
    }

    public void refreshCentralData() {
        if (!centralModeRequested || backendModeRouter == null
                || !backendModeRouter.isCentralOperational()) return;
        long generation = ++centralLoadGeneration;
        new SwingWorker<DashboardSnapshot, Void>() {
            @Override protected DashboardSnapshot doInBackground() throws Exception {
                backendModeRouter.requireCentralOperation();
                if (centralEventService == null || centralAlertService == null
                        || centralIncidentService == null) {
                    throw new IllegalStateException("Central dashboard services are unavailable.");
                }
                long eventCount = countCentralEvents();
                List<Alert> alerts = fetchCentralAlerts();
                List<Incident> incidents = fetchCentralIncidents();
                long openAlerts = alerts.stream()
                        .filter(alert -> alert.getStatus() != AlertStatus.CLOSED).count();
                long criticalAlerts = alerts.stream()
                        .filter(alert -> alert.getSeverity()
                                == com.cybnexis.model.enums.Severity.CRITICAL).count();
                long openIncidents = incidents.stream()
                        .filter(incident -> incident.getStatus() == IncidentStatus.OPEN
                                || incident.getStatus() == IncidentStatus.INVESTIGATING).count();
                Alert topAlert = alerts.stream().max((left, right) ->
                        Integer.compare(left.getSeverity().ordinal(),
                                right.getSeverity().ordinal())).orElse(null);
                return new DashboardSnapshot(eventCount, openAlerts, criticalAlerts,
                        openIncidents, topAlert);
            }

            private long countCentralEvents() throws CentralApiException {
                long count = 0;
                Long cursor = null;
                int pages = 0;
                while (++pages <= 5) {
                    CentralEventPage page = centralEventService.list(cursor, 100);
                    count += page.events().size();
                    if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
                    cursor = page.nextCursor();
                }
                return count;
            }

            private List<Alert> fetchCentralAlerts() throws CentralApiException {
                List<Alert> alerts = new java.util.ArrayList<>();
                Long cursor = null;
                int pages = 0;
                while (++pages <= 5) {
                    CentralAlertPage page = centralAlertService.list(null, cursor, 100);
                    for (var dto : page.alerts()) {
                        Alert alert = CentralDomainAdapter.toLegacyAlert(dto);
                        if (alert != null) alerts.add(alert);
                    }
                    if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
                    cursor = page.nextCursor();
                }
                return alerts;
            }

            private List<Incident> fetchCentralIncidents() throws CentralApiException {
                List<Incident> incidents = new java.util.ArrayList<>();
                Long cursor = null;
                int pages = 0;
                while (++pages <= 5) {
                    CentralIncidentPage page = centralIncidentService.list(null, cursor, 100);
                    for (var dto : page.incidents()) {
                        Incident incident = CentralDomainAdapter.toLegacyIncident(dto);
                        if (incident != null) incidents.add(incident);
                    }
                    if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
                    cursor = page.nextCursor();
                }
                return incidents;
            }

            @Override protected void done() {
                if (generation != centralLoadGeneration) return;
                try {
                    applySnapshot(get());
                    queueLabel.setText("Central API snapshot · latest 500 records per service");
                    engineStatusLabel.setText("CENTRAL | SERVICE DATA");
                    engineStatusLabel.setIcon(UIIcons.of(
                            UIIcons.Name.CHECK, UITheme.GREEN_OK, 16));
                    engineStatusLabel.setForeground(UITheme.GREEN_OK);
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() == null ? ex : ex.getCause();
                    String message = cause instanceof CentralApiException apiException
                            ? com.cybnexis.integration.DesktopApiErrorMapper
                                    .map(apiException).safeMessage()
                            : "Central dashboard data could not be loaded.";
                    cardEvents.setValue("N/A");
                    cardAlerts.setValue("N/A");
                    cardCritical.setValue("N/A");
                    cardIncidents.setValue("N/A");
                    topAlertLabel.setText(message);
                    topAlertLabel.setForeground(UITheme.SEV_MEDIUM);
                    engineStatusLabel.setText("CENTRAL | DATA UNAVAILABLE");
                    engineStatusLabel.setForeground(UITheme.SEV_MEDIUM);
                }
            }
        }.execute();
    }

    public void clearCentralData() {
        if (!centralModeRequested) return;
        centralLoadGeneration++;
        cardEvents.setValue("N/A");
        cardAlerts.setValue("N/A");
        cardCritical.setValue("N/A");
        cardIncidents.setValue("N/A");
        topAlertLabel.setText("Sign in to load current Central alert data.");
        topAlertLabel.setForeground(UITheme.TEXT_MUTED);
        queueLabel.setText("Central API snapshot: sign-in required");
        engineStatusLabel.setText("CENTRAL | SIGN-IN REQUIRED");
        engineStatusLabel.setForeground(UITheme.TEXT_MUTED);
    }

    private void applySnapshot(DashboardSnapshot snapshot) {
        cardEvents.setValue(String.valueOf(snapshot.events()));
        cardAlerts.setValue(String.valueOf(snapshot.openAlerts()));
        cardCritical.setValue(String.valueOf(snapshot.criticalAlerts()));
        cardIncidents.setValue(String.valueOf(snapshot.openIncidents()));
        Alert top = snapshot.topAlert();
        if (top == null) {
            topAlertLabel.setText("No alerts were returned by the Central service.");
            topAlertLabel.setForeground(UITheme.TEXT_MUTED);
            return;
        }
        String severity = top.getSeverity() == null ? "UNKNOWN" : top.getSeverity().name();
        String escapedTitle = UITheme.escapeHtml(top.getTitle() == null
                ? "Untitled alert" : top.getTitle());
        String escapedSource = UITheme.escapeHtml(top.getSourceIp() == null
                ? "Unknown source" : top.getSourceIp());
        Color color = UITheme.severityColor(severity);
        String severityColor = color == null ? "#8A9BBF"
                : String.format("#%02x%02x%02x", color.getRed(),
                        color.getGreen(), color.getBlue());
        topAlertLabel.setText("<html><b style='color:" + severityColor + "'>["
                + UITheme.escapeHtml(severity) + "]</b> " + escapedTitle
                + "<br><font color='#8A9BBF'>" + escapedSource + " &nbsp;·&nbsp; "
                + com.cybnexis.util.DateUtil.format(top.getCreatedAt())
                + "</font></html>");
    }

    public void stopRefresh() {
        if (refreshTimer != null) refreshTimer.stop();
    }
}
