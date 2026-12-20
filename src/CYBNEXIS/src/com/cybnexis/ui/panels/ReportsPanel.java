package com.cybnexis.ui.panels;

import com.cybnexis.config.AppConfig;
import com.cybnexis.admin.ReportGenerator;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.alert.CentralAlertPage;
import com.cybnexis.integration.alert.CentralAlertService;
import com.cybnexis.integration.dto.CentralAlertDto;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.dto.CentralIncidentDto;
import com.cybnexis.integration.event.CentralEventPage;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.incident.CentralIncidentPage;
import com.cybnexis.integration.incident.CentralIncidentService;
import com.cybnexis.integration.mode.BackendModeRouter;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.util.CSVExporter;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;

public final class ReportsPanel extends JPanel {

    private final CentralAlertService alertService;
    private final CentralIncidentService incidentService;
    private final CentralEventService eventService;
    private final BackendModeRouter backendModeRouter;
    private final JLabel statusLabel = UITheme.label(
            "Sign in to load Central report data.", UITheme.FONT_BODY, UITheme.TEXT_MUTED);
    private final JTextArea resultArea = new JTextArea();
    private final JComboBox<String> severityFilter = new JComboBox<>();
    private final JComboBox<String> statusFilter = new JComboBox<>();
    private final JTextField fromDate = new JTextField(10);
    private final JTextField toDate = new JTextField(10);

    public ReportsPanel(CentralAlertService alertService,
                        CentralIncidentService incidentService,
                        BackendModeRouter backendModeRouter) {
        this(alertService, incidentService, null, backendModeRouter);
    }

    public ReportsPanel(CentralAlertService alertService,
                        CentralIncidentService incidentService,
                        CentralEventService eventService,
                        BackendModeRouter backendModeRouter) {
        this.alertService = alertService;
        this.incidentService = incidentService;
        this.eventService = eventService;
        this.backendModeRouter = backendModeRouter;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG,
                UITheme.PAD_LG, UITheme.PAD_LG));
        add(buildHeader(), BorderLayout.NORTH);
        add(buildContent(), BorderLayout.CENTER);
        for (String severity : List.of("All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")) {
            severityFilter.addItem(severity);
        }
        for (String status : List.of("All", "NEW", "ACKNOWLEDGED", "INVESTIGATING",
                "RESOLVED", "DISMISSED", "OPEN", "CLOSED")) {
            statusFilter.addItem(status);
        }
        UITheme.styleComboBox(severityFilter);
        UITheme.styleComboBox(statusFilter);
        UITheme.styleTextField(fromDate);
        UITheme.styleTextField(toDate);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(UITheme.BG_PRIMARY);
        JLabel title = UITheme.iconLabel("Central Reports", UITheme.FONT_TITLE,
                UITheme.TEXT_PRIMARY, UIIcons.Name.REPORT);
        JLabel subtitle = UITheme.label(
                "Fetch authenticated Central records and export service-backed reports.",
                UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        JPanel labels = new JPanel(new GridLayout(2, 1));
        labels.setBackground(UITheme.BG_PRIMARY);
        labels.add(title);
        labels.add(subtitle);
        header.add(labels, BorderLayout.WEST);
        return header;
    }

    private JPanel buildContent() {
        JPanel content = new JPanel(new BorderLayout(UITheme.PAD_MD, UITheme.PAD_MD));
        content.setBackground(UITheme.BG_PRIMARY);
        JPanel actions = new JPanel(new GridLayout(0, 1, 0, UITheme.PAD_SM));
        actions.setBackground(UITheme.BG_CARD);
        actions.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
                new EmptyBorder(UITheme.PAD_MD, UITheme.PAD_MD,
                        UITheme.PAD_MD, UITheme.PAD_MD)));
        JButton alerts = UITheme.primaryButton(
                "Export Central Alerts CSV", UIIcons.Name.ALERT);
        JButton incidents = UITheme.ghostButton(
                "Export Central Incidents CSV", UIIcons.Name.INCIDENT);
        JButton forensic = UITheme.ghostButton(
                "Export Forensic Events CSV", UIIcons.Name.FILE);
        JButton alertsPdf = UITheme.ghostButton(
                "Export Alerts PDF", UIIcons.Name.FILE);
        JButton incidentsPdf = UITheme.ghostButton(
                "Export Incidents PDF", UIIcons.Name.FILE);
        JButton forensicPdf = UITheme.ghostButton(
                "Export Forensic Events PDF", UIIcons.Name.FILE);
        JButton summary = UITheme.ghostButton(
                "Export Summary PDF", UIIcons.Name.FILE);
        alerts.addActionListener(event -> exportAlerts());
        incidents.addActionListener(event -> exportIncidents());
        forensic.addActionListener(event -> exportForensicEvents());
        alertsPdf.addActionListener(event -> exportAlertsPdf());
        incidentsPdf.addActionListener(event -> exportIncidentsPdf());
        forensicPdf.addActionListener(event -> exportForensicEventsPdf());
        summary.addActionListener(event -> exportSummaryPdf());
        actions.add(UITheme.label("Reports", UITheme.FONT_HEADING, UITheme.TEXT_PRIMARY));
        actions.add(UITheme.label("Severity filter", UITheme.FONT_SMALL, UITheme.TEXT_MUTED));
        actions.add(severityFilter);
        actions.add(UITheme.label("Status filter", UITheme.FONT_SMALL, UITheme.TEXT_MUTED));
        actions.add(statusFilter);
        actions.add(UITheme.label("Date range (YYYY-MM-DD)", UITheme.FONT_SMALL, UITheme.TEXT_MUTED));
        JPanel dateRange = new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 0));
        dateRange.setBackground(UITheme.BG_CARD);
        dateRange.add(fromDate);
        dateRange.add(new JLabel("to"));
        dateRange.add(toDate);
        actions.add(dateRange);
        actions.add(alerts);
        actions.add(incidents);
        actions.add(forensic);
        actions.add(alertsPdf);
        actions.add(incidentsPdf);
        actions.add(forensicPdf);
        actions.add(summary);

        resultArea.setEditable(false);
        resultArea.setFont(UITheme.FONT_MONO);
        resultArea.setBackground(UITheme.BG_PRIMARY);
        resultArea.setForeground(UITheme.TEXT_SECONDARY);
        resultArea.setText(
                "Reports are generated from current Central API records; no local database data is used.");
        JScrollPane output = new JScrollPane(resultArea);
        output.setBorder(BorderFactory.createLineBorder(UITheme.BORDER_COLOR));
        JPanel right = new JPanel(new BorderLayout(0, UITheme.PAD_SM));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(statusLabel, BorderLayout.NORTH);
        right.add(output, BorderLayout.CENTER);
        JScrollPane actionScroll = new JScrollPane(actions,
                JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        actionScroll.setPreferredSize(new Dimension(320, 0));
        actionScroll.setBorder(BorderFactory.createEmptyBorder());
        actionScroll.getViewport().setBackground(UITheme.BG_PRIMARY);
        content.add(actionScroll, BorderLayout.WEST);
        content.add(right, BorderLayout.CENTER);
        return content;
    }

    private void exportAlerts() {
        runExport("Central alert CSV", () -> {
            List<CentralAlertDto> alerts = selectAlerts(fetchAlerts());
            Path file = reportPath("central_alerts", ".csv");
            ReportGenerator.exportCentralAlertsCSV(alerts, file);
            return "Exported " + alerts.size() + " Central alert(s) to " + file;
        });
    }

    private void exportIncidents() {
        runExport("Central incident CSV", () -> {
            List<CentralIncidentDto> incidents = selectIncidents(fetchIncidents());
            Path file = reportPath("central_incidents", ".csv");
            ReportGenerator.exportCentralIncidentsCSV(incidents, file);
            return "Exported " + incidents.size() + " Central incident(s) to " + file;
        });
    }

    private void exportForensicEvents() {
        runExport("Forensic event CSV", () -> {
            if (eventService == null) {
                throw new IllegalStateException("Central event report service is unavailable.");
            }
            List<CentralEventDto> events = selectEvents(fetchEvents());
            Path file = reportPath("central_forensic_events", ".csv");
            ReportGenerator.exportForensicEventsCSV(events, file);
            return "Exported " + events.size()
                    + " forensic event(s), including provenance and canonical metadata SHA-256, to " + file;
        });
    }

    private void exportIncidentsPdf() {
        runExport("Incident PDF", () -> {
            List<CentralIncidentDto> incidents = selectIncidents(fetchIncidents());
            Path file = reportPath("central_incidents", ".pdf");
            String saved = ReportGenerator.exportCentralPdf(
                    "CYBNEXIS Central Incident Report",
                    ReportGenerator.centralIncidentLines(incidents), file);
            return "Exported " + incidents.size() + " incident(s) to " + saved;
        });
    }

    private void exportAlertsPdf() {
        runExport("Alert PDF", () -> {
            List<CentralAlertDto> alerts = selectAlerts(fetchAlerts());
            Path file = reportPath("central_alerts", ".pdf");
            String saved = ReportGenerator.exportCentralPdf(
                    "CYBNEXIS Central Alert Report",
                    ReportGenerator.centralAlertLines(alerts), file);
            return "Exported " + alerts.size() + " alert(s) to " + saved;
        });
    }

    private void exportForensicEventsPdf() {
        runExport("Forensic event PDF", () -> {
            if (eventService == null) {
                throw new IllegalStateException("Central event report service is unavailable.");
            }
            List<CentralEventDto> events = selectEvents(fetchEvents());
            Path file = reportPath("central_forensic_events", ".pdf");
            String saved = ReportGenerator.exportCentralPdf(
                    "CYBNEXIS Forensic Event Report",
                    ReportGenerator.forensicEventLines(events), file);
            return "Exported " + events.size() + " forensic event(s) to " + saved;
        });
    }

    private void exportSummaryPdf() {
        runExport("Central summary PDF", () -> {
            List<CentralAlertDto> alerts = selectAlerts(fetchAlerts());
            List<CentralIncidentDto> incidents = selectIncidents(fetchIncidents());
            long critical = alerts.stream()
                    .filter(alert -> "CRITICAL".equalsIgnoreCase(alert.severity()))
                    .count();
            long open = incidents.stream()
                    .filter(incident -> "OPEN".equalsIgnoreCase(incident.status())
                            || "INVESTIGATING".equalsIgnoreCase(incident.status()))
                    .count();
            List<String> lines = new ArrayList<>();
            lines.add("Source: authenticated Central API; records are potential detections, not confirmed attacks.");
            lines.add("Alerts: " + alerts.size() + " (critical: " + critical + ")");
            lines.add("Incidents: " + incidents.size()
                    + " (open or investigating: " + open + ")");
            lines.addAll(ReportGenerator.centralAlertLines(alerts));
            lines.addAll(ReportGenerator.centralIncidentLines(incidents));
            Path file = reportPath("central_summary", ".pdf");
            String saved = ReportGenerator.exportCentralPdf(
                    "CYBNEXIS Central Security Summary", lines, file);
            return "Exported Central summary to " + saved;
        });
    }

    private List<CentralAlertDto> fetchAlerts() throws CentralApiException {
        List<CentralAlertDto> alerts = new ArrayList<>();
        Long cursor = null;
        int pages = 0;
        while (++pages <= 20) {
            CentralAlertPage page = alertService.list(null, cursor, 100);
            alerts.addAll(page.alerts());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return alerts;
    }

    private List<CentralIncidentDto> fetchIncidents() throws CentralApiException {
        List<CentralIncidentDto> incidents = new ArrayList<>();
        Long cursor = null;
        int pages = 0;
        while (++pages <= 20) {
            CentralIncidentPage page = incidentService.list(null, cursor, 100);
            incidents.addAll(page.incidents());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return incidents;
    }

    private List<CentralEventDto> fetchEvents() throws CentralApiException {
        List<CentralEventDto> events = new ArrayList<>();
        Long cursor = null;
        int pages = 0;
        while (++pages <= 20) {
            CentralEventPage page = eventService.list(cursor, 100);
            events.addAll(page.events());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return events;
    }

    private List<CentralAlertDto> selectAlerts(List<CentralAlertDto> values) {
        return selectFiltered(values, CentralAlertDto::severity,
                CentralAlertDto::status, CentralAlertDto::createdAt);
    }

    private List<CentralIncidentDto> selectIncidents(List<CentralIncidentDto> values) {
        return selectFiltered(values, CentralIncidentDto::severity,
                CentralIncidentDto::status, CentralIncidentDto::createdAt);
    }

    private List<CentralEventDto> selectEvents(List<CentralEventDto> values) {
        return selectFiltered(values, ReportsPanel::eventSeverity,
                CentralEventDto::status, CentralEventDto::occurredAt);
    }

    private <T> List<T> selectFiltered(List<T> values,
                                       Function<T, String> severity,
                                       Function<T, String> status,
                                       Function<T, String> timestamp) {
        String severityValue = (String) severityFilter.getSelectedItem();
        String statusValue = (String) statusFilter.getSelectedItem();
        LocalDate from = parseDate(fromDate.getText());
        LocalDate to = parseDate(toDate.getText());
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("Start date must not be after end date.");
        }
        List<T> selected = new ArrayList<>();
        for (T item : values) {
            LocalDate recordDate = timestampDate(timestamp.apply(item));
            if (matches(severity.apply(item), severityValue)
                    && matches(status.apply(item), statusValue)
                    && (from == null || recordDate != null && !recordDate.isBefore(from))
                    && (to == null || recordDate != null && !recordDate.isAfter(to))) {
                selected.add(item);
            }
        }
        return selected;
    }

    private static boolean matches(String value, String filter) {
        return filter == null || "All".equals(filter)
                || value != null && value.equalsIgnoreCase(filter);
    }

    private static LocalDate parseDate(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return LocalDate.parse(value.trim());
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Date filters must use YYYY-MM-DD.", ex);
        }
    }

    private static LocalDate timestampDate(String value) {
        if (value == null || value.length() < 10) return null;
        try {
            return LocalDate.parse(value.substring(0, 10));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static String eventSeverity(CentralEventDto event) {
        if (event.detections() == null) return "UNKNOWN";
        return event.detections().stream()
                .map(detection -> detection.severity())
                .filter(value -> value != null && !value.isBlank())
                .max((first, second) -> Integer.compare(
                        severityRank(first), severityRank(second)))
                .orElse("UNKNOWN");
    }

    private static int severityRank(String value) {
        return switch (value.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            default -> 1;
        };
    }

    private Path reportPath(String prefix, String extension) throws IOException {
        Path directory = Path.of(AppConfig.getInstance().getReportsDir())
                .toAbsolutePath().normalize();
        Files.createDirectories(directory);
        return directory.resolve(prefix + "_" + Instant.now().toEpochMilli()
                + "_" + Long.toUnsignedString(System.nanoTime()) + extension);
    }

    private void runExport(String operation, ExportAction action) {
        statusLabel.setText(operation + " in progress…");
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                backendModeRouter.requireCentralOperation();
                if (alertService == null || incidentService == null) {
                    throw new IllegalStateException("Central report service is unavailable.");
                }
                return action.run();
            }

            @Override protected void done() {
                try {
                    String message = get();
                    statusLabel.setText(operation + " completed.");
                    resultArea.append(message + System.lineSeparator());
                } catch (Exception exception) {
                    Throwable cause = exception.getCause() == null
                            ? exception : exception.getCause();
                    statusLabel.setText(operation + " failed.");
                    if (cause instanceof CentralApiException apiException) {
                        var error = com.cybnexis.integration.DesktopApiErrorMapper
                                .map(apiException);
                        JOptionPane.showMessageDialog(ReportsPanel.this,
                                error.safeMessage(), error.title(),
                                JOptionPane.ERROR_MESSAGE);
                    } else {
                        JOptionPane.showMessageDialog(ReportsPanel.this,
                                "The report could not be generated from Central data.",
                                "Report Failed", JOptionPane.ERROR_MESSAGE);
                    }
                }
            }
        }.execute();
    }

    @FunctionalInterface
    private interface ExportAction {
        String run() throws Exception;
    }
}
