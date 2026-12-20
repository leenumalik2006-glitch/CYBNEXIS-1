package com.cybnexis.admin;

import com.cybnexis.config.AppConfig;
import com.cybnexis.model.Alert;
import com.cybnexis.model.Incident;
import com.cybnexis.model.Evidence;
import com.cybnexis.forensics.IntegrityVerifier;
import com.cybnexis.service.AlertService;
import com.cybnexis.service.IncidentService;
import com.cybnexis.util.CSVExporter;
import com.cybnexis.util.HashUtil;
import com.cybnexis.integration.dto.CentralAlertDto;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.dto.CentralIncidentDto;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * Generates CSV and PDF reports.
 * PDF generation uses OpenPDF (lib/openpdf-*.jar).
 * Falls back to plain-text report if OpenPDF is not on classpath.
 */
public class ReportGenerator {

    private static final Logger LOG = Logger.getLogger(ReportGenerator.class.getName());
    private final String reportsDir;
    private final AlertService    alertService;
    private final IncidentService incidentService;

    private static final DateTimeFormatter FILE_TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss_SSSSSSSSS");
    private static final DateTimeFormatter REPORT_TIMESTAMP =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    public ReportGenerator(AlertService alertService, IncidentService incidentService) {
        this(alertService, incidentService, Path.of(
                AppConfig.getInstance().getReportsDir()));
    }

    public ReportGenerator(AlertService alertService, IncidentService incidentService,
                           Path reportsDirectory) {
        this.alertService    = alertService;
        this.incidentService = incidentService;
        if (reportsDirectory == null) {
            throw new IllegalArgumentException("Reports directory is required.");
        }
        this.reportsDir = reportsDirectory.toString();
        new File(reportsDir).mkdirs();
    }

    private String timestamp() {
        return LocalDateTime.now().format(FILE_TIMESTAMP);
    }

    private String generatedAt() {
        return OffsetDateTime.now().format(REPORT_TIMESTAMP);
    }

    // ── CSV reports ───────────────────────────────────────────
    public String exportAlertsCSV() throws Exception {
        List<Alert> alerts = alertService.getAll();
        String path = reportsDir + File.separator + "alerts_" + timestamp() + ".csv";
        CSVExporter.exportAlerts(alerts, path);
        LOG.info("Alerts CSV exported: " + path);
        return path;
    }

    public String exportIncidentsCSV() throws Exception {
        List<Incident> incidents = incidentService.getAll();
        String path = reportsDir + File.separator + "incidents_" + timestamp() + ".csv";
        CSVExporter.exportIncidents(incidents, path);
        LOG.info("Incidents CSV exported: " + path);
        return path;
    }

    public static void exportCentralAlertsCSV(
            List<CentralAlertDto> alerts, Path target) throws IOException {
        try (PrintWriter out = writer(target)) {
            out.println("# Generated at: " + OffsetDateTime.now().format(REPORT_TIMESTAMP));
            out.println("ID,Title,Source IP,Severity,Status,Created At,Updated At,Event ID,Provenance");
            for (CentralAlertDto alert : alerts) {
                out.printf("%s,%s,%s,%s,%s,%s,%s,%s,%s%n",
                        value(alert.id()), CSVExporter.csvCell(alert.title()),
                        CSVExporter.csvCell(alert.sourceIp()),
                        CSVExporter.csvCell(alert.severity()),
                        CSVExporter.csvCell(alert.status()),
                        CSVExporter.csvCell(alert.createdAt()),
                        CSVExporter.csvCell(alert.updatedAt()),
                        CSVExporter.csvCell(alert.eventId()),
                        CSVExporter.csvCell(alert.provenance()));
            }
        }
    }

    public static void exportCentralIncidentsCSV(
            List<CentralIncidentDto> incidents, Path target) throws IOException {
        try (PrintWriter out = writer(target)) {
            out.println("# Generated at: " + OffsetDateTime.now().format(REPORT_TIMESTAMP));
            out.println("ID,Title,Description,Severity,Status,Created At,Updated At,Investigator,Linked Alert IDs,Resolution Notes");
            for (CentralIncidentDto incident : incidents) {
                out.printf("%s,%s,%s,%s,%s,%s,%s,%s,%s,%s%n",
                        value(incident.id()), CSVExporter.csvCell(incident.title()),
                        CSVExporter.csvCell(incident.description()),
                        CSVExporter.csvCell(incident.severity()),
                        CSVExporter.csvCell(incident.status()),
                        CSVExporter.csvCell(incident.createdAt()),
                        CSVExporter.csvCell(incident.updatedAt()),
                        CSVExporter.csvCell(incident.investigatorSubject()),
                        CSVExporter.csvCell(incident.linkedAlertIds().toString()),
                        CSVExporter.csvCell(incident.resolutionNotes()));
            }
        }
    }

    public static void exportForensicEventsCSV(
            List<CentralEventDto> events, Path target) throws IOException {
        try (PrintWriter out = writer(target)) {
            out.println("# Generated at: " + OffsetDateTime.now().format(REPORT_TIMESTAMP));
            out.println("Event ID,Occurred At,Received At,Normalized At,Severity,Event Type,Source,Destination,Provenance,Collector,Simulation Origin,Record SHA-256 (canonical metadata)");
            for (CentralEventDto event : events) {
                out.printf("%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s%n",
                        CSVExporter.csvCell(event.eventId()),
                        CSVExporter.csvCell(event.occurredAt()),
                        CSVExporter.csvCell(event.receivedAt()),
                        CSVExporter.csvCell(event.normalizedAt()),
                        CSVExporter.csvCell(eventSeverity(event)),
                        CSVExporter.csvCell(event.eventType()),
                        CSVExporter.csvCell(endpoint(event.sourceAddress(), event.sourcePort())),
                        CSVExporter.csvCell(endpoint(event.destinationAddress(), event.destinationPort())),
                        CSVExporter.csvCell(event.provenance()),
                        CSVExporter.csvCell(event.collectorId()),
                        CSVExporter.csvCell(value(event.simulationOrigin())),
                        sha256(canonicalEventMetadata(event)));
            }
        }
    }

    public static void exportEvidenceCSV(List<Evidence> evidence, Path target)
            throws IOException {
        IntegrityVerifier verifier = new IntegrityVerifier();
        try (PrintWriter out = writer(target)) {
            out.println("# Generated at: " + OffsetDateTime.now().format(REPORT_TIMESTAMP));
            out.println("Evidence ID,Incident ID,Title,Collected At,Collected By,Source Event ID,File Path,Stored SHA-256,Current SHA-256,Integrity");
            for (Evidence item : evidence) {
                String currentHash = "";
                String integrity = "UNVERIFIED";
                if (item.getFilePath() != null) {
                    try {
                        currentHash = HashUtil.sha256File(new File(item.getFilePath()));
                    } catch (IOException ignored) {
                        integrity = "FILE_UNAVAILABLE";
                    }
                }
                if (!currentHash.isEmpty()) {
                    integrity = verifier.getResultMessage(verifier.verifyDetailed(item));
                } else if (item.getSha256Hash() == null || item.getSha256Hash().isBlank()) {
                    integrity = "NO_STORED_HASH";
                }
                out.printf("%s,%s,%s,%s,%s,%s,%s,%s,%s,%s%n",
                        value(item.getId()), value(item.getIncidentId()),
                        CSVExporter.csvCell(item.getTitle()),
                        CSVExporter.csvCell(value(item.getCollectedAt())),
                        value(item.getCollectedBy()), value(item.getSourceEventId()),
                        CSVExporter.csvCell(item.getFilePath()),
                        CSVExporter.csvCell(item.getSha256Hash()),
                        value(currentHash), CSVExporter.csvCell(integrity));
            }
        }
    }

    public static String exportCentralPdf(String title, List<String> reportLines,
                                          Path target) throws Exception {
        try {
            writePdf(title, reportLines, target);
            return target.toString();
        } catch (ClassNotFoundException ex) {
            Path textTarget = replaceExtension(target, ".txt");
            try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                    textTarget, StandardCharsets.UTF_8))) {
                out.println(title);
                out.println("Generated: " + OffsetDateTime.now().format(REPORT_TIMESTAMP));
                out.println("NOTE: Record SHA-256 values cover canonical event metadata only; "
                        + "they do not authenticate source payloads.");
                for (String line : reportLines) out.println(line);
            }
            return textTarget.toString();
        }
    }

    public static List<String> centralAlertLines(List<CentralAlertDto> alerts) {
        List<String> lines = new ArrayList<>();
        for (CentralAlertDto alert : alerts) {
            lines.add(String.format("[%s] %s | %s | status=%s | created=%s | provenance=%s",
                    value(alert.severity()), value(alert.title()), value(alert.sourceIp()),
                    value(alert.status()), value(alert.createdAt()), value(alert.provenance())));
        }
        return lines;
    }

    public static List<String> centralIncidentLines(List<CentralIncidentDto> incidents) {
        List<String> lines = new ArrayList<>();
        for (CentralIncidentDto incident : incidents) {
            lines.add(String.format("[%s] %s | status=%s | created=%s | updated=%s",
                    value(incident.severity()), value(incident.title()),
                    value(incident.status()), value(incident.createdAt()),
                    value(incident.updatedAt())));
        }
        return lines;
    }

    public static List<String> forensicEventLines(List<CentralEventDto> events) {
        List<String> lines = new ArrayList<>();
        for (CentralEventDto event : events) {
            lines.add(String.format("[%s] %s | %s -> %s | occurred=%s | provenance=%s | metadata SHA-256=%s",
                    value(eventSeverity(event)), value(event.eventType()),
                    value(endpoint(event.sourceAddress(), event.sourcePort())),
                    value(endpoint(event.destinationAddress(), event.destinationPort())),
                    value(event.occurredAt()), value(event.provenance()),
                    sha256(canonicalEventMetadata(event))));
        }
        return lines;
    }

    private static PrintWriter writer(Path target) throws IOException {
        if (target == null) throw new IllegalArgumentException("Report path is required.");
        Path parent = target.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        return new PrintWriter(Files.newBufferedWriter(target, StandardCharsets.UTF_8));
    }

    private static void writePdf(String title, List<String> lines, Path path)
            throws Exception {
        Class<?> docClass = Class.forName("com.lowagie.text.Document");
        Class<?> writerClass = Class.forName("com.lowagie.text.pdf.PdfWriter");
        Class<?> paraClass = Class.forName("com.lowagie.text.Paragraph");
        Class<?> fontClass = Class.forName("com.lowagie.text.Font");
        Object document = docClass.getDeclaredConstructor().newInstance();
        try (FileOutputStream stream = new FileOutputStream(path.toFile())) {
            writerClass.getMethod("getInstance", docClass, OutputStream.class)
                    .invoke(null, document, stream);
            docClass.getMethod("open").invoke(document);
            Method add = docClass.getMethod("add", Class.forName("com.lowagie.text.Element"));
            addPdfParagraph(document, add, paraClass, fontClass, title, 18, true);
            addPdfParagraph(document, add, paraClass, fontClass,
                    "Generated: " + OffsetDateTime.now().format(REPORT_TIMESTAMP), 10, false);
            for (String line : lines) {
                addPdfParagraph(document, add, paraClass, fontClass, line, 9, false);
            }
            addPdfParagraph(document, add, paraClass, fontClass,
                    "Forensic metadata SHA-256 is not a signature and does not establish authenticity.",
                    9, false);
            docClass.getMethod("close").invoke(document);
        }
    }

    private static void addPdfParagraph(Object document, Method add,
                                        Class<?> paragraphClass, Class<?> fontClass,
                                        String text, int size, boolean bold) throws Exception {
        Object font = fontClass.getConstructor(int.class, float.class, int.class)
                .newInstance(0, (float) size, bold ? 1 : 0);
        Object paragraph = paragraphClass.getConstructor(String.class, fontClass)
                .newInstance(text, font);
        add.invoke(document, paragraph);
    }

    private static Path replaceExtension(Path path, String extension) {
        String name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String replacement = (dot < 0 ? name : name.substring(0, dot)) + extension;
        return path.resolveSibling(replacement);
    }

    private static String eventSeverity(CentralEventDto event) {
        if (event.detections() == null || event.detections().isEmpty()) return "UNKNOWN";
        return event.detections().stream()
                .map(detection -> detection.severity())
                .filter(severity -> severity != null && !severity.isBlank())
                .max((first, second) -> Integer.compare(
                        severityRank(first), severityRank(second)))
                .orElse("UNKNOWN");
    }

    private static int severityRank(String severity) {
        return switch (severity.toUpperCase(java.util.Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            default -> 1;
        };
    }

    private static String canonicalEventMetadata(CentralEventDto event) {
        StringBuilder canonical = new StringBuilder("CYBNEXIS-EVENT-METADATA-v1;");
        for (String field : List.of(value(event.id()), value(event.eventId()),
                value(event.occurredAt()), value(event.receivedAt()),
                value(event.normalizedAt()), value(event.eventType()),
                value(event.sourceAddress()), value(event.sourcePort()),
                value(event.destinationAddress()), value(event.destinationPort()),
                value(event.protocol()), value(event.status()),
                value(eventSeverity(event)), value(event.simulationOrigin()),
                value(event.correlationId()), value(event.provenance()),
                value(event.collectorId()))) {
            canonical.append(field.length()).append(':').append(field);
        }
        return canonical.toString();
    }

    private static String sha256(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte item : digest) hex.append(String.format("%02x", item & 0xff));
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.", ex);
        }
    }

    private static String endpoint(String address, Integer port) {
        if (address == null) return "";
        return port == null ? address : address + ":" + port;
    }

    private static String value(Object object) {
        return object == null ? "" : object.toString();
    }

    // ── PDF report ────────────────────────────────────────────
    public String exportSummaryPDF() throws Exception {
        String path = reportsDir + File.separator + "cybnexis_report_" + timestamp() + ".pdf";
        try {
            generatePDFWithOpenPDF(path);
        } catch (ClassNotFoundException e) {
            LOG.warning("OpenPDF not found — generating plain-text report instead.");
            path = path.replace(".pdf", ".txt");
            generatePlainTextReport(path);
        }
        LOG.info("Summary report generated: " + path);
        return path;
    }

    private void generatePDFWithOpenPDF(String path) throws Exception {
        // Load OpenPDF classes reflectively so code compiles even without the jar
        Class<?> docClass   = Class.forName("com.lowagie.text.Document");
        Class<?> writerClass= Class.forName("com.lowagie.text.pdf.PdfWriter");
        Class<?> paraClass  = Class.forName("com.lowagie.text.Paragraph");
        Class<?> fontClass  = Class.forName("com.lowagie.text.Font");

        Object doc = docClass.getDeclaredConstructor().newInstance();
        try (FileOutputStream fos = new FileOutputStream(path)) {
            writerClass.getMethod("getInstance", docClass, OutputStream.class).invoke(null, doc, fos);
            docClass.getMethod("open").invoke(doc);

            // Title
            addPara(doc, paraClass, fontClass, "CYBNEXIS Security Report", 18, true);
            addPara(doc, paraClass, fontClass, "Generated: " + generatedAt(), 11, false);
            addPara(doc, paraClass, fontClass, " ", 11, false);

            // Alerts summary
            List<Alert> alerts = alertService.getAll();
            addPara(doc, paraClass, fontClass, "ALERT SUMMARY", 14, true);
            addPara(doc, paraClass, fontClass, "Total alerts: " + alerts.size(), 11, false);
            long crit = alerts.stream().filter(a -> a.getSeverity().name().equals("CRITICAL")).count();
            long high = alerts.stream().filter(a -> a.getSeverity().name().equals("HIGH")).count();
            addPara(doc, paraClass, fontClass, "Critical: " + crit + "  High: " + high, 11, false);
            addPara(doc, paraClass, fontClass, " ", 11, false);

            // Incidents summary
            List<Incident> incidents = incidentService.getAll();
            addPara(doc, paraClass, fontClass, "INCIDENT SUMMARY", 14, true);
            addPara(doc, paraClass, fontClass, "Total incidents: " + incidents.size(), 11, false);
            long open = incidents.stream().filter(i -> i.getStatus().name().equals("OPEN")).count();
            addPara(doc, paraClass, fontClass, "Open: " + open, 11, false);
            addPara(doc, paraClass, fontClass, " ", 11, false);

            addPara(doc, paraClass, fontClass,
                "NOTE: This summary does not include per-record source provenance. " +
                "Detections are potential threats based on available event data and configured rules; " +
                "source provenance may be unknown. Results require human review and are not confirmed attacks.",
                10, false);

            docClass.getMethod("close").invoke(doc);
        }
    }

    private void addPara(Object doc, Class<?> paraClass, Class<?> fontClass,
                         String text, int size, boolean bold) throws Exception {
        int style = bold ? 1 : 0; // Font.BOLD = 1
        Object font = fontClass.getConstructor(int.class, float.class, int.class)
                               .newInstance(0 /*HELVETICA*/, (float) size, style);
        Object para = paraClass.getConstructor(String.class, fontClass).newInstance(text, font);
        doc.getClass().getMethod("add", Class.forName("com.lowagie.text.Element")).invoke(doc, para);
    }

    private void generatePlainTextReport(String path) throws IOException {
        try (PrintWriter pw = new PrintWriter(
                new OutputStreamWriter(new FileOutputStream(path), StandardCharsets.UTF_8))) {
            pw.println("=== CYBNEXIS SECURITY REPORT ===");
            pw.println("Generated: " + generatedAt());
            pw.println();
            try {
                List<Alert> alerts = alertService.getAll();
                pw.println("ALERTS: " + alerts.size() + " total");
                for (Alert a : alerts)
                    pw.printf("  [%s] %s — %s%n", a.getSeverity(), a.getTitle(), a.getStatus());
                pw.println();
                List<Incident> incidents = incidentService.getAll();
                pw.println("INCIDENTS: " + incidents.size() + " total");
                for (Incident i : incidents)
                    pw.printf("  [%s] %s — %s%n", i.getSeverity(), i.getTitle(), i.getStatus());
            } catch (Exception e) {
                pw.println("Unable to load current alert and incident data.");
            }
            pw.println();
            pw.println("NOTE: This summary does not include per-record source provenance.");
            pw.println("Detections are potential threats based on available event data and configured rules;");
            pw.println("source provenance may be unknown. Results require human review and are not confirmed attacks.");
        }
    }
}
