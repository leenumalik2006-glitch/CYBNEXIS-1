package com.cybnexis.util;

import com.cybnexis.model.Alert;
import com.cybnexis.model.AuditLog;
import com.cybnexis.model.Incident;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Exports application data to CSV files.
 */
public class CSVExporter {

    private CSVExporter() {}

    private static final Pattern NEGATIVE_NUMBER =
            Pattern.compile("-?(?:\\d+(?:\\.\\d*)?|\\.\\d+)(?:[Ee][+-]?\\d+)?");

    public static void exportAlerts(List<Alert> alerts, String filePath) throws IOException {
        try (PrintWriter pw = new PrintWriter(Files.newBufferedWriter(
                Path.of(filePath), StandardCharsets.UTF_8))) {
            pw.println("ID,Source IP,Title,Severity,Status,Created At");
            for (Alert a : alerts) {
                pw.printf("%d,%s,%s,%s,%s,%s%n",
                    a.getId(),
                    csvCell(a.getSourceIp()),
                    csvCell(a.getTitle()),
                    a.getSeverity(),
                    a.getStatus(),
                    DateUtil.format(a.getCreatedAt()));
            }
        }
    }

    public static void exportIncidents(List<Incident> incidents, String filePath) throws IOException {
        try (PrintWriter pw = new PrintWriter(Files.newBufferedWriter(
                Path.of(filePath), StandardCharsets.UTF_8))) {
            pw.println("ID,Title,Severity,Status,Created At,Updated At,Resolution Notes");
            for (Incident i : incidents) {
                pw.printf("%d,%s,%s,%s,%s,%s,%s%n",
                    i.getId(),
                    csvCell(i.getTitle()),
                    i.getSeverity(),
                    i.getStatus(),
                    DateUtil.format(i.getCreatedAt()),
                    DateUtil.format(i.getUpdatedAt()),
                    csvCell(i.getResolutionNotes()));
            }
        }
    }

    public static void exportAuditLog(List<AuditLog> logs, String filePath) throws IOException {
        try (PrintWriter pw = new PrintWriter(Files.newBufferedWriter(
                Path.of(filePath), StandardCharsets.UTF_8))) {
            pw.println("Timestamp,Username,Action,Target Type,Target ID,Detail");
            for (AuditLog l : logs) {
                pw.printf("%s,%s,%s,%s,%s,%s%n",
                    DateUtil.format(l.getTimestamp()),
                    csvCell(l.getUsername()),
                    csvCell(l.getAction()),
                    csvCell(l.getTargetType()),
                    csvCell(l.getTargetId()),
                    csvCell(l.getDetail()));
            }
        }
    }

    public static String csvCell(String s) {
        if (s == null) return "";
        String safe = neutralizeSpreadsheetFormula(s);
        if (safe.contains(",") || safe.contains("\"")
                || safe.contains("\n") || safe.contains("\r")) {
            return "\"" + safe.replace("\"", "\"\"") + "\"";
        }
        return safe;
    }

    private static String neutralizeSpreadsheetFormula(String value) {
        int index = 0;
        while (index < value.length() && ignorableFormulaPrefix(value.charAt(index))) {
            index++;
        }
        if (index >= value.length()) return value;

        char prefix = value.charAt(index);
        boolean formulaTrigger = prefix == '=' || prefix == '+'
                || prefix == '@' || prefix == '\uff1d'
                || prefix == '\uff0b' || prefix == '\uff20';
        if (prefix == '-') {
            formulaTrigger = !NEGATIVE_NUMBER.matcher(value.substring(index)).matches();
        } else if (prefix == '\uff0d') {
            formulaTrigger = !NEGATIVE_NUMBER.matcher(
                    "-" + value.substring(index + 1)).matches();
        }
        return formulaTrigger ? "'" + value : value;
    }

    private static boolean ignorableFormulaPrefix(char value) {
        if (Character.isWhitespace(value) || Character.isSpaceChar(value)) return true;
        switch (Character.getType(value)) {
            case Character.CONTROL:
            case Character.FORMAT:
            case Character.LINE_SEPARATOR:
            case Character.PARAGRAPH_SEPARATOR:
                return true;
            default:
                return false;
        }
    }
}
