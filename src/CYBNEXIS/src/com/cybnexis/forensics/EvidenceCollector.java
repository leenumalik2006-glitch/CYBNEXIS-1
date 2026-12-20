package com.cybnexis.forensics;

import com.cybnexis.model.Evidence;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.User;
import com.cybnexis.repository.EvidenceRepository;
import com.cybnexis.util.HashUtil;

import java.io.File;
import java.io.IOException;
import java.sql.SQLException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.UUID;
import java.util.logging.Logger;

/**
 * Collects digital evidence from network events or text content,
 * writes to a protected evidence folder, and computes SHA-256 hashes.
 */
public class EvidenceCollector {

    private final String evidenceDir;
    private static final Logger LOG = Logger.getLogger(EvidenceCollector.class.getName());
    private static final DateTimeFormatter FILE_FMT = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss_SSS");

    public EvidenceCollector(String evidenceDir) {
        this.evidenceDir = evidenceDir;
    }

    public Evidence collectFromEvent(NetworkEvent event, long incidentId,
                                     String title, String description,
                                     User collector, EvidenceRepository repo) throws Exception {
        String content = buildEventContent(event);
        return collect(content, incidentId, title, description,
                       event.getId(), collector, repo);
    }

    public Evidence collectText(String content, long incidentId,
                                String title, String description,
                                User collector, EvidenceRepository repo) throws Exception {
        return collect(content, incidentId, title, description, null, collector, repo);
    }

    private Evidence collect(String content, long incidentId, String title, String description,
                              Long sourceEventId, User collector, EvidenceRepository repo) throws Exception {
        if (incidentId <= 0) throw new IllegalArgumentException("A valid incident ID is required.");
        if (title == null || title.isBlank()) throw new IllegalArgumentException("Evidence title is required.");
        if (title.trim().length() > 255) throw new IllegalArgumentException("Evidence title must be at most 255 characters.");
        if (description != null && description.length() > 4000) {
            throw new IllegalArgumentException("Evidence description must be at most 4000 characters.");
        }
        if (content == null || content.isBlank()) throw new IllegalArgumentException("Evidence content is required.");
        if (content.length() > 10 * 1024 * 1024) {
            throw new IllegalArgumentException("Evidence text must be at most 10 MiB.");
        }
        title = title.trim();
        description = description == null ? null : description.trim();
        LocalDateTime collectedAt = LocalDateTime.now();
        Path directory = Path.of(evidenceDir).toAbsolutePath().normalize();
        Files.createDirectories(directory);
        String filename = "EVD_" + incidentId + "_" + collectedAt.format(FILE_FMT)
                + "_" + UUID.randomUUID() + ".txt";
        Path file = directory.resolve(filename);
        String record = "=== CYBNEXIS DIGITAL EVIDENCE ===\n"
                + "Title: " + title + "\n"
                + "Incident ID: " + incidentId + "\n"
                + "Collected At: " + collectedAt + "\n"
                + "Collected By: " + (collector != null ? collector.getUsername() : "SYSTEM") + "\n"
                + "Description: " + description + "\n"
                + "=================================\n\n"
                + content;
        String hash;
        try {
            Files.writeString(file, record, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            hash = HashUtil.sha256File(file.toFile());
            if (!file.toFile().setReadOnly()) throw new IOException("Evidence file could not be made read-only.");
        } catch (IOException ex) {
            file.toFile().setWritable(true);
            try {
                Files.deleteIfExists(file);
            } catch (IOException cleanupException) {
                ex.addSuppressed(cleanupException);
            }
            throw ex;
        }

        // Build Evidence record
        Evidence evidence = new Evidence();
        evidence.setIncidentId(incidentId);
        evidence.setTitle(title);
        evidence.setDescription(description);
        evidence.setSourceEventId(sourceEventId);
        evidence.setFilePath(file.toString());
        evidence.setSha256Hash(hash);
        evidence.setCollectedAt(collectedAt);
        if (collector != null) evidence.setCollectedBy(collector.getId());

        try {
            repo.save(evidence);
        } catch (SQLException ex) {
            LOG.warning("Evidence file remains on disk because database registration failed: "
                    + file + " (" + ex.getClass().getSimpleName() + ").");
            throw ex;
        }
        return evidence;
    }

    private String buildEventContent(NetworkEvent event) {
        return String.format(
            "Network Event ID: %d\n" +
            "Timestamp: %s\n" +
            "Source IP: %s\n" +
            "Destination IP: %s\n" +
            "Source Port: %d\n" +
            "Destination Port: %d\n" +
            "Protocol: %s\n" +
            "Event Type: %s\n" +
            "Request Detail: %s\n" +
            "Scenario: %s\n",
            event.getId(), event.getTimestamp(),
            event.getSourceIp(), event.getDestIp(),
            event.getSourcePort(), event.getDestPort(),
            event.getProtocol(), event.getEventType(),
            event.getRequestDetail(), event.getScenarioName());
    }
}
