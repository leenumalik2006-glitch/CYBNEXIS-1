package com.cybnexis.forensics;

import com.cybnexis.integration.dto.CentralEventDto;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class CentralEvidenceExporter {

    public static final long MAX_EVIDENCE_FILE_BYTES = 5 * 1024 * 1024;
    private static final long MAX_CHECKSUM_FILE_BYTES = 256;

    public record ExportedEvidence(Path file, Path checksum, String sha256) {}

    private CentralEvidenceExporter() {}

    public static ExportedEvidence export(Path evidenceFile, CentralEventDto event)
            throws IOException {
        if (evidenceFile == null || event == null) {
            throw new IllegalArgumentException("Evidence path and Central event are required.");
        }
        String fileName = evidenceFile.getFileName().toString();
        if (!fileName.toLowerCase(java.util.Locale.ROOT).endsWith(".json")) {
            throw new IllegalArgumentException("Central evidence snapshots must use a .json filename.");
        }
        Path checksum = evidenceFile.resolveSibling(
                fileName.substring(0, fileName.length() - 5) + ".sha256");
        byte[] content = eventSnapshot(event).getBytes(StandardCharsets.UTF_8);
        if (content.length > MAX_EVIDENCE_FILE_BYTES) {
            throw new IOException("Central evidence snapshot exceeds the verification size limit.");
        }
        String hash = sha256(content);
        Files.write(evidenceFile, content, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        try {
            Files.writeString(checksum, hash + System.lineSeparator(),
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
        } catch (IOException ex) {
            try {
                Files.deleteIfExists(evidenceFile);
            } catch (IOException cleanupFailure) {
                ex.addSuppressed(cleanupFailure);
            }
            throw new IOException("The evidence snapshot could not be completed; its newly created JSON file was removed when possible.",
                    ex);
        }
        return new ExportedEvidence(evidenceFile, checksum, hash);
    }

    public static boolean verify(Path evidenceFile) throws IOException {
        if (evidenceFile == null || !Files.isRegularFile(evidenceFile)
                || Files.size(evidenceFile) > MAX_EVIDENCE_FILE_BYTES) {
            throw new IOException("Evidence file is missing or exceeds the verification size limit.");
        }
        String fileName = evidenceFile.getFileName().toString();
        if (!fileName.toLowerCase(java.util.Locale.ROOT).endsWith(".json")) {
            throw new IOException("Select a Central evidence .json file.");
        }
        Path checksum = evidenceFile.resolveSibling(
                fileName.substring(0, fileName.length() - 5) + ".sha256");
        if (!Files.isRegularFile(checksum)
                || Files.size(checksum) > MAX_CHECKSUM_FILE_BYTES) {
            throw new IOException("SHA-256 sidecar is missing or invalid.");
        }
        String stored = Files.readString(checksum, StandardCharsets.UTF_8).trim();
        if (!stored.matches("[0-9a-fA-F]{64}")) {
            throw new IOException("SHA-256 sidecar does not contain a valid checksum.");
        }
        String actual = sha256(Files.readAllBytes(evidenceFile));
        return MessageDigest.isEqual(stored.getBytes(StandardCharsets.US_ASCII),
                actual.getBytes(StandardCharsets.US_ASCII));
    }

    private static String eventSnapshot(CentralEventDto event) {
        return "{\n"
                + "  \"eventId\": " + event.id() + ",\n"
                + "  \"deploymentId\": " + jsonString(event.deploymentId()) + ",\n"
                + "  \"externalEventId\": " + jsonString(event.eventId()) + ",\n"
                + "  \"sourceKind\": " + jsonString(event.sourceKind()) + ",\n"
                + "  \"eventType\": " + jsonString(event.eventType()) + ",\n"
                + "  \"sourceAddress\": " + jsonString(event.sourceAddress()) + ",\n"
                + "  \"sourcePort\": " + jsonNumber(event.sourcePort()) + ",\n"
                + "  \"destinationAddress\": " + jsonString(event.destinationAddress()) + ",\n"
                + "  \"destinationPort\": " + jsonNumber(event.destinationPort()) + ",\n"
                + "  \"protocol\": " + jsonString(event.protocol()) + ",\n"
                + "  \"occurredAt\": " + jsonString(event.occurredAt()) + ",\n"
                + "  \"receivedAt\": " + jsonString(event.receivedAt()) + ",\n"
                + "  \"normalizedAt\": " + jsonString(event.normalizedAt()) + ",\n"
                + "  \"status\": " + jsonString(event.status()) + ",\n"
                + "  \"provenance\": " + jsonString(event.provenance()) + ",\n"
                + "  \"collectorId\": " + jsonString(event.collectorId()) + ",\n"
                + "  \"exporterIp\": " + jsonString(event.exporterIp()) + ",\n"
                + "  \"correlationId\": " + jsonString(event.correlationId()) + ",\n"
                + "  \"observationDomainId\": " + jsonNumber(event.observationDomainId()) + ",\n"
                + "  \"exporterSequence\": " + jsonNumber(event.exporterSequence()) + ",\n"
                + "  \"packetCount\": " + jsonNumber(event.packetCount()) + ",\n"
                + "  \"byteCount\": " + jsonNumber(event.byteCount()) + ",\n"
                + "  \"collectionMetadata\": " + jsonString(event.collectionMetadata()) + ",\n"
                + "  \"protocolContext\": " + jsonString(event.protocolContext() == null
                        ? null : event.protocolContext().toString()) + ",\n"
                + "  \"detections\": " + detectionSnapshot(event) + "\n"
                + "}\n";
    }

    private static String detectionSnapshot(CentralEventDto event) {
        StringBuilder json = new StringBuilder("[");
        if (event.detections() != null) {
            for (int i = 0; i < event.detections().size(); i++) {
                var detection = event.detections().get(i);
                if (i > 0) json.append(',');
                json.append("{\"ruleCode\":").append(jsonString(detection.ruleCode()))
                        .append(",\"severity\":").append(jsonString(detection.severity()))
                        .append(",\"score\":").append(jsonNumber(detection.score()))
                        .append(",\"matchedSignature\":").append(jsonString(detection.matchedSignature()))
                        .append(",\"description\":").append(jsonString(detection.description()))
                        .append(",\"detectedAt\":").append(jsonString(detection.detectedAt()))
                        .append('}');
            }
        }
        return json.append(']').toString();
    }

    private static String jsonString(String value) {
        if (value == null) return "null";
        StringBuilder result = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            switch (character) {
                case '"' -> result.append("\\\"");
                case '\\' -> result.append("\\\\");
                case '\n' -> result.append("\\n");
                case '\r' -> result.append("\\r");
                case '\t' -> result.append("\\t");
                default -> {
                    if (character < 0x20) {
                        result.append(String.format("\\u%04x", (int) character));
                    } else {
                        result.append(character);
                    }
                }
            }
        }
        return result.append('"').toString();
    }

    private static String jsonNumber(Number value) {
        return value == null ? "null" : value.toString();
    }

    private static String sha256(byte[] content) throws IOException {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(content);
            StringBuilder value = new StringBuilder(digest.length * 2);
            for (byte item : digest) value.append(String.format("%02x", item));
            return value.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IOException("SHA-256 is unavailable.", ex);
        }
    }
}
