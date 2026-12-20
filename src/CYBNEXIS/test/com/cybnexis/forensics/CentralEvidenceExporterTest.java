package com.cybnexis.forensics;

import com.cybnexis.integration.dto.CentralEventDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CentralEvidenceExporterTest {

    @TempDir
    Path temporaryDirectory;

    @Test
    void exportIsVerifiableAndNeverOverwritesAnExistingSnapshot() throws Exception {
        CentralEventDto event = new CentralEventDto(
                17L, "deployment", "event-17", "SYSLOG", "SYSLOG_RFC5424",
                "192.0.2.10", "192.0.2.20", 50000, 514, "UDP",
                1L, 128L, "2026-12-20T10:00:00Z", "2026-12-20T10:00:01Z",
                "2026-12-20T10:00:02Z", "PROCESSED", false, "trace-17",
                "UNKNOWN", "collector-a", "192.0.2.30", 1L, 2L,
                "2026-12-20T10:00:01Z", null, null, List.of(), true);
        Path snapshot = temporaryDirectory.resolve("event-17.json");

        CentralEvidenceExporter.ExportedEvidence exported =
                CentralEvidenceExporter.export(snapshot, event);

        assertTrue(Files.isRegularFile(exported.file()));
        assertTrue(Files.isRegularFile(exported.checksum()));
        assertTrue(CentralEvidenceExporter.verify(snapshot));
        assertThrows(FileAlreadyExistsException.class,
                () -> CentralEvidenceExporter.export(snapshot, event));
        assertTrue(CentralEvidenceExporter.verify(snapshot));

        Files.writeString(snapshot, "changed", StandardOpenOption.TRUNCATE_EXISTING);
        assertFalse(CentralEvidenceExporter.verify(snapshot));
    }

    @Test
    void verificationRejectsMalformedChecksumSidecar() throws Exception {
        CentralEventDto event = new CentralEventDto(
                18L, null, null, "FLOW", "FLOW_RECORD", "192.0.2.1",
                "192.0.2.2", 1, 2, "TCP", 1L, 64L,
                "2026-12-20T10:00:00Z", null, null, "PROCESSED", false,
                null, "UNKNOWN", "collector", null, null, null, null,
                null, null, List.of(), false);
        CentralEvidenceExporter.ExportedEvidence exported =
                CentralEvidenceExporter.export(
                        temporaryDirectory.resolve("event-18.json"), event);

        Files.writeString(exported.checksum(), "not-a-sha256-checksum");

        assertThrows(java.io.IOException.class,
                () -> CentralEvidenceExporter.verify(exported.file()));
    }
}
