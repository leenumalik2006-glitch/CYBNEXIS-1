package com.cybnexis.service.api.v1.event;

import com.cybnexis.service.event.EventSourceKind;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record EventRequest(
        @NotBlank @Size(max = 128) String eventId,
        @Size(max = 16) String schemaVersion,
        @NotNull EventSourceKind sourceKind,
        @NotBlank @Size(max = 64) String eventType,
        @Size(max = 45) String sourceAddress,
        @Size(max = 45) String destinationAddress,
        @Min(0) @Max(65535) Integer sourcePort,
        @Min(0) @Max(65535) Integer destinationPort,
        @Size(max = 16) String protocol,
        @Min(0) Long packetCount,
        @Min(0) Long byteCount,
        @NotNull Instant occurredAt,
        @Size(max = 255) String exporterIdentity,
        @Size(max = 1024) String interfaceMetadata,
        @Size(max = 1024) String samplingMetadata,
        @Size(max = 32) String syslogFacility,
        @Size(max = 32) String syslogSeverity,
        @Size(max = 16384) String message,
        @Size(max = 16384) String structuredAttributes,
        @Size(max = 128) String deduplicationKey,
        @Size(max = 128) String originalEventId,
        @Size(max = 64) String correlationId,
        TelemetryProvenance provenance,
        @Size(max = 128) String collectorId,
        @Size(max = 64) String exporterIp,
        Long observationDomainId,
        Long exporterSequence,
        Instant ingestionTimestamp,
        @Size(max = 1024) String collectionMetadata) {}
