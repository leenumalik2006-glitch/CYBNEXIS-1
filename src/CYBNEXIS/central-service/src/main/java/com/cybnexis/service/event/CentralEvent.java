package com.cybnexis.service.event;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;

public record CentralEvent(
        long id,
        String deploymentId,
        String eventId,
        EventSourceKind sourceKind,
        String eventType,
        String sourceAddress,
        String destinationAddress,
        Integer sourcePort,
        Integer destinationPort,
        String protocol,
        Long packetCount,
        Long byteCount,
        Instant occurredAt,
        Instant receivedAt,
        Instant normalizedAt,
        String status,
        boolean simulationOrigin,
        String correlationId,
        String provenance,
        String collectorId,
        String exporterIp,
        Long observationDomainId,
        Long exporterSequence,
        Instant ingestionTimestamp,
        String collectionMetadata,
        ProtocolEventContext protocolContext,
        @JsonInclude(JsonInclude.Include.NON_NULL)
        List<CentralDetectionSummary> detections) {

    public CentralEvent withDetections(List<CentralDetectionSummary> summaries) {
        return new CentralEvent(
                id, deploymentId, eventId, sourceKind, eventType,
                sourceAddress, destinationAddress, sourcePort, destinationPort,
                protocol, packetCount, byteCount, occurredAt, receivedAt,
                normalizedAt, status, simulationOrigin, correlationId, provenance,
                collectorId, exporterIp, observationDomainId, exporterSequence,
                ingestionTimestamp, collectionMetadata, protocolContext,
                summaries == null ? null : List.copyOf(summaries));
    }
}
