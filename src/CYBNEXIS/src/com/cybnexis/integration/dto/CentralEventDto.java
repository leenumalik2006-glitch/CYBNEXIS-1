package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

import java.util.ArrayList;
import java.util.List;

public record CentralEventDto(
        Long id,
        String deploymentId,
        String eventId,
        String sourceKind,
        String eventType,
        String sourceAddress,
        String destinationAddress,
        Integer sourcePort,
        Integer destinationPort,
        String protocol,
        Long packetCount,
        Long byteCount,
        String occurredAt,
        String receivedAt,
        String normalizedAt,
        String status,
        Boolean simulationOrigin,
        String correlationId,
        String provenance,
        String collectorId,
        String exporterIp,
        Long observationDomainId,
        Long exporterSequence,
        String ingestionTimestamp,
        String collectionMetadata,
        CentralProtocolContextDto protocolContext,
        List<CentralDetectionDto> detections,
        boolean detectionDetailsAvailable) {

    public static CentralEventDto from(JsonObject object) {
        if (object == null) throw new IllegalArgumentException("Event JSON is required.");
        Long id = object.getLong("id");
        if (id == null || id <= 0) {
            throw new IllegalArgumentException("Event ID is invalid.");
        }
        JsonObject contextObject = object.get("protocolContext") instanceof JsonObject context
                ? context : null;
        CentralProtocolContextDto context = contextObject == null
                ? null : CentralProtocolContextDto.from(object, contextObject);
        List<CentralDetectionDto> detections = new ArrayList<>();
        List<Object> detectionObjects = object.getList("detections");
        if (detectionObjects != null) {
            for (Object detection : detectionObjects) {
                if (detection instanceof JsonObject detectionObject) {
                    detections.add(CentralDetectionDto.from(detectionObject));
                }
            }
        }
        return new CentralEventDto(
                object.getLong("id"),
                object.getString("deploymentId"),
                object.getString("eventId"),
                object.getString("sourceKind"),
                object.getString("eventType"),
                object.getString("sourceAddress"),
                object.getString("destinationAddress"),
                object.getInteger("sourcePort"),
                object.getInteger("destinationPort"),
                object.getString("protocol"),
                object.getLong("packetCount"),
                object.getLong("byteCount"),
                object.getString("occurredAt"),
                object.getString("receivedAt"),
                object.getString("normalizedAt"),
                object.getString("status"),
                object.getBoolean("simulationOrigin"),
                object.getString("correlationId"),
                object.getString("provenance"),
                object.getString("collectorId"),
                object.getString("exporterIp"),
                object.getLong("observationDomainId"),
                object.getLong("exporterSequence"),
                object.getString("ingestionTimestamp"),
                object.getString("collectionMetadata"),
                context,
                List.copyOf(detections),
                detectionObjects != null);
    }
}
