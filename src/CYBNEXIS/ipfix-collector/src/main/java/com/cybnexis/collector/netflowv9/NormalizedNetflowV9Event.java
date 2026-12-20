package com.cybnexis.collector.netflowv9;

import java.time.Instant;
import java.util.Map;

public record NormalizedNetflowV9Event(
        String eventId,
        String exporterIp,
        long sourceId,
        long sequenceNumber,
        long unixSeconds,
        long uptimeMillis,
        Instant occurredAt,
        Instant receivedAt,
        String sourceAddress,
        String destinationAddress,
        Integer sourcePort,
        Integer destinationPort,
        String protocol,
        Long packetCount,
        Long byteCount,
        Map<String, String> qualityMetadata) {}
