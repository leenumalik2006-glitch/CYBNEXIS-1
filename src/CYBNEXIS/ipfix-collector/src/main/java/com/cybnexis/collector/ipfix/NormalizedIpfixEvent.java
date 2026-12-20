package com.cybnexis.collector.ipfix;

import java.time.Instant;
import java.util.Map;

public record NormalizedIpfixEvent(
        String eventId,
        String exporterIp,
        long observationDomainId,
        long sequenceNumber,
        long exportTimeSeconds,
        Long bootEpochMillis,
        Instant occurredAt,
        Instant receivedAt,
        String sourceAddress,
        String destinationAddress,
        Integer sourcePort,
        Integer destinationPort,
        String protocol,
        Long packetCount,
        Long byteCount,
        String samplingMetadata,
        Map<String, String> qualityMetadata) {}
