package com.cybnexis.service.event;

import java.util.Map;
import java.util.Collections;
import java.util.LinkedHashMap;

public record SyslogEventContext(
        String protocol,
        String exporterIdentity,
        String exporterAddress,
        String originalMessage,
        String facility,
        String protocolSeverity,
        String hostname,
        String applicationName,
        String processId,
        String messageId,
        String originalTimestamp,
        Boolean timestampFallback,
        String structuredData,
        Map<String, Object> protocolMetadata)
        implements ProtocolEventContext {
    public SyslogEventContext {
        if (!"SYSLOG_RFC5424".equals(protocol)) {
            throw new IllegalArgumentException(
                    "Syslog context requires RFC 5424 protocol identity.");
        }
        protocolMetadata = protocolMetadata == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(protocolMetadata));
    }
}
