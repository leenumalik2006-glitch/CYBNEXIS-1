package com.cybnexis.service.event;

import java.util.Map;
import java.util.Collections;
import java.util.LinkedHashMap;

public record IpfixEventContext(
        String protocol,
        String exporterIdentity,
        String exporterAddress,
        Long observationDomainId,
        Long exporterSequence,
        String interfaceMetadata,
        String samplingMetadata,
        Map<String, Object> exportMetadata)
        implements ProtocolEventContext {
    public IpfixEventContext {
        if (!"IPFIX".equals(protocol)) {
            throw new IllegalArgumentException("IPFIX context requires IPFIX protocol identity.");
        }
        exportMetadata = exportMetadata == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(exportMetadata));
    }
}
