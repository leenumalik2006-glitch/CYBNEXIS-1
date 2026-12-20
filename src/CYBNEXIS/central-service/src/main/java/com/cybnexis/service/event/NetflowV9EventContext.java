package com.cybnexis.service.event;

import java.util.Map;
import java.util.Collections;
import java.util.LinkedHashMap;

public record NetflowV9EventContext(
        String protocol,
        String exporterIdentity,
        String exporterAddress,
        Long sourceId,
        Long exporterSequence,
        String interfaceMetadata,
        String samplingMetadata,
        Map<String, Object> exportMetadata)
        implements ProtocolEventContext {
    public NetflowV9EventContext {
        if (!"NETFLOW_V9".equals(protocol)) {
            throw new IllegalArgumentException(
                    "NetFlow v9 context requires NetFlow v9 protocol identity.");
        }
        exportMetadata = exportMetadata == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(exportMetadata));
    }
}
