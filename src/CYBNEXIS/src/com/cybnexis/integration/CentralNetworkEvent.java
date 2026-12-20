package com.cybnexis.integration;

import com.cybnexis.integration.dto.CentralProvenance;
import com.cybnexis.model.NetworkEvent;

public record CentralNetworkEvent(
        NetworkEvent legacyView,
        CentralProvenance provenance,
        String eventId,
        String deploymentId,
        Long packetCount,
        Long byteCount,
        String processingStatus,
        String correlationId) {}
