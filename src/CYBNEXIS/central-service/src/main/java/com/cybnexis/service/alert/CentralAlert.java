package com.cybnexis.service.alert;

import java.time.Instant;
import java.util.List;

public record CentralAlert(
        long id,
        Long detectionId,
        Long eventRecordId,
        String eventId,
        String provenance,
        List<Long> incidentIds,
        String sourceIp,
        String title,
        String description,
        String severity,
        String status,
        Instant createdAt,
        Instant updatedAt) {

    public CentralAlert {
        incidentIds = incidentIds == null ? List.of() : List.copyOf(incidentIds);
    }
}
