package com.cybnexis.service.incident;

import java.time.Instant;
import java.util.List;

public record CentralIncident(
        long id,
        String title,
        String description,
        String severity,
        String status,
        String investigatorSubject,
        String resolutionNotes,
        Instant createdAt,
        Instant updatedAt,
        List<Long> linkedAlertIds) {

    public CentralIncident {
        linkedAlertIds = linkedAlertIds == null
                ? List.of() : List.copyOf(linkedAlertIds);
    }
}
