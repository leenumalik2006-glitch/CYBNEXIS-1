package com.cybnexis.service.api.v1.incident;

import com.cybnexis.service.incident.IncidentStatus;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record UpdateIncidentStatusRequest(
        @NotNull IncidentStatus status,
        @Size(max = 4000) String resolutionNotes) {}
