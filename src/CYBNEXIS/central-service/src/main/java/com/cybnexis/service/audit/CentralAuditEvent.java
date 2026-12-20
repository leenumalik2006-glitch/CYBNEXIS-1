package com.cybnexis.service.audit;

import java.time.Instant;

public record CentralAuditEvent(
        long id,
        String deploymentId,
        String actorSubject,
        String actorName,
        String action,
        String targetType,
        String targetId,
        String detail,
        String correlationId,
        Instant occurredAt) {}
