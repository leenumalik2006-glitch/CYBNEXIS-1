package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

public record CentralAuditDto(
        Long id,
        String deploymentId,
        String actorSubject,
        String actorName,
        String action,
        String targetType,
        String targetId,
        String detail,
        String correlationId,
        String occurredAt) {

    public static CentralAuditDto from(JsonObject object) {
        if (object == null) throw new IllegalArgumentException("Audit JSON is required.");
        Long id = object.getLong("id");
        if (id == null || id <= 0) {
            throw new IllegalArgumentException("Audit ID is invalid.");
        }
        return new CentralAuditDto(
                object.getLong("id"),
                object.getString("deploymentId"),
                object.getString("actorSubject"),
                object.getString("actorName"),
                object.getString("action"),
                object.getString("targetType"),
                object.getString("targetId"),
                object.getString("detail"),
                object.getString("correlationId"),
                object.getString("occurredAt"));
    }
}
