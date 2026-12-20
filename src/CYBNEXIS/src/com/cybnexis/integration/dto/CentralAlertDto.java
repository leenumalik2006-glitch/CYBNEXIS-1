package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

import java.util.ArrayList;
import java.util.List;

public record CentralAlertDto(
        Long id,
        Long detectionId,
        String sourceIp,
        String title,
        String description,
        String severity,
        String status,
        String createdAt,
        String updatedAt,
        Long eventRecordId,
        String eventId,
        String provenance,
        List<Long> incidentIds) {

    public CentralAlertDto(
            Long id, Long detectionId, String sourceIp, String title,
            String description, String severity, String status,
            String createdAt, String updatedAt) {
        this(id, detectionId, sourceIp, title, description, severity, status,
                createdAt, updatedAt, null, null, null, List.of());
    }

    public CentralAlertDto {
        incidentIds = incidentIds == null ? List.of() : List.copyOf(incidentIds);
    }

    public static CentralAlertDto from(JsonObject object) {
        if (object == null) throw new IllegalArgumentException("Alert JSON is required.");
        Long id = object.getLong("id");
        if (id == null || id <= 0) {
            throw new IllegalArgumentException("Alert ID is invalid.");
        }
        return new CentralAlertDto(
                object.getLong("id"),
                object.getLong("detectionId"),
                object.getString("sourceIp"),
                object.getString("title"),
                object.getString("description"),
                object.getString("severity"),
                object.getString("status"),
                object.getString("createdAt"),
                object.getString("updatedAt"),
                object.getLong("eventRecordId"),
                object.getString("eventId"),
                object.getString("provenance"),
                ids(object, "incidentIds"));
    }

    private static List<Long> ids(JsonObject object, String field) {
        List<Object> values = object.getList(field);
        if (values == null) return List.of();
        List<Long> ids = new ArrayList<>();
        for (Object value : values) {
            if (value instanceof Number number && number.longValue() > 0) {
                ids.add(number.longValue());
            }
        }
        return List.copyOf(ids);
    }
}
