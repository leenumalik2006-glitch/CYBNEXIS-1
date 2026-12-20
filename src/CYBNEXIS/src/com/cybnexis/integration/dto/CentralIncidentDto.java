package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

import java.util.ArrayList;
import java.util.List;

public record CentralIncidentDto(
        Long id,
        String title,
        String description,
        String severity,
        String status,
        String investigatorSubject,
        String resolutionNotes,
        String createdAt,
        String updatedAt,
        List<Long> linkedAlertIds) {

    public CentralIncidentDto(
            Long id, String title, String description, String severity,
            String status, String investigatorSubject, String resolutionNotes,
            String createdAt, String updatedAt) {
        this(id, title, description, severity, status, investigatorSubject,
                resolutionNotes, createdAt, updatedAt, List.of());
    }

    public CentralIncidentDto {
        linkedAlertIds = linkedAlertIds == null
                ? List.of() : List.copyOf(linkedAlertIds);
    }

    public static CentralIncidentDto from(JsonObject object) {
        if (object == null) throw new IllegalArgumentException("Incident JSON is required.");
        Long id = object.getLong("id");
        if (id == null || id <= 0) {
            throw new IllegalArgumentException("Incident ID is invalid.");
        }
        return new CentralIncidentDto(
                object.getLong("id"),
                object.getString("title"),
                object.getString("description"),
                object.getString("severity"),
                object.getString("status"),
                object.getString("investigatorSubject"),
                object.getString("resolutionNotes"),
                object.getString("createdAt"),
                object.getString("updatedAt"),
                ids(object, "linkedAlertIds"));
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
