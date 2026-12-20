package com.cybnexis.integration.dto;

import com.cybnexis.integration.json.JsonObject;

import java.util.ArrayList;
import java.util.List;

public record CentralPageDto<T>(List<T> items, Long nextCursor) {

    public static CentralPageDto<CentralIncidentDto> incidents(JsonObject object) {
        return page(object, CentralIncidentDto::from);
    }

    public static CentralPageDto<CentralAlertDto> alerts(JsonObject object) {
        return page(object, CentralAlertDto::from);
    }

    public static CentralPageDto<CentralEventDto> events(JsonObject object) {
        return page(object, CentralEventDto::from);
    }

    public static CentralPageDto<CentralAuditDto> auditEvents(JsonObject object) {
        return page(object, CentralAuditDto::from);
    }

    private static <T> CentralPageDto<T> page(
            JsonObject object, ItemMapper<T> mapper) {
        if (object == null) throw new IllegalArgumentException("Page JSON is required.");
        List<Object> values = object.getList("items");
        List<T> items = new ArrayList<>();
        if (values != null) {
            for (Object value : values) {
                if (value instanceof JsonObject item) {
                    try {
                        items.add(mapper.map(item));
                    } catch (RuntimeException ignored) {
                        // Skip malformed individual records; page remains usable.
                    }
                }
            }
        }
        return new CentralPageDto<>(List.copyOf(items), object.getLong("nextCursor"));
    }

    @FunctionalInterface
    private interface ItemMapper<T> {
        T map(JsonObject object);
    }
}
