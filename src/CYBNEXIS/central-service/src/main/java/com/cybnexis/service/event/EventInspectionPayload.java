package com.cybnexis.service.event;

public record EventInspectionPayload(
        String message,
        String structuredAttributes) {

    public static final EventInspectionPayload EMPTY =
            new EventInspectionPayload(null, null);
}
