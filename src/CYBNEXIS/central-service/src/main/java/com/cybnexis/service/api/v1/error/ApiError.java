package com.cybnexis.service.api.v1.error;

import java.time.Instant;
import java.util.List;

public record ApiError(
        String code,
        String message,
        String correlationId,
        Instant timestamp,
        List<FieldError> details
) {
    public record FieldError(String field, String code, String message) {}
}
