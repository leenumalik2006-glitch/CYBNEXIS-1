package com.cybnexis.service.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.cybnexis.service.api.v1.error.ApiError;
import com.cybnexis.service.api.v1.error.ApiErrorResponse;
import com.cybnexis.service.api.v1.error.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.http.MediaType;

import java.io.IOException;
import java.time.Instant;
import java.util.List;

final class SecurityErrorResponseWriter {

    private final ObjectMapper objectMapper;

    SecurityErrorResponseWriter(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    void write(HttpServletResponse response, int status, String code, String message)
            throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        ApiError error = new ApiError(code, message,
                MDC.get(CorrelationIdFilter.MDC_KEY), Instant.now(), List.of());
        objectMapper.writeValue(response.getOutputStream(), new ApiErrorResponse(error));
    }
}
