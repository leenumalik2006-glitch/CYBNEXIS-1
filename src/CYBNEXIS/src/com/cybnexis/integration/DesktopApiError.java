package com.cybnexis.integration;

public record DesktopApiError(
        String code,
        String title,
        String safeMessage,
        boolean retryable,
        Integer httpStatus) {}
