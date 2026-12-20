package com.cybnexis.integration;

public final class DesktopApiErrorMapper {

    private DesktopApiErrorMapper() {}

    public static DesktopApiError map(CentralApiException exception) {
        if (exception == null) {
            return new DesktopApiError("UNKNOWN", "Central service error",
                    "The central service request failed.", false, null);
        }
        Integer status = exception.getHttpStatus();
        String code = exception.getCode();
        if ("CONNECTION_REFUSED".equals(code) || "NETWORK_FAILURE".equals(code)) {
            return new DesktopApiError(code, "Central service unavailable",
                    "The central service could not be reached.", true, status);
        }
        if ("REQUEST_TIMEOUT".equals(code) || "REQUEST_INTERRUPTED".equals(code)) {
            return new DesktopApiError(code, "Request timed out",
                    "The central service did not respond before the timeout.", true, status);
        }
        if ("RESPONSE_TOO_LARGE".equals(code) || "MALFORMED_JSON".equals(code)) {
            return new DesktopApiError(code, "Invalid central response",
                    "The central service returned an invalid or oversized response.",
                    false, status);
        }
        if (status != null && status == 401) {
            return new DesktopApiError(code, "Authentication required",
                    "Sign in again before using central services.", false, status);
        }
        if (status != null && status == 403) {
            return new DesktopApiError(code, "Permission denied",
                    "Your central identity is not permitted for this operation.",
                    false, status);
        }
        if (status != null && status == 409) {
            return new DesktopApiError(code, "State conflict",
                    "The central resource is not in a valid state for this operation.",
                    false, status);
        }
        if (status != null && (status == 429 || status >= 500)) {
            return new DesktopApiError(code, "Central service temporarily unavailable",
                    "The central service is busy or temporarily unavailable.",
                    true, status);
        }
        if (status != null && status >= 400) {
            return new DesktopApiError(code, "Request rejected",
                    "The central service rejected the request.", false, status);
        }
        return new DesktopApiError(code, "Central service error",
                exception.getMessage(), false, status);
    }
}
