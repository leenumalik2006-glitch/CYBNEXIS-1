package com.cybnexis.integration;

import com.cybnexis.integration.json.JsonObject;
import com.cybnexis.integration.json.JsonParser;

public final class ApiErrorDecoder {

    private ApiErrorDecoder() {}

    public static CentralApiException decode(int status, String body) {
        try {
            JsonObject root = JsonParser.parseObject(body);
            Object errorValue = root.get("error");
            if (errorValue instanceof JsonObject error) {
                String code = error.getString("code");
                if (code == null || code.isBlank()) code = "HTTP_" + status;
                String message = error.getString("message");
                if (message == null || message.isBlank()) {
                    message = safeStatusMessage(status);
                }
                return new CentralApiException(code, message, status);
            }
        } catch (RuntimeException ignored) {
            // Do not expose or log the server body.
        }
        return new CentralApiException("HTTP_" + status, safeStatusMessage(status), status);
    }

    private static String safeStatusMessage(int status) {
        if (status == 401) return "Authentication is required.";
        if (status == 403) return "The authenticated identity is not permitted.";
        if (status == 404) return "The requested resource was not found.";
        if (status == 409) return "The operation conflicts with the current resource state.";
        if (status == 429) return "The central service is temporarily limiting requests.";
        if (status >= 500) return "The central service is currently unavailable.";
        if (status >= 400) return "The central service rejected the request.";
        return "The central service returned an unexpected response.";
    }
}
