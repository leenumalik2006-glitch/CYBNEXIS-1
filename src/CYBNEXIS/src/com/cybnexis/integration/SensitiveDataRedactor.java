package com.cybnexis.integration;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class SensitiveDataRedactor {

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key");

    private SensitiveDataRedactor() {}

    public static Map<String, String> redactHeaders(Map<String, String> headers) {
        Map<String, String> redacted = new LinkedHashMap<>();
        if (headers == null) return redacted;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String name = entry.getKey() == null ? "" : entry.getKey();
            if (SENSITIVE_HEADERS.contains(name.toLowerCase(Locale.ROOT))) {
                redacted.put(name, "[REDACTED]");
            } else {
                redacted.put(name, entry.getValue());
            }
        }
        return redacted;
    }
}
