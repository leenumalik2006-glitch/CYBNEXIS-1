package com.cybnexis.integration;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.Properties;

public final class CentralApiProperties {

    private final boolean enabled;
    private final URI baseUri;
    private final Duration connectTimeout;
    private final Duration requestTimeout;
    private final Duration readTimeout;
    private final int maxResponseBytes;

    private CentralApiProperties(boolean enabled, URI baseUri,
                                 Duration connectTimeout, Duration requestTimeout,
                                 Duration readTimeout, int maxResponseBytes) {
        this.enabled = enabled;
        this.baseUri = baseUri;
        this.connectTimeout = connectTimeout;
        this.requestTimeout = requestTimeout;
        this.readTimeout = readTimeout;
        this.maxResponseBytes = maxResponseBytes;
    }

    public static CentralApiProperties load() {
        Properties properties = new Properties();
        try (InputStream input = CentralApiProperties.class
                .getClassLoader().getResourceAsStream("config.properties")) {
            if (input != null) properties.load(input);
        } catch (IOException ignored) {
            // Central mode remains disabled unless explicit valid environment/config values exist.
        }

        boolean enabled = value("CYBNEXIS_CENTRAL_ENABLED",
                properties.getProperty("central.enabled", "false"))
                .equalsIgnoreCase("true");
        String url = value("CYBNEXIS_CENTRAL_API_URL",
                properties.getProperty("central.base-url", ""));

        Duration connect = durationValue("CYBNEXIS_CENTRAL_CONNECT_TIMEOUT_MS",
                properties.getProperty("central.connect.timeout.ms", "5000"),
                Duration.ofSeconds(5));
        Duration request = durationValue("CYBNEXIS_CENTRAL_REQUEST_TIMEOUT_MS",
                properties.getProperty("central.request.timeout.ms", "15000"),
                Duration.ofSeconds(15));
        Duration read = durationValue("CYBNEXIS_CENTRAL_READ_TIMEOUT_MS",
                properties.getProperty("central.read.timeout.ms", "15000"),
                Duration.ofSeconds(15));
        int maxBytes = integerValue("CYBNEXIS_CENTRAL_MAX_RESPONSE_BYTES",
                properties.getProperty("central.max.response.bytes", "1048576"),
                1048576);

        URI uri = parseAndValidate(url);
        if (enabled && uri == null) {
            throw new IllegalStateException(
                    "Central mode is enabled but CYBNEXIS_CENTRAL_API_URL is missing or invalid.");
        }
        return new CentralApiProperties(enabled, uri, connect, request, read, maxBytes);
    }

    public static CentralApiProperties of(boolean enabled, String baseUrl,
                                          Duration connectTimeout,
                                          Duration requestTimeout,
                                          Duration readTimeout,
                                          int maxResponseBytes) {
        if (connectTimeout == null || connectTimeout.isZero() || connectTimeout.isNegative()
                || requestTimeout == null || requestTimeout.isZero() || requestTimeout.isNegative()
                || readTimeout == null || readTimeout.isZero() || readTimeout.isNegative()
                || maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("Central API timeout or response limits are invalid.");
        }
        URI uri = parseAndValidate(baseUrl);
        if (enabled && uri == null) {
            throw new IllegalArgumentException(
                    "Central mode requires a valid central API base URL.");
        }
        return new CentralApiProperties(enabled, uri, connectTimeout,
                requestTimeout, readTimeout, maxResponseBytes);
    }

    public boolean isEnabled() {
        return enabled;
    }

    public URI getBaseUri() {
        return baseUri;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public Duration getRequestTimeout() {
        return requestTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public int getMaxResponseBytes() {
        return maxResponseBytes;
    }

    private static String value(String environmentName, String defaultValue) {
        String environment = System.getenv(environmentName);
        return environment == null || environment.isBlank()
                ? defaultValue : environment.trim();
    }

    private static Duration durationValue(String environmentName,
                                          String propertyValue,
                                          Duration fallback) {
        String value = value(environmentName, propertyValue);
        try {
            long milliseconds = Long.parseLong(value);
            Duration duration = Duration.ofMillis(milliseconds);
            if (duration.isZero() || duration.isNegative()
                    || milliseconds > 300_000) return fallback;
            return duration;
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static int integerValue(String environmentName,
                                    String propertyValue,
                                    int fallback) {
        try {
            int value = Integer.parseInt(value(environmentName, propertyValue));
            return value >= 1024 && value <= 16 * 1024 * 1024 ? value : fallback;
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static URI parseAndValidate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) return null;
        try {
            URI uri = new URI(rawUrl.trim()).normalize();
            if (!uri.isAbsolute() || uri.getUserInfo() != null
                    || uri.getFragment() != null) return null;
            String scheme = uri.getScheme() == null
                    ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) && !"http".equals(scheme)) return null;

            String host = uri.getHost();
            if (host == null) return null;
            boolean loopback = "127.0.0.1".equals(host)
                    || "localhost".equalsIgnoreCase(host)
                    || "::1".equals(host);
            if ("http".equals(scheme) && !loopback) return null;
            if ("https".equals(scheme) && uri.getPort() == -1
                    && uri.getPath().endsWith("/")) {
                // HTTPS with an explicit host is accepted.
            }
            return uri;
        } catch (URISyntaxException ex) {
            return null;
        }
    }
}
