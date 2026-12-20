package com.cybnexis.integration.auth;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.Properties;

public record OidcDesktopProperties(
        boolean enabled,
        String issuer,
        String authorizationEndpoint,
        String tokenEndpoint,
        String jwkSetEndpoint,
        String revocationEndpoint,
        String clientId,
        String audience,
        String scopes,
        String roleClaim,
        Duration callbackTimeout) {

    public OidcDesktopProperties {
        if (enabled) {
            if (isBlank(issuer) || isBlank(authorizationEndpoint)
                    || isBlank(tokenEndpoint) || isBlank(jwkSetEndpoint)
                    || isBlank(clientId) || isBlank(audience)
                    || isBlank(scopes)) {
                throw new IllegalArgumentException(
                        "Enabled OIDC desktop configuration is incomplete.");
            }
            validateHttps(issuer);
            validateHttps(authorizationEndpoint);
            validateHttps(tokenEndpoint);
            validateHttps(jwkSetEndpoint);
            if (revocationEndpoint != null && !revocationEndpoint.isBlank()) {
                validateHttps(revocationEndpoint);
            }
        }
        if (callbackTimeout == null || callbackTimeout.isZero()
                || callbackTimeout.isNegative() || callbackTimeout.toMillis() > 300_000) {
            throw new IllegalArgumentException("OIDC callback timeout is invalid.");
        }
    }

    public static OidcDesktopProperties load() {
        Properties properties = new Properties();
        try (InputStream input = OidcDesktopProperties.class
                .getClassLoader().getResourceAsStream("config.properties")) {
            if (input != null) properties.load(input);
        } catch (IOException ignored) {
            // Disabled by default.
        }

        boolean enabled = envOrProperty("CYBNEXIS_OIDC_DESKTOP_ENABLED",
                properties, "oidc.desktop.enabled", "false")
                .equalsIgnoreCase("true");
        long timeoutMillis;
        try {
            timeoutMillis = Long.parseLong(envOrProperty(
                    "CYBNEXIS_OIDC_CALLBACK_TIMEOUT_MS",
                    properties, "oidc.desktop.callback.timeout.ms", "180000"));
        } catch (NumberFormatException ex) {
            timeoutMillis = 180000;
        }
        if (timeoutMillis < 1000 || timeoutMillis > 300000) timeoutMillis = 180000;

        return new OidcDesktopProperties(
                enabled,
                envOrProperty("CYBNEXIS_OIDC_ISSUER", properties,
                        "oidc.desktop.issuer", ""),
                envOrProperty("CYBNEXIS_OIDC_AUTHORIZATION_ENDPOINT", properties,
                        "oidc.desktop.authorization.endpoint", ""),
                envOrProperty("CYBNEXIS_OIDC_TOKEN_ENDPOINT", properties,
                        "oidc.desktop.token.endpoint", ""),
                envOrProperty("CYBNEXIS_OIDC_JWK_SET_URI", properties,
                        "oidc.desktop.jwk-set-uri", ""),
                envOrProperty("CYBNEXIS_OIDC_REVOCATION_ENDPOINT", properties,
                        "oidc.desktop.revocation.endpoint", ""),
                envOrProperty("CYBNEXIS_OIDC_CLIENT_ID", properties,
                        "oidc.desktop.client-id", ""),
                envOrProperty("CYBNEXIS_OIDC_AUDIENCE", properties,
                        "oidc.desktop.audience", ""),
                envOrProperty("CYBNEXIS_OIDC_SCOPES", properties,
                        "oidc.desktop.scopes", "openid profile offline_access"),
                envOrProperty("CYBNEXIS_OIDC_ROLE_CLAIM", properties,
                        "oidc.desktop.role-claim", "groups"),
                Duration.ofMillis(timeoutMillis));
    }

    private static String envOrProperty(String environmentName,
                                        Properties properties,
                                        String propertyName,
                                        String fallback) {
        String environment = System.getenv(environmentName);
        if (environment != null && !environment.isBlank()) return environment.trim();
        String property = properties.getProperty(propertyName);
        return property == null || property.isBlank() ? fallback : property.trim();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static void validateHttps(String value) {
        try {
            URI uri = URI.create(value);
            if (!"https".equalsIgnoreCase(uri.getScheme())
                    || uri.getHost() == null
                    || uri.getUserInfo() != null
                    || uri.getQuery() != null
                    || uri.getFragment() != null) {
                throw new IllegalArgumentException(
                        "OIDC desktop endpoints must be HTTPS URIs.");
            }
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    "OIDC desktop endpoints must be HTTPS URIs.", ex);
        }
    }
}
