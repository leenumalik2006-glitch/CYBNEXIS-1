package com.cybnexis.service.config;

import jakarta.validation.constraints.AssertTrue;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.net.URI;
import java.util.Arrays;
import java.util.Locale;

@Validated
@ConfigurationProperties(prefix = "cybnexis.database")
public class ProductionDatabaseProperties {

    private String url = "";
    private String username = "";
    private String password = "";

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    @AssertTrue(message = "Production database configuration is incomplete or unsafe.")
    public boolean isConfigurationSafe() {
        if (isBlank(url) || isBlank(username) || isBlank(password)
                || !url.startsWith("jdbc:")) {
            return false;
        }
        try {
            URI uri = URI.create(url.substring("jdbc:".length()));
            if (!"mysql".equalsIgnoreCase(uri.getScheme())
                    || uri.getHost() == null
                    || uri.getPath() == null
                    || uri.getPath().length() < 2
                    || uri.getUserInfo() != null
                    || uri.getFragment() != null) {
                return false;
            }
            if (isLocalHost(uri.getHost())) {
                return true;
            }
            return Arrays.stream(uri.getQuery() == null ? new String[0] : uri.getQuery().split("&"))
                    .map(value -> value.toLowerCase(Locale.ROOT))
                    .anyMatch("sslmode=verify_identity"::equals);
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private boolean isLocalHost(String host) {
        return "localhost".equalsIgnoreCase(host)
                || "127.0.0.1".equals(host)
                || "::1".equals(host);
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
