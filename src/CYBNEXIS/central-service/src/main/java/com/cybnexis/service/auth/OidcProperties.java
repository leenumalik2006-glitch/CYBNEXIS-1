package com.cybnexis.service.auth;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.net.URI;

@Validated
@ConfigurationProperties(prefix = "cybnexis.security.oidc")
public class OidcProperties {

    private boolean enabled;
    private String issuerUri = "";
    private String jwkSetUri = "";
    private String audience = "";

    @NotBlank
    @Pattern(regexp = "[A-Za-z][A-Za-z0-9._-]{0,63}")
    private String roleClaim = "groups";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getIssuerUri() {
        return issuerUri;
    }

    public void setIssuerUri(String issuerUri) {
        this.issuerUri = issuerUri;
    }

    public String getJwkSetUri() {
        return jwkSetUri;
    }

    public void setJwkSetUri(String jwkSetUri) {
        this.jwkSetUri = jwkSetUri;
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }

    public String getRoleClaim() {
        return roleClaim;
    }

    public void setRoleClaim(String roleClaim) {
        this.roleClaim = roleClaim;
    }

    @AssertTrue(message = "Enabled OIDC requires HTTPS issuer and JWK Set URIs and an audience.")
    public boolean isValidEnabledConfiguration() {
        if (!enabled) return true;
        return isTrustedHttpsUri(issuerUri) && isTrustedHttpsUri(jwkSetUri)
                && audience != null && !audience.isBlank();
    }

    private boolean isTrustedHttpsUri(String value) {
        if (value == null || value.isBlank()) return false;
        try {
            URI uri = URI.create(value);
            return "https".equalsIgnoreCase(uri.getScheme())
                    && uri.getHost() != null
                    && uri.getUserInfo() == null
                    && uri.getQuery() == null
                    && uri.getFragment() == null;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }
}
