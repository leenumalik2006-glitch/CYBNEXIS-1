package com.cybnexis.service.auth;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;

import java.time.Instant;

public final class OidcTokenValidators {

    private OidcTokenValidators() {}

    public static OAuth2TokenValidator<Jwt> forIssuerAndAudience(String issuer, String audience) {
        return forIssuerAndAudience(issuer, audience, null);
    }

    public static OAuth2TokenValidator<Jwt> forIssuerAndAudience(
            String issuer, String audience,
            OidcSessionCutoffRepository sessionCutoffs) {
        return new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                token -> token.getAudience().contains(audience)
                        ? OAuth2TokenValidatorResult.success()
                        : invalidToken(),
                token -> token.getSubject() != null && !token.getSubject().isBlank()
                        && token.getExpiresAt() != null
                        ? validateSessionCutoff(token, sessionCutoffs)
                        : invalidToken()
        );
    }

    private static OAuth2TokenValidatorResult validateSessionCutoff(
            Jwt token, OidcSessionCutoffRepository sessionCutoffs) {
        if (sessionCutoffs == null) return OAuth2TokenValidatorResult.success();
        try {
            Instant cutoff = sessionCutoffs.findCutoff(token.getSubject());
            if (cutoff == null) return OAuth2TokenValidatorResult.success();
            Instant issuedAt = token.getIssuedAt();
            return issuedAt != null && issuedAt.isAfter(cutoff)
                    ? OAuth2TokenValidatorResult.success() : invalidToken();
        } catch (RuntimeException unavailable) {
            return invalidToken();
        }
    }

    private static OAuth2TokenValidatorResult invalidToken() {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(
                OAuth2ErrorCodes.INVALID_TOKEN,
                "The access token is invalid.",
                null));
    }
}
