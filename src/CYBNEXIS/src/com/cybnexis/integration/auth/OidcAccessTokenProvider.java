package com.cybnexis.integration.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.function.Supplier;

public final class OidcAccessTokenProvider implements Supplier<String> {

    private static final Duration REFRESH_WINDOW = Duration.ofSeconds(60);

    private final OidcSession session;
    private final OidcAuthorizationClient authorizationClient;

    public OidcAccessTokenProvider(OidcSession session,
                                   OidcAuthorizationClient authorizationClient) {
        if (session == null || authorizationClient == null) {
            throw new IllegalArgumentException(
                    "OIDC session and authorization client are required.");
        }
        this.session = session;
        this.authorizationClient = authorizationClient;
    }

    @Override
    public synchronized String get() {
        OidcSession.RefreshSnapshot snapshot = session.refreshSnapshot();
        Instant expiresAt = snapshot.expiresAt();
        if (expiresAt == null
                || !expiresAt.isAfter(Instant.now().plus(REFRESH_WINDOW))) {
            if (snapshot.refreshToken() == null
                    || snapshot.refreshToken().isBlank()) {
                session.clearIfUnchanged(snapshot.revision());
                throw unauthenticated();
            }
            try {
                authorizationClient.refresh(session);
            } catch (Exception ex) {
                session.clearIfUnchanged(snapshot.revision());
                throw new IllegalStateException(
                        "The central OIDC session could not be refreshed.", ex);
            }
        }
        if (!session.isAuthenticated()) {
            throw unauthenticated();
        }
        return session.getAccessToken();
    }

    private IllegalStateException unauthenticated() {
        return new IllegalStateException(
                "A valid authenticated central session is unavailable.");
    }
}
