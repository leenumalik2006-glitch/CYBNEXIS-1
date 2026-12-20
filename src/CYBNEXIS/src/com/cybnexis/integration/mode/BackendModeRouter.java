package com.cybnexis.integration.mode;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.auth.OidcDesktopProperties;
import com.cybnexis.integration.auth.OidcSession;

public final class BackendModeRouter {

    private final BackendModeConfiguration configuration;
    private final CentralApiClient centralApiClient;
    private final OidcDesktopProperties oidcProperties;
    private final OidcSession oidcSession;
    private volatile BackendModeState state;

    public BackendModeRouter(BackendModeConfiguration configuration,
                             CentralApiClient centralApiClient,
                             OidcDesktopProperties oidcProperties,
                             OidcSession oidcSession) {
        if (configuration == null) {
            throw new IllegalArgumentException("Backend mode configuration is required.");
        }
        this.configuration = configuration;
        this.centralApiClient = centralApiClient;
        this.oidcProperties = oidcProperties;
        this.oidcSession = oidcSession;
        if (!configuration.isValid()) {
            this.state = BackendModeState.legacyWithWarning(
                    configuration.getValidationMessage());
        } else {
            this.state = configuration.getRequestedMode() == BackendMode.LEGACY
                    ? BackendModeState.legacy()
                    : BackendModeState.centralUnavailable(
                            "Central mode has not been authenticated and verified.");
        }
    }

    public BackendModeState getState() {
        return state;
    }

    public String getStatusLabel() {
        return state.statusLabel();
    }

    public boolean isLegacy() {
        return state.isLegacy();
    }

    public boolean isCentralOperational() {
        return state.isCentralOperational();
    }

    public boolean isCentralRequested() {
        return configuration.isValid()
                && configuration.getRequestedMode()
                == com.cybnexis.integration.mode.BackendMode.CENTRAL;
    }

    public void requireCentralOperation() throws CentralApiException {
        if (configuration.getRequestedMode() != BackendMode.CENTRAL) {
            throw new CentralApiException("CENTRAL_MODE_DISABLED",
                    "Central mode is disabled. The legacy backend remains active.",
                    null);
        }
        if (!state.isCentralOperational()) {
            throw new CentralApiException("CENTRAL_MODE_UNAVAILABLE",
                    state.reason(), null);
        }
        if (oidcSession == null || !oidcSession.isAuthenticated()
                || oidcSession.isExpired(java.time.Instant.now())) {
            state = BackendModeState.centralUnavailable(
                    "A valid authenticated central session is unavailable.");
            throw new CentralApiException("UNAUTHENTICATED",
                    state.reason(), 401);
        }
    }

    public void markCentralLoggedOut() {
        if (configuration.getRequestedMode() == BackendMode.CENTRAL) {
            state = BackendModeState.centralUnavailable(
                    "The central session has been cleared.");
        }
    }

    public void verifyCentralStartup() throws CentralApiException {
        if (configuration.getRequestedMode() != BackendMode.CENTRAL) {
            state = BackendModeState.legacy();
            return;
        }
        if (centralApiClient == null || !centralApiClient.isEnabled()) {
            state = BackendModeState.centralUnavailable(
                    "Central API configuration is missing or disabled.");
            throw new CentralApiException("CENTRAL_MODE_UNAVAILABLE",
                    state.reason(), null);
        }
        if (oidcProperties == null || !oidcProperties.enabled()) {
            state = BackendModeState.centralUnavailable(
                    "OIDC provider configuration is missing.");
            throw new CentralApiException("OIDC_NOT_CONFIGURED",
                    state.reason(), null);
        }
        if (oidcSession == null
                || !oidcSession.isAuthenticated()
                || oidcSession.isExpired(java.time.Instant.now())) {
            state = BackendModeState.centralUnavailable(
                    "A valid authenticated central session is unavailable.");
            throw new CentralApiException("UNAUTHENTICATED",
                    state.reason(), 401);
        }
        try {
            centralApiClient.authenticatedGet(
                    "/api/v1/me", oidcSession.getAccessToken());
            state = BackendModeState.centralReady();
        } catch (CentralApiException ex) {
            state = BackendModeState.centralUnavailable(
                    "Central identity and API reachability could not be verified.");
            throw ex;
        }
    }
}
