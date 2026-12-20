package com.cybnexis.ui.fx;

import com.cybnexis.integration.CentralApiClient;
import com.cybnexis.integration.CentralApiProperties;
import com.cybnexis.integration.alert.CentralAlertService;
import com.cybnexis.integration.audit.CentralAuditService;
import com.cybnexis.integration.auth.OidcAccessTokenProvider;
import com.cybnexis.integration.auth.OidcAuthorizationClient;
import com.cybnexis.integration.auth.OidcDesktopProperties;
import com.cybnexis.integration.auth.OidcSession;
import com.cybnexis.integration.event.CentralEventService;
import com.cybnexis.integration.incident.CentralIncidentService;
import com.cybnexis.integration.mode.BackendModeConfiguration;
import com.cybnexis.integration.mode.BackendModeRouter;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class DesktopContext implements AutoCloseable {

    private final BackendModeConfiguration backendConfiguration;
    private final CentralApiProperties apiProperties;
    private final CentralApiClient apiClient;
    private final OidcDesktopProperties oidcProperties;
    private final OidcAuthorizationClient authorizationClient;
    private final OidcSession session;
    private final OidcAccessTokenProvider tokenProvider;
    private final BackendModeRouter backendModeRouter;
    private final CentralEventService eventService;
    private final CentralAlertService alertService;
    private final CentralIncidentService incidentService;
    private final CentralAuditService auditService;
    private final ExecutorService ioExecutor;

    private DesktopContext(BackendModeConfiguration backendConfiguration,
                           CentralApiProperties apiProperties,
                           CentralApiClient apiClient,
                           OidcDesktopProperties oidcProperties,
                           OidcAuthorizationClient authorizationClient,
                           OidcSession session,
                           OidcAccessTokenProvider tokenProvider,
                           BackendModeRouter backendModeRouter,
                           CentralEventService eventService,
                           CentralAlertService alertService,
                           CentralIncidentService incidentService,
                           CentralAuditService auditService) {
        this.backendConfiguration = backendConfiguration;
        this.apiProperties = apiProperties;
        this.apiClient = apiClient;
        this.oidcProperties = oidcProperties;
        this.authorizationClient = authorizationClient;
        this.session = session;
        this.tokenProvider = tokenProvider;
        this.backendModeRouter = backendModeRouter;
        this.eventService = eventService;
        this.alertService = alertService;
        this.incidentService = incidentService;
        this.auditService = auditService;
        this.ioExecutor = Executors.newFixedThreadPool(4, runnable -> {
            Thread thread = new Thread(runnable, "cybnexis-desktop-io");
            thread.setDaemon(true);
            return thread;
        });
    }

    public static DesktopContext create() {
        BackendModeConfiguration backend = BackendModeConfiguration.load();
        if (!backend.isCentralOnly()) {
            throw new IllegalStateException(
                    "CYBNEXIS desktop requires a valid CENTRAL backend configuration.");
        }

        CentralApiProperties apiProperties = CentralApiProperties.load();
        OidcDesktopProperties oidcProperties = OidcDesktopProperties.load();
        CentralApiClient apiClient = apiProperties.isEnabled()
                ? new CentralApiClient(apiProperties) : null;
        OidcSession session = new OidcSession();
        OidcAuthorizationClient authorizationClient = oidcProperties.enabled()
                ? new OidcAuthorizationClient(oidcProperties) : null;
        OidcAccessTokenProvider tokenProvider = authorizationClient == null
                ? null : new OidcAccessTokenProvider(session, authorizationClient);
        BackendModeRouter router = new BackendModeRouter(
                backend, apiClient, oidcProperties, session);

        boolean integrationsEnabled = apiClient != null && tokenProvider != null;
        CentralEventService events = integrationsEnabled
                ? new CentralEventService(apiClient, tokenProvider) : null;
        CentralAlertService alerts = integrationsEnabled
                ? new CentralAlertService(apiClient, tokenProvider) : null;
        CentralIncidentService incidents = integrationsEnabled
                ? new CentralIncidentService(apiClient, tokenProvider) : null;
        CentralAuditService audit = integrationsEnabled
                ? new CentralAuditService(apiClient, tokenProvider) : null;

        return new DesktopContext(backend, apiProperties, apiClient,
                oidcProperties, authorizationClient, session, tokenProvider,
                router, events, alerts, incidents, audit);
    }

    public BackendModeConfiguration backendConfiguration() {
        return backendConfiguration;
    }

    public CentralApiProperties apiProperties() {
        return apiProperties;
    }

    public CentralApiClient apiClient() {
        return apiClient;
    }

    public OidcDesktopProperties oidcProperties() {
        return oidcProperties;
    }

    public OidcAuthorizationClient authorizationClient() {
        return authorizationClient;
    }

    public OidcSession session() {
        return session;
    }

    public OidcAccessTokenProvider tokenProvider() {
        return tokenProvider;
    }

    public BackendModeRouter backendModeRouter() {
        return backendModeRouter;
    }

    public CentralEventService eventService() {
        return eventService;
    }

    public CentralAlertService alertService() {
        return alertService;
    }

    public CentralIncidentService incidentService() {
        return incidentService;
    }

    public CentralAuditService auditService() {
        return auditService;
    }

    public ExecutorService ioExecutor() {
        return ioExecutor;
    }

    @Override
    public void close() {
        ioExecutor.shutdownNow();
        session.clear();
    }
}
