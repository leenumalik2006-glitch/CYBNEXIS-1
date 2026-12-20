package com.cybnexis.ui.fx;

import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.auth.OidcSession;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Window;

import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;

public final class MainController {

    @FXML private StackPane pageHost;
    @FXML private Label workspaceTitle;
    @FXML private Label identityLabel;
    @FXML private Label roleLabel;
    @FXML private Label backendStatus;
    @FXML private Button signInButton;

    private DesktopContext desktopContext;
    private WorkspacePageController activePage;
    private Task<?> authenticationTask;

    @FXML
    private void initialize() {
        updateIdentity();
    }

    public void setDesktopContext(DesktopContext context) {
        if (context == null) {
            throw new IllegalArgumentException("Desktop context is required.");
        }
        desktopContext = context;
        updateIdentity();
        showDashboard();
    }

    @FXML
    private void showDashboard() {
        navigate(WorkspacePageController.Page.DASHBOARD);
    }

    @FXML
    private void showNetwork() {
        navigate(WorkspacePageController.Page.NETWORK);
    }

    @FXML
    private void showAlerts() {
        navigate(WorkspacePageController.Page.ALERTS);
    }

    @FXML
    private void showIncidents() {
        navigate(WorkspacePageController.Page.INCIDENTS);
    }

    @FXML
    private void showThreatIntel() {
        navigate(WorkspacePageController.Page.THREAT_INTEL);
    }

    @FXML
    private void showForensics() {
        navigate(WorkspacePageController.Page.FORENSICS);
    }

    @FXML
    private void showGraph() {
        navigate(WorkspacePageController.Page.GRAPH);
    }

    @FXML
    private void showAudit() {
        navigate(WorkspacePageController.Page.AUDIT);
    }

    @FXML
    private void showReports() {
        navigate(WorkspacePageController.Page.REPORTS);
    }

    @FXML
    private void showBlocklist() {
        navigate(WorkspacePageController.Page.BLOCKLIST);
    }

    @FXML
    private void showAdministration() {
        navigate(WorkspacePageController.Page.ADMINISTRATION);
    }

    @FXML
    private void toggleSession() {
        if (desktopContext == null) return;
        if (authenticationTask != null) {
            authenticationTask.cancel(true);
            return;
        }
        if (desktopContext.session().isAuthenticated()
                || desktopContext.session().getRefreshToken() != null) {
            signOut();
        } else {
            signIn();
        }
    }

    private void navigate(WorkspacePageController.Page page) {
        if (desktopContext == null) return;
        URL resource = MainController.class.getResource(
                "/com/cybnexis/ui/fx/WorkspacePage.fxml");
        if (resource == null) {
            showError("The requested workspace view is missing.");
            return;
        }
        try {
            FXMLLoader loader = new FXMLLoader(resource);
            Parent pageRoot = loader.load();
            WorkspacePageController controller = loader.getController();
            controller.configure(desktopContext, page);
            activePage = controller;
            pageHost.getChildren().setAll(pageRoot);
            workspaceTitle.setText(page.title());
            updateIdentity();
        } catch (IOException | RuntimeException ex) {
            showError("The requested workspace view could not be loaded.");
        }
    }

    private void signIn() {
        if (desktopContext.authorizationClient() == null
                || desktopContext.eventService() == null) {
            showError("Central sign-in is unavailable. Check the approved "
                    + "Central API and OIDC desktop configuration.");
            return;
        }
        signInButton.setDisable(true);
        signInButton.setText("Waiting for sign-in...");

        Task<OidcSession> task = new Task<>() {
            @Override
            protected OidcSession call() throws Exception {
                OidcSession authorized =
                        desktopContext.authorizationClient().authorize();
                desktopContext.session().replaceWith(authorized);
                desktopContext.backendModeRouter().verifyCentralStartup();
                return authorized;
            }
        };
        authenticationTask = task;
        signInButton.setText("Cancel sign-in");
        signInButton.setDisable(false);
        task.setOnSucceeded(event -> {
            authenticationTask = null;
            updateIdentity();
            if (activePage != null) activePage.refresh();
        });
        task.setOnFailed(event -> {
            authenticationTask = null;
            desktopContext.session().clear();
            desktopContext.backendModeRouter().markCentralLoggedOut();
            updateIdentity();
            showError(authenticationFailure(task.getException()));
        });
        task.setOnCancelled(event -> {
            authenticationTask = null;
            desktopContext.session().clear();
            desktopContext.backendModeRouter().markCentralLoggedOut();
            updateIdentity();
        });
        desktopContext.ioExecutor().execute(task);
    }

    private void signOut() {
        OidcSession session = desktopContext.session();
        String accessToken = session.getAccessToken();
        String refreshToken = session.getRefreshToken();
        session.clear();
        desktopContext.backendModeRouter().markCentralLoggedOut();
        if (activePage != null) activePage.clearForSignOut();
        updateIdentity();

        if (desktopContext.authorizationClient() == null
                || accessToken == null && refreshToken == null) {
            return;
        }
        Task<Boolean> task = new Task<>() {
            @Override
            protected Boolean call() {
                boolean centralCutoffConfirmed = false;
                if (accessToken != null && desktopContext.apiClient() != null) {
                    try {
                        desktopContext.apiClient().authenticatedPost(
                                "/api/v1/auth/logout", "{}", accessToken);
                        centralCutoffConfirmed = true;
                    } catch (CentralApiException ex) {
                        centralCutoffConfirmed = false;
                    }
                }
                try {
                    boolean providerRevocationConfirmed =
                            desktopContext.authorizationClient()
                                    .revokeRefreshToken(refreshToken);
                    return centralCutoffConfirmed && providerRevocationConfirmed;
                } catch (IOException | InterruptedException ex) {
                    if (ex instanceof InterruptedException) {
                        Thread.currentThread().interrupt();
                    }
                    return false;
                }
            }
        };
        task.setOnSucceeded(event -> {
            if (!task.getValue()) {
                showWarning("You are signed out locally, but server-side token "
                        + "revocation could not be confirmed.");
            }
        });
        task.setOnFailed(event -> showWarning(
                "You are signed out locally, but server-side token revocation "
                        + "could not be confirmed."));
        desktopContext.ioExecutor().execute(task);
    }

    private void updateIdentity() {
        if (desktopContext == null) {
            if (backendStatus != null) {
                backendStatus.setText("BACKEND  ·  STARTING");
            }
            return;
        }
        boolean authenticated = desktopContext.session().isAuthenticated();
        if (identityLabel != null) {
            identityLabel.setText(authenticated
                    ? "IDENTITY  ·  " + safeSubject(desktopContext.session().getSubject())
                    : "SIGN-IN REQUIRED");
        }
        if (roleLabel != null) {
            String roles = authenticated
                    ? String.join(", ", desktopContext.session().getRoles())
                    : "UNAVAILABLE";
            roleLabel.setText("ROLE  ·  " + (roles.isBlank() ? "UNCLAIMED" : roles));
        }
        if (backendStatus != null) {
            backendStatus.setText("BACKEND  ·  "
                    + desktopContext.backendModeRouter().getStatusLabel());
            backendStatus.getStyleClass().removeAll("status-ready", "status-warning");
            backendStatus.getStyleClass().add(
                    desktopContext.backendModeRouter().isCentralOperational()
                            ? "status-ready" : "status-warning");
        }
        if (signInButton != null) {
            signInButton.setText(authenticationTask != null
                    ? "Cancel sign-in"
                    : authenticated ? "Sign out" : "Sign in to Central");
            signInButton.setDisable(authenticationTask == null && !authenticated
                    && (desktopContext.authorizationClient() == null
                    || desktopContext.eventService() == null));
        }
    }

    private static String safeSubject(String subject) {
        if (subject == null || subject.isBlank()) return "Authenticated";
        return subject.length() > 28
                ? subject.substring(0, 25) + "..." : subject;
    }

    static String authenticationFailure(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLHandshakeException) {
                return "OIDC HTTPS certificate trust verification failed. "
                        + "TLS verification remains enabled.";
            }
            if (cause instanceof CentralApiException apiException) {
                return DesktopApiErrorMapper.map(apiException).safeMessage();
            }
            if (cause instanceof UnknownHostException
                    || cause instanceof ConnectException) {
                return "Cannot reach the configured OIDC or Central service. "
                        + "Confirm Keycloak and Central are running at their configured "
                        + "addresses; no credentials were stored.";
            }
            if (cause instanceof HttpTimeoutException
                    || cause instanceof SocketTimeoutException) {
                return "The configured OIDC or Central service did not respond in time. "
                        + "Confirm Keycloak and Central are running; no credentials "
                        + "were stored.";
            }
            if (cause instanceof IOException
                    && "OIDC callback timed out.".equals(cause.getMessage())) {
                return "No sign-in callback returned from the browser. Confirm the "
                        + "provider allows the configured native loopback redirect; "
                        + "no credentials were stored.";
            }
        }
        return "Central sign-in could not be completed. Check the local browser "
                + "flow and provider availability; no credentials were stored.";
    }

    private void showError(String message) {
        showMessage(Alert.AlertType.ERROR, "CYBNEXIS", message);
    }

    private void showWarning(String message) {
        showMessage(Alert.AlertType.WARNING, "Central sign-out", message);
    }

    private void showMessage(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        Window owner = pageHost == null || pageHost.getScene() == null
                ? null : pageHost.getScene().getWindow();
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}
