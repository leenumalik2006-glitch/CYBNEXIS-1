package com.cybnexis.ui.fx;

import com.cybnexis.admin.ReportGenerator;
import com.cybnexis.dsa.BFSTraversal;
import com.cybnexis.dsa.CyberGraph;
import com.cybnexis.dsa.DFSTraversal;
import com.cybnexis.forensics.CentralEvidenceExporter;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.CentralDomainAdapter;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.alert.CentralAlertPage;
import com.cybnexis.integration.audit.CentralAuditPage;
import com.cybnexis.integration.dto.CentralAlertDto;
import com.cybnexis.integration.dto.CentralAuditDto;
import com.cybnexis.integration.dto.CentralEventDto;
import com.cybnexis.integration.dto.CentralIncidentDto;
import com.cybnexis.integration.dto.CentralProvenance;
import com.cybnexis.integration.event.CentralEventPage;
import com.cybnexis.integration.incident.CentralIncidentPage;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.IncidentStatus;
import com.cybnexis.model.enums.Severity;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.ChoiceDialog;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.Tooltip;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import javafx.util.StringConverter;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutionException;

public final class WorkspacePageController {

    public enum Page {
        DASHBOARD("Overview", "Central service snapshot and recent records."),
        NETWORK("Network monitor", "Recent Central events with source provenance and full record details."),
        ALERTS("Alerts", "Alerts are created only when configured detection rules match."),
        INCIDENTS("Incidents", "Central incident records and their linked alerts."),
        THREAT_INTEL("Threat intelligence", "Observed source-IP event activity from Central. This is not a reputation verdict."),
        FORENSICS("Forensics", "Read-only Central event evidence; local exports do not alter source records."),
        GRAPH("Graph analysis", "Observed source-to-destination relationships from returned events."),
        AUDIT("Audit log", "Central audit records available to the signed-in identity."),
        REPORTS("Reports", "Export filtered Central records to a local file."),
        BLOCKLIST("Blocklist", "Local simulated blocking is disabled; no firewall or Central blocklist action is performed."),
        ADMINISTRATION("Administration", "Identity and role administration remain with the configured provider and Central RBAC.");

        private final String title;
        private final String description;

        Page(String title, String description) {
            this.title = title;
            this.description = description;
        }

        public String title() {
            return title;
        }

        public String description() {
            return description;
        }
    }

    private record Row(Long id, List<String> values, Object record) {}
    private record Metric(String name, String value) {}
    private record ReportFilter(String severity, String status,
                                LocalDate from, LocalDate to) {}
    private record IpObservation(String ip, int eventCount, String eventTypes,
                                 String provenance, String firstSeen,
                                 String lastSeen, List<String> collectors) {}
    private record PageData(List<String> columns, List<Row> rows,
                            List<Metric> metrics, List<String> filterValues,
                            int filterColumn, String emptyTitle,
                            String emptyMessage, String statusMessage,
                            List<CentralEventDto> graphEvents) {}

    @FunctionalInterface
    private interface ThrowingAction {
        void run() throws Exception;
    }

    @FXML private Label titleLabel;
    @FXML private Label descriptionLabel;
    @FXML private Label emptyTitle;
    @FXML private Label emptyMessage;
    @FXML private Label detailTitle;
    @FXML private Label pageStatus;
    @FXML private Label actionHint;
    @FXML private TextField searchField;
    @FXML private ComboBox<String> statusFilter;
    @FXML private ComboBox<String> reportSeverityFilter;
    @FXML private ComboBox<String> reportStatusFilter;
    @FXML private TextField reportFromDate;
    @FXML private TextField reportToDate;
    @FXML private HBox reportFilters;
    @FXML private Button refreshButton;
    @FXML private Button actionOne;
    @FXML private Button actionTwo;
    @FXML private Button actionThree;
    @FXML private Button actionFour;
    @FXML private Button actionFive;
    @FXML private Button actionSix;
    @FXML private Button actionSeven;
    @FXML private TextField graphStartNode;
    @FXML private Label graphStatus;
    @FXML private TextArea graphTraversalResults;
    @FXML private Button graphBfsButton;
    @FXML private Button graphDfsButton;
    @FXML private Button graphClearButton;
    @FXML private HBox metricCards;
    @FXML private FlowPane actionBar;
    @FXML private TableView<Row> recordsTable;
    @FXML private TextArea detailsArea;
    @FXML private VBox graphHost;
    @FXML private StackPane graphCanvasHost;

    private final ObservableList<Row> rows = FXCollections.observableArrayList();
    private final FilteredList<Row> filteredRows = new FilteredList<>(rows);
    private DesktopContext desktopContext;
    private Page page;
    private long loadGeneration;
    private int filterColumn = -1;
    private List<CentralEventDto> currentEvents = List.of();
    private List<CentralAlertDto> currentAlerts = List.of();
    private List<CentralIncidentDto> currentIncidents = List.of();
    private CyberGraph graph;
    private List<String> graphHighlight = List.of();

    @FXML
    private void initialize() {
        recordsTable.setItems(filteredRows);
        recordsTable.getSelectionModel().selectedItemProperty()
                .addListener((observable, oldValue, selected) -> showDetails(selected));
        searchField.textProperty().addListener(
                (observable, oldValue, newValue) -> applyFilter());
        statusFilter.valueProperty().addListener(
                (observable, oldValue, newValue) -> applyFilter());
        reportSeverityFilter.getItems().setAll("All", "CRITICAL", "HIGH",
                "MEDIUM", "LOW", "UNKNOWN");
        reportStatusFilter.getItems().setAll("All", "NEW", "ACKNOWLEDGED",
                "LINKED", "CLOSED", "OPEN", "INVESTIGATING", "RESOLVED",
                "DISMISSED");
        reportSeverityFilter.getSelectionModel().selectFirst();
        reportStatusFilter.getSelectionModel().selectFirst();
        setActionVisible(actionOne, false, "");
        setActionVisible(actionTwo, false, "");
        setActionVisible(actionThree, false, "");
        setActionVisible(actionFour, false, "");
        setActionVisible(actionFive, false, "");
        setActionVisible(actionSix, false, "");
        setActionVisible(actionSeven, false, "");
    }

    public void configure(DesktopContext context, Page selectedPage) {
        if (context == null || selectedPage == null) {
            throw new IllegalArgumentException("Page context and type are required.");
        }
        desktopContext = context;
        page = selectedPage;
        titleLabel.setText(page.title());
        descriptionLabel.setText(page.description());
        configureActions();
        refresh();
    }

    @FXML
    private void refreshPage() {
        refresh();
    }

    public void refresh() {
        if (desktopContext == null || page == null) return;
        configureActions();
        if (page == Page.BLOCKLIST || page == Page.ADMINISTRATION) {
            applyPageData(page == Page.BLOCKLIST
                    ? blocklistUnavailablePage()
                    : administrationPage());
            refreshButton.setDisable(true);
            return;
        }
        if (!desktopContext.session().isAuthenticated()) {
            rows.clear();
            currentEvents = List.of();
            currentAlerts = List.of();
            currentIncidents = List.of();
            emptyTitle.setText("Sign-in required");
            emptyMessage.setText("Sign in to Central to load records.");
            pageStatus.setText("Central records remain unavailable until sign-in.");
            refreshButton.setDisable(true);
            renderMetrics(List.of());
            return;
        }
        long generation = ++loadGeneration;
        refreshButton.setDisable(true);
        pageStatus.setText("Loading Central records…");
        detailsArea.clear();
        recordsTable.getSelectionModel().clearSelection();

        Task<PageData> task = new Task<>() {
            @Override
            protected PageData call() throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                return loadPage(page);
            }
        };
        task.setOnSucceeded(event -> {
            if (generation != loadGeneration) return;
            applyPageData(task.getValue());
            refreshButton.setDisable(false);
        });
        task.setOnFailed(event -> {
            if (generation != loadGeneration) return;
            refreshButton.setDisable(false);
            Throwable failure = rootCause(task.getException());
            rows.clear();
            emptyTitle.setText("Central records unavailable");
            emptyMessage.setText(safeFailure(failure));
            pageStatus.setText("Refresh to retry.");
            renderMetrics(List.of());
            graph = null;
            graphHighlight = List.of();
            graphCanvasHost.getChildren().clear();
        });
        task.setOnCancelled(event -> {
            if (generation == loadGeneration) refreshButton.setDisable(false);
        });
        desktopContext.ioExecutor().execute(task);
    }

    public void clearForSignOut() {
        loadGeneration++;
        rows.clear();
        currentEvents = List.of();
        currentAlerts = List.of();
        currentIncidents = List.of();
        graph = null;
        graphHighlight = List.of();
        graphCanvasHost.getChildren().clear();
        graphStartNode.clear();
        graphStatus.setText("Sign in to load Central graph records.");
        graphBfsButton.setDisable(true);
        graphDfsButton.setDisable(true);
        detailsArea.clear();
        pageStatus.setText("Sign in to load Central records.");
        emptyTitle.setText("Sign-in required");
        emptyMessage.setText("Central data is unavailable until you sign in.");
        renderMetrics(List.of());
        recordsTable.getColumns().clear();
        refreshButton.setDisable(true);
        configureActions();
    }

    @FXML
    private void onActionOne() {
        switch (page) {
            case NETWORK -> clearDisplayedEvents();
            case ALERTS -> updateSelectedAlert(AlertStatus.ACKNOWLEDGED);
            case INCIDENTS -> createIncident();
            case FORENSICS -> exportSelectedEvent();
            case REPORTS -> exportReport("alerts", false);
            default -> { }
        }
    }

    @FXML
    private void onActionTwo() {
        switch (page) {
            case ALERTS -> updateSelectedAlert(AlertStatus.CLOSED);
            case INCIDENTS -> updateSelectedIncident(IncidentStatus.INVESTIGATING, null);
            case FORENSICS -> verifySelectedEvidence();
            case REPORTS -> exportReport("incidents", false);
            default -> { }
        }
    }

    @FXML
    private void onActionThree() {
        switch (page) {
            case ALERTS -> showAlertSourceEvent();
            case INCIDENTS -> updateIncidentWithNotes(IncidentStatus.RESOLVED);
            case REPORTS -> exportReport("events", false);
            default -> { }
        }
    }

    @FXML
    private void onActionFour() {
        if (page == Page.ALERTS) {
            linkSelectedAlertToIncident();
        } else if (page == Page.INCIDENTS) {
            updateIncidentWithNotes(IncidentStatus.CLOSED);
        }
    }

    @FXML
    private void onActionFive() {
        if (page == Page.ALERTS) {
            showLinkedIncident();
        } else if (page == Page.INCIDENTS) {
            linkAlertToIncident();
        }
    }

    @FXML
    private void onActionSix() {
        if (page == Page.REPORTS) {
            exportReport("events", true);
        } else if (page == Page.INCIDENTS) {
            showLinkedAlert();
        }
    }

    @FXML
    private void onActionSeven() {
        if (page == Page.REPORTS) exportReport("summary", true);
    }

    @FXML
    private void runGraphBfs() {
        String start = graphStartNode.getText() == null
                ? "" : graphStartNode.getText().trim();
        if (graph == null || graph.nodeCount() == 0) {
            showInfo("Load Central graph records first.");
            return;
        }
        if (!graph.hasNode(start)) {
            showInfo("Enter an exact node ID shown in the relationship table, such as IP:192.0.2.10 or HOST:192.0.2.20.");
            return;
        }
        BFSTraversal.BFSResult result = new BFSTraversal(graph).run(start, 5);
        graphHighlight = result.visitOrder;
        StringBuilder output = new StringBuilder("BFS from: ")
                .append(start).append("\nVisit order:\n");
        int index = 1;
        for (String node : result.visitOrder) {
            output.append(index++).append(". ").append(node)
                    .append(" (level ")
                    .append(result.levelMap.getOrDefault(node, -1))
                    .append(")\n");
        }
        graphTraversalResults.setText(output.toString());
        graphStatus.setText("BFS visited " + result.visitOrder.size() + " node(s).");
        renderGraph();
    }

    @FXML
    private void runGraphDfs() {
        String start = graphStartNode.getText() == null
                ? "" : graphStartNode.getText().trim();
        if (graph == null || graph.nodeCount() == 0) {
            showInfo("Load Central graph records first.");
            return;
        }
        if (!graph.hasNode(start)) {
            showInfo("Enter an exact node ID shown in the relationship table, such as IP:192.0.2.10 or HOST:192.0.2.20.");
            return;
        }
        DFSTraversal.DFSResult result = new DFSTraversal(graph).run(start);
        graphHighlight = result.visitOrder;
        StringBuilder output = new StringBuilder("DFS from: ")
                .append(start).append("\nDiscovery order:\n");
        int index = 1;
        for (String node : result.visitOrder) {
            output.append(index++).append(". ").append(node).append('\n');
        }
        graphTraversalResults.setText(output.toString());
        graphStatus.setText("DFS visited " + result.visitOrder.size() + " node(s).");
        renderGraph();
    }

    @FXML
    private void clearGraphView() {
        graph = null;
        graphHighlight = List.of();
        graphCanvasHost.getChildren().clear();
        graphTraversalResults.clear();
        graphStatus.setText(
                "Graph view cleared. Central records are unchanged; refresh to rebuild.");
    }

    private PageData loadPage(Page requestedPage) throws Exception {
        return switch (requestedPage) {
            case DASHBOARD -> loadDashboard();
            case NETWORK -> eventPage(fetchEvents(), false);
            case ALERTS -> alertPage(fetchAlerts());
            case INCIDENTS -> incidentPage(fetchIncidents());
            case THREAT_INTEL -> threatIntelPage(fetchEvents());
            case FORENSICS -> eventPage(fetchEvents(), true);
            case GRAPH -> graphPage(fetchEvents());
            case AUDIT -> auditPage(fetchAudit());
            case REPORTS -> reportPage(fetchEvents(), fetchAlerts(), fetchIncidents());
            case BLOCKLIST -> blocklistUnavailablePage();
            case ADMINISTRATION -> administrationPage();
        };
    }

    private PageData loadDashboard() throws CentralApiException {
        List<CentralEventDto> events = fetchEvents();
        List<CentralAlertDto> alerts = fetchAlerts();
        List<CentralIncidentDto> incidents = fetchIncidents();
        long openAlerts = alerts.stream()
                .filter(alert -> !"CLOSED".equalsIgnoreCase(alert.status())).count();
        long criticalAlerts = alerts.stream()
                .filter(alert -> "CRITICAL".equalsIgnoreCase(alert.severity())).count();
        long openIncidents = incidents.stream()
                .filter(incident -> "OPEN".equalsIgnoreCase(incident.status())
                        || "INVESTIGATING".equalsIgnoreCase(incident.status())).count();
        List<CentralAlertDto> latest = alerts.stream().limit(8).toList();
        List<Row> alertRows = new ArrayList<>();
        for (CentralAlertDto alert : latest) {
            alertRows.add(new Row(alert.id(), List.of(
                    text(alert.severity()), text(alert.title()), text(alert.sourceIp()),
                    text(alert.status()), text(alert.createdAt())), alert));
        }
        return new PageData(
                List.of("Severity", "Alert", "Source IP", "Status", "Created"),
                alertRows,
                List.of(new Metric("EVENT RECORDS", String.valueOf(events.size())),
                        new Metric("OPEN ALERTS", String.valueOf(openAlerts)),
                        new Metric("CRITICAL ALERTS", String.valueOf(criticalAlerts)),
                        new Metric("OPEN INCIDENTS", String.valueOf(openIncidents))),
                List.of("All statuses"), 3,
                "No alerts were returned",
                "No alerts matched the current rules. This is not a security clearance.",
                "Snapshot limited to the latest 500 records per service.",
                List.of());
    }

    private PageData eventPage(List<CentralEventDto> events, boolean forensic) {
        List<Row> result = new ArrayList<>();
        List<String> columns;
        int provenanceIndex;
        for (CentralEventDto event : events) {
            String provenance = CentralProvenance.from(event.provenance()).tableLabel();
            if (forensic) {
                result.add(new Row(event.id(), List.of(
                        text(event.eventId()), text(event.eventType()),
                        text(event.status()), provenance, text(event.collectorId()),
                        first(event.normalizedAt(), event.occurredAt(), event.receivedAt())),
                        event));
            } else {
                CentralDomainAdapter.HostFlowSummary flow =
                        CentralDomainAdapter.extractHostFlowSummary(event);
                String source = flow == null ? endpoint(
                        event.sourceAddress(), event.sourcePort())
                        : endpoint(flow.localIp(), flow.localPort());
                String destination = flow == null ? endpoint(
                        event.destinationAddress(), event.destinationPort())
                        : endpoint(flow.remoteIp(), flow.remotePort());
                String protocol = flow == null || flow.protocol() == null
                        ? event.protocol() : flow.protocol().name();
                result.add(new Row(event.id(), List.of(
                        first(event.normalizedAt(), event.occurredAt(), event.receivedAt()),
                        source, destination, text(protocol), text(event.eventType()),
                        provenance, text(event.status())), event));
            }
        }
        if (forensic) {
            columns = List.of("Event ID", "Type", "Processing", "Provenance",
                    "Collector", "Timestamp");
            provenanceIndex = 3;
        } else {
            columns = List.of("Time", "Source", "Destination", "Protocol",
                    "Event type", "Provenance", "Processing");
            provenanceIndex = 5;
        }
        return new PageData(columns, result, List.of(),
                List.of("All provenance", "UNKNOWN", "REAL", "SIMULATION"),
                provenanceIndex, "No events returned",
                "No Central event records were returned for this view.",
                "Showing at most the latest 500 event records.",
                forensic ? List.of() : List.of());
    }

    private PageData alertPage(List<CentralAlertDto> alerts) {
        List<Row> result = new ArrayList<>();
        for (CentralAlertDto alert : alerts) {
            result.add(new Row(alert.id(), List.of(
                    String.valueOf(alert.id()), text(alert.title()), text(alert.sourceIp()),
                    text(alert.severity()), text(alert.status()),
                    CentralProvenance.from(alert.provenance()).tableLabel(),
                    text(alert.eventId()), text(alert.createdAt())), alert));
        }
        return new PageData(
                List.of("ID", "Alert", "Source IP", "Severity", "Status",
                        "Provenance", "Event ID", "Created"),
                result, List.of(),
                List.of("All statuses", "NEW", "ACKNOWLEDGED", "LINKED", "CLOSED"),
                4, "No alerts",
                "No alert records were returned. Absence of alerts does not prove the network is secure.",
                "Alert rows are generated by Central detection rules, not by every event.",
                List.of());
    }

    private PageData incidentPage(List<CentralIncidentDto> incidents) {
        List<Row> result = new ArrayList<>();
        for (CentralIncidentDto incident : incidents) {
            result.add(new Row(incident.id(), List.of(
                    String.valueOf(incident.id()), text(incident.title()),
                    text(incident.severity()), text(incident.status()),
                    text(incident.investigatorSubject()),
                    incident.linkedAlertIds().toString(), text(incident.createdAt())),
                    incident));
        }
        return new PageData(
                List.of("ID", "Incident", "Severity", "Status", "Investigator",
                        "Linked alerts", "Created"),
                result, List.of(),
                List.of("All statuses", "OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"),
                3, "No incidents",
                "No Central incident records were returned.",
                "Incident changes are submitted to Central and remain subject to server RBAC.",
                List.of());
    }

    private PageData threatIntelPage(List<CentralEventDto> events) {
        Map<String, List<CentralEventDto>> bySource = new LinkedHashMap<>();
        for (CentralEventDto event : events) {
            CentralDomainAdapter.HostFlowSummary flow =
                    CentralDomainAdapter.extractHostFlowSummary(event);
            String source = flow == null
                    ? text(event.sourceAddress()) : text(flow.localIp());
            if (!"—".equals(source)) {
                bySource.computeIfAbsent(source, ignored -> new ArrayList<>())
                        .add(event);
            }
        }

        List<Row> result = new ArrayList<>();
        for (Map.Entry<String, List<CentralEventDto>> entry : bySource.entrySet()) {
            List<CentralEventDto> sourceEvents = entry.getValue();
            LinkedHashSet<String> types = new LinkedHashSet<>();
            LinkedHashSet<String> provenances = new LinkedHashSet<>();
            LinkedHashSet<String> collectors = new LinkedHashSet<>();
            for (CentralEventDto event : sourceEvents) {
                if (event.eventType() != null && !event.eventType().isBlank()) {
                    types.add(event.eventType());
                }
                provenances.add(CentralProvenance.from(event.provenance())
                        .tableLabel());
                if (event.collectorId() != null && !event.collectorId().isBlank()) {
                    collectors.add(event.collectorId());
                }
            }
            String firstSeen = sourceEvents.stream()
                    .map(event -> first(event.occurredAt(), event.receivedAt(),
                            event.normalizedAt()))
                    .filter(value -> !"—".equals(value))
                    .min(String::compareTo).orElse("—");
            String lastSeen = sourceEvents.stream()
                    .map(event -> first(event.occurredAt(), event.receivedAt(),
                            event.normalizedAt()))
                    .filter(value -> !"—".equals(value))
                    .max(String::compareTo).orElse("—");
            IpObservation observation = new IpObservation(entry.getKey(),
                    sourceEvents.size(), String.join(", ", types),
                    String.join(", ", provenances), firstSeen, lastSeen,
                    List.copyOf(collectors));
            result.add(new Row(sourceEvents.get(0).id(), List.of(
                    observation.ip(), String.valueOf(observation.eventCount()),
                    observation.eventTypes(), observation.provenance(),
                    observation.firstSeen(), observation.lastSeen(),
                    String.join(", ", observation.collectors())), observation));
        }
        return new PageData(
                List.of("Observed source IP", "Events", "Event types",
                        "Provenance", "First observed", "Last observed", "Collectors"),
                result,
                List.of(new Metric("SOURCE IPS", String.valueOf(result.size())),
                        new Metric("EVENT RECORDS", String.valueOf(events.size()))),
                List.of("All provenance", "UNKNOWN", "REAL", "SIMULATION"),
                3, "No source-IP observations",
                "No Central events with a source IP were returned. No reputation or safety verdict is inferred.",
                "Observed-event summary only; no scores, reputation labels, or trust upgrades are generated.",
                events);
    }

    private PageData blocklistUnavailablePage() {
        return new PageData(
                List.of("Capability", "Status", "Details"),
                List.of(new Row(null, List.of("Simulated blocklist", "Disabled",
                        "Simulation is disabled. No firewall, host, or Central blocklist changes are available."), null)),
                List.of(new Metric("MODE", "CENTRAL"),
                        new Metric("BLOCK ACTIONS", "DISABLED")),
                List.of("All statuses"), -1,
                "Blocklist actions are unavailable",
                "This desktop has no Central blocklist API. Local simulated blocking remains disabled.",
                "No network or firewall action has been performed.",
                List.of());
    }

    private PageData administrationPage() {
        String identity = desktopContext.session().isAuthenticated()
                ? text(desktopContext.session().getSubject()) : "Sign-in required";
        String roles = desktopContext.session().isAuthenticated()
                ? String.join(", ", desktopContext.session().getRoles())
                : "Unavailable until sign-in";
        return new PageData(
                List.of("Administration area", "Current state", "Control boundary"),
                List.of(
                        new Row(null, List.of("Signed-in identity", identity,
                                "Identity is supplied by the configured OIDC provider."), null),
                        new Row(null, List.of("Role claims", roles,
                                "Central validates roles and enforces RBAC on every operation."), null),
                        new Row(null, List.of("User lifecycle", "Provider-managed",
                                "This desktop does not create local accounts or change provider credentials."), null),
                        new Row(null, List.of("Central audit", "Read-only",
                                "Review the Audit Log screen for records available to this identity."), null)),
                List.of(new Metric("ACCOUNT CHANGES", "UNAVAILABLE"),
                        new Metric("ACCESS CONTROL", "CENTRAL RBAC")),
                List.of("All statuses"), -1,
                "Administration controls are provider-managed",
                "Local user management and password reset are not available in the Central desktop.",
                "No local database account or credential-management path is enabled.",
                List.of());
    }

    private void clearDisplayedEvents() {
        rows.clear();
        currentEvents = List.of();
        recordsTable.getSelectionModel().clearSelection();
        detailsArea.clear();
        emptyTitle.setText("Event view cleared");
        emptyMessage.setText("Clear View removed only the rows currently displayed. Refresh reloads Central records.");
        pageStatus.setText("Central event records were not changed.");
    }

    private PageData graphPage(List<CentralEventDto> events) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        Map<String, CentralEventDto> examples = new LinkedHashMap<>();
        for (CentralEventDto event : events) {
            String source = text(event.sourceAddress());
            String destination = text(event.destinationAddress());
            CentralDomainAdapter.HostFlowSummary flow =
                    CentralDomainAdapter.extractHostFlowSummary(event);
            if (flow != null) {
                source = text(flow.localIp());
                destination = text(flow.remoteIp());
            }
            if ("—".equals(source) || "—".equals(destination)) continue;
            String key = source + "\t" + destination + "\t" + text(event.protocol());
            counts.merge(key, 1, Integer::sum);
            examples.putIfAbsent(key, event);
        }
        List<Row> result = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            String[] parts = entry.getKey().split("\t", -1);
            CentralEventDto event = examples.get(entry.getKey());
            result.add(new Row(event.id(), List.of("IP:" + parts[0],
                    "HOST:" + parts[1], parts[2],
                    String.valueOf(entry.getValue()),
                    CentralProvenance.from(event.provenance()).tableLabel()), event));
        }
        return new PageData(
                List.of("Source", "Destination", "Protocol", "Observed records", "Provenance"),
                result, List.of(),
                List.of("All provenance", "UNKNOWN", "REAL", "SIMULATION"),
                4, "No relationships",
                "No source/destination relationships could be derived from the returned events.",
                "Graph is derived from event records; UNKNOWN provenance remains UNKNOWN.",
                events);
    }

    private PageData auditPage(List<CentralAuditDto> auditEvents) {
        List<Row> result = new ArrayList<>();
        for (CentralAuditDto audit : auditEvents) {
            result.add(new Row(audit.id(), List.of(
                    text(audit.occurredAt()), first(audit.actorName(), audit.actorSubject()),
                    text(audit.action()), text(audit.targetType()),
                    text(audit.targetId()), text(audit.detail())), audit));
        }
        return new PageData(
                List.of("Time", "Actor", "Action", "Target type", "Target", "Details"),
                result, List.of(), List.of("All records"), -1,
                "No audit records",
                "No Central audit records were returned for this identity.",
                "Audit events are read-only in this workspace.",
                List.of());
    }

    private PageData reportPage(List<CentralEventDto> events,
                                List<CentralAlertDto> alerts,
                                List<CentralIncidentDto> incidents) {
        return new PageData(
                List.of("Record type", "Records in current snapshot", "Scope"),
                List.of(
                        new Row(null, List.of("Events", String.valueOf(events.size()),
                                "Latest 500"), events),
                        new Row(null, List.of("Alerts", String.valueOf(alerts.size()),
                                "Latest 500"), alerts),
                        new Row(null, List.of("Incidents", String.valueOf(incidents.size()),
                                "Latest 500"), incidents)),
                List.of(new Metric("EVENTS", String.valueOf(events.size())),
                        new Metric("ALERTS", String.valueOf(alerts.size())),
                        new Metric("INCIDENTS", String.valueOf(incidents.size()))),
                List.of("All records"), -1,
                "No report data",
                "No Central records were returned for the current snapshot.",
                "Exports are local files and do not modify Central records.",
                List.of());
    }

    private List<CentralEventDto> fetchEvents() throws CentralApiException {
        if (desktopContext.eventService() == null) {
            throw new IllegalStateException("Central event service is unavailable.");
        }
        List<CentralEventDto> result = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 5; pageNumber++) {
            CentralEventPage page = desktopContext.eventService().list(cursor, 100);
            result.addAll(page.events());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return List.copyOf(result);
    }

    private List<CentralAlertDto> fetchAlerts() throws CentralApiException {
        if (desktopContext.alertService() == null) {
            throw new IllegalStateException("Central alert service is unavailable.");
        }
        List<CentralAlertDto> result = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 5; pageNumber++) {
            CentralAlertPage page =
                    desktopContext.alertService().list(null, cursor, 100);
            result.addAll(page.alerts());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return List.copyOf(result);
    }

    private List<CentralIncidentDto> fetchIncidents() throws CentralApiException {
        if (desktopContext.incidentService() == null) {
            throw new IllegalStateException("Central incident service is unavailable.");
        }
        List<CentralIncidentDto> result = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 5; pageNumber++) {
            CentralIncidentPage page =
                    desktopContext.incidentService().list(null, cursor, 100);
            result.addAll(page.incidents());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return List.copyOf(result);
    }

    private List<CentralAuditDto> fetchAudit() throws CentralApiException {
        if (desktopContext.auditService() == null) {
            throw new IllegalStateException("Central audit service is unavailable.");
        }
        List<CentralAuditDto> result = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 5; pageNumber++) {
            CentralAuditPage page = desktopContext.auditService().list(cursor, 100);
            result.addAll(page.records());
            if (page.nextCursor() == null || page.nextCursor().equals(cursor)) break;
            cursor = page.nextCursor();
        }
        return List.copyOf(result);
    }

    private void applyPageData(PageData data) {
        currentEvents = page == Page.NETWORK || page == Page.FORENSICS
                ? data.rows().stream().map(Row::record)
                        .filter(CentralEventDto.class::isInstance)
                        .map(CentralEventDto.class::cast).toList()
                : data.graphEvents();
        currentAlerts = page == Page.ALERTS
                ? data.rows().stream().map(Row::record)
                        .filter(CentralAlertDto.class::isInstance)
                        .map(CentralAlertDto.class::cast).toList()
                : List.of();
        currentIncidents = page == Page.INCIDENTS
                ? data.rows().stream().map(Row::record)
                        .filter(CentralIncidentDto.class::isInstance)
                        .map(CentralIncidentDto.class::cast).toList()
                : List.of();
        filterColumn = data.filterColumn();
        statusFilter.getItems().setAll(data.filterValues());
        if (!data.filterValues().isEmpty()) {
            statusFilter.getSelectionModel().selectFirst();
        }
        setColumns(data.columns());
        rows.setAll(data.rows());
        configureReportFilters();
        emptyTitle.setText(data.emptyTitle());
        emptyMessage.setText(data.emptyMessage());
        pageStatus.setText(data.statusMessage());
        renderMetrics(data.metrics());
        configureGraph(data.graphEvents());
        configureActions();
        applyFilter();
        if (rows.isEmpty()) {
            detailsArea.setText("");
        }
    }

    private void setColumns(List<String> names) {
        recordsTable.getColumns().clear();
        for (int index = 0; index < names.size(); index++) {
            final int cellIndex = index;
            String name = names.get(index);
            TableColumn<Row, String> column = new TableColumn<>(name);
            column.setCellValueFactory(value ->
                    new javafx.beans.property.ReadOnlyStringWrapper(
                            value.getValue().values().get(cellIndex)));
            column.setCellFactory(tableColumn -> new javafx.scene.control.TableCell<>() {
                private final Tooltip tooltip = new Tooltip();

                @Override
                protected void updateItem(String item, boolean empty) {
                    super.updateItem(item, empty);
                    getStyleClass().removeAll("severity-critical", "severity-high",
                            "severity-medium", "severity-low");
                    if (empty || item == null) {
                        setText(null);
                        setTooltip(null);
                    } else {
                        setText(item);
                        tooltip.setText(item);
                        setTooltip(item.length() > 24 ? tooltip : null);
                        if ("Severity".equalsIgnoreCase(name)) {
                            String severity = item.toLowerCase(Locale.ROOT);
                            if (List.of("critical", "high", "medium", "low")
                                    .contains(severity)) {
                                getStyleClass().add("severity-" + severity);
                            }
                        }
                    }
                }
            });
            column.setMinWidth(name.length() > 12 ? 120 : 82);
            column.setPrefWidth(Math.max(110, name.length() * 10));
            recordsTable.getColumns().add(column);
        }
    }

    private void applyFilter() {
        String query = searchField.getText() == null
                ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        String selectedStatus = statusFilter.getValue();
        boolean allStatuses = selectedStatus == null
                || selectedStatus.startsWith("All ");
        filteredRows.setPredicate(row -> {
            boolean matchesText = query.isEmpty()
                    || row.values().stream().anyMatch(value ->
                            value.toLowerCase(Locale.ROOT).contains(query));
            String value = filterColumn < 0 || filterColumn >= row.values().size()
                    ? "" : row.values().get(filterColumn);
            boolean matchesStatus = allStatuses || value.equalsIgnoreCase(selectedStatus)
                    || value.regionMatches(true, 0,
                            selectedStatus + " ", 0, selectedStatus.length() + 1);
            return matchesText && matchesStatus;
        });
        if (filteredRows.isEmpty() && !rows.isEmpty()) {
            emptyTitle.setText("No matching records");
            emptyMessage.setText("Change or clear the search and filter to see records.");
        }
    }

    private void showDetails(Row selected) {
        if (selected == null) {
            detailsArea.clear();
            return;
        }
        Object record = selected.record();
        if (record instanceof CentralEventDto event) {
            detailTitle.setText("Event details");
            detailsArea.setText(formatEvent(event));
        } else if (record instanceof CentralAlertDto alert) {
            detailTitle.setText("Alert details");
            detailsArea.setText(formatAlert(alert));
        } else if (record instanceof CentralIncidentDto incident) {
            detailTitle.setText("Incident details");
            detailsArea.setText(formatIncident(incident));
        } else if (record instanceof CentralAuditDto audit) {
            detailTitle.setText("Audit details");
            detailsArea.setText(formatAudit(audit));
        } else if (record instanceof IpObservation observation) {
            detailTitle.setText("Observed source-IP activity");
            detailsArea.setText("Source IP: " + observation.ip()
                    + "\nCentral event records: " + observation.eventCount()
                    + "\nEvent types: " + text(observation.eventTypes())
                    + "\nReported provenance: " + observation.provenance()
                    + "\nFirst observed: " + observation.firstSeen()
                    + "\nLast observed: " + observation.lastSeen()
                    + "\nCollectors: " + text(String.join(", ",
                            observation.collectors()))
                    + "\n\nThis is observed event metadata, not a threat verdict or reputation score.");
        } else if (record == null) {
            detailTitle.setText("Capability details");
            detailsArea.setText(String.join("\n", selected.values()));
        } else if (record instanceof List<?> list) {
            detailTitle.setText("Snapshot summary");
            detailsArea.setText("This local summary contains " + list.size()
                    + " records. Exports are limited to the latest 500 records per service.");
        } else {
            detailTitle.setText("Record details");
            detailsArea.clear();
        }
        detailsArea.positionCaret(0);
    }

    private void configureActions() {
        for (Button button : List.of(actionOne, actionTwo, actionThree,
                actionFour, actionFive, actionSix, actionSeven)) {
            setActionVisible(button, false, "");
        }
        actionHint.setText("");
        boolean readOnly = isReadOnlyIdentity();
        boolean authenticated = desktopContext != null
                && desktopContext.session().isAuthenticated();
        switch (page) {
            case NETWORK -> {
                setActionVisible(actionOne, true, "Clear view");
                actionHint.setText("Clears only this view; Central event records are unchanged.");
            }
            case ALERTS -> {
                setActionVisible(actionOne, true, "Acknowledge");
                setActionVisible(actionTwo, true, "Close alert");
                setActionVisible(actionThree, true, "View source event");
                setActionVisible(actionFour, true, "Link to incident");
                setActionVisible(actionFive, true, "View linked incident");
                actionOne.setDisable(readOnly || !authenticated);
                actionTwo.setDisable(readOnly || !authenticated);
                actionFour.setDisable(readOnly || !authenticated);
                actionThree.setDisable(!authenticated);
                actionFive.setDisable(!authenticated);
                actionHint.setText(!authenticated
                        ? "Sign in to load and manage alerts."
                        : readOnly ? "Read-only identity: alert changes are disabled."
                        : "Write operations are still enforced by Central RBAC.");
            }
            case INCIDENTS -> {
                setActionVisible(actionOne, true, "Create incident");
                setActionVisible(actionTwo, true, "Investigate");
                setActionVisible(actionThree, true, "Resolve");
                setActionVisible(actionFour, true, "Close");
                setActionVisible(actionFive, true, "Link alert");
                setActionVisible(actionSix, true, "View linked alert");
                for (Button button : List.of(actionOne, actionTwo, actionThree,
                        actionFour, actionFive)) {
                    button.setDisable(readOnly || !authenticated);
                }
                actionSix.setDisable(!authenticated);
                actionHint.setText(!authenticated
                        ? "Sign in to load and manage incidents."
                        : readOnly ? "Read-only identity: incident changes are disabled."
                        : "Every change is submitted to Central and audited there.");
            }
            case FORENSICS -> {
                setActionVisible(actionOne, true, "Export selected event");
                setActionVisible(actionTwo, true, "Verify evidence file");
                actionOne.setDisable(!authenticated);
                actionTwo.setDisable(!authenticated);
                actionHint.setText("SHA-256 checks file integrity only, not event-source authenticity.");
            }
            case THREAT_INTEL -> actionHint.setText(
                    "Observed event metadata only; no reputation score or block action is inferred.");
            case REPORTS -> {
                setActionVisible(actionOne, true, "Alerts CSV");
                setActionVisible(actionTwo, true, "Incidents CSV");
                setActionVisible(actionThree, true, "Events CSV");
                setActionVisible(actionFour, true, "Alerts PDF");
                setActionVisible(actionFive, true, "Incidents PDF");
                setActionVisible(actionSix, true, "Events PDF");
                setActionVisible(actionSeven, true, "Summary PDF");
                for (Button button : List.of(actionOne, actionTwo, actionThree,
                        actionFour, actionFive, actionSix, actionSeven)) {
                    button.setDisable(!authenticated);
                }
                actionHint.setText("Filters apply to generated reports; exports fetch up to 2,000 records per service.");
            }
            default -> { }
        }
    }

    private void setActionVisible(Button button, boolean visible, String text) {
        button.setText(text);
        button.setVisible(visible);
        button.setManaged(visible);
        button.setDisable(false);
    }

    private void configureReportFilters() {
        boolean visible = page == Page.REPORTS;
        reportFilters.setVisible(visible);
        reportFilters.setManaged(visible);
        statusFilter.setVisible(!visible);
        statusFilter.setManaged(!visible);
    }

    private boolean isReadOnlyIdentity() {
        return desktopContext.session().getRoles().stream()
                .anyMatch(role -> "read_only_auditor".equalsIgnoreCase(role));
    }

    private void updateSelectedAlert(AlertStatus status) {
        CentralAlertDto alert = selectedRecord(CentralAlertDto.class);
        if (alert == null) return;
        if (!confirm("Change alert status to " + status + "?")) return;
        runOperation(() -> {
            desktopContext.backendModeRouter().requireCentralOperation();
            desktopContext.alertService().updateStatus(alert.id(), status);
        }, "Alert status updated in Central.");
    }

    private void linkSelectedAlertToIncident() {
        CentralAlertDto alert = selectedRecord(CentralAlertDto.class);
        if (alert == null || !ensureWritable()) return;
        TextInputDialog dialog = new TextInputDialog();
        dialog.setTitle("Link alert to incident");
        dialog.setHeaderText("Link this alert to a Central incident");
        dialog.setContentText("Incident ID:");
        attachDialogOwner(dialog);
        Optional<String> value = dialog.showAndWait();
        if (value.isEmpty()) return;
        final long incidentId;
        try {
            incidentId = Long.parseLong(value.get().trim());
            if (incidentId <= 0) throw new NumberFormatException();
        } catch (NumberFormatException ex) {
            showError("Enter a valid positive incident ID.");
            return;
        }
        if (!confirm("Link alert " + alert.id() + " to incident "
                + incidentId + "?")) return;
        runOperation(() -> {
            desktopContext.backendModeRouter().requireCentralOperation();
            desktopContext.alertService().linkToIncident(incidentId, alert.id());
        }, "Alert linked to the incident in Central.");
    }

    private void showLinkedIncident() {
        CentralAlertDto alert = selectedRecord(CentralAlertDto.class);
        if (alert == null) return;
        if (alert.incidentIds().isEmpty()
                || desktopContext.incidentService() == null) {
            showInfo("This alert has no linked Central incident.");
            return;
        }
        ChoiceDialog<Long> dialog = new ChoiceDialog<>(
                alert.incidentIds().get(0), alert.incidentIds());
        dialog.setTitle("Linked incidents");
        dialog.setHeaderText("Choose a linked Central incident");
        dialog.setContentText("Incident ID:");
        attachDialogOwner(dialog);
        Optional<Long> selected = dialog.showAndWait();
        if (selected.isEmpty()) return;
        Task<CentralIncidentDto> task = new Task<>() {
            @Override
            protected CentralIncidentDto call() throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                return desktopContext.incidentService().getDto(selected.get());
            }
        };
        task.setOnSucceeded(event -> {
            CentralIncidentDto incident = task.getValue();
            detailTitle.setText("Linked incident");
            detailsArea.setText(formatIncident(incident));
        });
        task.setOnFailed(event -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private void showAlertSourceEvent() {
        CentralAlertDto alert = selectedRecord(CentralAlertDto.class);
        if (alert == null) return;
        if (alert.eventRecordId() == null || desktopContext.eventService() == null) {
            showInfo("This alert has no linked source event available.");
            return;
        }
        Task<CentralEventDto> task = new Task<>() {
            @Override
            protected CentralEventDto call() throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                return desktopContext.eventService().get(alert.eventRecordId());
            }
        };
        task.setOnSucceeded(event -> {
            detailTitle.setText("Source event");
            detailsArea.setText(formatEvent(task.getValue()));
        });
        task.setOnFailed(event -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private void createIncident() {
        if (!ensureWritable()) return;
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Create incident");
        dialog.setHeaderText("Create a Central incident record");
        dialog.getDialogPane().getButtonTypes().addAll(
                ButtonType.OK, ButtonType.CANCEL);
        TextField title = new TextField();
        title.setPromptText("Incident title");
        TextArea description = new TextArea();
        description.setPromptText("Description");
        description.setPrefRowCount(4);
        ComboBox<Severity> severity = new ComboBox<>(
                FXCollections.observableArrayList(Severity.values()));
        severity.getSelectionModel().select(Severity.MEDIUM);
        GridPane form = new GridPane();
        form.setHgap(10);
        form.setVgap(9);
        form.addRow(0, new Label("Title"), title);
        form.addRow(1, new Label("Description"), description);
        form.addRow(2, new Label("Severity"), severity);
        dialog.getDialogPane().setContent(form);
        attachDialogOwner(dialog);
        Optional<ButtonType> result = dialog.showAndWait();
        if (result.isEmpty() || result.get() != ButtonType.OK) return;
        if (title.getText().isBlank()) {
            showError("Incident title is required.");
            return;
        }
        runOperation(() -> {
            desktopContext.backendModeRouter().requireCentralOperation();
            desktopContext.incidentService().create(
                    title.getText(), description.getText(),
                    severity.getValue() == null ? Severity.MEDIUM : severity.getValue());
        }, "Incident created in Central.");
    }

    private void updateSelectedIncident(IncidentStatus status, String notes) {
        CentralIncidentDto incident = selectedRecord(CentralIncidentDto.class);
        if (incident == null || !ensureWritable()) return;
        if (!confirm("Change incident status to " + status + "?")) return;
        runOperation(() -> {
            desktopContext.backendModeRouter().requireCentralOperation();
            desktopContext.incidentService().updateStatus(
                    incident.id(), status, notes);
        }, "Incident status updated in Central.");
    }

    private void updateIncidentWithNotes(IncidentStatus status) {
        CentralIncidentDto incident = selectedRecord(CentralIncidentDto.class);
        if (incident == null || !ensureWritable()) return;
        TextInputDialog dialog = new TextInputDialog();
        dialog.setTitle(status == IncidentStatus.RESOLVED
                ? "Resolve incident" : "Close incident");
        dialog.setHeaderText("Add required resolution notes");
        dialog.setContentText("Notes:");
        attachDialogOwner(dialog);
        Optional<String> value = dialog.showAndWait();
        if (value.isEmpty() || value.get().isBlank()) {
            showError("Resolution or closure notes are required.");
            return;
        }
        updateSelectedIncident(status, value.get());
    }

    private void linkAlertToIncident() {
        CentralIncidentDto incident = selectedRecord(CentralIncidentDto.class);
        if (incident == null || !ensureWritable()) return;
        TextInputDialog dialog = new TextInputDialog();
        dialog.setTitle("Link alert");
        dialog.setHeaderText("Link a Central alert to this incident");
        dialog.setContentText("Alert ID:");
        attachDialogOwner(dialog);
        Optional<String> value = dialog.showAndWait();
        if (value.isEmpty()) return;
        final long alertId;
        try {
            alertId = Long.parseLong(value.get().trim());
            if (alertId <= 0) throw new NumberFormatException();
        } catch (NumberFormatException ex) {
            showError("Enter a valid positive alert ID.");
            return;
        }
        if (!confirm("Link alert " + alertId + " to incident " + incident.id() + "?")) {
            return;
        }
        runOperation(() -> {
            desktopContext.backendModeRouter().requireCentralOperation();
            desktopContext.incidentService().linkAlert(incident.id(), alertId);
        }, "Alert linked to the incident in Central.");
    }

    private void showLinkedAlert() {
        CentralIncidentDto incident = selectedRecord(CentralIncidentDto.class);
        if (incident == null) return;
        if (incident.linkedAlertIds().isEmpty()
                || desktopContext.alertService() == null) {
            showInfo("This incident has no linked Central alert.");
            return;
        }
        ChoiceDialog<Long> dialog = new ChoiceDialog<>(
                incident.linkedAlertIds().get(0), incident.linkedAlertIds());
        dialog.setTitle("Linked alerts");
        dialog.setHeaderText("Choose an alert linked to this incident");
        dialog.setContentText("Alert ID:");
        attachDialogOwner(dialog);
        Optional<Long> selected = dialog.showAndWait();
        if (selected.isEmpty()) return;
        Task<CentralAlertDto> task = new Task<>() {
            @Override
            protected CentralAlertDto call() throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                return desktopContext.alertService().getDto(selected.get());
            }
        };
        task.setOnSucceeded(event -> {
            detailTitle.setText("Linked alert");
            detailsArea.setText(formatAlert(task.getValue()));
        });
        task.setOnFailed(event -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private void exportSelectedEvent() {
        Row selected = recordsTable.getSelectionModel().getSelectedItem();
        if (selected == null || !(selected.record() instanceof CentralEventDto event)) {
            showInfo("Select a Central event before exporting.");
            return;
        }
        Path target = chooseFile("Export event evidence snapshot",
                "central-event-" + event.id() + ".json", "*.json");
        if (target == null) return;
        if (Files.exists(target) || Files.exists(target.resolveSibling(
                target.getFileName().toString().replaceFirst(
                        "(?i)\\.json$", ".sha256")))) {
            showError("The evidence file or checksum already exists. Choose a new filename; existing files are not overwritten.");
            return;
        }
        Task<CentralEvidenceExporter.ExportedEvidence> task = new Task<>() {
            @Override
            protected CentralEvidenceExporter.ExportedEvidence call()
                    throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                CentralEventDto full = desktopContext.eventService().get(event.id());
                return CentralEvidenceExporter.export(target, full);
            }
        };
        task.setOnSucceeded(result -> {
            CentralEvidenceExporter.ExportedEvidence exported = task.getValue();
            showInfo("Event snapshot exported to:\n" + exported.file()
                    + "\nSHA-256 sidecar: " + exported.checksum()
                    + "\nHash verification checks file integrity only; it does not authenticate the event source.");
        });
        task.setOnFailed(result -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private void verifySelectedEvidence() {
        Row selected = recordsTable.getSelectionModel().getSelectedItem();
        if (selected == null || !(selected.record() instanceof CentralEventDto)) {
            showInfo("Select a Central event before verifying an evidence snapshot.");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Verify Central event evidence");
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("JSON evidence snapshots", "*.json"));
        Window owner = recordsTable.getScene() == null
                ? null : recordsTable.getScene().getWindow();
        java.io.File selectedFile = chooser.showOpenDialog(owner);
        if (selectedFile == null) return;
        Path evidenceFile = selectedFile.toPath();
        Task<Boolean> task = new Task<>() {
            @Override
            protected Boolean call() throws Exception {
                return CentralEvidenceExporter.verify(evidenceFile);
            }
        };
        task.setOnSucceeded(event -> {
            if (task.getValue()) {
                showInfo("PASS — the evidence file matches its SHA-256 sidecar. "
                        + "This confirms integrity only, not source authenticity.");
            } else {
                showWarning("FAIL — the evidence file does not match its SHA-256 sidecar.");
            }
        });
        task.setOnFailed(event -> showError(
                "Evidence integrity could not be verified: "
                        + safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private void exportReport(String kind, boolean pdf) {
        ReportFilter filter;
        try {
            filter = captureReportFilter();
        } catch (IllegalArgumentException ex) {
            showError(ex.getMessage());
            return;
        }
        String extension = pdf ? ".pdf" : ".csv";
        String filename = "cybnexis-" + kind + "-"
                + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"))
                + extension;
        Path target = chooseFile("Export " + kind, filename, "*" + extension);
        if (target == null) return;
        if (Files.exists(target)
                || pdf && Files.exists(target.resolveSibling(
                        target.getFileName().toString().replaceFirst("\\.pdf$", ".txt")))) {
            showError("The selected report path already exists. Choose a new filename; existing files are not overwritten.");
            return;
        }
        Task<Path> task = new Task<>() {
            @Override
            protected Path call() throws Exception {
                desktopContext.backendModeRouter().requireCentralOperation();
                Path output = target;
                switch (kind) {
                    case "alerts" -> {
                        List<CentralAlertDto> alerts =
                                filterAlerts(fetchAllAlerts(), filter);
                        if (pdf) {
                            output = Path.of(ReportGenerator.exportCentralPdf(
                                    "CYBNEXIS Central Alert Report",
                                    ReportGenerator.centralAlertLines(alerts), target));
                        } else {
                            ReportGenerator.exportCentralAlertsCSV(alerts, target);
                        }
                    }
                    case "incidents" -> {
                        List<CentralIncidentDto> incidents =
                                filterIncidents(fetchAllIncidents(), filter);
                        if (pdf) {
                            output = Path.of(ReportGenerator.exportCentralPdf(
                                    "CYBNEXIS Central Incident Report",
                                    ReportGenerator.centralIncidentLines(incidents), target));
                        } else {
                            ReportGenerator.exportCentralIncidentsCSV(incidents, target);
                        }
                    }
                    case "events" -> {
                        List<CentralEventDto> events =
                                filterEvents(fetchAllEvents(), filter);
                        if (pdf) {
                            output = Path.of(ReportGenerator.exportCentralPdf(
                                    "CYBNEXIS Forensic Event Report",
                                    ReportGenerator.forensicEventLines(events), target));
                        } else {
                            ReportGenerator.exportForensicEventsCSV(events, target);
                        }
                    }
                    case "summary" -> {
                        List<CentralAlertDto> alerts =
                                filterAlerts(fetchAllAlerts(), filter);
                        List<CentralIncidentDto> incidents =
                                filterIncidents(fetchAllIncidents(), filter);
                        long critical = alerts.stream()
                                .filter(alert -> "CRITICAL".equalsIgnoreCase(
                                        alert.severity())).count();
                        long activeIncidents = incidents.stream()
                                .filter(incident -> "OPEN".equalsIgnoreCase(
                                        incident.status())
                                        || "INVESTIGATING".equalsIgnoreCase(
                                                incident.status())).count();
                        List<String> lines = new ArrayList<>();
                        lines.add("Source: authenticated Central API; records are potential detections, not confirmed attacks.");
                        lines.add("Alerts: " + alerts.size()
                                + " (critical: " + critical + ")");
                        lines.add("Incidents: " + incidents.size()
                                + " (open or investigating: " + activeIncidents + ")");
                        lines.addAll(ReportGenerator.centralAlertLines(alerts));
                        lines.addAll(ReportGenerator.centralIncidentLines(incidents));
                        output = Path.of(ReportGenerator.exportCentralPdf(
                                "CYBNEXIS Central Security Summary", lines, target));
                    }
                    default -> throw new IllegalArgumentException(
                            "Unsupported report type.");
                }
                return output;
            }
        };
        task.setOnSucceeded(result -> showInfo(
                "Report exported locally to:\n" + task.getValue()));
        task.setOnFailed(result -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private List<CentralAlertDto> fetchAllAlerts() throws CentralApiException {
        List<CentralAlertDto> all = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 20; pageNumber++) {
            CentralAlertPage result = desktopContext.alertService().list(null, cursor, 100);
            all.addAll(result.alerts());
            if (result.nextCursor() == null || result.nextCursor().equals(cursor)) break;
            cursor = result.nextCursor();
        }
        return List.copyOf(all);
    }

    private List<CentralIncidentDto> fetchAllIncidents()
            throws CentralApiException {
        List<CentralIncidentDto> all = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 20; pageNumber++) {
            CentralIncidentPage result =
                    desktopContext.incidentService().list(null, cursor, 100);
            all.addAll(result.incidents());
            if (result.nextCursor() == null || result.nextCursor().equals(cursor)) break;
            cursor = result.nextCursor();
        }
        return List.copyOf(all);
    }

    private List<CentralEventDto> fetchAllEvents() throws CentralApiException {
        List<CentralEventDto> all = new ArrayList<>();
        Long cursor = null;
        for (int pageNumber = 0; pageNumber < 20; pageNumber++) {
            CentralEventPage result = desktopContext.eventService().list(cursor, 100);
            all.addAll(result.events());
            if (result.nextCursor() == null || result.nextCursor().equals(cursor)) break;
            cursor = result.nextCursor();
        }
        return List.copyOf(all);
    }

    private ReportFilter captureReportFilter() {
        String severity = reportSeverityFilter.getValue();
        String status = reportStatusFilter.getValue();
        LocalDate from = parseReportDate(reportFromDate.getText());
        LocalDate to = parseReportDate(reportToDate.getText());
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException(
                    "The report start date must not be after the end date.");
        }
        return new ReportFilter(severity, status, from, to);
    }

    private static LocalDate parseReportDate(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return LocalDate.parse(value.trim());
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException(
                    "Report dates must use YYYY-MM-DD.");
        }
    }

    private List<CentralAlertDto> filterAlerts(
            List<CentralAlertDto> values, ReportFilter filter) {
        return values.stream().filter(alert -> matchesReportFilter(
                alert.severity(), alert.status(), alert.createdAt(), filter)).toList();
    }

    private List<CentralIncidentDto> filterIncidents(
            List<CentralIncidentDto> values, ReportFilter filter) {
        return values.stream().filter(incident -> matchesReportFilter(
                incident.severity(), incident.status(), incident.createdAt(),
                filter)).toList();
    }

    private List<CentralEventDto> filterEvents(
            List<CentralEventDto> values, ReportFilter filter) {
        return values.stream().filter(event -> matchesReportFilter(
                eventSeverity(event), event.status(), event.occurredAt(),
                filter)).toList();
    }

    private static boolean matchesReportFilter(
            String severity, String status, String timestamp,
            ReportFilter filter) {
        if (filter.severity() != null && !"All".equals(filter.severity())
                && !filter.severity().equalsIgnoreCase(text(severity))) {
            return false;
        }
        if (filter.status() != null && !"All".equals(filter.status())
                && !filter.status().equalsIgnoreCase(text(status))) {
            return false;
        }
        LocalDate date = timestampDate(timestamp);
        return (filter.from() == null || date != null && !date.isBefore(filter.from()))
                && (filter.to() == null || date != null && !date.isAfter(filter.to()));
    }

    private static String eventSeverity(CentralEventDto event) {
        if (event.detections() == null) return "UNKNOWN";
        return event.detections().stream()
                .map(detection -> detection.severity())
                .filter(value -> value != null && !value.isBlank())
                .max((first, second) -> Integer.compare(
                        severityRank(first), severityRank(second)))
                .orElse("UNKNOWN");
    }

    private static int severityRank(String value) {
        return switch (value.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            default -> 1;
        };
    }

    private static LocalDate timestampDate(String value) {
        if (value == null || value.length() < 10) return null;
        try {
            return LocalDate.parse(value.substring(0, 10));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private void runOperation(ThrowingAction operation, String successMessage) {
        Task<Void> task = new Task<>() {
            @Override
            protected Void call() throws Exception {
                operation.run();
                return null;
            }
        };
        task.setOnSucceeded(event -> {
            showInfo(successMessage);
            refresh();
        });
        task.setOnFailed(event -> showError(safeFailure(task.getException())));
        desktopContext.ioExecutor().execute(task);
    }

    private boolean ensureWritable() {
        if (!isReadOnlyIdentity()) return true;
        showError("This identity is read-only. Central RBAC does not permit this change.");
        return false;
    }

    private boolean confirm(String message) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Confirm Central change");
        alert.setHeaderText(null);
        alert.setContentText(message);
        attachDialogOwner(alert);
        return alert.showAndWait().orElse(null) == ButtonType.OK;
    }

    private <T> T selectedRecord(Class<T> type) {
        Row selected = recordsTable.getSelectionModel().getSelectedItem();
        if (selected == null || !type.isInstance(selected.record())) {
            showInfo("Select a record first.");
            return null;
        }
        return type.cast(selected.record());
    }

    private Path chooseFile(String title, String filename, String extensionFilter) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(title);
        chooser.setInitialFileName(filename);
        String label = extensionFilter.substring(2).toUpperCase(Locale.ROOT) + " files";
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter(label, extensionFilter));
        Window owner = recordsTable.getScene() == null
                ? null : recordsTable.getScene().getWindow();
        java.io.File selected = chooser.showSaveDialog(owner);
        return selected == null ? null : selected.toPath();
    }

    private void renderMetrics(List<Metric> metrics) {
        metricCards.getChildren().clear();
        for (Metric metric : metrics) {
            VBox card = new VBox(4.0);
            card.getStyleClass().add("metric-card");
            Label name = new Label(metric.name());
            name.getStyleClass().add("metric-label");
            Label value = new Label(metric.value());
            value.getStyleClass().add("metric-value");
            card.getChildren().addAll(name, value);
            metricCards.getChildren().add(card);
        }
    }

    private void configureGraph(List<CentralEventDto> events) {
        boolean visible = page == Page.GRAPH;
        graphHost.setVisible(visible);
        graphHost.setManaged(visible);
        if (!visible) return;
        graph = new CyberGraph(false);
        graphHighlight = List.of();
        graphTraversalResults.clear();
        for (CentralEventDto event : events) {
            CentralDomainAdapter.HostFlowSummary flow =
                    CentralDomainAdapter.extractHostFlowSummary(event);
            String source = flow == null
                    ? text(event.sourceAddress()) : text(flow.localIp());
            String destination = flow == null
                    ? text(event.destinationAddress()) : text(flow.remoteIp());
            String eventNode = "EVT:" + event.id();
            graph.addNode(eventNode, "EVENT", text(event.eventType()));
            if (!"—".equals(source)) {
                String sourceNode = "IP:" + source;
                graph.addNode(sourceNode, "IP", source);
                graph.addEdge(sourceNode, eventNode, "CENTRAL_EVENT");
            }
            if (!"—".equals(destination)) {
                String destinationNode = "HOST:" + destination;
                graph.addNode(destinationNode, "HOST", destination);
                graph.addEdge(eventNode, destinationNode, "DESTINATION");
            }
            int detectionIndex = 0;
            for (var detection : event.detections() == null
                    ? List.<com.cybnexis.integration.dto.CentralDetectionDto>of()
                    : event.detections()) {
                String detectionNode = "DET:" + event.id() + ":" + detectionIndex++;
                graph.addNode(detectionNode, "SIGNATURE", text(detection.ruleCode()));
                graph.addEdge(eventNode, detectionNode, "CENTRAL_DETECTION");
                if (!"—".equals(source) && detection.matchedSignature() != null
                        && !detection.matchedSignature().isBlank()) {
                    String signatureNode = "SIG:" + detection.matchedSignature();
                    graph.addNode(signatureNode, "SIGNATURE",
                            detection.matchedSignature());
                    graph.addEdge("IP:" + source, signatureNode,
                            "MATCHED_SIGNATURE");
                }
            }
        }
        graphStatus.setText("Central graph: " + graph.nodeCount()
                + " nodes, " + graph.edgeCount()
                + " edges. Enter a node ID from the relationship table, then run BFS or DFS.");
        graphBfsButton.setDisable(!desktopContext.session().isAuthenticated());
        graphDfsButton.setDisable(!desktopContext.session().isAuthenticated());
        graphClearButton.setDisable(false);
        renderGraph();
    }

    private void renderGraph() {
        graphCanvasHost.getChildren().clear();
        if (graph == null || graph.nodeCount() == 0) return;
        Canvas canvas = new Canvas(900, 260);
        GraphicsContext graphics = canvas.getGraphicsContext2D();
        graphics.setFill(javafx.scene.paint.Color.web("#ffffff"));
        graphics.fillRect(0, 0, canvas.getWidth(), canvas.getHeight());
        List<CyberGraph.NodeInfo> nodes = graph.getNodes().values().stream()
                .sorted(java.util.Comparator.comparing(node -> node.id))
                .limit(40).toList();
        Map<String, double[]> positions = new LinkedHashMap<>();
        double centerX = canvas.getWidth() / 2.0;
        double centerY = canvas.getHeight() / 2.0;
        double radius = Math.max(70, Math.min(115, nodes.size() * 5.0));
        for (int index = 0; index < nodes.size(); index++) {
            double angle = 2 * Math.PI * index / Math.max(1, nodes.size());
            positions.put(nodes.get(index).id, new double[]{
                centerX + radius * Math.cos(angle),
                centerY + radius * Math.sin(angle)
            });
        }
        graphics.setStroke(javafx.scene.paint.Color.web("#d0d5dd"));
        for (CyberGraph.NodeInfo node : nodes) {
            for (CyberGraph.Edge edge : graph.getEdges(node.id)) {
                if (edge.from.compareTo(edge.to) >= 0
                        || !positions.containsKey(edge.to)) continue;
                double[] from = positions.get(edge.from);
                double[] to = positions.get(edge.to);
                graphics.strokeLine(from[0], from[1], to[0], to[1]);
            }
        }
        for (CyberGraph.NodeInfo node : nodes) {
            double[] point = positions.get(node.id);
            boolean highlighted = graphHighlight.contains(node.id);
            javafx.scene.paint.Color fill = switch (node.type) {
                case "IP" -> javafx.scene.paint.Color.web("#dce7ff");
                case "HOST" -> javafx.scene.paint.Color.web("#d9f2e6");
                case "EVENT" -> javafx.scene.paint.Color.web("#f2e8ff");
                default -> javafx.scene.paint.Color.web("#fff0d6");
            };
            graphics.setFill(highlighted
                    ? javafx.scene.paint.Color.web("#a7b3ff") : fill);
            graphics.fillOval(point[0] - 8, point[1] - 8, 16, 16);
            graphics.setStroke(javafx.scene.paint.Color.web("#8a94a6"));
            graphics.strokeOval(point[0] - 8, point[1] - 8, 16, 16);
            graphics.setFill(javafx.scene.paint.Color.web("#344054"));
            String label = node.id.length() > 32
                    ? node.id.substring(0, 29) + "..." : node.id;
            graphics.fillText(label, point[0] + 11, point[1] + 4);
        }
        graphCanvasHost.getChildren().add(canvas);
    }

    private void showInfo(String message) {
        showMessage(Alert.AlertType.INFORMATION, "CYBNEXIS", message);
    }

    private void showError(String message) {
        showMessage(Alert.AlertType.ERROR, "CYBNEXIS", message);
    }

    private void showWarning(String message) {
        showMessage(Alert.AlertType.WARNING, "Evidence integrity verification", message);
    }

    private void showMessage(Alert.AlertType type, String title, String message) {
        Alert dialog = new Alert(type);
        dialog.setTitle(title);
        dialog.setHeaderText(null);
        dialog.setContentText(message);
        attachDialogOwner(dialog);
        dialog.showAndWait();
    }

    private void attachDialogOwner(Dialog<?> dialog) {
        Window owner = recordsTable.getScene() == null
                ? null : recordsTable.getScene().getWindow();
        if (owner != null) dialog.initOwner(owner);
    }

    private static String safeFailure(Throwable failure) {
        Throwable cause = rootCause(failure);
        if (cause instanceof CentralApiException apiException) {
            return DesktopApiErrorMapper.map(apiException).safeMessage();
        }
        if (cause instanceof IllegalArgumentException) {
            return cause.getMessage();
        }
        return "The Central request could not be completed. Verify connectivity and permissions, then retry.";
    }

    private static Throwable rootCause(Throwable failure) {
        Throwable current = failure;
        while (current instanceof ExecutionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current == null ? new IOException("Unknown Central request failure.")
                : current;
    }

    private static String formatEvent(CentralEventDto event) {
        StringBuilder text = new StringBuilder("CENTRAL EVENT\n");
        append(text, "Event ID", event.eventId());
        append(text, "Type", event.eventType());
        append(text, "Processing", event.status());
        append(text, "Provenance",
                CentralProvenance.from(event.provenance()).displayLabel());
        append(text, "Occurred", event.occurredAt());
        append(text, "Received", event.receivedAt());
        append(text, "Source", endpoint(event.sourceAddress(), event.sourcePort()));
        append(text, "Destination",
                endpoint(event.destinationAddress(), event.destinationPort()));
        append(text, "Protocol", event.protocol());
        append(text, "Collector", event.collectorId());
        append(text, "Exporter", event.exporterIp());
        append(text, "Correlation", event.correlationId());
        append(text, "Detection details available",
                event.detectionDetailsAvailable());
        if (event.detections().isEmpty()) {
            text.append("\nDETECTIONS\nNo detections recorded.\n");
        } else {
            text.append("\nDETECTIONS\n");
            event.detections().forEach(detection -> {
                append(text, "Rule", detection.ruleCode());
                append(text, "Severity", detection.severity());
                append(text, "Description", detection.description());
            });
        }
        if (event.protocolContext() != null) {
            text.append("\nPROTOCOL CONTEXT\n")
                    .append(event.protocolContext()).append('\n');
        }
        return text.toString();
    }

    private static String formatAlert(CentralAlertDto alert) {
        return "CENTRAL ALERT\n"
                + "ID: " + alert.id() + "\n"
                + "Title: " + text(alert.title()) + "\n"
                + "Severity: " + text(alert.severity()) + "\n"
                + "Status: " + text(alert.status()) + "\n"
                + "Source IP: " + text(alert.sourceIp()) + "\n"
                + "Provenance: " + CentralProvenance.from(
                        alert.provenance()).displayLabel() + "\n"
                + "Event ID: " + text(alert.eventId()) + "\n"
                + "Linked incidents: " + alert.incidentIds() + "\n"
                + "Created: " + text(alert.createdAt()) + "\n\n"
                + text(alert.description());
    }

    private static String formatIncident(CentralIncidentDto incident) {
        return "CENTRAL INCIDENT\n"
                + "ID: " + incident.id() + "\n"
                + "Title: " + text(incident.title()) + "\n"
                + "Severity: " + text(incident.severity()) + "\n"
                + "Status: " + text(incident.status()) + "\n"
                + "Investigator: " + text(incident.investigatorSubject()) + "\n"
                + "Linked alert IDs: " + incident.linkedAlertIds() + "\n"
                + "Created: " + text(incident.createdAt()) + "\n"
                + "Updated: " + text(incident.updatedAt()) + "\n\n"
                + text(incident.description()) + "\n\n"
                + "Resolution notes: " + text(incident.resolutionNotes());
    }

    private static String formatAudit(CentralAuditDto audit) {
        return "CENTRAL AUDIT EVENT\n"
                + "ID: " + audit.id() + "\n"
                + "Time: " + text(audit.occurredAt()) + "\n"
                + "Actor: " + first(audit.actorName(), audit.actorSubject()) + "\n"
                + "Action: " + text(audit.action()) + "\n"
                + "Target: " + text(audit.targetType()) + " "
                + text(audit.targetId()) + "\n"
                + "Correlation: " + text(audit.correlationId()) + "\n\n"
                + text(audit.detail());
    }

    private static void append(StringBuilder text, String key, Object value) {
        text.append(key).append(": ").append(value == null ? "—" : value)
                .append('\n');
    }

    private static String endpoint(String host, Integer port) {
        String address = text(host);
        return port == null ? address : address + ":" + port;
    }

    private static String first(String first, String second, String third) {
        if (first != null && !first.isBlank()) return first;
        if (second != null && !second.isBlank()) return second;
        if (third != null && !third.isBlank()) return third;
        return "—";
    }

    private static String first(String first, String second) {
        if (first != null && !first.isBlank()) return first;
        return text(second);
    }

    private static String text(String value) {
        return value == null || value.isBlank() ? "—" : value;
    }

    private static String text(Object value) {
        return value == null ? "—" : value.toString();
    }
}
