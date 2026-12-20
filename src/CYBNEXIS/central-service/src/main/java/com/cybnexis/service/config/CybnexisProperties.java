package com.cybnexis.service.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.AssertTrue;
import com.cybnexis.service.api.v1.event.TelemetryProvenance;
import com.cybnexis.service.event.EventIngestionProtocol;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Validated
@ConfigurationProperties(prefix = "cybnexis")
public class CybnexisProperties {

    @Valid
    private Deployment deployment = new Deployment();
    @Valid
    private Events events = new Events();
    @Valid
    private Telemetry telemetry = new Telemetry();
    @Valid
    private Detection detection = new Detection();

    public Deployment getDeployment() {
        return deployment;
    }

    public void setDeployment(Deployment deployment) {
        this.deployment = deployment;
    }

    public Events getEvents() {
        return events;
    }

    public void setEvents(Events events) {
        this.events = events;
    }

    public Telemetry getTelemetry() {
        return telemetry;
    }

    public void setTelemetry(Telemetry telemetry) {
        this.telemetry = telemetry;
    }

    public Detection getDetection() {
        return detection;
    }

    public void setDetection(Detection detection) {
        this.detection = detection == null ? new Detection() : detection;
    }

    @AssertTrue(message = "Collector provenance policies must be unique, deployment-bound, "
            + "and must not claim unauthenticated REAL sources.")
    public boolean isCollectorProvenancePoliciesValid() {
        if (telemetry == null || telemetry.getProvenance() == null
                || telemetry.getProvenance().getPolicies() == null
                || deployment == null || deployment.getId() == null) {
            return false;
        }
        Set<String> policyKeys = new HashSet<>();
        for (CollectorProvenancePolicy policy
                : telemetry.getProvenance().getPolicies()) {
            if (policy == null || policy.getCollectorId() == null
                    || policy.getDeploymentId() == null
                    || policy.getProtocol() == null
                    || policy.getProvenance() == null
                    || !deployment.getId().equals(policy.getDeploymentId())
                    || policy.getProtocol() == EventIngestionProtocol.EVENT_API) {
                return false;
            }
            String key = policy.getCollectorId() + "\u0000" + policy.getProtocol();
            if (!policyKeys.add(key)) return false;
            if (policy.getProvenance() == TelemetryProvenance.REAL) {
                return false;
            }
        }
        return true;
    }

    public static class Deployment {
        @NotBlank
        @Pattern(regexp = "[A-Za-z0-9._-]{1,64}")
        private String id = "local-dev";

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }
    }

    public static class Events {
        @Min(1) @Max(100)
        private int batchLimit = 100;
        @Min(1) @Max(10000)
        private int queueCapacity = 1000;
        @Min(1) @Max(32)
        private int workerCount = 4;
        @Min(1) @Max(100)
        private int maxAttempts = 5;
        @Min(5) @Max(3600)
        private int leaseSeconds = 60;
        @Min(1024) @Max(65536)
        private int maxPayloadBytes = 16384;

        public int getBatchLimit() { return batchLimit; }
        public void setBatchLimit(int batchLimit) { this.batchLimit = batchLimit; }
        public int getQueueCapacity() { return queueCapacity; }
        public void setQueueCapacity(int queueCapacity) { this.queueCapacity = queueCapacity; }
        public int getWorkerCount() { return workerCount; }
        public void setWorkerCount(int workerCount) { this.workerCount = workerCount; }
        public int getMaxAttempts() { return maxAttempts; }
        public void setMaxAttempts(int maxAttempts) { this.maxAttempts = maxAttempts; }
        public int getLeaseSeconds() { return leaseSeconds; }
        public void setLeaseSeconds(int leaseSeconds) { this.leaseSeconds = leaseSeconds; }
        public int getMaxPayloadBytes() { return maxPayloadBytes; }
        public void setMaxPayloadBytes(int maxPayloadBytes) { this.maxPayloadBytes = maxPayloadBytes; }
    }

    public static class Telemetry {
        @Valid
        private Provenance provenance = new Provenance();

        public Provenance getProvenance() { return provenance; }
        public void setProvenance(Provenance provenance) {
            this.provenance = provenance;
        }
    }

    public static class Provenance {
        @Valid
        private List<CollectorProvenancePolicy> policies = new ArrayList<>();

        public List<CollectorProvenancePolicy> getPolicies() { return policies; }
        public void setPolicies(List<CollectorProvenancePolicy> policies) {
            this.policies = policies == null ? new ArrayList<>() : policies;
        }
    }

    public static class CollectorProvenancePolicy {
        @NotBlank
        @Pattern(regexp = "[A-Za-z0-9._-]{1,128}")
        private String collectorId;
        @NotBlank
        @Pattern(regexp = "[A-Za-z0-9._-]{1,64}")
        private String deploymentId;
        private EventIngestionProtocol protocol;
        private TelemetryProvenance provenance;
        private List<@NotBlank String> exporterIdentities = new ArrayList<>();
        private List<@NotBlank String> exporterAddresses = new ArrayList<>();

        public String getCollectorId() { return collectorId; }
        public void setCollectorId(String collectorId) { this.collectorId = collectorId; }
        public String getDeploymentId() { return deploymentId; }
        public void setDeploymentId(String deploymentId) {
            this.deploymentId = deploymentId;
        }
        public EventIngestionProtocol getProtocol() { return protocol; }
        public void setProtocol(EventIngestionProtocol protocol) {
            this.protocol = protocol;
        }
        public TelemetryProvenance getProvenance() { return provenance; }
        public void setProvenance(TelemetryProvenance provenance) {
            this.provenance = provenance;
        }
        public List<String> getExporterIdentities() { return exporterIdentities; }
        public void setExporterIdentities(List<String> exporterIdentities) {
            this.exporterIdentities = exporterIdentities == null
                    ? new ArrayList<>() : exporterIdentities;
        }
        public List<String> getExporterAddresses() { return exporterAddresses; }
        public void setExporterAddresses(List<String> exporterAddresses) {
            this.exporterAddresses = exporterAddresses == null
                    ? new ArrayList<>() : exporterAddresses;
        }
    }

    public static class Detection {
        @Valid
        private BruteForce bruteForce = new BruteForce();
        @Valid
        private PortScan portScan = new PortScan();
        @Valid
        private Ddos ddos = new Ddos();
        @Valid
        private SqlInjection sqlInjection = new SqlInjection();
        @Valid
        private AccessPolicy accessPolicy = new AccessPolicy();

        public BruteForce getBruteForce() { return bruteForce; }
        public void setBruteForce(BruteForce bruteForce) {
            this.bruteForce = bruteForce == null ? new BruteForce() : bruteForce;
        }
        public PortScan getPortScan() { return portScan; }
        public void setPortScan(PortScan portScan) {
            this.portScan = portScan == null ? new PortScan() : portScan;
        }
        public Ddos getDdos() { return ddos; }
        public void setDdos(Ddos ddos) {
            this.ddos = ddos == null ? new Ddos() : ddos;
        }
        public SqlInjection getSqlInjection() { return sqlInjection; }
        public void setSqlInjection(SqlInjection sqlInjection) {
            this.sqlInjection = sqlInjection == null ? new SqlInjection() : sqlInjection;
        }
        public AccessPolicy getAccessPolicy() { return accessPolicy; }
        public void setAccessPolicy(AccessPolicy accessPolicy) {
            this.accessPolicy = accessPolicy == null ? new AccessPolicy() : accessPolicy;
        }
    }

    public static class BruteForce {
        private boolean enabled = true;
        @Min(1) @Max(10000)
        private int threshold = 5;
        @Min(1) @Max(86400)
        private int windowSeconds = 60;
        @Min(0) @Max(86400)
        private int cooldownSeconds = 60;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getThreshold() { return threshold; }
        public void setThreshold(int threshold) { this.threshold = threshold; }
        public int getWindowSeconds() { return windowSeconds; }
        public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
        public int getCooldownSeconds() { return cooldownSeconds; }
        public void setCooldownSeconds(int cooldownSeconds) { this.cooldownSeconds = cooldownSeconds; }
    }

    public static class PortScan {
        private boolean enabled = true;
        @Min(1) @Max(65535)
        private int threshold = 15;
        @Min(1) @Max(86400)
        private int windowSeconds = 30;
        @Min(0) @Max(86400)
        private int cooldownSeconds = 60;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getThreshold() { return threshold; }
        public void setThreshold(int threshold) { this.threshold = threshold; }
        public int getWindowSeconds() { return windowSeconds; }
        public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
        public int getCooldownSeconds() { return cooldownSeconds; }
        public void setCooldownSeconds(int cooldownSeconds) { this.cooldownSeconds = cooldownSeconds; }
    }

    public static class Ddos {
        private boolean enabled = true;
        @Min(1) @Max(100000)
        private int singleThreshold = 100;
        @Min(1) @Max(500000)
        private int globalThreshold = 500;
        @Min(1) @Max(86400)
        private int windowSeconds = 10;
        @Min(0) @Max(86400)
        private int cooldownSeconds = 60;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getSingleThreshold() { return singleThreshold; }
        public void setSingleThreshold(int singleThreshold) { this.singleThreshold = singleThreshold; }
        public int getGlobalThreshold() { return globalThreshold; }
        public void setGlobalThreshold(int globalThreshold) { this.globalThreshold = globalThreshold; }
        public int getWindowSeconds() { return windowSeconds; }
        public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
        public int getCooldownSeconds() { return cooldownSeconds; }
        public void setCooldownSeconds(int cooldownSeconds) { this.cooldownSeconds = cooldownSeconds; }
    }

    public static class SqlInjection {
        private boolean enabled = true;
        @Min(0) @Max(86400)
        private int cooldownSeconds = 60;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getCooldownSeconds() { return cooldownSeconds; }
        public void setCooldownSeconds(int cooldownSeconds) { this.cooldownSeconds = cooldownSeconds; }
    }

    public static class AccessPolicy {
        private boolean enabled = true;
        @Min(0) @Max(86400)
        private int cooldownSeconds = 60;
        private List<Integer> restrictedPorts = new ArrayList<>(
                List.of(3306, 5432, 27017, 6379, 8080, 9200, 2375, 23, 161, 389));
        private List<Integer> highSeverityPorts = new ArrayList<>(
                List.of(3306, 5432, 27017, 6379, 2375));
        private List<String> trustedCidrs = new ArrayList<>(
                List.of("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                        "192.168.0.0/16", "::1/128", "fe80::/10", "fc00::/7"));
        private Map<String, String> protocolViolations = new LinkedHashMap<>(
                Map.of("22:UDP", "SSH must use TCP, not UDP",
                        "443:HTTP", "HTTPS destination should not use plain HTTP protocol"));

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getCooldownSeconds() { return cooldownSeconds; }
        public void setCooldownSeconds(int cooldownSeconds) { this.cooldownSeconds = cooldownSeconds; }
        public List<Integer> getRestrictedPorts() { return restrictedPorts; }
        public void setRestrictedPorts(List<Integer> restrictedPorts) {
            this.restrictedPorts = restrictedPorts == null ? new ArrayList<>() : restrictedPorts;
        }
        public List<Integer> getHighSeverityPorts() { return highSeverityPorts; }
        public void setHighSeverityPorts(List<Integer> highSeverityPorts) {
            this.highSeverityPorts = highSeverityPorts == null ? new ArrayList<>() : highSeverityPorts;
        }
        public List<String> getTrustedCidrs() { return trustedCidrs; }
        public void setTrustedCidrs(List<String> trustedCidrs) {
            this.trustedCidrs = trustedCidrs == null ? new ArrayList<>() : trustedCidrs;
        }
        public Map<String, String> getProtocolViolations() { return protocolViolations; }
        public void setProtocolViolations(Map<String, String> protocolViolations) {
            this.protocolViolations = protocolViolations == null
                    ? new LinkedHashMap<>() : new LinkedHashMap<>(protocolViolations);
        }
    }
}
