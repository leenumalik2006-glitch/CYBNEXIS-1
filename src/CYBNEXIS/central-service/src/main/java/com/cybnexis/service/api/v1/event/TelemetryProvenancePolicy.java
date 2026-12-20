package com.cybnexis.service.api.v1.event;

import com.cybnexis.service.config.CybnexisProperties.CollectorProvenancePolicy;
import com.cybnexis.service.event.EventIngestionProtocol;

import java.util.List;

public final class TelemetryProvenancePolicy {
    private TelemetryProvenancePolicy() {}

    public static TelemetryProvenance resolve(
            TelemetryProvenance requested,
            String payloadCollectorId,
            String authenticatedCollectorId,
            EventIngestionProtocol protocol,
            String deploymentId,
            String exporterIdentity,
            String exporterAddress,
            List<CollectorProvenancePolicy> policies) {
        TelemetryProvenance submitted = requested == null
                ? TelemetryProvenance.UNKNOWN : requested;
        if (protocol == EventIngestionProtocol.EVENT_API) {
            if (submitted == TelemetryProvenance.REAL) {
                throw new IllegalArgumentException(
                        "REAL provenance requires an approved collector policy.");
            }
            return submitted;
        }
        if (protocol == null
                || authenticatedCollectorId == null
                || authenticatedCollectorId.isBlank()
                || payloadCollectorId == null
                || !authenticatedCollectorId.equals(payloadCollectorId)) {
            throw new IllegalArgumentException(
                    "Collector provenance requires an authenticated collector identity.");
        }
        if (submitted == TelemetryProvenance.REAL) {
            throw new IllegalArgumentException(
                    "REAL provenance is unavailable for UDP telemetry without "
                            + "authenticated exporter identity.");
        }
        CollectorProvenancePolicy policy = policies == null ? null : policies.stream()
                .filter(candidate -> candidate != null
                        && authenticatedCollectorId.equals(candidate.getCollectorId())
                                && protocol == candidate.getProtocol()
                                && deploymentId != null
                                && deploymentId.equals(candidate.getDeploymentId()))
                .findFirst()
                .orElse(null);
        if (policy == null) {
            throw new IllegalArgumentException(
                    "Collector has no deployment provenance policy.");
        }
        if (submitted != policy.getProvenance()) {
            throw new IllegalArgumentException(
                    "Submitted provenance does not match the deployment policy.");
        }
        if (!matchesConfiguredScope(
                        policy.getExporterIdentities(), exporterIdentity)
                || !matchesConfiguredScope(
                        policy.getExporterAddresses(), exporterAddress)) {
            throw new IllegalArgumentException(
                    "Exporter identity or source address is outside the deployment policy.");
        }
        return policy.getProvenance();
    }

    private static boolean matchesConfiguredScope(List<String> values, String value) {
        if (values == null || values.isEmpty()) {
            return true;
        }
        return value != null && !value.isBlank()
                && values.stream().anyMatch(allowed ->
                        allowed != null && allowed.equalsIgnoreCase(value));
    }
}
