package com.cybnexis.collector.syslog;

import com.cybnexis.collector.TelemetryProvenance;
import com.cybnexis.collector.ipfix.ExporterRegistry;

import java.util.Arrays;
import java.util.List;

public record SyslogConfig(
        boolean enabled,
        String bindAddress,
        int port,
        int maxDatagramSize,
        int queueCapacity,
        int workerCount,
        String collectorId,
        String deploymentId,
        String centralBaseUrl,
        String tlsKeyStore,
        String tlsKeyStorePassword,
        String tlsTrustStore,
        String tlsTrustStorePassword,
        String spoolDirectory,
        long maxSpoolBytes,
        String spoolKeyHex,
        TelemetryProvenance provenance,
        List<ExporterRegistry.ExporterRegistration> exporters) {

    public SyslogConfig {
        if (bindAddress == null || bindAddress.isBlank()) bindAddress = "127.0.0.1";
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Syslog UDP port is invalid.");
        }
        if (maxDatagramSize < 1 || maxDatagramSize > 8192) {
            throw new IllegalArgumentException("Syslog datagram size must be 1..8192 bytes.");
        }
        if (queueCapacity < 1 || queueCapacity > 100000
                || workerCount < 1 || workerCount > 64
                || workerCount > queueCapacity) {
            throw new IllegalArgumentException("Syslog queue limits are invalid.");
        }
        if (maxSpoolBytes < 1) {
            throw new IllegalArgumentException("Syslog spool capacity must be positive.");
        }
        provenance = provenance == null ? TelemetryProvenance.UNKNOWN : provenance;
        if (enabled && (collectorId == null || collectorId.isBlank()
                || deploymentId == null || deploymentId.isBlank()
                || centralBaseUrl == null || centralBaseUrl.isBlank()
                || spoolKeyHex == null || spoolKeyHex.isBlank())) {
            throw new IllegalArgumentException(
                    "Syslog collector identity and delivery settings are required.");
        }
        exporters = exporters == null ? List.of() : List.copyOf(exporters);
        provenance.requireVerifiedUdpSource();
    }

    public SyslogConfig(
            boolean enabled,
            String bindAddress,
            int port,
            int maxDatagramSize,
            int queueCapacity,
            int workerCount,
            String collectorId,
            String deploymentId,
            String centralBaseUrl,
            String tlsKeyStore,
            String tlsKeyStorePassword,
            String tlsTrustStore,
            String tlsTrustStorePassword,
            String spoolDirectory,
            long maxSpoolBytes,
            String spoolKeyHex,
            String provenance,
            List<ExporterRegistry.ExporterRegistration> exporters) {
        this(enabled, bindAddress, port, maxDatagramSize, queueCapacity,
                workerCount, collectorId, deploymentId, centralBaseUrl,
                tlsKeyStore, tlsKeyStorePassword, tlsTrustStore,
                tlsTrustStorePassword, spoolDirectory, maxSpoolBytes,
                spoolKeyHex, TelemetryProvenance.parse(provenance), exporters);
    }

    public static SyslogConfig fromEnvironment() {
        String allowlist = env("CYBNEXIS_SYSLOG_SOURCE_ALLOWLIST", "");
        List<ExporterRegistry.ExporterRegistration> exporters =
                allowlist.isBlank() ? List.of()
                        : Arrays.stream(allowlist.split(","))
                                .map(String::trim)
                                .filter(value -> !value.isEmpty())
                                .map(value ->
                                        new ExporterRegistry.ExporterRegistration(value, true))
                                .toList();
        return new SyslogConfig(
                Boolean.parseBoolean(env("CYBNEXIS_SYSLOG_ENABLED", "false")),
                env("CYBNEXIS_SYSLOG_BIND_ADDRESS", "127.0.0.1"),
                integer("CYBNEXIS_SYSLOG_PORT", 5514),
                integer("CYBNEXIS_SYSLOG_MAX_DATAGRAM_SIZE", 8192),
                integer("CYBNEXIS_SYSLOG_QUEUE_CAPACITY", 2048),
                integer("CYBNEXIS_SYSLOG_WORKERS", 4),
                env("CYBNEXIS_COLLECTOR_ID", ""),
                env("CYBNEXIS_DEPLOYMENT_ID", ""),
                env("CYBNEXIS_CENTRAL_BASE_URL", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD", ""),
                env("CYBNEXIS_SYSLOG_SPOOL_DIRECTORY", "spool/syslog"),
                longValue("CYBNEXIS_SYSLOG_MAX_SPOOL_BYTES", 268435456L),
                env("CYBNEXIS_SYSLOG_SPOOL_KEY_HEX", ""),
                TelemetryProvenance.parse(
                        env("CYBNEXIS_SYSLOG_PROVENANCE", "UNKNOWN")),
                exporters);
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static int integer(String name, int fallback) {
        try {
            return Integer.parseInt(env(name, Integer.toString(fallback)));
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException(name + " must be an integer.", ex);
        }
    }

    private static long longValue(String name, long fallback) {
        try {
            return Long.parseLong(env(name, Long.toString(fallback)));
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException(name + " must be an integer.", ex);
        }
    }
}
