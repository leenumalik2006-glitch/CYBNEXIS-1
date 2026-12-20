package com.cybnexis.collector.netflowv9;

import com.cybnexis.collector.TelemetryProvenance;
import com.cybnexis.collector.ipfix.ExporterRegistry;

import java.time.Duration;
import java.util.List;

public record NetflowV9Config(
        boolean enabled,
        String bindAddress,
        int port,
        int maxDatagramSize,
        int queueCapacity,
        int workerCount,
        int maxTemplatesPerExporter,
        Duration templateTtl,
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
        List<ExporterRegistry.ExporterRegistration> exporters,
        TelemetryProvenance provenance) {

    public NetflowV9Config {
        if (bindAddress == null || bindAddress.isBlank()) bindAddress = "127.0.0.1";
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("NetFlow v9 UDP port is invalid.");
        }
        if (maxDatagramSize < 20 || maxDatagramSize > 65535) {
            throw new IllegalArgumentException("NetFlow v9 datagram size is invalid.");
        }
        if (queueCapacity < 1 || queueCapacity > 100000
                || workerCount < 1 || workerCount > 64) {
            throw new IllegalArgumentException("NetFlow v9 queue limits are invalid.");
        }
        if (enabled) {
            if (collectorId == null || collectorId.isBlank()
                    || deploymentId == null || deploymentId.isBlank()
                    || centralBaseUrl == null || centralBaseUrl.isBlank()
                    || spoolKeyHex == null || spoolKeyHex.isBlank()) {
                throw new IllegalArgumentException(
                        "NetFlow v9 collector identity and delivery settings are required.");
            }
        }
        exporters = exporters == null ? List.of() : List.copyOf(exporters);
        provenance = provenance == null ? TelemetryProvenance.UNKNOWN : provenance;
        provenance.requireVerifiedUdpSource();
    }

    public NetflowV9Config(
            boolean enabled,
            String bindAddress,
            int port,
            int maxDatagramSize,
            int queueCapacity,
            int workerCount,
            int maxTemplatesPerExporter,
            Duration templateTtl,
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
            List<ExporterRegistry.ExporterRegistration> exporters) {
        this(enabled, bindAddress, port, maxDatagramSize, queueCapacity,
                workerCount, maxTemplatesPerExporter, templateTtl, collectorId,
                deploymentId, centralBaseUrl, tlsKeyStore, tlsKeyStorePassword,
                tlsTrustStore, tlsTrustStorePassword, spoolDirectory,
                maxSpoolBytes, spoolKeyHex, exporters, TelemetryProvenance.UNKNOWN);
    }

    public static NetflowV9Config fromEnvironment() {
        boolean enabled = Boolean.parseBoolean(
                env("CYBNEXIS_NETFLOWV9_ENABLED", "false"));
        String allowlist = env("CYBNEXIS_NETFLOWV9_EXPORTER_ALLOWLIST", "");
        List<ExporterRegistry.ExporterRegistration> exporters =
                allowlist.isBlank() ? List.of()
                        : java.util.Arrays.stream(allowlist.split(","))
                                .map(String::trim)
                                .filter(value -> !value.isEmpty())
                                .map(value ->
                                        new ExporterRegistry.ExporterRegistration(value, true))
                                .toList();
        return new NetflowV9Config(
                enabled,
                env("CYBNEXIS_NETFLOWV9_BIND_ADDRESS", "127.0.0.1"),
                integer("CYBNEXIS_NETFLOWV9_PORT", 2055),
                integer("CYBNEXIS_NETFLOWV9_MAX_DATAGRAM_SIZE", 65535),
                integer("CYBNEXIS_NETFLOWV9_QUEUE_CAPACITY", 10000),
                integer("CYBNEXIS_NETFLOWV9_WORKERS", 4),
                integer("CYBNEXIS_NETFLOWV9_MAX_TEMPLATES_PER_EXPORTER", 500),
                Duration.ofMinutes(integer(
                        "CYBNEXIS_NETFLOWV9_TEMPLATE_TTL_MINUTES", 60)),
                env("CYBNEXIS_COLLECTOR_ID", ""),
                env("CYBNEXIS_DEPLOYMENT_ID", ""),
                env("CYBNEXIS_CENTRAL_BASE_URL", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD", ""),
                env("CYBNEXIS_NETFLOWV9_SPOOL_DIRECTORY", "spool/netflow-v9"),
                integer("CYBNEXIS_NETFLOWV9_MAX_SPOOL_BYTES", 268435456),
                env("CYBNEXIS_NETFLOWV9_SPOOL_KEY_HEX", ""),
                exporters,
                TelemetryProvenance.parse(
                        env("CYBNEXIS_NETFLOWV9_PROVENANCE", "UNKNOWN")));
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static int integer(String name, int fallback) {
        try {
            return Integer.parseInt(env(name, Integer.toString(fallback)));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }
}
