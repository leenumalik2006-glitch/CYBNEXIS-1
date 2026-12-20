package com.cybnexis.collector.ipfix;

import com.cybnexis.collector.TelemetryProvenance;

import java.time.Duration;
import java.util.List;

public record IpfixCollectorConfig(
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

    public IpfixCollectorConfig {
        if (bindAddress == null || bindAddress.isBlank()) bindAddress = "127.0.0.1";
        if (port < 1 || port > 65535) throw new IllegalArgumentException("IPFIX UDP port is invalid.");
        if (maxDatagramSize < 16 || maxDatagramSize > 65535)
            throw new IllegalArgumentException("IPFIX datagram size is invalid.");
        if (queueCapacity < 1 || queueCapacity > 100000)
            throw new IllegalArgumentException("IPFIX queue capacity is invalid.");
        if (workerCount < 1 || workerCount > 64)
            throw new IllegalArgumentException("IPFIX worker count is invalid.");
        if (enabled) {
            if (collectorId == null || collectorId.isBlank())
                throw new IllegalArgumentException("Collector identity is required.");
            if (deploymentId == null || deploymentId.isBlank())
                throw new IllegalArgumentException("Deployment identity is required.");
            if (centralBaseUrl == null || centralBaseUrl.isBlank())
                throw new IllegalArgumentException("Central base URL is required.");
            if (spoolKeyHex == null || spoolKeyHex.isBlank())
                throw new IllegalArgumentException(
                        "Spool encryption key is required when IPFIX is enabled.");
        }
        exporters = exporters == null ? List.of() : List.copyOf(exporters);
        provenance = provenance == null ? TelemetryProvenance.UNKNOWN : provenance;
        provenance.requireVerifiedUdpSource();
    }

    public IpfixCollectorConfig(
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

    public static IpfixCollectorConfig fromEnvironment() {
        boolean enabled = Boolean.parseBoolean(env("CYBNEXIS_IPFIX_ENABLED", "false"));
        int port = integer("CYBNEXIS_IPFIX_PORT", 4739);
        int maxDatagram = integer("CYBNEXIS_IPFIX_MAX_DATAGRAM_SIZE", 65535);
        int queue = integer("CYBNEXIS_IPFIX_QUEUE_CAPACITY", 10000);
        int workers = integer("CYBNEXIS_IPFIX_WORKERS", 4);
        int templates = integer("CYBNEXIS_IPFIX_MAX_TEMPLATES_PER_EXPORTER", 500);
        Duration templateTtl = Duration.ofMinutes(
                integer("CYBNEXIS_IPFIX_TEMPLATE_TTL_MINUTES", 60));
        String allowlist = env("CYBNEXIS_IPFIX_EXPORTER_ALLOWLIST", "");
        List<ExporterRegistry.ExporterRegistration> exporters =
                allowlist.isBlank() ? List.of()
                        : java.util.Arrays.stream(allowlist.split(","))
                                .map(String::trim)
                                .filter(value -> !value.isEmpty())
                                .map(value -> new ExporterRegistry.ExporterRegistration(value, true))
                                .toList();
        return new IpfixCollectorConfig(
                enabled,
                env("CYBNEXIS_IPFIX_BIND_ADDRESS", "127.0.0.1"),
                port,
                maxDatagram,
                queue,
                workers,
                templates,
                templateTtl,
                env("CYBNEXIS_COLLECTOR_ID", ""),
                env("CYBNEXIS_DEPLOYMENT_ID", ""),
                env("CYBNEXIS_CENTRAL_BASE_URL", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE", ""),
                env("CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD", ""),
                env("CYBNEXIS_IPFIX_SPOOL_DIRECTORY", "spool/ipfix"),
                integer("CYBNEXIS_IPFIX_MAX_SPOOL_BYTES", 268435456),
                env("CYBNEXIS_IPFIX_SPOOL_KEY_HEX", ""),
                exporters,
                TelemetryProvenance.parse(
                        env("CYBNEXIS_IPFIX_PROVENANCE", "UNKNOWN")));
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
