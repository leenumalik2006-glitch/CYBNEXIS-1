package com.cybnexis.collector.syslog;

import com.cybnexis.collector.ipfix.CentralIngestionClient;
import com.cybnexis.collector.ipfix.CollectorBatchChecksum;
import com.cybnexis.collector.ipfix.EncryptedSpool;
import com.cybnexis.collector.ipfix.ExporterRegistry;
import com.cybnexis.collector.ipfix.IpfixCollectorConfig;
import com.cybnexis.collector.ipfix.IpfixMetrics;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class SyslogUdpListener implements AutoCloseable {
    private static final System.Logger LOGGER =
            System.getLogger(SyslogUdpListener.class.getName());

    private final SyslogConfig config;
    private final ExporterRegistry sources;
    private final SyslogParser parser;
    private final IpfixMetrics metrics = new IpfixMetrics();
    private final CentralIngestionClient centralClient;
    private final EncryptedSpool spool;
    private final List<ThreadPoolExecutor> workers;
    private volatile boolean running;
    private DatagramSocket socket;
    private Thread receiveThread;
    private ScheduledExecutorService spoolRetryExecutor;
    private HttpServer healthServer;

    public SyslogUdpListener(SyslogConfig config) throws Exception {
        this.config = config;
        this.sources = new ExporterRegistry(config.exporters());
        this.parser = new SyslogParser(config.maxDatagramSize());
        IpfixCollectorConfig deliveryConfig = new IpfixCollectorConfig(
                config.enabled(), config.bindAddress(), Math.max(config.port(), 1),
                Math.max(config.maxDatagramSize(), 16),
                config.queueCapacity(), config.workerCount(), 1,
                java.time.Duration.ofMinutes(1), config.collectorId(),
                config.deploymentId(), config.centralBaseUrl(),
                config.tlsKeyStore(), config.tlsKeyStorePassword(),
                config.tlsTrustStore(), config.tlsTrustStorePassword(),
                config.spoolDirectory(), config.maxSpoolBytes(),
                config.spoolKeyHex(), config.exporters());
        this.centralClient = config.enabled()
                ? new CentralIngestionClient(
                        deliveryConfig, "/api/v1/collector/syslog/batches")
                : null;
        this.spool = config.enabled()
                ? new EncryptedSpool(config.spoolDirectory(),
                        config.spoolKeyHex(), config.maxSpoolBytes()) : null;
        int workerCount = Math.min(config.workerCount(), config.queueCapacity());
        int baseCapacity = config.queueCapacity() / workerCount;
        int extraCapacity = config.queueCapacity() % workerCount;
        this.workers = new ArrayList<>(workerCount);
        for (int i = 0; i < workerCount; i++) {
            int shard = i;
            int capacity = baseCapacity + (i < extraCapacity ? 1 : 0);
            ThreadPoolExecutor worker = new ThreadPoolExecutor(
                    1, 1, 0, TimeUnit.SECONDS,
                    new ArrayBlockingQueue<>(capacity),
                    runnable -> new Thread(runnable,
                            "cybnexis-syslog-worker-" + shard),
                    new ThreadPoolExecutor.AbortPolicy());
            worker.prestartAllCoreThreads();
            workers.add(worker);
        }
    }

    public void start() throws Exception {
        if (!config.enabled()) return;
        if (sources.exportersSize() == 0) {
            throw new IllegalStateException(
                    "Syslog is enabled but no source allowlist entries are configured.");
        }
        try {
            EncryptedSpool.ReplayResult replay =
                    spool.replay(centralClient);
            metrics.recordReplay(replay);
            metrics.successfulDeliveries.addAndGet(replay.replayed());
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            LOGGER.log(System.Logger.Level.WARNING,
                    "Initial Syslog spool replay failed; encrypted batches remain pending "
                            + "for scheduled retry ({0}).",
                    ex.getClass().getSimpleName());
        }
        InetAddress bind = InetAddress.getByName(config.bindAddress());
        socket = new DatagramSocket(null);
        socket.setReuseAddress(true);
        socket.bind(new InetSocketAddress(bind, config.port()));
        running = true;
        receiveThread = new Thread(this::receive, "cybnexis-syslog-receiver");
        receiveThread.setDaemon(false);
        receiveThread.start();
        spoolRetryExecutor = Executors.newSingleThreadScheduledExecutor(
                runnable -> new Thread(runnable, "cybnexis-syslog-spool-retry"));
        spoolRetryExecutor.scheduleWithFixedDelay(() -> {
            try {
                EncryptedSpool.ReplayResult replay =
                        spool.replay(centralClient);
                metrics.recordReplay(replay);
                metrics.successfulDeliveries.addAndGet(replay.replayed());
            } catch (Exception ex) {
                metrics.deliveryFailures.incrementAndGet();
                LOGGER.log(System.Logger.Level.WARNING,
                        "Syslog batch delivery failed; encrypted batch remains pending ({0}).",
                        ex.getClass().getSimpleName());
            }
        }, 10, 10, TimeUnit.SECONDS);
        startHealthEndpoint();
    }

    private void receive() {
        byte[] receiveBuffer = new byte[config.maxDatagramSize() + 1];
        while (running) {
            try {
                DatagramPacket packet =
                        new DatagramPacket(receiveBuffer, receiveBuffer.length);
                socket.receive(packet);
                metrics.datagramsReceived.incrementAndGet();
                if (packet.getLength() > config.maxDatagramSize()) {
                    metrics.oversizedDatagrams.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                    continue;
                }
                String sourceAddress = sourceAddress(packet.getAddress());
                if (!sources.permits(sourceAddress)) {
                    metrics.unauthorizedExporters.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                    continue;
                }
                byte[] datagram = java.util.Arrays.copyOf(
                        packet.getData(), packet.getLength());
                try {
                    workerFor(sourceAddress).execute(
                            () -> process(datagram, sourceAddress));
                    metrics.recordQueueHighWater(queueDepth());
                } catch (java.util.concurrent.RejectedExecutionException ex) {
                    metrics.queueDrops.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                }
            } catch (java.net.SocketException ex) {
                if (running) {
                    metrics.malformedMessages.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                }
            } catch (Exception ex) {
                metrics.malformedMessages.incrementAndGet();
                metrics.rejectedPackets.incrementAndGet();
            }
        }
    }

    private ThreadPoolExecutor workerFor(String sourceAddress) {
        return workers.get(Math.floorMod(sourceAddress.hashCode(), workers.size()));
    }

    private String sourceAddress(InetAddress address) {
        String value = address.getHostAddress();
        int scopeSeparator = value.indexOf('%');
        return scopeSeparator < 0 ? value : value.substring(0, scopeSeparator);
    }

    private void process(byte[] datagram, String sourceAddress) {
        SyslogParser.ParsedMessage message;
        try {
            message = parser.parse(datagram);
        } catch (IllegalArgumentException ex) {
            metrics.malformedMessages.incrementAndGet();
            metrics.rejectedPackets.incrementAndGet();
            return;
        }
        String structuredAttributes = structuredAttributes(message.structuredData());
        if (message.message().length() > 16384
                || structuredAttributes.length() > 16384) {
            metrics.oversizedDatagrams.incrementAndGet();
            metrics.rejectedPackets.incrementAndGet();
            return;
        }
        long started = System.nanoTime();
        boolean spoolAdmitted = false;
        try {
            String eventId = eventId(datagram, sourceAddress);
            String json = eventJson(
                    message, structuredAttributes, sourceAddress, eventId);
            String batchId = "syslog:" + eventId;
            String checksum = CollectorBatchChecksum.checksum(List.of(json));
            String envelope = "{\"batchId\":\"" + escape(batchId)
                    + "\",\"checksum\":\"" + checksum
                    + "\",\"events\":[" + json + "]}";
            try {
                spool.enqueue(batchId, envelope);
            } catch (EncryptedSpool.CapacityExceededException ex) {
                recordSpoolAdmissionFailure(
                        EncryptedSpool.AdmissionFailure.CAPACITY, ex);
                metrics.rejectedPackets.incrementAndGet();
                return;
            } catch (EncryptedSpool.AdmissionException ex) {
                recordSpoolAdmissionFailure(ex.failure(), ex);
                metrics.rejectedPackets.incrementAndGet();
                return;
            } catch (RuntimeException ex) {
                recordSpoolAdmissionFailure(
                        EncryptedSpool.AdmissionFailure.PERSISTENCE, ex);
                metrics.rejectedPackets.incrementAndGet();
                return;
            }
            spoolAdmitted = true;
            metrics.persistedPackets.incrementAndGet();
            metrics.acceptedPackets.incrementAndGet();
            CentralIngestionClient.DeliveryResult result =
                    centralClient.deliverWithResult(envelope, batchId, checksum);
            metrics.recordDeliveryAttempt(result.status());
            if (result.status()
                    == CentralIngestionClient.DeliveryStatus.SUCCESS) {
                spool.acknowledge(batchId);
                metrics.successfulDeliveries.incrementAndGet();
            } else {
                metrics.deliveryFailures.incrementAndGet();
            }
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            if (!spoolAdmitted) metrics.rejectedPackets.incrementAndGet();
            LOGGER.log(System.Logger.Level.WARNING,
                    "Syslog batch delivery failed; encrypted batch remains pending ({0}).",
                    ex.getClass().getSimpleName());
        } finally {
            metrics.recordDeliveryLatency(System.nanoTime() - started);
        }
    }

    private void recordSpoolAdmissionFailure(
            EncryptedSpool.AdmissionFailure failure, Exception ex) {
        metrics.recordSpoolAdmissionFailure(failure);
        metrics.deliveryFailures.incrementAndGet();
        LOGGER.log(System.Logger.Level.WARNING,
                "Syslog spool admission failed ({0}); batch was not persisted.",
                ex.getClass().getSimpleName());
    }

    private String eventJson(
            SyslogParser.ParsedMessage message,
            String structuredAttributes,
            String sourceAddress,
            String eventId) {
        java.time.Instant receivedAt = java.time.Instant.now();
        java.time.Instant occurredAt = message.occurredAt() == null
                ? receivedAt : message.occurredAt();
        String hostname = message.hostname() == null
                ? sourceAddress : message.hostname();
        String metadata = "{\"protocol\":\"RFC5424\",\"version\":1,"
                + "\"hostname\":" + jsonValue(message.hostname()) + ","
                + "\"appName\":" + jsonValue(message.appName()) + ","
                + "\"procId\":" + jsonValue(message.procId()) + ","
                + "\"msgId\":" + jsonValue(message.msgId()) + ","
                + "\"originalTimestamp\":"
                + jsonValue(message.originalTimestamp()) + ","
                + "\"timestampFallback\":"
                + (message.occurredAt() == null ? "true" : "false") + "}";
        if (metadata.length() > 1024) {
            throw new IllegalArgumentException(
                    "Normalized Syslog metadata exceeds the central event limit.");
        }
        return "{"
                + "\"eventId\":\"" + escape(eventId) + "\","
                + "\"schemaVersion\":\"1\","
                + "\"sourceKind\":\"SYSLOG\","
                + "\"eventType\":\"SYSLOG_RFC5424\","
                + "\"sourceAddress\":\"" + escape(sourceAddress) + "\","
                + "\"protocol\":\"UDP\","
                + "\"occurredAt\":\"" + occurredAt + "\","
                + "\"ingestionTimestamp\":\"" + receivedAt + "\","
                + "\"exporterIdentity\":\"" + escape(hostname) + "\","
                + "\"exporterIp\":\"" + escape(sourceAddress) + "\","
                + "\"syslogFacility\":\"" + message.facility() + "\","
                + "\"syslogSeverity\":\"" + message.severity() + "\","
                + "\"message\":\"" + escape(message.message()) + "\","
                + "\"structuredAttributes\":\"" + escape(structuredAttributes) + "\","
                + "\"deduplicationKey\":\"" + escape(eventId) + "\","
                + "\"provenance\":\"" + config.provenance() + "\","
                + "\"collectorId\":\"" + escape(config.collectorId()) + "\","
                + "\"collectionMetadata\":\"" + escape(metadata) + "\""
                + "}";
    }

    private String structuredAttributes(
            List<SyslogParser.StructuredDataElement> elements) {
        StringBuilder json = new StringBuilder("{\"elements\":[");
        for (int i = 0; i < elements.size(); i++) {
            if (i > 0) json.append(',');
            SyslogParser.StructuredDataElement element = elements.get(i);
            json.append("{\"id\":").append(jsonValue(element.id()))
                    .append(",\"params\":{");
            int parameterIndex = 0;
            for (Map.Entry<String, String> parameter
                    : element.parameters().entrySet()) {
                if (parameterIndex++ > 0) json.append(',');
                json.append(jsonValue(parameter.getKey())).append(':')
                        .append(jsonValue(parameter.getValue()));
            }
            json.append("}}");
        }
        return json.append("]}").toString();
    }

    private String jsonValue(String value) {
        return value == null ? "null" : "\"" + escape(value) + "\"";
    }

    private String eventId(byte[] identity, String sourceAddress) {
        byte[] source = sourceAddress.getBytes(StandardCharsets.UTF_8);
        byte[] combined = new byte[source.length + 1 + identity.length];
        System.arraycopy(source, 0, combined, 0, source.length);
        System.arraycopy(identity, 0, combined, source.length + 1, identity.length);
        return "syslog-" + sha256(combined);
    }

    private String sha256(byte[] value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable.", ex);
        }
    }

    private String escape(String value) {
        StringBuilder escaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            switch (character) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (character < 0x20) {
                        escaped.append("\\u00")
                                .append(Character.forDigit((character >> 4) & 0xf, 16))
                                .append(Character.forDigit(character & 0xf, 16));
                    } else {
                        escaped.append(character);
                    }
                }
            }
        }
        return escaped.toString();
    }

    public IpfixMetrics metrics() {
        return metrics;
    }

    public boolean isRunning() {
        return running;
    }

    public int queueDepth() {
        return workers.stream().mapToInt(worker -> worker.getQueue().size()).sum();
    }

    public long spoolBacklogBytes() {
        if (spool == null) return 0;
        try {
            return spool.backlogBytes();
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            return -1;
        }
    }

    private void startHealthEndpoint() throws IOException {
        int port;
        try {
            port = Integer.parseInt(env("CYBNEXIS_SYSLOG_HEALTH_PORT", "0"));
        } catch (NumberFormatException ex) {
            port = 0;
        }
        if (port <= 0) return;
        healthServer = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        healthServer.createContext("/health/syslog", exchange -> {
            long backlog;
            int corrupt;
            try {
                backlog = spool.backlogBytes();
                corrupt = spool.corruptRecordCount();
                metrics.setPendingRetry(
                        spool.backlogRecordCount(), spool.sizeBytes());
            } catch (Exception ex) {
                metrics.deliveryFailures.incrementAndGet();
                backlog = -1;
                corrupt = -1;
            }
            byte[] body = metrics.snapshotJson(
                    backlog, corrupt, queueDepth(), running)
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        healthServer.start();
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    @Override
    public void close() {
        running = false;
        if (healthServer != null) healthServer.stop(0);
        if (spoolRetryExecutor != null) spoolRetryExecutor.shutdownNow();
        if (socket != null) socket.close();
        if (receiveThread != null) receiveThread.interrupt();
        workers.forEach(ThreadPoolExecutor::shutdown);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        boolean terminated = true;
        try {
            for (ThreadPoolExecutor worker : workers) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0
                        || !worker.awaitTermination(remaining, TimeUnit.NANOSECONDS)) {
                    terminated = false;
                    break;
                }
            }
        } catch (InterruptedException ex) {
            terminated = false;
            Thread.currentThread().interrupt();
        }
        if (!terminated) workers.forEach(ThreadPoolExecutor::shutdownNow);
    }
}
