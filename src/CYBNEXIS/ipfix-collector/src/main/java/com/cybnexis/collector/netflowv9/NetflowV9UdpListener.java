package com.cybnexis.collector.netflowv9;

import com.cybnexis.collector.ipfix.*;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

public final class NetflowV9UdpListener implements AutoCloseable {
    private static final System.Logger LOGGER =
            System.getLogger(NetflowV9UdpListener.class.getName());

    private final NetflowV9Config config;
    private final ExporterRegistry exporters;
    private final NetflowV9TemplateCache templates;
    private final NetflowV9SequenceTracker sequences;
    private final NetflowV9Parser parser;
    private final IpfixMetrics metrics = new IpfixMetrics();
    private final CentralIngestionClient centralClient;
    private final EncryptedSpool spool;
    private final List<ThreadPoolExecutor> workers = new ArrayList<>();
    private DatagramSocket socket;
    private Thread receiveThread;
    private ScheduledExecutorService spoolRetryExecutor;
    private HttpServer healthServer;
    private volatile boolean running;

    public NetflowV9UdpListener(NetflowV9Config config) throws Exception {
        this.config = config;
        this.exporters = new ExporterRegistry(config.exporters());
        this.templates = new NetflowV9TemplateCache(
                config.templateTtl(), config.maxTemplatesPerExporter(), 1000);
        this.sequences = new NetflowV9SequenceTracker(
                Duration.ofHours(24), 1000);
        this.parser = new NetflowV9Parser(templates, metrics);
        IpfixCollectorConfig shared = new IpfixCollectorConfig(
                config.enabled(), config.bindAddress(), config.port(),
                config.maxDatagramSize(), config.queueCapacity(),
                config.workerCount(), config.maxTemplatesPerExporter(),
                config.templateTtl(), config.collectorId(),
                config.deploymentId(), config.centralBaseUrl(),
                config.tlsKeyStore(), config.tlsKeyStorePassword(),
                config.tlsTrustStore(), config.tlsTrustStorePassword(),
                config.spoolDirectory(), config.maxSpoolBytes(),
                config.spoolKeyHex(), config.exporters());
        this.centralClient = new CentralIngestionClient(
                shared, "/api/v1/collector/netflow-v9/batches");
        this.spool = new EncryptedSpool(
                config.spoolDirectory(), config.spoolKeyHex(),
                config.maxSpoolBytes());
        int workerCount = Math.min(config.workerCount(), config.queueCapacity());
        int base = config.queueCapacity() / workerCount;
        int extra = config.queueCapacity() % workerCount;
        for (int i = 0; i < workerCount; i++) {
            int workerIndex = i;
            int capacity = base + (i < extra ? 1 : 0);
            ThreadPoolExecutor worker = new ThreadPoolExecutor(
                    1, 1, 0, TimeUnit.SECONDS,
                    new ArrayBlockingQueue<>(capacity),
                    runnable -> new Thread(runnable,
                            "cybnexis-netflow-v9-" + workerIndex),
                    new ThreadPoolExecutor.AbortPolicy());
            worker.prestartAllCoreThreads();
            workers.add(worker);
        }
    }

    public void start() throws Exception {
        if (!config.enabled()) return;
        if (exporters.exportersSize() == 0) {
            throw new IllegalStateException(
                    "NetFlow v9 is enabled but no exporter allowlist entries are configured.");
        }
        replaySpool();
        InetAddress bind = InetAddress.getByName(config.bindAddress());
        socket = new DatagramSocket(null);
        socket.setReuseAddress(true);
        socket.bind(new InetSocketAddress(bind, config.port()));
        running = true;
        receiveThread = new Thread(this::receive,
                "cybnexis-netflow-v9-receiver");
        receiveThread.start();
        spoolRetryExecutor = Executors.newSingleThreadScheduledExecutor(
                runnable -> new Thread(runnable, "cybnexis-netflow-v9-spool-retry"));
        spoolRetryExecutor.scheduleWithFixedDelay(
                this::replaySpool, 10, 10, TimeUnit.SECONDS);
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
                String source = packet.getAddress().getHostAddress();
                if (!exporters.permits(source)) {
                    metrics.unauthorizedExporters.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                    continue;
                }
                byte[] datagram = java.util.Arrays.copyOf(
                        packet.getData(), packet.getLength());
                ThreadPoolExecutor worker = worker(source, datagram);
                worker.execute(() -> process(datagram, source));
                metrics.recordQueueHighWater(queueDepth());
            } catch (RejectedExecutionException ex) {
                metrics.queueDrops.incrementAndGet();
                metrics.rejectedPackets.incrementAndGet();
            } catch (SocketException ex) {
                if (running) metrics.rejectedPackets.incrementAndGet();
            } catch (Exception ex) {
                metrics.malformedMessages.incrementAndGet();
                metrics.rejectedPackets.incrementAndGet();
            }
        }
    }

    private ThreadPoolExecutor worker(String source, byte[] datagram) {
        int sourceId = datagram.length >= 20
                ? java.nio.ByteBuffer.wrap(datagram, 16, 4)
                        .order(java.nio.ByteOrder.BIG_ENDIAN).getInt() & 0xffff_ffff
                : 0;
        int hash = 31 * source.hashCode() + sourceId;
        return workers.get(Math.floorMod(hash, workers.size()));
    }

    private void process(byte[] datagram, String source) {
        NetflowV9Parser.NetflowV9Message message =
                parser.parse(datagram, source);
        if (message == null) {
            metrics.rejectedPackets.incrementAndGet();
            return;
        }
        NetflowV9Key key = new NetflowV9Key(source, message.sourceId());
        var diagnostic = sequences.classify(key, message.sequence());
        if (diagnostic.status().equals("GAP")) metrics.sequenceGaps.incrementAndGet();
        if (diagnostic.status().equals("DUPLICATE")) {
            metrics.duplicateMessages.incrementAndGet();
            metrics.acceptedPackets.incrementAndGet();
            return;
        }
        boolean admitted = true;
        for (NormalizedNetflowV9Event event : message.records()) {
            if (!deliver(event)) admitted = false;
        }
        if (admitted) {
            metrics.acceptedPackets.incrementAndGet();
        } else {
            metrics.rejectedPackets.incrementAndGet();
        }
    }

    private boolean deliver(NormalizedNetflowV9Event event) {
        long started = System.nanoTime();
        boolean spoolAdmitted = false;
        try {
            String json = eventJson(event);
            String batchId = "netflow-v9:" + event.eventId();
            String checksum = CollectorBatchChecksum.checksum(List.of(json));
            String envelope = "{\"batchId\":\"" + batchId
                    + "\",\"checksum\":\"" + checksum
                    + "\",\"events\":[" + json + "]}";
            try {
                spool.enqueue(batchId, envelope);
            } catch (EncryptedSpool.CapacityExceededException ex) {
                recordSpoolAdmissionFailure(
                        EncryptedSpool.AdmissionFailure.CAPACITY, ex);
                return false;
            } catch (EncryptedSpool.AdmissionException ex) {
                recordSpoolAdmissionFailure(ex.failure(), ex);
                return false;
            } catch (RuntimeException ex) {
                recordSpoolAdmissionFailure(
                        EncryptedSpool.AdmissionFailure.PERSISTENCE, ex);
                return false;
            }
            metrics.persistedPackets.incrementAndGet();
            spoolAdmitted = true;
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
            return true;
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            return spoolAdmitted;
        } finally {
            metrics.recordDeliveryLatency(System.nanoTime() - started);
        }
    }

    private void recordSpoolAdmissionFailure(
            EncryptedSpool.AdmissionFailure failure, Exception ex) {
        metrics.recordSpoolAdmissionFailure(failure);
        metrics.deliveryFailures.incrementAndGet();
        LOGGER.log(System.Logger.Level.WARNING,
                "NetFlow v9 spool admission failed ({0}); batch was not persisted.",
                ex.getClass().getSimpleName());
    }

    private void replaySpool() {
        long started = System.nanoTime();
        try {
            EncryptedSpool.ReplayResult replay =
                    spool.replay(centralClient);
            metrics.recordReplay(replay);
            metrics.successfulDeliveries.addAndGet(replay.replayed());
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            LOGGER.log(System.Logger.Level.WARNING,
                    "NetFlow v9 batch delivery failed; encrypted batches remain pending ({0}).",
                    ex.getClass().getSimpleName());
        } finally {
            metrics.recordDeliveryLatency(System.nanoTime() - started);
        }
    }

    private void startHealthEndpoint() throws IOException {
        int port;
        try {
            port = Integer.parseInt(env("CYBNEXIS_NETFLOWV9_HEALTH_PORT", "0"));
        } catch (NumberFormatException ex) {
            port = 0;
        }
        if (port <= 0) return;
        healthServer = HttpServer.create(
                new InetSocketAddress("127.0.0.1", port), 0);
        healthServer.createContext("/health/netflow-v9", exchange -> {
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

    private String eventJson(NormalizedNetflowV9Event event) {
        return "{"
                + "\"eventId\":\"" + escape(event.eventId()) + "\","
                + "\"schemaVersion\":\"1\","
                + "\"sourceKind\":\"NETWORK_FLOW\","
                + "\"eventType\":\"NETFLOW_V9_FLOW\","
                + "\"sourceAddress\":\"" + escape(event.sourceAddress()) + "\","
                + "\"destinationAddress\":\"" + escape(event.destinationAddress()) + "\","
                + "\"sourcePort\":" + event.sourcePort() + ","
                + "\"destinationPort\":" + event.destinationPort() + ","
                + "\"protocol\":\"" + escape(event.protocol()) + "\","
                + "\"packetCount\":" + event.packetCount() + ","
                + "\"byteCount\":" + event.byteCount() + ","
                + "\"occurredAt\":\"" + event.occurredAt() + "\","
                + "\"ingestionTimestamp\":\"" + event.receivedAt() + "\","
                + "\"exporterIdentity\":\"" + escape(event.exporterIp()) + "\","
                + "\"exporterIp\":\"" + escape(event.exporterIp()) + "\","
                + "\"observationDomainId\":" + event.sourceId() + ","
                + "\"exporterSequence\":" + event.sequenceNumber() + ","
                + "\"collectionMetadata\":\"" + escape(metadata(event)) + "\","
                + "\"deduplicationKey\":\"" + escape(
                        event.exporterIp() + ":netflow-v9:" + event.sourceId()
                                + ":" + event.unixSeconds() + ":"
                                + event.uptimeMillis() + ":" + event.sequenceNumber()
                                + ":" + event.sourceAddress() + ":"
                                + event.destinationAddress()) + "\","
                + "\"provenance\":\"" + config.provenance() + "\","
                + "\"collectorId\":\"" + escape(config.collectorId()) + "\""
                + "}";
    }

    private String metadata(NormalizedNetflowV9Event event) {
        StringBuilder result = new StringBuilder("{");
        for (var entry : event.qualityMetadata().entrySet()) {
            if (result.length() > 1) result.append(',');
            result.append('"').append(escape(entry.getKey())).append("\":\"")
                    .append(escape(entry.getValue())).append('"');
        }
        return result.append('}').toString();
    }

    private static String escape(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public IpfixMetrics metrics() { return metrics; }

    public boolean isRunning() { return running; }

    public int queueDepth() {
        return workers.stream().mapToInt(worker -> worker.getQueue().size()).sum();
    }

    public long spoolBacklogBytes() {
        try {
            return spool.backlogBytes();
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            return -1;
        }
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
