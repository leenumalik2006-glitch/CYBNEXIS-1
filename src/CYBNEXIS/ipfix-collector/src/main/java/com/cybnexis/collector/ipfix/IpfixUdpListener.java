package com.cybnexis.collector.ipfix;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import com.sun.net.httpserver.HttpServer;
import java.nio.charset.StandardCharsets;
import java.io.IOException;

public final class IpfixUdpListener implements AutoCloseable {
    private static final System.Logger LOGGER =
            System.getLogger(IpfixUdpListener.class.getName());

    private final IpfixCollectorConfig config;
    private final ExporterRegistry registry;
    private final TemplateCache templates;
    private final IpfixMetrics metrics;
    private final SequenceTracker sequences;
    private final IpfixParser parser;
    private final CentralIngestionClient centralClient;
    private final EncryptedSpool spool;
    private final List<ThreadPoolExecutor> workers;
    private volatile boolean running;
    private DatagramSocket socket;
    private Thread receiveThread;
    private ScheduledExecutorService spoolRetryExecutor;
    private HttpServer healthServer;

    public IpfixUdpListener(IpfixCollectorConfig config) throws Exception {
        this.config = config;
        this.registry = new ExporterRegistry(config.exporters());
        this.templates = new TemplateCache(
                config.templateTtl(), config.maxTemplatesPerExporter());
        this.metrics = new IpfixMetrics();
        this.sequences = new SequenceTracker();
        this.parser = new IpfixParser(templates, metrics);
        this.centralClient = new CentralIngestionClient(config);
        this.spool = config.spoolKeyHex().isBlank()
                ? null : new EncryptedSpool(
                        config.spoolDirectory(), config.spoolKeyHex(),
                        config.maxSpoolBytes());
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
                            "cybnexis-ipfix-worker-" + shard),
                    new ThreadPoolExecutor.AbortPolicy());
            worker.prestartAllCoreThreads();
            workers.add(worker);
        }
    }

    public void start() throws Exception {
        if (!config.enabled()) return;
        if (registry.exportersSize() == 0) {
            throw new IllegalStateException(
                    "IPFIX is enabled but no exporter allowlist entries are configured.");
        }
        if (spool != null) {
            try {
                EncryptedSpool.ReplayResult replay =
                        spool.replay(centralClient);
                metrics.recordReplay(replay);
                metrics.successfulDeliveries.addAndGet(replay.replayed());
            } catch (Exception ex) {
                metrics.deliveryFailures.incrementAndGet();
                LOGGER.log(System.Logger.Level.WARNING,
                        "Initial IPFIX spool replay failed; encrypted batches remain pending "
                                + "for scheduled retry ({0}).",
                        ex.getClass().getSimpleName());
            }
        }
        InetAddress bind = InetAddress.getByName(config.bindAddress());
        socket = new DatagramSocket(null);
        socket.setReuseAddress(true);
        socket.bind(new InetSocketAddress(bind, config.port()));
        running = true;
        receiveThread = new Thread(this::receive, "cybnexis-ipfix-receiver");
        receiveThread.setDaemon(false);
        receiveThread.start();
        spoolRetryExecutor = Executors.newSingleThreadScheduledExecutor(
                runnable -> new Thread(runnable, "cybnexis-ipfix-spool-retry"));
        spoolRetryExecutor.scheduleWithFixedDelay(() -> {
            if (spool != null) {
                try {
                    EncryptedSpool.ReplayResult replay =
                            spool.replay(centralClient);
                    metrics.recordReplay(replay);
                    metrics.successfulDeliveries.addAndGet(replay.replayed());
                } catch (Exception ex) {
                    metrics.deliveryFailures.incrementAndGet();
                    LOGGER.log(System.Logger.Level.WARNING,
                            "IPFIX batch delivery failed; encrypted batch remains pending ({0}).",
                            ex.getClass().getSimpleName());
                }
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
                String sourceAddress = packet.getAddress().getHostAddress();
                if (!registry.permits(sourceAddress)) {
                    metrics.unauthorizedExporters.incrementAndGet();
                    metrics.rejectedPackets.incrementAndGet();
                    continue;
                }
                byte[] datagram = java.util.Arrays.copyOf(
                        packet.getData(), packet.getLength());
                Runnable task = () -> process(datagram, sourceAddress);
                try {
                    workerFor(sourceAddress, datagram).execute(task);
                    metrics.recordQueueHighWater(queueDepth());
                } catch (RuntimeException ex) {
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

    private void process(byte[] datagram, String sourceAddress) {
        IpfixParser.IpfixMessage message =
                parser.parse(datagram, sourceAddress);
        if (message == null) {
            metrics.rejectedPackets.incrementAndGet();
            return;
        }
        ExporterKey key = new ExporterKey(
                sourceAddress, message.observationDomainId());
        SequenceTracker.SequenceDiagnostic diagnostic =
                sequences.classify(key, message.sequenceNumber(),
                        message.dataRecordCount(), message.sequenceCountKnown(), datagram);
        if (diagnostic.status().equals("GAP")) {
            metrics.sequenceGaps.incrementAndGet();
        } else if (diagnostic.status().equals("DUPLICATE")) {
            metrics.duplicateMessages.incrementAndGet();
            metrics.acceptedPackets.incrementAndGet();
            return;
        } else if (diagnostic.status().equals("OUT_OF_ORDER_OR_RESTART")) {
            metrics.outOfOrderMessages.incrementAndGet();
        }
        boolean admitted = true;
        for (NormalizedIpfixEvent event : message.records()) {
            if (!deliver(event)) admitted = false;
        }
        if (admitted) {
            metrics.acceptedPackets.incrementAndGet();
        } else {
            metrics.rejectedPackets.incrementAndGet();
        }
    }

    private ThreadPoolExecutor workerFor(String sourceAddress, byte[] datagram) {
        int observationDomain = datagram.length >= 16
                ? ByteBuffer.wrap(datagram, 12, 4)
                        .order(ByteOrder.BIG_ENDIAN).getInt()
                : 0;
        int hash = 31 * sourceAddress.hashCode() + observationDomain;
        return workers.get(Math.floorMod(hash, workers.size()));
    }

    private boolean deliver(NormalizedIpfixEvent event) {
        long started = System.nanoTime();
        boolean admissionComplete = false;
        try {
            String json = eventJson(event);
            String batchId = "ipfix:" + event.eventId();
            String checksum = CollectorBatchChecksum.checksum(List.of(json));
            String envelope = "{\"batchId\":\"" + escape(batchId)
                    + "\",\"checksum\":\"" + checksum
                    + "\",\"events\":[" + json + "]}";
            if (spool != null) {
                try {
                    spool.enqueue(batchId, envelope);
                    metrics.persistedPackets.incrementAndGet();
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
            }
            admissionComplete = true;
            CentralIngestionClient.DeliveryResult result =
                    centralClient.deliverWithResult(envelope, batchId, checksum);
            metrics.recordDeliveryAttempt(result.status());
            if (result.status()
                    == CentralIngestionClient.DeliveryStatus.SUCCESS) {
                if (spool != null) spool.acknowledge(batchId);
                metrics.successfulDeliveries.incrementAndGet();
            } else {
                metrics.deliveryFailures.incrementAndGet();
                LOGGER.log(System.Logger.Level.WARNING,
                        "Central service did not accept an IPFIX batch; "
                                + "encrypted batch remains pending.");
            }
            return true;
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            LOGGER.log(System.Logger.Level.WARNING,
                    "IPFIX batch delivery failed; encrypted batch remains pending ({0}).",
                    ex.getClass().getSimpleName());
            return admissionComplete;
        } finally {
            metrics.recordDeliveryLatency(System.nanoTime() - started);
        }
    }

    private void recordSpoolAdmissionFailure(
            EncryptedSpool.AdmissionFailure failure, Exception ex) {
        metrics.recordSpoolAdmissionFailure(failure);
        metrics.deliveryFailures.incrementAndGet();
        LOGGER.log(System.Logger.Level.WARNING,
                "IPFIX spool admission failed ({0}); batch was not persisted.",
                ex.getClass().getSimpleName());
    }

    private String eventJson(NormalizedIpfixEvent event) {
        return "{"
                + "\"eventId\":\"" + escape(event.eventId()) + "\","
                + "\"schemaVersion\":\"1\","
                + "\"sourceKind\":\"NETWORK_FLOW\","
                + "\"eventType\":\"IPFIX_FLOW\","
                + "\"sourceAddress\":\"" + escape(event.sourceAddress()) + "\","
                + "\"destinationAddress\":\"" + escape(event.destinationAddress()) + "\","
                + "\"sourcePort\":" + event.sourcePort() + ","
                + "\"destinationPort\":" + event.destinationPort() + ","
                + "\"protocol\":\"" + escape(event.protocol()) + "\","
                + "\"packetCount\":" + (event.packetCount() == null
                        ? "null" : event.packetCount()) + ","
                + "\"byteCount\":" + (event.byteCount() == null
                        ? "null" : event.byteCount()) + ","
                + "\"occurredAt\":\"" + event.occurredAt() + "\","
                + "\"ingestionTimestamp\":\"" + event.receivedAt() + "\","
                + "\"exporterIdentity\":\"" + escape(event.exporterIp()) + "\","
                + "\"exporterIp\":\"" + escape(event.exporterIp()) + "\","
                + "\"observationDomainId\":" + event.observationDomainId() + ","
                + "\"exporterSequence\":" + event.sequenceNumber() + ","
                + "\"samplingMetadata\":"
                + (event.samplingMetadata() == null
                        ? "null" : "\"" + escape(event.samplingMetadata()) + "\"") + ","
                + "\"collectionMetadata\":\"" + escape(metadata(event)) + "\","
                + "\"deduplicationKey\":\"" + escape(
                        event.exporterIp() + ":" + event.observationDomainId()
                                + ":" + event.sequenceNumber() + ":"
                                + event.exportTimeSeconds() + ":"
                                + (event.bootEpochMillis() == null
                                        ? "unknown-epoch"
                                        : event.bootEpochMillis()) + ":"
                                + event.sourceAddress() + ":" + event.destinationAddress()
                                + ":" + event.sourcePort() + ":" + event.destinationPort())
                + "\","
                + "\"provenance\":\"" + config.provenance() + "\","
                + "\"collectorId\":\"" + escape(config.collectorId()) + "\","
                + "\"correlationId\":\"" + escape(
                        java.util.UUID.randomUUID().toString()) + "\""
                + "}";
    }

    private String metadata(NormalizedIpfixEvent event) {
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
        return value.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    public IpfixMetrics metrics() {
        return metrics;
    }

    public boolean isRunning() {
        return running;
    }

    public int queueDepth() {
        return workers.stream()
                .mapToInt(worker -> worker.getQueue().size())
                .sum();
    }

    public long spoolBacklogBytes() {
        if (spool == null) return 0;
        try {
            return spool.backlogBytes();
        } catch (Exception ex) {
            metrics.deliveryFailures.incrementAndGet();
            LOGGER.log(System.Logger.Level.WARNING,
                    "Could not read IPFIX spool backlog ({0}: {1}).",
                    ex.getClass().getSimpleName(), ex.getMessage());
            return -1;
        }
    }

    private void startHealthEndpoint() throws IOException {
        int port;
        try {
            port = Integer.parseInt(
                    env("CYBNEXIS_IPFIX_HEALTH_PORT", "0"));
        } catch (NumberFormatException ex) {
            port = 0;
        }
        if (port <= 0) return;
        healthServer = HttpServer.create(
                new InetSocketAddress("127.0.0.1", port), 0);
        healthServer.createContext("/health/ipfix", exchange -> {
            long backlog = 0;
            int corrupt = 0;
            if (spool != null) {
                try {
                    backlog = spool.backlogBytes();
                    corrupt = spool.corruptRecordCount();
                    metrics.setPendingRetry(
                            spool.backlogRecordCount(), spool.sizeBytes());
                } catch (Exception ex) {
                    metrics.deliveryFailures.incrementAndGet();
                }
            }
            byte[] body = metrics.snapshotJson(
                    backlog, corrupt, queueDepth(), running)
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set(
                    "Content-Type", "application/json");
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
        if (spoolRetryExecutor != null) {
            spoolRetryExecutor.shutdownNow();
        }
        if (socket != null) socket.close();
        if (receiveThread != null) {
            receiveThread.interrupt();
        }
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
