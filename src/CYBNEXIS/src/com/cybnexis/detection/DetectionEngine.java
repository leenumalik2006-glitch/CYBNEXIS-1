package com.cybnexis.detection;

import com.cybnexis.config.AppConfig;
import com.cybnexis.dsa.CyberQueue;
import com.cybnexis.model.Alert;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.IPStatus;
import com.cybnexis.repository.DetectionRepository;
import com.cybnexis.repository.NetworkEventRepository;
import com.cybnexis.service.AlertService;
import com.cybnexis.service.IPReputationService;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Orchestrates simulated event generation, queuing, persistence, and detection.
 * The queue and detector state are owned by one scheduled worker.
 */
public class DetectionEngine {

    private static final Logger LOG = Logger.getLogger(DetectionEngine.class.getName());

    @FunctionalInterface
    interface EventWriter {
        long save(NetworkEvent event) throws SQLException;
    }

    @FunctionalInterface
    interface DetectionWriter {
        long save(Detection detection) throws SQLException;
    }

    @FunctionalInterface
    interface AlertWriter {
        Alert create(Detection detection) throws SQLException;
    }

    interface ReputationAccess {
        IPStatus getStatus(String ip);
        void onDetection(String ip, Detection detection) throws SQLException;
    }

    private static final class PendingDetection {
        final Detection detection;
        boolean detectionPersisted;
        boolean alertPersisted;
        boolean completed;

        PendingDetection(Detection detection) {
            this.detection = detection;
            this.detectionPersisted = detection.getId() > 0;
        }
    }

    private static final class PendingEvent {
        final NetworkEvent event;
        boolean eventPersisted;
        boolean eventNotified;
        List<PendingDetection> detections;
        int nextDetection;

        PendingEvent(NetworkEvent event) {
            this.event = event;
            this.eventPersisted = event.getId() > 0;
        }
    }

    private final CyberQueue<NetworkEvent> eventQueue = new CyberQueue<>();
    private final BruteForceDetector bruteForceDetector = new BruteForceDetector();
    private final PortScanDetector portScanDetector = new PortScanDetector();
    private final DDoSDetector ddosDetector = new DDoSDetector();
    private final SQLInjectionDetector sqlDetector = new SQLInjectionDetector();
    private final SuspiciousIPDetector suspiciousIPDetector = new SuspiciousIPDetector();
    private final AccessPolicyDetector accessPolicyDetector = new AccessPolicyDetector();

    private final EventWriter eventWriter;
    private final DetectionWriter detectionWriter;
    private final AlertWriter alertWriter;
    private final ReputationAccess reputationAccess;
    private final EventGenerator generator;
    private final Object processingLock = new Object();

    private ScheduledExecutorService scheduler;
    private ScheduledFuture<?> runningTask;
    private boolean running;
    private PendingEvent pendingProcessing;

    private volatile long eventsProcessed;
    private volatile long detectionsFound;
    private volatile String lastProcessingError;

    private final List<Consumer<NetworkEvent>> eventListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<Detection>> detectionListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<String>> errorListeners = new CopyOnWriteArrayList<>();

    public DetectionEngine(NetworkEventRepository eventRepo,
                           DetectionRepository detectionRepo,
                           AlertService alertService,
                           IPReputationService reputationService) {
        this(eventRepo::save, detectionRepo::save, alertService::createFromDetection,
                new ReputationAccess() {
                    @Override public IPStatus getStatus(String ip) {
                        return reputationService.getStatus(ip);
                    }
                    @Override public void onDetection(String ip, Detection detection) throws SQLException {
                        reputationService.onDetection(ip, detection);
                    }
                },
                new EventGenerator(AppConfig.getInstance().getDefaultScenario()));
    }

    DetectionEngine(EventWriter eventWriter, DetectionWriter detectionWriter,
                    AlertWriter alertWriter, ReputationAccess reputationAccess,
                    EventGenerator generator) {
        this.eventWriter = Objects.requireNonNull(eventWriter, "eventWriter");
        this.detectionWriter = Objects.requireNonNull(detectionWriter, "detectionWriter");
        this.alertWriter = Objects.requireNonNull(alertWriter, "alertWriter");
        this.reputationAccess = Objects.requireNonNull(reputationAccess, "reputationAccess");
        this.generator = Objects.requireNonNull(generator, "generator");
    }

    public synchronized void start() {
        if (running) return;
        long tickMs = AppConfig.getInstance().getGeneratorTickMs();
        if (tickMs <= 0) throw new IllegalStateException("generator.tick.ms must be positive");
        if (scheduler == null || scheduler.isShutdown()) {
            scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread thread = new Thread(r, "cybnexis-detection-engine");
                thread.setDaemon(true);
                return thread;
            });
        }
        running = true;
        lastProcessingError = null;
        runningTask = scheduler.scheduleAtFixedRate(this::tick, 0, tickMs, TimeUnit.MILLISECONDS);
        LOG.info("[DetectionEngine] Started. Scenario: " + generator.getCurrentScenario());
    }

    public synchronized void stop() {
        running = false;
        if (runningTask != null) {
            runningTask.cancel(false);
            runningTask = null;
        }
        if (scheduler == null || scheduler.isShutdown()) return;
        scheduler.shutdown();
        try {
            if (!scheduler.awaitTermination(2, TimeUnit.SECONDS)) scheduler.shutdownNow();
        } catch (InterruptedException e) {
            scheduler.shutdownNow();
            Thread.currentThread().interrupt();
        } finally {
            scheduler = null;
        }
        LOG.info("[DetectionEngine] Stopped. Events processed: " + eventsProcessed);
    }

    public void setScenario(EventGenerator.Scenario scenario) {
        synchronized (processingLock) {
            generator.setScenario(Objects.requireNonNull(scenario, "scenario"));
            bruteForceDetector.resetAll();
            portScanDetector.resetAll();
            ddosDetector.resetAll();
            suspiciousIPDetector.resetAll();
            LOG.info("[DetectionEngine] Scenario changed to: " + scenario);
        }
    }

    public synchronized boolean isRunning() { return running; }

    private void tick() {
        synchronized (processingLock) {
            try {
                if (eventQueue.isEmpty()) eventQueue.enqueue(generator.generateNext());
                while (!eventQueue.isEmpty()) {
                    NetworkEvent event = eventQueue.peek();
                    if (!processEvent(event)) {
                        stopAfterFailure();
                        return;
                    }
                    eventQueue.dequeue();
                    pendingProcessing = null;
                }
            } catch (RuntimeException ex) {
                LOG.severe("[DetectionEngine] Tick failed; processing stopped ("
                        + ex.getClass().getSimpleName() + ").");
                failEngine("Simulation processing failed. Inspect the application log before restarting.");
            }
        }
    }

    boolean processEvent(NetworkEvent event) {
        if (pendingProcessing == null || pendingProcessing.event != event) {
            pendingProcessing = new PendingEvent(event);
        }
        PendingEvent pending = pendingProcessing;

        try {
            if (!pending.eventPersisted) {
                long eventId = eventWriter.save(event);
                if (event.getId() <= 0 && eventId > 0) event.setId(eventId);
                if (event.getId() <= 0) throw new SQLException("Event save did not return a persisted ID.");
                pending.eventPersisted = true;
            }

            if (!pending.eventNotified) {
                notifyEventListeners(event);
                pending.eventNotified = true;
            }

            if (pending.detections == null) {
                suspiciousIPDetector.updateReputation(event.getSourceIp(),
                        reputationAccess.getStatus(event.getSourceIp()));
                List<Detection> detections = runDetectors(event);
                pending.detections = new ArrayList<>(detections.size());
                for (Detection detection : detections) {
                    pending.detections.add(new PendingDetection(detection));
                }
            }

            while (pending.nextDetection < pending.detections.size()) {
                PendingDetection item = pending.detections.get(pending.nextDetection);
                Detection detection = item.detection;
                if (!item.detectionPersisted) {
                    long detectionId = detectionWriter.save(detection);
                    if (detection.getId() <= 0 && detectionId > 0) detection.setId(detectionId);
                    if (detection.getId() <= 0) {
                        throw new SQLException("Detection save did not return a persisted ID.");
                    }
                    item.detectionPersisted = true;
                }
                if (!item.alertPersisted) {
                    Alert alert = alertWriter.create(detection);
                    if (alert == null || alert.getId() <= 0) {
                        throw new SQLException("Alert creation did not return a persisted ID.");
                    }
                    item.alertPersisted = true;
                }
                if (!item.completed) {
                    reputationAccess.onDetection(event.getSourceIp(), detection);
                    item.completed = true;
                    detectionsFound++;
                    notifyDetectionListeners(detection);
                }
                pending.nextDetection++;
            }

            eventsProcessed++;
            lastProcessingError = null;
            return true;
        } catch (SQLException | RuntimeException ex) {
            LOG.severe("[DetectionEngine] Event " + event.getId()
                    + " was not fully processed; it remains queued for retry ("
                    + ex.getClass().getSimpleName() + ").");
            failEngine("Event processing failed; the engine stopped and retained the event for retry. "
                    + "Check database and application logs.");
            return false;
        }
    }

    private void stopAfterFailure() {
        synchronized (this) {
            running = false;
            if (runningTask != null) runningTask.cancel(false);
            runningTask = null;
        }
    }

    private void failEngine(String message) {
        lastProcessingError = message;
        stopAfterFailure();
        for (Consumer<String> listener : errorListeners) {
            try {
                listener.accept(message);
            } catch (RuntimeException ex) {
                LOG.warning("[DetectionEngine] Error listener failed ("
                        + ex.getClass().getSimpleName() + ").");
            }
        }
    }

    private List<Detection> runDetectors(NetworkEvent event) {
        List<Detection> results = new ArrayList<>();
        addIfNotNull(results, bruteForceDetector.analyse(event));
        addIfNotNull(results, portScanDetector.analyse(event));
        addIfNotNull(results, ddosDetector.analyse(event));
        addIfNotNull(results, sqlDetector.analyse(event));
        addIfNotNull(results, suspiciousIPDetector.analyse(event));
        addIfNotNull(results, accessPolicyDetector.analyse(event));
        return results;
    }

    private void addIfNotNull(List<Detection> list, Detection detection) {
        if (detection != null) list.add(detection);
    }

    public void addEventListener(Consumer<NetworkEvent> listener) {
        eventListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    public void addDetectionListener(Consumer<Detection> listener) {
        detectionListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    public void addErrorListener(Consumer<String> listener) {
        errorListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    private void notifyEventListeners(NetworkEvent event) {
        for (Consumer<NetworkEvent> listener : eventListeners) {
            try {
                listener.accept(event);
            } catch (RuntimeException ex) {
                LOG.warning("[DetectionEngine] Event listener failed ("
                        + ex.getClass().getSimpleName() + ").");
            }
        }
    }

    private void notifyDetectionListeners(Detection detection) {
        for (Consumer<Detection> listener : detectionListeners) {
            try {
                listener.accept(detection);
            } catch (RuntimeException ex) {
                LOG.warning("[DetectionEngine] Detection listener failed ("
                        + ex.getClass().getSimpleName() + ").");
            }
        }
    }

    public long getEventsProcessed() { return eventsProcessed; }
    public long getDetectionsFound() { return detectionsFound; }
    public int getQueueSize() {
        synchronized (processingLock) { return eventQueue.size(); }
    }
    public int getSQLSignatureCount() { return sqlDetector.getSignatureCount(); }
    public String getLastProcessingError() { return lastProcessingError; }
}
