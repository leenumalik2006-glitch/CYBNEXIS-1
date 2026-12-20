package com.cybnexis.service.event;

import com.cybnexis.service.alert.AlertRepository;
import com.cybnexis.service.config.CybnexisProperties;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

@Component
public class EventProcessingDispatcher {

    private static final Logger LOGGER =
            LoggerFactory.getLogger(EventProcessingDispatcher.class);
    private static final int CORRELATION_STRIPES = 64;

    private final EventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final DetectionRule detectionRule;
    private final CybnexisProperties properties;
    private final TransactionTemplate transactionTemplate;
    private final BlockingQueue<Runnable> queue;
    private final ThreadPoolExecutor workers;
    private final ReentrantLock[] correlationLocks;
    private final Counter processedCounter;
    private final Counter failedCounter;
    private final Counter saturationCounter;

    public EventProcessingDispatcher(EventRepository eventRepository,
                                     AlertRepository alertRepository,
                                     DetectionRule detectionRule,
                                     CybnexisProperties properties,
                                     MeterRegistry meterRegistry,
                                     PlatformTransactionManager transactionManager) {
        this.eventRepository = eventRepository;
        this.alertRepository = alertRepository;
        this.detectionRule = detectionRule;
        this.properties = properties;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.correlationLocks = new ReentrantLock[CORRELATION_STRIPES];
        for (int i = 0; i < CORRELATION_STRIPES; i++) {
            this.correlationLocks[i] = new ReentrantLock();
        }
        this.queue = new ArrayBlockingQueue<>(
                properties.getEvents().getQueueCapacity());
        this.workers = new ThreadPoolExecutor(
                properties.getEvents().getWorkerCount(),
                properties.getEvents().getWorkerCount(),
                30,
                TimeUnit.SECONDS,
                queue,
                runnable -> {
                    Thread thread = new Thread(runnable, "cybnexis-event-worker");
                    thread.setDaemon(false);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy());
        this.processedCounter = meterRegistry.counter(
                "cybnexis.events.processed");
        this.failedCounter = meterRegistry.counter(
                "cybnexis.events.processing.failed");
        this.saturationCounter = meterRegistry.counter(
                "cybnexis.events.queue.saturation");
        meterRegistry.gauge("cybnexis.events.queue.depth", queue, BlockingQueue::size);
    }

    public boolean offer(long eventId) {
        try {
            workers.execute(new EventTask(eventId));
            return true;
        } catch (RuntimeException ex) {
            saturationCounter.increment();
            return false;
        }
    }

    @Scheduled(fixedDelay = 250)
    public void recoverAndDispatch() {
        if (workers.isShutdown()) return;
        Instant now = Instant.now();
        List<Long> ids = eventRepository.findClaimableIds(
                now, properties.getEvents().getQueueCapacity());
        for (long id : ids) {
            if (queue.remainingCapacity() == 0) {
                saturationCounter.increment();
                break;
            }
            try {
                workers.execute(new EventTask(id));
            } catch (RuntimeException ex) {
                saturationCounter.increment();
                break;
            }
        }
    }

    @PreDestroy
    public void shutdown() {
        workers.shutdown();
        try {
            if (!workers.awaitTermination(20, TimeUnit.SECONDS)) {
                workers.shutdownNow();
            }
        } catch (InterruptedException ex) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private final class EventTask implements Runnable {
        private final long eventId;

        private EventTask(long eventId) {
            this.eventId = eventId;
        }

        @Override
        public void run() {
            process(eventId);
        }
    }

    public void process(long eventId) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
        Instant leaseUntil =
                now.plusSeconds(properties.getEvents().getLeaseSeconds());
        if (!eventRepository.claim(
                eventId,
                now,
                leaseUntil)) {
            return;
        }
        String correlationKey = eventRepository.findCorrelationKey(eventId);
        ReentrantLock stripe = correlationLocks[
                Math.floorMod(correlationKey.hashCode(), CORRELATION_STRIPES)];
        stripe.lock();
        try {
            Boolean processed = transactionTemplate.execute(
                    status -> processClaimedEvent(eventId, leaseUntil));
            if (processed == null) return;
            if (processed) {
                processedCounter.increment();
            } else {
                failedCounter.increment();
            }
        } catch (RuntimeException ex) {
            LOGGER.warn("Event processing failed eventId={} code={}",
                    eventId, ex.getClass().getSimpleName());
            eventRepository.markRetry(
                    eventId,
                    ex.getClass().getSimpleName(),
                    Instant.now().plusSeconds(backoffSeconds()),
                    properties.getEvents().getMaxAttempts(),
                    leaseUntil);
            failedCounter.increment();
        } finally {
            stripe.unlock();
        }
    }

    private Boolean processClaimedEvent(long eventId, Instant leaseUntil) {
        if (!eventRepository.ownsClaim(eventId, leaseUntil)) return null;
        var event = eventRepository.findById(eventId);
        if (event.isEmpty()) {
            eventRepository.markRetry(
                    eventId, "EVENT_RECORD_MISSING",
                    Instant.now().plusSeconds(5),
                    properties.getEvents().getMaxAttempts(),
                    leaseUntil);
            return false;
        }
        CentralEvent value = event.get();
        String deploymentId = eventRepository.findDeploymentId(eventId);
        EventInspectionPayload payload = eventRepository.findInspectionPayload(eventId);
        for (RuleDetection detection : detectionRule.evaluate(value, payload)) {
            eventRepository.insertDetection(
                    eventId,
                    deploymentId,
                    detection.ruleCode(),
                    detection.severity(),
                    detection.rawScore(),
                    detection.matchedSignature(),
                    detection.description());
            alertRepository.createForDetection(value, detection);
        }
        eventRepository.markProcessed(eventId, leaseUntil);
        return true;
    }

    private long backoffSeconds() {
        return 5;
    }
}
