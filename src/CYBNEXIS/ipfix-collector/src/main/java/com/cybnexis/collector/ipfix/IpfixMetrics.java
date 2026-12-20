package com.cybnexis.collector.ipfix;

import java.util.concurrent.atomic.AtomicLong;

public final class IpfixMetrics {
    public final AtomicLong datagramsReceived = new AtomicLong();
    public final AtomicLong acceptedPackets = new AtomicLong();
    public final AtomicLong rejectedPackets = new AtomicLong();
    public final AtomicLong malformedMessages = new AtomicLong();
    public final AtomicLong oversizedDatagrams = new AtomicLong();
    public final AtomicLong unauthorizedExporters = new AtomicLong();
    public final AtomicLong templateMessages = new AtomicLong();
    public final AtomicLong unknownTemplates = new AtomicLong();
    public final AtomicLong expiredTemplates = new AtomicLong();
    public final AtomicLong decodedRecords = new AtomicLong();
    public final AtomicLong sequenceGaps = new AtomicLong();
    public final AtomicLong duplicateMessages = new AtomicLong();
    public final AtomicLong outOfOrderMessages = new AtomicLong();
    public final AtomicLong exporterRestarts = new AtomicLong();
    public final AtomicLong queueDrops = new AtomicLong();
    public final AtomicLong rateLimitedPackets = new AtomicLong();
    public final AtomicLong deliveryFailures = new AtomicLong();
    public final AtomicLong successfulDeliveries = new AtomicLong();
    public final AtomicLong persistedPackets = new AtomicLong();
    public final AtomicLong deliveryAttempts = new AtomicLong();
    public final AtomicLong retryAttempts = new AtomicLong();
    public final AtomicLong retryableDeliveryFailures = new AtomicLong();
    public final AtomicLong permanentDeliveryFailures = new AtomicLong();
    public final AtomicLong successfulReplayDeliveries = new AtomicLong();
    public final AtomicLong failedReplayDeliveries = new AtomicLong();
    public final AtomicLong pendingRetryRecords = new AtomicLong();
    public final AtomicLong spoolStorageBytes = new AtomicLong();
    public final AtomicLong spoolCapacityRejections = new AtomicLong();
    public final AtomicLong spoolLockFailures = new AtomicLong();
    public final AtomicLong spoolEncryptionFailures = new AtomicLong();
    public final AtomicLong spoolTemporaryWriteFailures = new AtomicLong();
    public final AtomicLong spoolDiskIoFailures = new AtomicLong();
    public final AtomicLong spoolPersistenceFailures = new AtomicLong();
    public final AtomicLong queueHighWater = new AtomicLong();
    public final AtomicLong deliveryLatencyNanos = new AtomicLong();
    public final AtomicLong deliveryLatencySamples = new AtomicLong();
    public final AtomicLong deliveryLatencyMaxNanos = new AtomicLong();

    public void recordQueueHighWater(long value) {
        queueHighWater.updateAndGet(current ->
                Math.max(current, value));
    }

    public void recordDeliveryLatency(long nanos) {
        deliveryLatencySamples.incrementAndGet();
        deliveryLatencyNanos.addAndGet(nanos);
        deliveryLatencyMaxNanos.updateAndGet(current ->
                Math.max(current, nanos));
    }

    public void recordSpoolAdmissionFailure(EncryptedSpool.AdmissionFailure failure) {
        switch (failure) {
            case CAPACITY -> spoolCapacityRejections.incrementAndGet();
            case LOCK -> spoolLockFailures.incrementAndGet();
            case ENCRYPTION -> spoolEncryptionFailures.incrementAndGet();
            case TEMPORARY_WRITE -> spoolTemporaryWriteFailures.incrementAndGet();
            case DISK_IO -> spoolDiskIoFailures.incrementAndGet();
            case PERSISTENCE -> spoolPersistenceFailures.incrementAndGet();
        }
    }

    public void recordDeliveryAttempt(
                CentralIngestionClient.DeliveryStatus status) {
            deliveryAttempts.incrementAndGet();
            if (status == CentralIngestionClient.DeliveryStatus.RETRYABLE_FAILURE) {
                retryableDeliveryFailures.incrementAndGet();
            } else if (status == CentralIngestionClient.DeliveryStatus.PERMANENT_FAILURE) {
                permanentDeliveryFailures.incrementAndGet();
            }
    }

    public void recordReplay(EncryptedSpool.ReplayResult result) {
            retryAttempts.addAndGet(result.attempted());
            successfulReplayDeliveries.addAndGet(result.replayed());
            failedReplayDeliveries.addAndGet(result.failed());
            deliveryFailures.addAndGet(result.failed());
            retryableDeliveryFailures.addAndGet(result.retryableFailures());
            permanentDeliveryFailures.addAndGet(result.permanentFailures());
            pendingRetryRecords.set(result.pendingRecords());
    }

    public void setPendingRetry(long records, long bytes) {
            pendingRetryRecords.set(records);
            spoolStorageBytes.set(bytes);
    }

    public String snapshotJson(long spoolBacklogBytes, int spoolCorruptRecords) {
        return snapshotJson(spoolBacklogBytes, spoolCorruptRecords, -1, false);
    }

    public String snapshotJson(long spoolBacklogBytes, int spoolCorruptRecords,
                               int queuedPackets, boolean processRunning) {
        return "{"
                + "\"processRunning\":" + processRunning
                + ",\"centralDeliveryReadiness\":\"NOT_PROBED\""
                + ",\"datagramsReceived\":" + datagramsReceived.get()
                + ",\"acceptedPackets\":" + acceptedPackets.get()
                + ",\"rejectedPackets\":" + rejectedPackets.get()
                + ",\"malformedPackets\":" + malformedMessages.get()
                + ",\"templateMisses\":" + unknownTemplates.get()
                + ",\"sequenceGaps\":" + sequenceGaps.get()
                + ",\"queueSaturation\":" + queueDrops.get()
                + ",\"rateLimitedPackets\":" + rateLimitedPackets.get()
                + ",\"queuedPackets\":" + queuedPackets
                + ",\"spoolBacklogBytes\":" + spoolBacklogBytes
                + ",\"corruptSpoolRecords\":" + spoolCorruptRecords
                + ",\"deliveryFailures\":" + deliveryFailures.get()
                + ",\"successfulDeliveries\":" + successfulDeliveries.get()
                + ",\"deliveryAttempts\":" + deliveryAttempts.get()
                + ",\"retryAttempts\":" + retryAttempts.get()
                + ",\"retryableDeliveryFailures\":" + retryableDeliveryFailures.get()
                + ",\"permanentDeliveryFailures\":" + permanentDeliveryFailures.get()
                + ",\"successfulReplayDeliveries\":" + successfulReplayDeliveries.get()
                + ",\"failedReplayDeliveries\":" + failedReplayDeliveries.get()
                + ",\"pendingRetryRecords\":" + pendingRetryRecords.get()
                + ",\"spoolStorageBytes\":" + spoolStorageBytes.get()
                + ",\"persistedPackets\":" + persistedPackets.get()
                + ",\"spoolCapacityRejections\":" + spoolCapacityRejections.get()
                + ",\"spoolLockFailures\":" + spoolLockFailures.get()
                + ",\"spoolEncryptionFailures\":" + spoolEncryptionFailures.get()
                + ",\"spoolTemporaryWriteFailures\":"
                + spoolTemporaryWriteFailures.get()
                + ",\"spoolDiskIoFailures\":" + spoolDiskIoFailures.get()
                + ",\"spoolPersistenceFailures\":" + spoolPersistenceFailures.get()
                + ",\"queueHighWater\":" + queueHighWater.get()
                + ",\"deliveryLatencyNanosTotal\":" + deliveryLatencyNanos.get()
                + ",\"deliveryLatencySamples\":" + deliveryLatencySamples.get()
                + ",\"deliveryLatencyMaxNanos\":" + deliveryLatencyMaxNanos.get()
                + "}";
    }
}
