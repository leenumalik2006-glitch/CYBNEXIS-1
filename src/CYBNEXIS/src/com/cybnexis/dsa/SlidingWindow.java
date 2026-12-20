package com.cybnexis.dsa;

import java.time.Instant;

/**
 * Sliding time window backed by a CyberQueue of Instants.
 * Records timestamps and evicts those outside the window on every operation.
 *
 * Used for: BruteForceDetector, PortScanDetector, DDoSDetector.
 * Not thread-safe; detectors confine each instance to the engine worker thread.
 *
 * Example:
 *   SlidingWindow w = new SlidingWindow(60);  // 60-second window
 *   w.add();
 *   if (w.count() >= 5) { alert! }
 */
public class SlidingWindow {

    private final CyberQueue<Long> timestamps;  // epoch milliseconds
    private final long windowMillis;
    private long lastTimestamp;
    private boolean hasLastTimestamp;

    /**
     * @param windowSeconds size of the sliding window in seconds
     */
    public SlidingWindow(long windowSeconds) {
        if (windowSeconds <= 0) throw new IllegalArgumentException("windowSeconds must be positive");
        this.windowMillis = Math.multiplyExact(windowSeconds, 1000L);
        this.timestamps   = new CyberQueue<>();
    }

    /** Record an event at the current time. */
    public void add() {
        add(Instant.now().toEpochMilli());
    }

    /** Record an event at the given epoch-millisecond time. */
    public void add(long epochMillis) {
        if (hasLastTimestamp && epochMillis < lastTimestamp) {
            throw new IllegalArgumentException("Timestamps must be nondecreasing");
        }
        timestamps.enqueue(epochMillis);
        lastTimestamp = epochMillis;
        hasLastTimestamp = true;
        evictOld(epochMillis);
    }

    /** Return number of events within the window (evicts stale first). */
    public int count() {
        return count(Instant.now().toEpochMilli());
    }

    /** Return the number of events active at the supplied epoch-millisecond time. */
    public int count(long nowMillis) {
        evictOld(nowMillis);
        return timestamps.size();
    }

    /** True if the event count has reached or exceeded the threshold. */
    public boolean isThresholdReached(int threshold) {
        if (threshold <= 0) throw new IllegalArgumentException("threshold must be positive");
        return count() >= threshold;
    }

    /** Remove timestamps that fall outside the current window. */
    private void evictOld(long nowMillis) {
        while (!timestamps.isEmpty()) {
            long front = timestamps.peek();
            if (nowMillis - front > windowMillis) timestamps.dequeue();
            else break;
        }
    }

    public void clear() {
        timestamps.clear();
        hasLastTimestamp = false;
        lastTimestamp = 0;
    }

    public long getWindowMillis() { return windowMillis; }
}
