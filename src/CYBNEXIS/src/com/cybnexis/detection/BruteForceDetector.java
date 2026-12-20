package com.cybnexis.detection;

import com.cybnexis.config.AppConfig;
import com.cybnexis.dsa.SlidingWindow;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.util.BoundedLinkedHashMap;

import java.util.logging.Logger;

/**
 * Detects brute-force login attempts.
 * Uses a SlidingWindow per source IP to count FAILED_LOGIN events
 * within the configured time window.
 */
public class BruteForceDetector {

    private static final Logger LOG = Logger.getLogger(BruteForceDetector.class.getName());
    private final int threshold;
    private final long windowSeconds;

    // HashMap<sourceIP, SlidingWindow>
    private final BoundedLinkedHashMap<String, SlidingWindow> windowMap;
    // Track last count at which we fired, to avoid flooding alerts on every event above threshold
    private final BoundedLinkedHashMap<String, Integer> lastFiredCount;

    public BruteForceDetector() {
        this(AppConfig.getInstance().getBruteForceThreshold(),
                AppConfig.getInstance().getBruteForceWindowSecs());
    }

    public BruteForceDetector(int threshold, long windowSeconds) {
        this(threshold, windowSeconds, AppConfig.getInstance().getDetectorMaxTrackedIps());
    }

    public BruteForceDetector(int threshold, long windowSeconds, int maxTrackedIps) {
        if (threshold <= 0) throw new IllegalArgumentException("threshold must be positive");
        if (windowSeconds <= 0) throw new IllegalArgumentException("windowSeconds must be positive");
        this.threshold = threshold;
        this.windowSeconds = windowSeconds;
        this.windowMap = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.lastFiredCount = new BoundedLinkedHashMap<>(maxTrackedIps);
    }

    /**
     * Analyse an event. Returns a Detection if brute-force detected, null otherwise.
     */
    public Detection analyse(NetworkEvent event) {
        if (!"FAILED_LOGIN".equals(event.getEventType())) return null;

        String ip = event.getSourceIp();
        long previousEvictions = windowMap.getEvictionCount();
        SlidingWindow window = windowMap.computeIfAbsent(ip, k -> new SlidingWindow(windowSeconds));
        if (windowMap.getEvictionCount() != previousEvictions) {
            LOG.warning("Brute-force state capacity reached; least-recent source state evicted.");
        }
        long eventTime = DetectorTime.epochMillis(event);
        window.add(eventTime);

        int count = window.count(eventTime);
        // Only fire when threshold is first crossed or count escalates by >= threshold steps
        // This prevents flooding: one alert per threshold crossing, not one per event.
        int lastFired = lastFiredCount.getOrDefault(ip, 0);
        if (count < threshold || (lastFired > 0 && count < lastFired)) {
            lastFiredCount.remove(ip);
            lastFired = 0;
        }
        boolean shouldFire = count >= threshold && (lastFired == 0 || count >= lastFired + threshold);
        if (shouldFire) {
            lastFiredCount.put(ip, count);
            Detection d = new Detection();
            d.setEventId(event.getId());
            d.setSourceIp(ip);
            d.setDetectorType(Detection.BRUTE_FORCE);
            d.setMatchedSignature("FAILED_LOGIN x" + count);
            d.setDescription(String.format(
                "Potential brute-force: %d failed login attempts from %s within %d seconds (threshold: %d).",
                count, ip, windowSeconds, threshold));
            d.setSeverity(count >= threshold * 3 ? Severity.CRITICAL
                        : count >= threshold * 2 ? Severity.HIGH
                        : Severity.MEDIUM);
            d.setRawScore(Math.min(100, count * 10));
            return d;
        }
        return null;
    }

    public void reset(String ip) {
        SlidingWindow w = windowMap.get(ip);
        if (w != null) w.clear();
        lastFiredCount.remove(ip);
    }

    public void resetAll() { windowMap.clear(); lastFiredCount.clear(); }
    public int trackedSourceCount() { return windowMap.size(); }
}
