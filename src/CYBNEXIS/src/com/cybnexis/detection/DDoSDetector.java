package com.cybnexis.detection;

import com.cybnexis.config.AppConfig;
import com.cybnexis.dsa.SlidingWindow;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.util.BoundedLinkedHashMap;

import java.util.logging.Logger;

/**
 * Detects DDoS-like flooding patterns.
 * Monitors per-source request rate and overall total request rate.
 *
 * NOTE: Pattern-based detection on simulated events only.
 * Does not guarantee detection of real distributed attacks.
 */
public class DDoSDetector {

    private static final Logger LOG = Logger.getLogger(DDoSDetector.class.getName());
    private final int  singleThreshold;
    private final int globalThreshold;
    private final long singleWindowSecs;

    // Per-source sliding windows
    private final BoundedLinkedHashMap<String, SlidingWindow> sourceWindows;
    private final BoundedLinkedHashMap<String, Integer> lastFiredSourceCount;
    // Global window for total traffic
    private final SlidingWindow globalWindow;
    private int lastFiredGlobalCount;

    public DDoSDetector() {
        this(AppConfig.getInstance().getDDoSSingleThreshold(),
                AppConfig.getInstance().getDDoSTotalThreshold(),
                AppConfig.getInstance().getDDoSSingleWindowSecs());
    }

    public DDoSDetector(int singleThreshold, int globalThreshold, long windowSeconds) {
        this(singleThreshold, globalThreshold, windowSeconds,
                AppConfig.getInstance().getDetectorMaxTrackedIps());
    }

    public DDoSDetector(int singleThreshold, int globalThreshold, long windowSeconds, int maxTrackedIps) {
        if (singleThreshold <= 0 || globalThreshold <= 0) {
            throw new IllegalArgumentException("DDoS thresholds must be positive");
        }
        if (windowSeconds <= 0) throw new IllegalArgumentException("windowSeconds must be positive");
        this.sourceWindows = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.lastFiredSourceCount = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.singleThreshold = singleThreshold;
        this.globalThreshold = globalThreshold;
        this.singleWindowSecs = windowSeconds;
        this.globalWindow     = new SlidingWindow(singleWindowSecs);
    }

    public Detection analyse(NetworkEvent event) {
        String ip = event.getSourceIp();
        long eventTime = DetectorTime.epochMillis(event);

        long previousEvictions = sourceWindows.getEvictionCount();
        SlidingWindow sourceWindow = sourceWindows.computeIfAbsent(ip, k -> new SlidingWindow(singleWindowSecs));
        if (sourceWindows.getEvictionCount() != previousEvictions) {
            LOG.warning("DDoS source-state capacity reached; least-recent source state evicted.");
        }
        sourceWindow.add(eventTime);
        globalWindow.add(eventTime);

        int sourceCount = sourceWindow.count(eventTime);
        int totalCount  = globalWindow.count(eventTime);

        boolean singleExceeded = sourceCount >= singleThreshold;
        int lastSource = lastFiredSourceCount.getOrDefault(ip, 0);
        if (!singleExceeded || (lastSource > 0 && sourceCount < lastSource)) {
            lastFiredSourceCount.remove(ip);
            lastSource = 0;
        }
        boolean sourceShouldFire = singleExceeded
                && (lastSource == 0 || sourceCount >= lastSource + singleThreshold);

        boolean globalExceeded = totalCount >= globalThreshold;
        if (!globalExceeded || (lastFiredGlobalCount > 0 && totalCount < lastFiredGlobalCount)) {
            lastFiredGlobalCount = 0;
        }
        boolean globalShouldFire = globalExceeded
                && (lastFiredGlobalCount == 0 || totalCount >= lastFiredGlobalCount + globalThreshold);

        if (sourceShouldFire || globalShouldFire) {
            if (sourceShouldFire) lastFiredSourceCount.put(ip, sourceCount);
            if (globalShouldFire) lastFiredGlobalCount = totalCount;
            int triggerCount = sourceShouldFire ? sourceCount : totalCount;
            int triggerThreshold = sourceShouldFire ? singleThreshold : globalThreshold;
            Detection d = new Detection();
            d.setEventId(event.getId());
            d.setSourceIp(ip);
            d.setDetectorType(Detection.DDOS);
            d.setMatchedSignature((sourceShouldFire ? "SOURCE_RATE=" : "GLOBAL_RATE=")
                    + triggerCount + "/window");
            d.setDescription(String.format(
                "Potential flooding pattern: %s sent %d requests within %d seconds " +
                "(single-source threshold: %d, global threshold: %d). Total traffic in window: %d requests. " +
                "Pattern-based detection on simulated events only.",
                ip, sourceCount, singleWindowSecs, singleThreshold, globalThreshold, totalCount));
            d.setSeverity(triggerCount >= triggerThreshold * 3 ? Severity.CRITICAL
                        : triggerCount >= triggerThreshold * 2 ? Severity.HIGH
                        : Severity.MEDIUM);
            d.setRawScore(Math.min(100, (double) triggerCount / triggerThreshold * 50));
            return d;
        }
        return null;
    }

    public void resetAll() {
        sourceWindows.clear();
        lastFiredSourceCount.clear();
        globalWindow.clear();
        lastFiredGlobalCount = 0;
    }

    public int trackedSourceCount() { return sourceWindows.size(); }
}
