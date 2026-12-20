package com.cybnexis.detection;

import com.cybnexis.config.AppConfig;
import com.cybnexis.dsa.SlidingWindow;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.model.enums.Protocol;
import com.cybnexis.util.BoundedLinkedHashMap;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Detects port-scan behaviour.
 * Tracks distinct destination ports per source IP within a sliding time window.
 * Many distinct ports in rapid succession → scan-like behaviour.
 */
public class PortScanDetector {

    private static final Logger LOG = Logger.getLogger(PortScanDetector.class.getName());
    private final int threshold;
    private final long windowSeconds;

    // HashMap<sourceIP, SlidingWindow of port-contact timestamps>
    private final BoundedLinkedHashMap<String, SlidingWindow> windowMap;
    // Per-source last-seen timestamp per destination port.
    private final BoundedLinkedHashMap<String, HashMap<Integer, Long>> portTimes;
    // Last distinct-port count at which an alert was fired (avoid flooding)
    private final BoundedLinkedHashMap<String, Integer> lastFiredCount;

    public PortScanDetector() {
        this(AppConfig.getInstance().getPortScanThreshold(),
                AppConfig.getInstance().getPortScanWindowSecs());
    }

    public PortScanDetector(int threshold, long windowSeconds) {
        this(threshold, windowSeconds, AppConfig.getInstance().getDetectorMaxTrackedIps());
    }

    public PortScanDetector(int threshold, long windowSeconds, int maxTrackedIps) {
        if (threshold <= 0) throw new IllegalArgumentException("threshold must be positive");
        if (windowSeconds <= 0) throw new IllegalArgumentException("windowSeconds must be positive");
        this.threshold = threshold;
        this.windowSeconds = windowSeconds;
        this.windowMap = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.portTimes = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.lastFiredCount = new BoundedLinkedHashMap<>(maxTrackedIps);
    }

    public Detection analyse(NetworkEvent event) {
        // Port scans are defined here as TCP connection attempts to many ports.
        if (event.getProtocol() != Protocol.TCP || event.getDestPort() < 0 || event.getDestPort() > 65535) return null;

        String ip      = event.getSourceIp();
        int    dstPort = event.getDestPort();
        long eventTime = DetectorTime.epochMillis(event);

        long previousEvictions = windowMap.getEvictionCount();
        SlidingWindow window = windowMap.computeIfAbsent(ip, k -> new SlidingWindow(windowSeconds));
        if (windowMap.getEvictionCount() != previousEvictions) {
            LOG.warning("Port-scan state capacity reached; least-recent source state evicted.");
        }
        HashMap<Integer, Long> ports = portTimes.computeIfAbsent(ip, k -> new HashMap<>());
        window.add(eventTime);
        window.count(eventTime);
        long oldestIncluded = eventTime - window.getWindowMillis();
        Iterator<Map.Entry<Integer, Long>> iterator = ports.entrySet().iterator();
        while (iterator.hasNext()) {
            if (iterator.next().getValue() < oldestIncluded) iterator.remove();
        }
        ports.put(dstPort, eventTime);

        int distinctPorts = ports.size();
        int lastFired = lastFiredCount.getOrDefault(ip, 0);
        if (distinctPorts < threshold || (lastFired > 0 && distinctPorts < lastFired)) {
            lastFiredCount.remove(ip);
            lastFired = 0;
        }
        boolean shouldFire = distinctPorts >= threshold && (lastFired == 0 || distinctPorts >= lastFired + threshold);
        if (shouldFire) {
            lastFiredCount.put(ip, distinctPorts);
            Detection d = new Detection();
            d.setEventId(event.getId());
            d.setSourceIp(ip);
            d.setDetectorType(Detection.PORT_SCAN);
            d.setMatchedSignature("DISTINCT_PORTS=" + distinctPorts);
            d.setDescription(String.format(
                "Potential port scan: %s contacted %d distinct ports within %d seconds (threshold: %d). " +
                "Ports sampled: %s",
                ip, distinctPorts, windowSeconds, threshold, samplePorts(ports)));
            d.setSeverity(distinctPorts >= threshold * 2 ? Severity.HIGH : Severity.MEDIUM);
            d.setRawScore(Math.min(100, distinctPorts * 5));
            return d;
        }
        return null;
    }

    private String samplePorts(Map<Integer, Long> ports) {
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (int p : ports.keySet()) {
            if (count++ >= 10) { sb.append("..."); break; }
            if (sb.length() > 0) sb.append(",");
            sb.append(p);
        }
        return sb.toString();
    }

    public void resetAll() { windowMap.clear(); portTimes.clear(); lastFiredCount.clear(); }
    public int trackedSourceCount() { return windowMap.size(); }
}
