package com.cybnexis.detection;
import java.util.List;

import com.cybnexis.dsa.CyberLinkedList;
import com.cybnexis.model.Detection;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.IPStatus;
import com.cybnexis.model.enums.Severity;

import com.cybnexis.config.AppConfig;
import com.cybnexis.util.BoundedLinkedHashMap;

import java.util.logging.Logger;

/**
 * Detects suspicious IPs based on local reputation lists and historical events.
 * Uses a HashMap<IP, CyberLinkedList<eventSummary>> to track per-IP history.
 */
public class SuspiciousIPDetector {

    private static final Logger LOG = Logger.getLogger(SuspiciousIPDetector.class.getName());
    private static final int HISTORY_MAX = 50; // max events kept per IP

    // Per-IP event history (custom LinkedList)
    private final BoundedLinkedHashMap<String, CyberLinkedList<String>> ipHistory;
    // Known bad IPs loaded from reputation service
    private final BoundedLinkedHashMap<String, IPStatus> reputationCache;

    public SuspiciousIPDetector() {
        this(AppConfig.getInstance().getDetectorMaxTrackedIps());
    }

    public SuspiciousIPDetector(int maxTrackedIps) {
        this.ipHistory = new BoundedLinkedHashMap<>(maxTrackedIps);
        this.reputationCache = new BoundedLinkedHashMap<>(maxTrackedIps);
    }

    public void updateReputation(String ip, IPStatus status) {
        long previousEvictions = reputationCache.getEvictionCount();
        reputationCache.put(ip, status);
        if (reputationCache.getEvictionCount() != previousEvictions) {
            LOG.warning("Suspicious-IP reputation cache capacity reached; least-recent source entry evicted.");
        }
    }

    public Detection analyse(NetworkEvent event) {
        String ip = event.getSourceIp();

        // Maintain history
        long previousEvictions = ipHistory.getEvictionCount();
        CyberLinkedList<String> history = ipHistory.computeIfAbsent(ip, k -> new CyberLinkedList<>());
        if (ipHistory.getEvictionCount() != previousEvictions) {
            LOG.warning("Suspicious-IP history capacity reached; least-recent source history evicted.");
        }
        history.addLast(event.getEventType() + "@" + event.getTimestamp());
        if (history.size() > HISTORY_MAX) history.removeFirst();

        IPStatus status = reputationCache.getOrDefault(ip, IPStatus.NEUTRAL);

        if (status == IPStatus.BLOCKED || status == IPStatus.FLAGGED) {
            int historyCount = history.size();
            Detection d = new Detection();
            d.setEventId(event.getId());
            d.setSourceIp(ip);
            d.setDetectorType(Detection.SUSPICIOUS_IP);
            d.setMatchedSignature("IP_STATUS=" + status.name());
            d.setDescription(String.format(
                "Activity from %s IP %s. %d events recorded in history. Status: %s.",
                status.name().toLowerCase(), ip, historyCount, status.getLabel()));
            d.setSeverity(status == IPStatus.BLOCKED ? Severity.CRITICAL : Severity.HIGH);
            d.setRawScore(status == IPStatus.BLOCKED ? 90 : 70);
            return d;
        }
        return null;
    }

    public CyberLinkedList<String> getHistory(String ip) {
        CyberLinkedList<String> copy = new CyberLinkedList<>();
        CyberLinkedList<String> history = ipHistory.get(ip);
        if (history != null) for (String item : history) copy.addLast(item);
        return copy;
    }

    public void resetAll() { ipHistory.clear(); }
    public int trackedSourceCount() { return ipHistory.size(); }
}
