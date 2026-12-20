package com.cybnexis.service;

import com.cybnexis.dsa.CyberMaxHeap;
import com.cybnexis.dsa.CyberMinHeap;
import com.cybnexis.model.Alert;
import com.cybnexis.model.Detection;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.repository.AlertRepository;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Manages the alert lifecycle.
 * Uses:
 *   CyberMaxHeap — serves the most severe unacknowledged alert first (O(1) peek)
 *   CyberMinHeap — surfaces the oldest unacknowledged alert (O(1) peek)
 */
public class AlertService {

    private final AlertRepository repo;
    private final Object heapLock = new Object();
    private boolean initialized;

    // DSA: MaxHeap by severity level
    private final CyberMaxHeap<Alert> severityHeap;
    // DSA: MinHeap by creation time (oldest first)
    private final CyberMinHeap<Alert> timeHeap;

    public AlertService(AlertRepository repo) {
        this.repo = repo;
        this.severityHeap = new CyberMaxHeap<>((a, b) ->
                Integer.compare(a.getSeverity().getLevel(), b.getSeverity().getLevel()));
        this.timeHeap = new CyberMinHeap<>((a, b) -> {
            if (a.getCreatedAt() == null) return -1;
            if (b.getCreatedAt() == null) return  1;
            return a.getCreatedAt().compareTo(b.getCreatedAt());
        });
    }

    public void initialize() throws SQLException {
        List<Alert> open = repo.findByStatus(AlertStatus.NEW);
        synchronized (heapLock) {
            if (initialized) return;
            for (Alert a : open) {
                severityHeap.insert(a);
                timeHeap.insert(a);
            }
            initialized = true;
        }
    }

    // ── Create ────────────────────────────────────────────────
    public Alert createFromDetection(Detection detection) throws SQLException {
        synchronized (heapLock) {
            Alert alert = new Alert();
            alert.setDetectionId(detection.getId());
            alert.setSourceIp(detection.getSourceIp());
            alert.setTitle(buildTitle(detection));
            alert.setDescription(detection.getDescription());
            alert.setSeverity(detection.getSeverity());
            alert.setStatus(AlertStatus.NEW);
            alert.setCreatedAt(LocalDateTime.now());
            alert.setUpdatedAt(LocalDateTime.now());
            repo.save(alert);
            severityHeap.insert(alert);
            timeHeap.insert(alert);
            return alert;
        }
    }

    private String buildTitle(Detection d) {
        switch (d.getDetectorType()) {
            case Detection.BRUTE_FORCE:   return "Potential Brute-Force from " + d.getSourceIp();
            case Detection.PORT_SCAN:     return "Potential Port Scan from " + d.getSourceIp();
            case Detection.DDOS:          return "Potential Flooding Pattern from " + d.getSourceIp();
            case Detection.SQL_INJECTION: return "Potential SQL Injection from " + d.getSourceIp();
            case Detection.SUSPICIOUS_IP: return "Suspicious IP Activity: " + d.getSourceIp();
            case Detection.ACCESS_POLICY: return "Access Policy Violation from " + d.getSourceIp();
            default:                      return "Security Alert from " + d.getSourceIp();
        }
    }

    // ── DSA access ────────────────────────────────────────────
    /** O(1) — peek at highest-severity open alert */
    public Alert peekHighestSeverity() {
        synchronized (heapLock) {
            return severityHeap.isEmpty() ? null : severityHeap.peekMax();
        }
    }

    /** O(log n) — extract highest-severity open alert */
    public Alert extractHighestSeverity() {
        synchronized (heapLock) {
            if (severityHeap.isEmpty()) return null;
            Alert alert = severityHeap.extractMax();
            timeHeap.removeIf(candidate -> candidate.getId() == alert.getId());
            return alert;
        }
    }

    /** O(1) — peek at oldest unacknowledged alert */
    public Alert peekOldest() {
        synchronized (heapLock) {
            return timeHeap.isEmpty() ? null : timeHeap.peekMin();
        }
    }

    // ── Status management ─────────────────────────────────────
    public void acknowledge(long alertId) throws SQLException {
        updateStatus(alertId, AlertStatus.ACKNOWLEDGED);
    }

    public void linkToIncident(long alertId) throws SQLException {
        updateStatus(alertId, AlertStatus.LINKED);
    }

    public void close(long alertId) throws SQLException {
        updateStatus(alertId, AlertStatus.CLOSED);
    }

    /** Remove an alert from the in-memory heaps after a database transaction has
     *  completed it. This does not perform a second database write. */
    public void removeFromHeaps(long alertId) {
        synchronized (heapLock) {
            severityHeap.removeIf(alert -> alert.getId() == alertId);
            timeHeap.removeIf(alert -> alert.getId() == alertId);
        }
    }

    // ── Queries ───────────────────────────────────────────────
    public List<Alert> getAll()                     throws SQLException { return repo.findAll(); }
    public List<Alert> getByStatus(AlertStatus s)   throws SQLException { return repo.findByStatus(s); }
    public List<Alert> getBySeverity(Severity sev)  throws SQLException { return repo.findBySeverity(sev); }
    public List<Alert> getBySourceIp(String ip)     throws SQLException { return repo.findBySourceIp(ip); }
    public long countNew()                          throws SQLException { return repo.countByStatus(AlertStatus.NEW); }
    public long countBySeverity(Severity sev)        throws SQLException { return repo.countBySeverity(sev); }
    public long countTotal()                        throws SQLException { return repo.countTotal(); }

    public int heapSize() {
        synchronized (heapLock) { return severityHeap.size(); }
    }

    private void updateStatus(long alertId, AlertStatus status) throws SQLException {
        synchronized (heapLock) {
            repo.updateStatus(alertId, status);
            severityHeap.removeIf(alert -> alert.getId() == alertId);
            timeHeap.removeIf(alert -> alert.getId() == alertId);
        }
    }
}
