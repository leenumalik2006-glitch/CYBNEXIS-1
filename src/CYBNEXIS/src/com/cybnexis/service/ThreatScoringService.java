package com.cybnexis.service;

import com.cybnexis.config.AppConfig;
import com.cybnexis.dsa.CyberBST;
import com.cybnexis.dsa.CyberMaxHeap;
import com.cybnexis.model.Detection;
import com.cybnexis.model.IPRecord;
import com.cybnexis.model.enums.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Computes weighted threat scores and maintains ranked lists.
 *
 * Score = (freqWeight * freqScore)
 *       + (sevWeight  * sevScore)
 *       + (repWeight  * repScore)
 *       + (catWeight  * catScore)
 *   mapped to [0, 100]
 *
 * Uses:
 *   CyberMaxHeap — O(1) access to highest-scoring detection
 *   CyberBST     — ordered storage for range queries and sorted listing
 */
public class ThreatScoringService {

    // Scored record for DSA structures
    public static class ScoredDetection {
        public final Detection detection;
        public final double    totalScore;
        public final Severity  classification;

        public ScoredDetection(Detection d, double score, Severity cls) {
            this.detection      = d;
            this.totalScore     = score;
            this.classification = cls;
        }
    }

    private final double wFreq;
    private final double wSev;
    private final double wRep;
    private final double wCat;
    private final double threshCrit;
    private final double threshHigh;
    private final double threshMed;

    // DSA: MaxHeap ordered by totalScore (highest priority = highest score)
    private final CyberMaxHeap<ScoredDetection> maxHeap;
    // DSA: BST ordered by totalScore for range queries
    private final CyberBST<ScoredDetection>     bst;

    private final IPReputationService reputationService;

    public ThreatScoringService(IPReputationService reputationService) {
        this.reputationService = reputationService;
        AppConfig cfg = AppConfig.getInstance();
        wFreq      = cfg.getWeightFrequency();
        wSev       = cfg.getWeightSeverity();
        wRep       = cfg.getWeightReputation();
        wCat       = cfg.getWeightCategory();
        threshCrit = cfg.getClassifyCritical();
        threshHigh = cfg.getClassifyHigh();
        threshMed  = cfg.getClassifyMedium();

        Comparator<ScoredDetection> byScore = Comparator.comparingDouble(sd -> sd.totalScore);
        maxHeap = new CyberMaxHeap<>((a, b) -> Double.compare(a.totalScore, b.totalScore));
        bst     = new CyberBST<>(byScore);
    }

    // ── Scoring ───────────────────────────────────────────────
    public ScoredDetection score(Detection detection) {
        double freqScore = normalise(detection.getRawScore());
        double sevScore  = severityScore(detection.getSeverity());
        double repScore  = reputationScore(detection.getSourceIp());
        double catScore  = categoryScore(detection.getDetectorType());

        double total = (wFreq * freqScore) + (wSev * sevScore)
                     + (wRep  * repScore)  + (wCat * catScore);
        total = Math.min(100, Math.max(0, total));

        Severity classification = classify(total);

        ScoredDetection sd = new ScoredDetection(detection, total, classification);

        // Store in both DSA structures
        maxHeap.insert(sd);
        bst.insert(sd);

        return sd;
    }

    // ── DSA access ────────────────────────────────────────────
    /** O(1) — peek at the highest-scored detection without removing */
    public ScoredDetection peekTopThreat() {
        return maxHeap.isEmpty() ? null : maxHeap.peekMax();
    }

    /** O(log n) — extract highest-scored detection */
    public ScoredDetection extractTopThreat() {
        return maxHeap.isEmpty() ? null : maxHeap.extractMax();
    }

    /** Range query via BST — returns all threats with score >= minScore */
    public List<ScoredDetection> getAboveScore(double minScore) {
        ScoredDetection lowBound = new ScoredDetection(null, minScore, Severity.LOW);
        ScoredDetection highBound = new ScoredDetection(null, 100.0, Severity.CRITICAL);
        return bst.rangeQuery(lowBound, highBound);
    }

    /** All detections ordered by score (ascending) from BST in-order */
    public List<ScoredDetection> getAllOrdered() {
        return bst.inOrder();
    }

    /** Snapshot of heap for display */
    public List<ScoredDetection> getHeapSnapshot() {
        return new ArrayList<>(maxHeap.toList());
    }

    public int heapSize() { return maxHeap.size(); }
    public int bstSize()  { return bst.size(); }

    // ── Sub-scores ────────────────────────────────────────────
    private double normalise(double raw) { return Math.min(100, Math.max(0, raw)); }

    private double severityScore(Severity sev) {
        switch (sev) {
            case CRITICAL: return 100;
            case HIGH:     return 75;
            case MEDIUM:   return 50;
            default:       return 25;
        }
    }

    private double reputationScore(String ip) {
        IPRecord r = reputationService.getRecord(ip);
        return r == null ? 50 : r.getReputationScore();
    }

    private double categoryScore(String detectorType) {
        switch (detectorType) {
            case Detection.SQL_INJECTION: return 80;
            case Detection.BRUTE_FORCE:   return 70;
            case Detection.DDOS:          return 90;
            case Detection.PORT_SCAN:     return 60;
            case Detection.SUSPICIOUS_IP: return 75;
            case Detection.ACCESS_POLICY: return 65;
            default: return 50;
        }
    }

    private Severity classify(double score) {
        if (score >= threshCrit) return Severity.CRITICAL;
        if (score >= threshHigh) return Severity.HIGH;
        if (score >= threshMed)  return Severity.MEDIUM;
        return Severity.LOW;
    }
}
