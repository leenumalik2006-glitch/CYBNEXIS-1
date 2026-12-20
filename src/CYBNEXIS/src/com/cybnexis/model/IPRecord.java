package com.cybnexis.model;

import com.cybnexis.model.enums.IPStatus;
import java.time.LocalDateTime;

public class IPRecord {
    private int id;
    private String ipAddress;
    private int reputationScore;      // 0 = clean, 100 = malicious
    private String threatCategory;
    private IPStatus status;
    private int detectionCount;
    private LocalDateTime firstSeen;
    private LocalDateTime lastSeen;
    private String notes;

    public IPRecord() {
        this.status          = IPStatus.NEUTRAL;
        this.reputationScore = 50;
        this.firstSeen       = LocalDateTime.now();
        this.lastSeen        = LocalDateTime.now();
    }

    public IPRecord(String ipAddress) {
        this();
        this.ipAddress = ipAddress;
    }

    // ── Getters & Setters ─────────────────────────────────────
    public int getId()                          { return id; }
    public void setId(int id)                   { this.id = id; }

    public String getIpAddress()                { return ipAddress; }
    public void setIpAddress(String v)          { this.ipAddress = v; }

    public int getReputationScore()             { return reputationScore; }
    public void setReputationScore(int v)       { this.reputationScore = Math.max(0, Math.min(100, v)); }

    public String getThreatCategory()           { return threatCategory; }
    public void setThreatCategory(String v)     { this.threatCategory = v; }

    public IPStatus getStatus()                 { return status; }
    public void setStatus(IPStatus v)           { this.status = v; }

    public int getDetectionCount()              { return detectionCount; }
    public void setDetectionCount(int v)        { this.detectionCount = v; }
    public void incrementDetectionCount()       { this.detectionCount++; }

    public LocalDateTime getFirstSeen()         { return firstSeen; }
    public void setFirstSeen(LocalDateTime v)   { this.firstSeen = v; }

    public LocalDateTime getLastSeen()          { return lastSeen; }
    public void setLastSeen(LocalDateTime v)    { this.lastSeen = v; }

    public String getNotes()                    { return notes; }
    public void setNotes(String v)              { this.notes = v; }
}
