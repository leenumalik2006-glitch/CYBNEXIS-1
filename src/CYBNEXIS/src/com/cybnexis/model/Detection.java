package com.cybnexis.model;

import com.cybnexis.model.enums.Severity;
import java.time.LocalDateTime;

public class Detection {
    private long id;
    private long eventId;
    private String sourceIp;
    private String detectorType;
    private String matchedSignature;
    private String description;
    private Severity severity;
    private double rawScore;
    private LocalDateTime createdAt;

    // Detector type constants
    public static final String BRUTE_FORCE    = "BRUTE_FORCE";
    public static final String PORT_SCAN      = "PORT_SCAN";
    public static final String DDOS           = "DDOS";
    public static final String SQL_INJECTION  = "SQL_INJECTION";
    public static final String SUSPICIOUS_IP  = "SUSPICIOUS_IP";
    public static final String ACCESS_POLICY  = "ACCESS_POLICY";

    public Detection() {
        this.createdAt = LocalDateTime.now();
        this.severity  = Severity.LOW;
    }

    // ── Getters & Setters ─────────────────────────────────────
    public long getId()                         { return id; }
    public void setId(long id)                  { this.id = id; }

    public long getEventId()                    { return eventId; }
    public void setEventId(long v)              { this.eventId = v; }

    public String getSourceIp()                 { return sourceIp; }
    public void setSourceIp(String v)           { this.sourceIp = v; }

    public String getDetectorType()             { return detectorType; }
    public void setDetectorType(String v)       { this.detectorType = v; }

    public String getMatchedSignature()         { return matchedSignature; }
    public void setMatchedSignature(String v)   { this.matchedSignature = v; }

    public String getDescription()              { return description; }
    public void setDescription(String v)        { this.description = v; }

    public Severity getSeverity()               { return severity; }
    public void setSeverity(Severity v)         { this.severity = v; }

    public double getRawScore()                 { return rawScore; }
    public void setRawScore(double v)           { this.rawScore = v; }

    public LocalDateTime getCreatedAt()         { return createdAt; }
    public void setCreatedAt(LocalDateTime v)   { this.createdAt = v; }
}
