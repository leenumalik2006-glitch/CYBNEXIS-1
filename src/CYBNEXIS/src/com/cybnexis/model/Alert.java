package com.cybnexis.model;

import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.Severity;
import java.time.LocalDateTime;

public class Alert implements Comparable<Alert> {
    private long id;
    private long detectionId;
    private String sourceIp;
    private String title;
    private String description;
    private Severity severity;
    private AlertStatus status;
    private Integer assignedTo;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public Alert() {
        this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
        this.status    = AlertStatus.NEW;
        this.severity  = Severity.LOW;
    }

    /** Natural ordering: highest severity first (for MaxHeap comparison) */
    @Override
    public int compareTo(Alert other) {
        return Integer.compare(other.severity.getLevel(), this.severity.getLevel());
    }

    // ── Getters & Setters ─────────────────────────────────────
    public long getId()                         { return id; }
    public void setId(long id)                  { this.id = id; }

    public long getDetectionId()                { return detectionId; }
    public void setDetectionId(long v)          { this.detectionId = v; }

    public String getSourceIp()                 { return sourceIp; }
    public void setSourceIp(String v)           { this.sourceIp = v; }

    public String getTitle()                    { return title; }
    public void setTitle(String v)              { this.title = v; }

    public String getDescription()              { return description; }
    public void setDescription(String v)        { this.description = v; }

    public Severity getSeverity()               { return severity; }
    public void setSeverity(Severity v)         { this.severity = v; }

    public AlertStatus getStatus()              { return status; }
    public void setStatus(AlertStatus v)        { this.status = v; }

    public Integer getAssignedTo()              { return assignedTo; }
    public void setAssignedTo(Integer v)        { this.assignedTo = v; }

    public LocalDateTime getCreatedAt()         { return createdAt; }
    public void setCreatedAt(LocalDateTime v)   { this.createdAt = v; }

    public LocalDateTime getUpdatedAt()         { return updatedAt; }
    public void setUpdatedAt(LocalDateTime v)   { this.updatedAt = v; }
}
