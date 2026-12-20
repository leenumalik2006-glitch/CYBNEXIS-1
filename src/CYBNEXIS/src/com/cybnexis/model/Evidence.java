package com.cybnexis.model;

import java.time.LocalDateTime;

public class Evidence {
    private long id;
    private long incidentId;
    private String title;
    private String description;
    private Long sourceEventId;
    private String filePath;
    private String sha256Hash;
    private LocalDateTime collectedAt;
    private Integer collectedBy;

    public Evidence() {
        this.collectedAt = LocalDateTime.now();
    }

    // ── Getters & Setters ─────────────────────────────────────
    public long getId()                         { return id; }
    public void setId(long id)                  { this.id = id; }

    public long getIncidentId()                 { return incidentId; }
    public void setIncidentId(long v)           { this.incidentId = v; }

    public String getTitle()                    { return title; }
    public void setTitle(String v)              { this.title = v; }

    public String getDescription()              { return description; }
    public void setDescription(String v)        { this.description = v; }

    public Long getSourceEventId()              { return sourceEventId; }
    public void setSourceEventId(Long v)        { this.sourceEventId = v; }

    public String getFilePath()                 { return filePath; }
    public void setFilePath(String v)           { this.filePath = v; }

    public String getSha256Hash()               { return sha256Hash; }
    public void setSha256Hash(String v)         { this.sha256Hash = v; }

    public LocalDateTime getCollectedAt()       { return collectedAt; }
    public void setCollectedAt(LocalDateTime v) { this.collectedAt = v; }

    public Integer getCollectedBy()             { return collectedBy; }
    public void setCollectedBy(Integer v)       { this.collectedBy = v; }
}
