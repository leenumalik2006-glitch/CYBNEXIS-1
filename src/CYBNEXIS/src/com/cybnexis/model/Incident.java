package com.cybnexis.model;

import com.cybnexis.model.enums.IncidentStatus;
import com.cybnexis.model.enums.Severity;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class Incident {
    private long id;
    private String title;
    private String description;
    private Severity severity;
    private IncidentStatus status;
    private Integer investigatorId;
    private String resolutionNotes;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
    private List<Alert> linkedAlerts = new ArrayList<>();

    public Incident() {
        this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
        this.status    = IncidentStatus.OPEN;
        this.severity  = Severity.MEDIUM;
    }

    // ── Getters & Setters ─────────────────────────────────────
    public long getId()                             { return id; }
    public void setId(long id)                      { this.id = id; }

    public String getTitle()                        { return title; }
    public void setTitle(String v)                  { this.title = v; }

    public String getDescription()                  { return description; }
    public void setDescription(String v)            { this.description = v; }

    public Severity getSeverity()                   { return severity; }
    public void setSeverity(Severity v)             { this.severity = v; }

    public IncidentStatus getStatus()               { return status; }
    public void setStatus(IncidentStatus v)         { this.status = v; }

    public Integer getInvestigatorId()              { return investigatorId; }
    public void setInvestigatorId(Integer v)        { this.investigatorId = v; }

    public String getResolutionNotes()              { return resolutionNotes; }
    public void setResolutionNotes(String v)        { this.resolutionNotes = v; }

    public LocalDateTime getCreatedAt()             { return createdAt; }
    public void setCreatedAt(LocalDateTime v)       { this.createdAt = v; }

    public LocalDateTime getUpdatedAt()             { return updatedAt; }
    public void setUpdatedAt(LocalDateTime v)       { this.updatedAt = v; }

    public List<Alert> getLinkedAlerts()            { return linkedAlerts; }
    public void setLinkedAlerts(List<Alert> v)      { this.linkedAlerts = v; }
    public void addLinkedAlert(Alert a)             { this.linkedAlerts.add(a); }
}
