package com.cybnexis.model;

import java.time.LocalDateTime;

public class BlocklistEntry {
    private int id;
    private String ipAddress;
    private String reason;
    private Integer addedBy;
    private LocalDateTime addedAt;
    private LocalDateTime removedAt;
    private boolean active;

    public BlocklistEntry() {
        this.addedAt = LocalDateTime.now();
        this.active  = true;
    }

    public int getId()                           { return id; }
    public void setId(int id)                    { this.id = id; }

    public String getIpAddress()                 { return ipAddress; }
    public void setIpAddress(String v)           { this.ipAddress = v; }

    public String getReason()                    { return reason; }
    public void setReason(String v)              { this.reason = v; }

    public Integer getAddedBy()                  { return addedBy; }
    public void setAddedBy(Integer v)            { this.addedBy = v; }

    public LocalDateTime getAddedAt()            { return addedAt; }
    public void setAddedAt(LocalDateTime v)      { this.addedAt = v; }

    public LocalDateTime getRemovedAt()          { return removedAt; }
    public void setRemovedAt(LocalDateTime v)    { this.removedAt = v; }

    public boolean isActive()                    { return active; }
    public void setActive(boolean v)             { this.active = v; }
}
