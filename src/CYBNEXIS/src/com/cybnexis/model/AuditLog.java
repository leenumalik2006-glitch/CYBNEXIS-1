package com.cybnexis.model;

import java.time.LocalDateTime;

public class AuditLog {
    private long id;
    private Integer userId;
    private String username;
    private String action;
    private String targetType;
    private String targetId;
    private String detail;
    private String ipAddress;
    private LocalDateTime timestamp;

    public AuditLog() {
        this.timestamp = LocalDateTime.now();
    }

    public AuditLog(String username, String action, String detail) {
        this();
        this.username = username;
        this.action   = action;
        this.detail   = detail;
    }

    public long getId()                         { return id; }
    public void setId(long id)                  { this.id = id; }

    public Integer getUserId()                  { return userId; }
    public void setUserId(Integer v)            { this.userId = v; }

    public String getUsername()                 { return username; }
    public void setUsername(String v)           { this.username = v; }

    public String getAction()                   { return action; }
    public void setAction(String v)             { this.action = v; }

    public String getTargetType()               { return targetType; }
    public void setTargetType(String v)         { this.targetType = v; }

    public String getTargetId()                 { return targetId; }
    public void setTargetId(String v)           { this.targetId = v; }

    public String getDetail()                   { return detail; }
    public void setDetail(String v)             { this.detail = v; }

    public String getIpAddress()                { return ipAddress; }
    public void setIpAddress(String v)          { this.ipAddress = v; }

    public LocalDateTime getTimestamp()         { return timestamp; }
    public void setTimestamp(LocalDateTime v)   { this.timestamp = v; }
}
