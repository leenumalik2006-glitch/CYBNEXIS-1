package com.cybnexis.model;

import com.cybnexis.model.enums.Protocol;
import java.time.LocalDateTime;

public class NetworkEvent {
    private long id;
    private String sourceIp;
    private String destIp;
    private int sourcePort;
    private int destPort;
    private Protocol protocol;
    private String eventType;
    private String requestDetail;
    private String scenarioName;
    private boolean simulated = true;
    private LocalDateTime timestamp;

    public NetworkEvent() {
        this.timestamp = LocalDateTime.now();
    }

    public NetworkEvent(String sourceIp, String destIp, int sourcePort, int destPort,
                        Protocol protocol, String eventType, String requestDetail, String scenarioName) {
        this();
        this.sourceIp      = sourceIp;
        this.destIp        = destIp;
        this.sourcePort    = sourcePort;
        this.destPort      = destPort;
        this.protocol      = protocol;
        this.eventType     = eventType;
        this.requestDetail = requestDetail;
        this.scenarioName  = scenarioName;
    }

    // ── Getters & Setters ─────────────────────────────────────
    public long getId()                      { return id; }
    public void setId(long id)               { this.id = id; }

    public String getSourceIp()              { return sourceIp; }
    public void setSourceIp(String v)        { this.sourceIp = v; }

    public String getDestIp()                { return destIp; }
    public void setDestIp(String v)          { this.destIp = v; }

    public int getSourcePort()               { return sourcePort; }
    public void setSourcePort(int v)         { this.sourcePort = v; }

    public int getDestPort()                 { return destPort; }
    public void setDestPort(int v)           { this.destPort = v; }

    public Protocol getProtocol()            { return protocol; }
    public void setProtocol(Protocol v)      { this.protocol = v; }

    public String getEventType()             { return eventType; }
    public void setEventType(String v)       { this.eventType = v; }

    public String getRequestDetail()         { return requestDetail; }
    public void setRequestDetail(String v)   { this.requestDetail = v; }

    public String getScenarioName()          { return scenarioName; }
    public void setScenarioName(String v)    { this.scenarioName = v; }

    public boolean isSimulated()              { return simulated; }
    public void setSimulated(boolean value)   { this.simulated = value; }

    public LocalDateTime getTimestamp()      { return timestamp; }
    public void setTimestamp(LocalDateTime v){ this.timestamp = v; }

    @Override
    public String toString() {
        return String.format("[Event id=%d src=%s:%d dst=%s:%d %s %s]",
                id, sourceIp, sourcePort, destIp, destPort, protocol, eventType);
    }
}
