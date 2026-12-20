CREATE TABLE central_alerts (
    id BIGINT NOT NULL AUTO_INCREMENT,
    detection_id BIGINT NULL,
    source_ip VARCHAR(45) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description VARCHAR(4000) NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_central_alerts PRIMARY KEY (id),
    CONSTRAINT ck_central_alert_severity
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT ck_central_alert_status
        CHECK (status IN ('NEW', 'ACKNOWLEDGED', 'LINKED', 'CLOSED'))
) ENGINE=InnoDB;

CREATE INDEX idx_central_alerts_status_created
    ON central_alerts (status, created_at DESC);
CREATE INDEX idx_central_alerts_severity_created
    ON central_alerts (severity, created_at DESC);
CREATE INDEX idx_central_alerts_source_created
    ON central_alerts (source_ip, created_at DESC);

CREATE TABLE central_incidents (
    id BIGINT NOT NULL AUTO_INCREMENT,
    title VARCHAR(255) NOT NULL,
    description VARCHAR(4000) NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    investigator_subject VARCHAR(255) NULL,
    resolution_notes VARCHAR(4000) NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_central_incidents PRIMARY KEY (id),
    CONSTRAINT ck_central_incident_severity
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT ck_central_incident_status
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED'))
) ENGINE=InnoDB;

CREATE INDEX idx_central_incidents_status_created
    ON central_incidents (status, created_at DESC);
CREATE INDEX idx_central_incidents_investigator_created
    ON central_incidents (investigator_subject, created_at DESC);

CREATE TABLE central_incident_alert_links (
    incident_id BIGINT NOT NULL,
    alert_id BIGINT NOT NULL,
    linked_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_central_incident_alert_links
        PRIMARY KEY (incident_id, alert_id),
    CONSTRAINT fk_central_link_incident
        FOREIGN KEY (incident_id) REFERENCES central_incidents (id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_central_link_alert
        FOREIGN KEY (alert_id) REFERENCES central_alerts (id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE central_audit_events (
    id BIGINT NOT NULL AUTO_INCREMENT,
    deployment_id VARCHAR(64) NOT NULL,
    actor_subject VARCHAR(255) NULL,
    actor_name VARCHAR(255) NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    target_id VARCHAR(100) NOT NULL,
    detail VARCHAR(4000) NULL,
    correlation_id VARCHAR(64) NULL,
    occurred_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_central_audit_events PRIMARY KEY (id),
    CONSTRAINT fk_central_audit_deployment
        FOREIGN KEY (deployment_id) REFERENCES service_deployment (deployment_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE INDEX idx_central_audit_deployment_occurred
    ON central_audit_events (deployment_id, occurred_at DESC);
