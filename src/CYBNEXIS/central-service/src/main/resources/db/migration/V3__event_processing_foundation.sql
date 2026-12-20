CREATE TABLE central_events (
    id BIGINT NOT NULL AUTO_INCREMENT,
    deployment_id VARCHAR(64) NOT NULL,
    event_id VARCHAR(128) NOT NULL,
    deduplication_key VARCHAR(128) NOT NULL,
    schema_version VARCHAR(16) NOT NULL,
    source_kind VARCHAR(16) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    source_address VARCHAR(45) NULL,
    destination_address VARCHAR(45) NULL,
    source_port INT NULL,
    destination_port INT NULL,
    protocol VARCHAR(16) NULL,
    packet_count BIGINT NULL,
    byte_count BIGINT NULL,
    original_timestamp DATETIME(6) NOT NULL,
    received_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    normalized_timestamp DATETIME(6) NOT NULL,
    exporter_identity VARCHAR(255) NULL,
    interface_metadata VARCHAR(1024) NULL,
    sampling_metadata VARCHAR(1024) NULL,
    syslog_facility VARCHAR(32) NULL,
    syslog_severity VARCHAR(32) NULL,
    message TEXT NULL,
    structured_attributes TEXT NULL,
    payload_hash VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL,
    simulation_origin BOOLEAN NOT NULL DEFAULT FALSE,
    correlation_id VARCHAR(64) NULL,
    CONSTRAINT pk_central_events PRIMARY KEY (id),
    CONSTRAINT fk_central_events_deployment
        FOREIGN KEY (deployment_id) REFERENCES service_deployment (deployment_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT uq_central_events_dedup
        UNIQUE (deployment_id, deduplication_key),
    CONSTRAINT ck_central_events_kind
        CHECK (source_kind IN ('NETWORK_FLOW', 'SYSLOG')),
    CONSTRAINT ck_central_events_status
        CHECK (status IN ('RECEIVED', 'VALIDATED', 'DURABLE', 'QUEUED',
                          'PROCESSING', 'PROCESSED', 'FAILED', 'RETRY_SCHEDULED'))
) ENGINE=InnoDB;

CREATE INDEX idx_central_events_deployment_received
    ON central_events (deployment_id, received_at DESC);
CREATE INDEX idx_central_events_status_received
    ON central_events (status, received_at);

CREATE TABLE central_event_processing (
    event_id BIGINT NOT NULL,
    status VARCHAR(16) NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    retry_count INT NOT NULL DEFAULT 0,
    next_attempt_at DATETIME(6) NULL,
    lease_until DATETIME(6) NULL,
    last_error_code VARCHAR(64) NULL,
    last_error_at DATETIME(6) NULL,
    processed_at DATETIME(6) NULL,
    CONSTRAINT pk_central_event_processing PRIMARY KEY (event_id),
    CONSTRAINT fk_central_event_processing_event
        FOREIGN KEY (event_id) REFERENCES central_events (id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT ck_central_event_processing_status
        CHECK (status IN ('QUEUED', 'PROCESSING', 'PROCESSED',
                          'FAILED', 'RETRY_SCHEDULED'))
) ENGINE=InnoDB;

CREATE INDEX idx_central_event_processing_recovery
    ON central_event_processing (status, next_attempt_at, lease_until);

CREATE TABLE central_detection_results (
    id BIGINT NOT NULL AUTO_INCREMENT,
    event_id BIGINT NOT NULL,
    deployment_id VARCHAR(64) NOT NULL,
    rule_code VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    raw_score DOUBLE NOT NULL,
    matched_signature VARCHAR(1024) NULL,
    description VARCHAR(4000) NULL,
    detected_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_central_detection_results PRIMARY KEY (id),
    CONSTRAINT uq_central_detection_event_rule
        UNIQUE (event_id, rule_code),
    CONSTRAINT fk_central_detection_event
        FOREIGN KEY (event_id) REFERENCES central_events (id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_central_detection_deployment
        FOREIGN KEY (deployment_id) REFERENCES service_deployment (deployment_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT ck_central_detection_severity
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
) ENGINE=InnoDB;

CREATE INDEX idx_central_detection_deployment_detected
    ON central_detection_results (deployment_id, detected_at DESC);
