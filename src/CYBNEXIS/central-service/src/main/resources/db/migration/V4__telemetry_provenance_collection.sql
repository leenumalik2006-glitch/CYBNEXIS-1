ALTER TABLE central_events ADD COLUMN provenance VARCHAR(16) NOT NULL DEFAULT 'UNKNOWN';
ALTER TABLE central_events ADD COLUMN collector_id VARCHAR(128) NULL;
ALTER TABLE central_events ADD COLUMN exporter_ip VARCHAR(64) NULL;
ALTER TABLE central_events ADD COLUMN observation_domain_id BIGINT NULL;
ALTER TABLE central_events ADD COLUMN exporter_sequence BIGINT NULL;
ALTER TABLE central_events ADD COLUMN ingestion_timestamp DATETIME(6) NULL;
ALTER TABLE central_events ADD COLUMN collection_metadata VARCHAR(1024) NULL;

UPDATE central_events
SET provenance = CASE WHEN simulation_origin = TRUE THEN 'SIMULATION' ELSE 'UNKNOWN' END;

ALTER TABLE central_events
    ADD CONSTRAINT ck_central_events_provenance
        CHECK (provenance IN ('REAL','SIMULATION','UNKNOWN'));

CREATE INDEX idx_central_events_collector_received
    ON central_events (collector_id, received_at DESC);
