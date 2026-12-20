-- CYBNEXIS Database Schema
-- MySQL 8.x
-- Select the target database before running this script.
-- The JDBC URL creates the configured database when permitted.

-- ─────────────────────────────────────────────────────────────
-- USERS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL,
    salt          VARCHAR(64)  NOT NULL DEFAULT '',
    role          ENUM('ADMIN','ANALYST') NOT NULL DEFAULT 'ANALYST',
    full_name     VARCHAR(100),
    email         VARCHAR(150),
    active        TINYINT(1)   NOT NULL DEFAULT 1,
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login    DATETIME
);

-- No shared default administrator is inserted. Create the first administrator
-- through the application's first-run setup screen.

-- ─────────────────────────────────────────────────────────────
-- NETWORK EVENTS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS network_events (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    source_ip      VARCHAR(45)  NOT NULL,
    dest_ip        VARCHAR(45)  NOT NULL,
    source_port    INT          NOT NULL,
    dest_port      INT          NOT NULL,
    protocol       ENUM('TCP','UDP','HTTP','HTTPS','ICMP','OTHER') NOT NULL DEFAULT 'TCP',
    event_type     VARCHAR(50)  NOT NULL,
    request_detail TEXT,
    scenario_name  VARCHAR(100),
    simulated      TINYINT(1)   NOT NULL DEFAULT 1,
    timestamp      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_source_ip  (source_ip),
    INDEX idx_timestamp  (timestamp),
    INDEX idx_event_type (event_type)
);

-- ─────────────────────────────────────────────────────────────
-- IP REPUTATION RECORDS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ip_records (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    ip_address       VARCHAR(45)  NOT NULL UNIQUE,
    reputation_score INT          NOT NULL DEFAULT 50 COMMENT '0=clean 100=malicious',
    threat_category  VARCHAR(50),
    status           ENUM('TRUSTED','NEUTRAL','FLAGGED','BLOCKED') NOT NULL DEFAULT 'NEUTRAL',
    detection_count  INT          NOT NULL DEFAULT 0,
    first_seen       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    notes            TEXT,
    INDEX idx_status (status),
    INDEX idx_reputation_score (reputation_score)
);

-- ─────────────────────────────────────────────────────────────
-- DETECTIONS  (output of a detection rule module)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS detections (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_id          BIGINT       REFERENCES network_events(id),
    source_ip         VARCHAR(45)  NOT NULL,
    detector_type     VARCHAR(50)  NOT NULL COMMENT 'BRUTE_FORCE|PORT_SCAN|DDOS|SQL_INJECTION|SUSPICIOUS_IP|ACCESS_POLICY',
    matched_signature VARCHAR(255),
    description       TEXT,
    severity          ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'LOW',
    raw_score         DOUBLE       NOT NULL DEFAULT 0,
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_source_ip    (source_ip),
    INDEX idx_detector_type(detector_type),
    INDEX idx_severity     (severity),
    INDEX idx_created_at   (created_at)
);

-- ─────────────────────────────────────────────────────────────
-- THREAT SCORES
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS threat_scores (
    id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    detection_id     BIGINT  NOT NULL REFERENCES detections(id),
    frequency_score  DOUBLE  NOT NULL DEFAULT 0,
    severity_score   DOUBLE  NOT NULL DEFAULT 0,
    reputation_score DOUBLE  NOT NULL DEFAULT 0,
    category_score   DOUBLE  NOT NULL DEFAULT 0,
    total_score      DOUBLE  NOT NULL DEFAULT 0,
    classification   ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ─────────────────────────────────────────────────────────────
-- ALERTS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS alerts (
    id           BIGINT AUTO_INCREMENT PRIMARY KEY,
    detection_id BIGINT      REFERENCES detections(id),
    source_ip    VARCHAR(45) NOT NULL,
    title        VARCHAR(255) NOT NULL,
    description  TEXT,
    severity     ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'LOW',
    status       ENUM('NEW','ACKNOWLEDGED','LINKED','CLOSED') NOT NULL DEFAULT 'NEW',
    assigned_to  INT         REFERENCES users(id),
    created_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    INDEX idx_severity   (severity),
    INDEX idx_status     (status),
    INDEX idx_source_ip  (source_ip),
    INDEX idx_created_at (created_at)
);

-- ─────────────────────────────────────────────────────────────
-- INCIDENTS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incidents (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    title             VARCHAR(255) NOT NULL,
    description       TEXT,
    severity          ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
    status            ENUM('OPEN','INVESTIGATING','RESOLVED','CLOSED') NOT NULL DEFAULT 'OPEN',
    investigator_id   INT  REFERENCES users(id),
    resolution_notes  TEXT,
    created_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_severity (severity),
    INDEX idx_status   (status)
);

-- ─────────────────────────────────────────────────────────────
-- INCIDENT ↔ ALERT  (many-to-many)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id BIGINT NOT NULL REFERENCES incidents(id),
    alert_id    BIGINT NOT NULL REFERENCES alerts(id),
    linked_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (incident_id, alert_id)
);

-- ─────────────────────────────────────────────────────────────
-- DIGITAL EVIDENCE
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS evidence (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    incident_id    BIGINT      NOT NULL REFERENCES incidents(id),
    title          VARCHAR(255) NOT NULL,
    description    TEXT,
    source_event_id BIGINT     REFERENCES network_events(id),
    file_path      VARCHAR(500),
    sha256_hash    VARCHAR(64),
    collected_at   DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    collected_by   INT         REFERENCES users(id),
    INDEX idx_incident_id (incident_id)
);

-- ─────────────────────────────────────────────────────────────
-- IP BLOCKLIST
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS blocklist (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    ip_address  VARCHAR(45) NOT NULL,
    reason      TEXT,
    added_by    INT         REFERENCES users(id),
    added_at    DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    removed_at  DATETIME,
    active      TINYINT(1)  NOT NULL DEFAULT 1,
    INDEX idx_ip_active (ip_address, active),
    INDEX idx_active (active)
);

-- ─────────────────────────────────────────────────────────────
-- BLOCKLIST HISTORY  (full audit trail)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS blocklist_history (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    ip_address   VARCHAR(45) NOT NULL,
    action       ENUM('ADD','REMOVE') NOT NULL,
    performed_by INT         REFERENCES users(id),
    performed_at DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reason       TEXT,
    INDEX idx_ip_address (ip_address)
);

-- ─────────────────────────────────────────────────────────────
-- AUDIT LOGS
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT         REFERENCES users(id),
    username    VARCHAR(50),
    action      VARCHAR(100) NOT NULL,
    target_type VARCHAR(50),
    target_id   VARCHAR(50),
    detail      TEXT,
    ip_address  VARCHAR(45),
    timestamp   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_user_id  (user_id),
    INDEX idx_timestamp(timestamp),
    INDEX idx_action   (action)
);
