CREATE TABLE oidc_session_cutoff (
    subject_id VARCHAR(255) NOT NULL,
    cutoff_at TIMESTAMP(6) NOT NULL,
    CONSTRAINT pk_oidc_session_cutoff PRIMARY KEY (subject_id)
) ENGINE=InnoDB;
