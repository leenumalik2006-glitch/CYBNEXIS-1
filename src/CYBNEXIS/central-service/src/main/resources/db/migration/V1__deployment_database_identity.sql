CREATE TABLE service_deployment (
    singleton_id SMALLINT NOT NULL,
    deployment_id VARCHAR(64) NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_verified_at TIMESTAMP(6) NULL,
    CONSTRAINT pk_service_deployment PRIMARY KEY (singleton_id),
    CONSTRAINT uq_service_deployment_id UNIQUE (deployment_id)
) ENGINE=InnoDB;

INSERT INTO service_deployment (singleton_id, deployment_id)
VALUES (1, '${deploymentId}');
