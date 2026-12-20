package com.cybnexis.service.persistence.deployment;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class DeploymentIdentityRepository {

    private final JdbcTemplate jdbcTemplate;

    public DeploymentIdentityRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<String> findDeploymentIds() {
        return jdbcTemplate.query(
                "SELECT deployment_id FROM service_deployment "
                        + "ORDER BY singleton_id LIMIT 2",
                (resultSet, rowNumber) -> resultSet.getString("deployment_id"));
    }

    public int markVerified(String deploymentId) {
        return jdbcTemplate.update(
                "UPDATE service_deployment "
                        + "SET last_verified_at = CURRENT_TIMESTAMP(6) "
                        + "WHERE singleton_id = ? AND deployment_id = ?",
                1, deploymentId);
    }
}
