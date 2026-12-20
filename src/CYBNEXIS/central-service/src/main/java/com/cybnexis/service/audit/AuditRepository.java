package com.cybnexis.service.audit;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.util.List;

@Repository
public class AuditRepository {

    private final JdbcTemplate jdbcTemplate;

    public AuditRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void append(String deploymentId, String actorSubject, String actorName,
                       String action, String targetType, String targetId,
                       String detail, String correlationId) {
        jdbcTemplate.update(
                "INSERT INTO central_audit_events "
                        + "(deployment_id,actor_subject,actor_name,action,target_type,"
                        + "target_id,detail,correlation_id) "
                        + "VALUES (?,?,?,?,?,?,?,?)",
                deploymentId, actorSubject, actorName, action, targetType,
                targetId, detail, correlationId);
    }

    public List<CentralAuditEvent> findPage(String deploymentId, Long beforeId, int limit) {
        if (beforeId == null) {
            return jdbcTemplate.query(
                    "SELECT * FROM central_audit_events "
                            + "WHERE deployment_id=? ORDER BY id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), deploymentId, limit);
        }
        return jdbcTemplate.query(
                "SELECT * FROM central_audit_events "
                        + "WHERE deployment_id=? AND id < ? ORDER BY id DESC LIMIT ?",
                (rs, rowNum) -> map(rs), deploymentId, beforeId, limit);
    }

    private CentralAuditEvent map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Timestamp occurred = rs.getTimestamp("occurred_at");
        return new CentralAuditEvent(
                rs.getLong("id"),
                rs.getString("deployment_id"),
                rs.getString("actor_subject"),
                rs.getString("actor_name"),
                rs.getString("action"),
                rs.getString("target_type"),
                rs.getString("target_id"),
                rs.getString("detail"),
                rs.getString("correlation_id"),
                occurred == null ? null : occurred.toInstant());
    }
}
