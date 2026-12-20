package com.cybnexis.service.incident;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Repository
public class IncidentRepository {

    private final JdbcTemplate jdbcTemplate;

    public IncidentRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public long create(String title, String description, String severity,
                       String status, String investigatorSubject) {
        String sql = "INSERT INTO central_incidents "
                + "(title,description,severity,status,investigator_subject) "
                + "VALUES (?,?,?,?,?)";
        KeyHolder keyHolder = new GeneratedKeyHolder();
        jdbcTemplate.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(sql,
                    PreparedStatement.RETURN_GENERATED_KEYS);
            ps.setString(1, title);
            ps.setString(2, description);
            ps.setString(3, severity);
            ps.setString(4, status);
            ps.setString(5, investigatorSubject);
            return ps;
        }, keyHolder);
        Map<String, Object> keys = keyHolder.getKeys();
        Object id = keys == null ? null : keys.get("ID");
        if (id == null && keys != null) id = keys.get("id");
        if (!(id instanceof Number) && keys != null) {
            id = keys.values().stream()
                    .filter(Number.class::isInstance)
                    .findFirst()
                    .orElse(null);
        }
        Number key = id instanceof Number number ? number : null;
        if (key == null) throw new IllegalStateException("Incident insert did not return an ID.");
        return key.longValue();
    }

    public Optional<CentralIncident> findById(long id) {
        return jdbcTemplate.query("SELECT * FROM central_incidents WHERE id=?",
                (rs, rowNum) -> map(rs), id).stream().findFirst();
    }

    public List<CentralIncident> findPage(String status, Long beforeId, int limit) {
        if (status == null && beforeId == null) {
            return jdbcTemplate.query(
                    "SELECT * FROM central_incidents ORDER BY id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), limit);
        }
        if (status == null) {
            return jdbcTemplate.query(
                    "SELECT * FROM central_incidents WHERE id < ? ORDER BY id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), beforeId, limit);
        }
        if (beforeId == null) {
            return jdbcTemplate.query(
                    "SELECT * FROM central_incidents WHERE status=? ORDER BY id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), status, limit);
        }
        return jdbcTemplate.query(
                "SELECT * FROM central_incidents WHERE status=? AND id < ? "
                        + "ORDER BY id DESC LIMIT ?",
                (rs, rowNum) -> map(rs), status, beforeId, limit);
    }

    public int updateStatus(long id, String status, String resolutionNotes) {
        return jdbcTemplate.update(
                "UPDATE central_incidents "
                        + "SET status=?, resolution_notes=?, updated_at=CURRENT_TIMESTAMP(6) "
                        + "WHERE id=?",
                status, resolutionNotes, id);
    }

    public int linkAlert(long incidentId, long alertId) {
        return jdbcTemplate.update(
                "INSERT INTO central_incident_alert_links (incident_id,alert_id) "
                        + "VALUES (?,?)",
                incidentId, alertId);
    }

    private CentralIncident map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Timestamp created = rs.getTimestamp("created_at");
        Timestamp updated = rs.getTimestamp("updated_at");
        long incidentId = rs.getLong("id");
        List<Long> linkedAlertIds = jdbcTemplate.query(
                "SELECT alert_id FROM central_incident_alert_links "
                        + "WHERE incident_id=? ORDER BY alert_id",
                (linkRs, rowNum) -> linkRs.getLong("alert_id"),
                incidentId);
        return new CentralIncident(
                incidentId,
                rs.getString("title"),
                rs.getString("description"),
                rs.getString("severity"),
                rs.getString("status"),
                rs.getString("investigator_subject"),
                rs.getString("resolution_notes"),
                created == null ? null : created.toInstant(),
                updated == null ? null : updated.toInstant(),
                linkedAlertIds);
    }
}
