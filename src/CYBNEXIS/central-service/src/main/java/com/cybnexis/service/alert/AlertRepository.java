package com.cybnexis.service.alert;

import com.cybnexis.service.event.CentralEvent;
import com.cybnexis.service.event.RuleDetection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Repository
public class AlertRepository {

    private static final String ALERT_SELECT =
            "SELECT a.*, e.id AS source_event_record_id, "
                    + "e.event_id AS source_event_id, e.provenance AS source_provenance "
                    + "FROM central_alerts a "
                    + "LEFT JOIN central_detection_results d ON d.id=a.detection_id "
                    + "LEFT JOIN central_events e ON e.id=d.event_id ";

    private final JdbcTemplate jdbcTemplate;

    public AlertRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public long create(String sourceIp, String title, String description,
                       String severity, String status) {
        String sql = "INSERT INTO central_alerts "
                + "(source_ip,title,description,severity,status) VALUES (?,?,?,?,?)";
        KeyHolder keyHolder = new GeneratedKeyHolder();
        jdbcTemplate.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(sql,
                    PreparedStatement.RETURN_GENERATED_KEYS);
            ps.setString(1, sourceIp);
            ps.setString(2, title);
            ps.setString(3, description);
            ps.setString(4, severity);
            ps.setString(5, status);
            return ps;
        }, keyHolder);
        Number key = generatedKey(keyHolder);
        if (key == null) throw new IllegalStateException("Alert insert did not return an ID.");
        return key.longValue();
    }

    @Transactional
    public CentralAlert createForDetection(
            CentralEvent event, RuleDetection detection) {
        Long detectionId = jdbcTemplate.query(
                        "SELECT id FROM central_detection_results "
                                + "WHERE event_id=? AND rule_code=? FOR UPDATE",
                        (rs, rowNum) -> rs.getLong("id"),
                        event.id(), detection.ruleCode())
                .stream().findFirst()
                .orElseThrow(() -> new IllegalStateException(
                        "Detection must be persisted before its alert."));

        Optional<CentralAlert> existing = jdbcTemplate.query(
                        ALERT_SELECT + "WHERE a.detection_id=? ORDER BY a.id",
                        (rs, rowNum) -> map(rs), detectionId)
                .stream().findFirst();
        if (existing.isPresent()) return existing.get();

        String description = alertDescription(event, detection);
        jdbcTemplate.update(
                "INSERT INTO central_alerts "
                        + "(detection_id,source_ip,title,description,severity,status) "
                        + "VALUES (?,?,?,?,?,'NEW')",
                detectionId,
                event.sourceAddress() == null ? "" : event.sourceAddress(),
                detection.ruleCode() + " detected",
                description,
                detection.severity());
        Long alertId = jdbcTemplate.queryForObject(
                "SELECT id FROM central_alerts WHERE detection_id=? ORDER BY id LIMIT 1",
                Long.class, detectionId);
        if (alertId == null) {
            throw new IllegalStateException("Alert insert did not return an ID.");
        }
        return findById(alertId).orElseThrow();
    }

    private Number generatedKey(KeyHolder keyHolder) {
        Map<String, Object> keys = keyHolder.getKeys();
        if (keys == null) return null;
        Object id = keys.get("ID");
        if (id == null) id = keys.get("id");
        if (!(id instanceof Number)) {
            id = keys.values().stream()
                    .filter(Number.class::isInstance)
                    .findFirst()
                    .orElse(null);
        }
        return id instanceof Number number ? number : null;
    }

    public Optional<CentralAlert> findById(long id) {
        return jdbcTemplate.query(ALERT_SELECT + "WHERE a.id=?",
                (rs, rowNum) -> map(rs),
                id).stream().findFirst();
    }

    public List<CentralAlert> findPage(String status, Long beforeId, int limit) {
        if (status == null && beforeId == null) {
            return jdbcTemplate.query(
                    ALERT_SELECT + "ORDER BY a.id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), limit);
        }
        if (status == null) {
            return jdbcTemplate.query(
                    ALERT_SELECT + "WHERE a.id < ? ORDER BY a.id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), beforeId, limit);
        }
        if (beforeId == null) {
            return jdbcTemplate.query(
                    ALERT_SELECT + "WHERE a.status=? ORDER BY a.id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), status, limit);
        }
        return jdbcTemplate.query(
                ALERT_SELECT + "WHERE a.status=? AND a.id < ? "
                        + "ORDER BY a.id DESC LIMIT ?",
                (rs, rowNum) -> map(rs), status, beforeId, limit);
    }

    public int updateStatus(long id, String status) {
        return jdbcTemplate.update(
                "UPDATE central_alerts SET status=?, updated_at=CURRENT_TIMESTAMP(6) WHERE id=?",
                status, id);
    }

    private CentralAlert map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Long detectionId = rs.getLong("detection_id");
        if (rs.wasNull()) detectionId = null;
        Long eventRecordId = rs.getLong("source_event_record_id");
        if (rs.wasNull()) eventRecordId = null;
        Timestamp created = rs.getTimestamp("created_at");
        Timestamp updated = rs.getTimestamp("updated_at");
        List<Long> incidentIds = jdbcTemplate.query(
                "SELECT incident_id FROM central_incident_alert_links "
                        + "WHERE alert_id=? ORDER BY incident_id",
                (linkRs, rowNum) -> linkRs.getLong("incident_id"),
                rs.getLong("id"));
        return new CentralAlert(
                rs.getLong("id"),
                detectionId,
                eventRecordId,
                rs.getString("source_event_id"),
                rs.getString("source_provenance"),
                incidentIds,
                rs.getString("source_ip"),
                rs.getString("title"),
                rs.getString("description"),
                rs.getString("severity"),
                rs.getString("status"),
                created == null ? null : created.toInstant(),
                updated == null ? null : updated.toInstant());
    }

    private String alertDescription(CentralEvent event, RuleDetection detection) {
        List<String> details = new ArrayList<>();
        if (detection.description() != null && !detection.description().isBlank()) {
            details.add(detection.description().trim());
        }
        if (detection.matchedSignature() != null
                && !detection.matchedSignature().isBlank()) {
            details.add("Evidence: " + detection.matchedSignature().trim());
        }
        details.add("Event ID: " + event.eventId());
        details.add("Occurred: " + event.occurredAt());
        return String.join("\n", details);
    }
}
