package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.Alert;
import com.cybnexis.model.enums.AlertStatus;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class AlertRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public long save(Alert a) throws SQLException {
        String sql = "INSERT INTO alerts (detection_id,source_ip,title,description,severity,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setLong(1, a.getDetectionId());
            ps.setString(2, a.getSourceIp());
            ps.setString(3, a.getTitle());
            ps.setString(4, a.getDescription());
            ps.setString(5, a.getSeverity().name());
            ps.setString(6, a.getStatus().name());
            ps.setTimestamp(7, DateUtil.toTimestamp(a.getCreatedAt()));
            ps.setTimestamp(8, DateUtil.toTimestamp(a.getUpdatedAt()));
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { long id = rs.getLong(1); a.setId(id); return id; }
                throw new SQLException("Alert insert did not return an ID.");
            }
        } finally { db.releaseConnection(conn); }
    }

    public void updateStatus(long id, AlertStatus status) throws SQLException {
        String sql = "UPDATE alerts SET status=?, updated_at=NOW() WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, status.name());
            ps.setLong(2, id);
            if (ps.executeUpdate() != 1) throw new SQLException("Alert status update affected no row.");
        } finally { db.releaseConnection(conn); }
    }

    public List<Alert> findAll() throws SQLException {
        return query("SELECT * FROM alerts ORDER BY created_at DESC", (ps) -> {});
    }

    public List<Alert> findByStatus(AlertStatus status) throws SQLException {
        return query("SELECT * FROM alerts WHERE status=? ORDER BY created_at DESC",
                     ps -> ps.setString(1, status.name()));
    }

    public List<Alert> findBySeverity(Severity sev) throws SQLException {
        return query("SELECT * FROM alerts WHERE severity=? ORDER BY created_at DESC",
                     ps -> ps.setString(1, sev.name()));
    }

    public List<Alert> findBySourceIp(String ip) throws SQLException {
        return query("SELECT * FROM alerts WHERE source_ip=? ORDER BY created_at DESC",
                     ps -> ps.setString(1, ip));
    }

    public long countByStatus(AlertStatus status) throws SQLException {
        String sql = "SELECT COUNT(*) FROM alerts WHERE status=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, status.name()); ResultSet rs = ps.executeQuery(); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    public long countTotal() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM alerts"); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    public long countBySeverity(Severity sev) throws SQLException {
        String sql = "SELECT COUNT(*) FROM alerts WHERE severity=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sev.name()); ResultSet rs = ps.executeQuery(); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    // ── Helper ────────────────────────────────────────────────
    @FunctionalInterface interface PSetter { void set(PreparedStatement ps) throws SQLException; }

    private List<Alert> query(String sql, PSetter setter) throws SQLException {
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            setter.set(ps); return mapResultSet(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    private List<Alert> mapResultSet(ResultSet rs) throws SQLException {
        List<Alert> list = new ArrayList<>();
        while (rs.next()) {
            Alert a = new Alert();
            a.setId(rs.getLong("id"));
            a.setDetectionId(rs.getLong("detection_id"));
            a.setSourceIp(rs.getString("source_ip"));
            a.setTitle(rs.getString("title"));
            a.setDescription(rs.getString("description"));
            try { a.setSeverity(Severity.valueOf(rs.getString("severity"))); } catch (Exception e) { a.setSeverity(Severity.LOW); }
            try { a.setStatus(AlertStatus.valueOf(rs.getString("status"))); }  catch (Exception e) { a.setStatus(AlertStatus.NEW); }
            a.setCreatedAt(DateUtil.fromTimestamp(rs.getTimestamp("created_at")));
            a.setUpdatedAt(DateUtil.fromTimestamp(rs.getTimestamp("updated_at")));
            list.add(a);
        }
        return list;
    }
}
