package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.AuditLog;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class AuditRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public void save(AuditLog log) throws SQLException {
        String sql = "INSERT INTO audit_logs (user_id,username,action,target_type,target_id,detail,timestamp) VALUES (?,?,?,?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            if (log.getUserId() != null) ps.setInt(1, log.getUserId()); else ps.setNull(1, Types.INTEGER);
            ps.setString(2, log.getUsername());
            ps.setString(3, log.getAction());
            ps.setString(4, log.getTargetType());
            ps.setString(5, log.getTargetId());
            ps.setString(6, log.getDetail());
            ps.setTimestamp(7, DateUtil.toTimestamp(log.getTimestamp()));
            ps.executeUpdate();
        } finally {
            db.releaseConnection(conn);
        }
    }

    public List<AuditLog> findRecent(int limit) throws SQLException {
        String sql = "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit);
            return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public List<AuditLog> findByUsername(String username) throws SQLException {
        String sql = "SELECT * FROM audit_logs WHERE username=? ORDER BY timestamp DESC";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public List<AuditLog> findIncidentStatusHistory(long incidentId) throws SQLException {
        if (incidentId <= 0) throw new IllegalArgumentException("A valid incident ID is required.");
        String sql = "SELECT * FROM audit_logs WHERE action=? AND target_type=? AND target_id=? "
                + "ORDER BY timestamp,id";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, "INCIDENT_STATUS_CHANGED");
            ps.setString(2, "INCIDENT");
            ps.setString(3, String.valueOf(incidentId));
            return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    private List<AuditLog> map(ResultSet rs) throws SQLException {
        List<AuditLog> list = new ArrayList<>();
        while (rs.next()) {
            AuditLog l = new AuditLog();
            l.setId(rs.getLong("id"));
            int uid = rs.getInt("user_id"); if (!rs.wasNull()) l.setUserId(uid);
            l.setUsername(rs.getString("username"));
            l.setAction(rs.getString("action"));
            l.setTargetType(rs.getString("target_type"));
            l.setTargetId(rs.getString("target_id"));
            l.setDetail(rs.getString("detail"));
            l.setTimestamp(DateUtil.fromTimestamp(rs.getTimestamp("timestamp")));
            list.add(l);
        }
        return list;
    }
}
