package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.Detection;
import com.cybnexis.model.enums.Severity;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class DetectionRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public long save(Detection d) throws SQLException {
        String sql = "INSERT INTO detections (event_id,source_ip,detector_type,matched_signature,description,severity,raw_score,created_at) VALUES (?,?,?,?,?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setLong(1, d.getEventId());
            ps.setString(2, d.getSourceIp());
            ps.setString(3, d.getDetectorType());
            ps.setString(4, d.getMatchedSignature());
            ps.setString(5, d.getDescription());
            ps.setString(6, d.getSeverity().name());
            ps.setDouble(7, d.getRawScore());
            ps.setTimestamp(8, DateUtil.toTimestamp(d.getCreatedAt()));
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { long id = rs.getLong(1); d.setId(id); return id; }
                throw new SQLException("Detection insert did not return an ID.");
            }
        } finally { db.releaseConnection(conn); }
    }

    public List<Detection> findBySourceIp(String ip) throws SQLException {
        String sql = "SELECT * FROM detections WHERE source_ip=? ORDER BY created_at DESC";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip); return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public List<Detection> findRecent(int limit) throws SQLException {
        String sql = "SELECT * FROM detections ORDER BY created_at DESC LIMIT ?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit); return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public long countByIpAndType(String ip, String detectorType) throws SQLException {
        String sql = "SELECT COUNT(*) FROM detections WHERE source_ip=? AND detector_type=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip); ps.setString(2, detectorType);
            ResultSet rs = ps.executeQuery(); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    public long countTotal() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM detections"); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    private List<Detection> map(ResultSet rs) throws SQLException {
        List<Detection> list = new ArrayList<>();
        while (rs.next()) {
            Detection d = new Detection();
            d.setId(rs.getLong("id"));
            d.setEventId(rs.getLong("event_id"));
            d.setSourceIp(rs.getString("source_ip"));
            d.setDetectorType(rs.getString("detector_type"));
            d.setMatchedSignature(rs.getString("matched_signature"));
            d.setDescription(rs.getString("description"));
            try { d.setSeverity(Severity.valueOf(rs.getString("severity"))); } catch (Exception e) { d.setSeverity(Severity.LOW); }
            d.setRawScore(rs.getDouble("raw_score"));
            d.setCreatedAt(DateUtil.fromTimestamp(rs.getTimestamp("created_at")));
            list.add(d);
        }
        return list;
    }
}
