package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.IPRecord;
import com.cybnexis.model.enums.IPStatus;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class IPRecordRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public IPRecord findByIp(String ip) throws SQLException {
        String sql = "SELECT * FROM ip_records WHERE ip_address=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip); List<IPRecord> l = map(ps.executeQuery()); return l.isEmpty() ? null : l.get(0);
        } finally { db.releaseConnection(conn); }
    }

    public void upsert(IPRecord r) throws SQLException {
        String sql = "INSERT INTO ip_records (ip_address,reputation_score,threat_category,status,detection_count,first_seen,last_seen,notes) " +
                     "VALUES (?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE reputation_score=?,threat_category=?,status=?,detection_count=?,last_seen=?,notes=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, r.getIpAddress());
            ps.setInt(2, r.getReputationScore());
            ps.setString(3, r.getThreatCategory());
            ps.setString(4, r.getStatus().name());
            ps.setInt(5, r.getDetectionCount());
            ps.setTimestamp(6, DateUtil.toTimestamp(r.getFirstSeen()));
            ps.setTimestamp(7, DateUtil.toTimestamp(r.getLastSeen()));
            ps.setString(8, r.getNotes());
            // ON DUPLICATE KEY UPDATE
            ps.setInt(9, r.getReputationScore());
            ps.setString(10, r.getThreatCategory());
            ps.setString(11, r.getStatus().name());
            ps.setInt(12, r.getDetectionCount());
            ps.setTimestamp(13, DateUtil.toTimestamp(r.getLastSeen()));
            ps.setString(14, r.getNotes());
            ps.executeUpdate();
        } finally { db.releaseConnection(conn); }
    }

    public List<IPRecord> findAll() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            return map(st.executeQuery("SELECT * FROM ip_records ORDER BY reputation_score DESC"));
        } finally { db.releaseConnection(conn); }
    }

    public List<IPRecord> findByStatus(IPStatus status) throws SQLException {
        String sql = "SELECT * FROM ip_records WHERE status=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, status.name()); return map(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    private List<IPRecord> map(ResultSet rs) throws SQLException {
        List<IPRecord> list = new ArrayList<>();
        while (rs.next()) {
            IPRecord r = new IPRecord();
            r.setId(rs.getInt("id"));
            r.setIpAddress(rs.getString("ip_address"));
            r.setReputationScore(rs.getInt("reputation_score"));
            r.setThreatCategory(rs.getString("threat_category"));
            try { r.setStatus(IPStatus.valueOf(rs.getString("status"))); } catch (Exception e) { r.setStatus(IPStatus.NEUTRAL); }
            r.setDetectionCount(rs.getInt("detection_count"));
            r.setFirstSeen(DateUtil.fromTimestamp(rs.getTimestamp("first_seen")));
            r.setLastSeen(DateUtil.fromTimestamp(rs.getTimestamp("last_seen")));
            r.setNotes(rs.getString("notes"));
            list.add(r);
        }
        return list;
    }
}
