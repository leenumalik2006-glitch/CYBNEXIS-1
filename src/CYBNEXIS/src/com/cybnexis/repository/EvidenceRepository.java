package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.Evidence;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class EvidenceRepository {
    private DatabaseManager database;

    private DatabaseManager database() {
        if (database == null) database = DatabaseManager.getInstance();
        return database;
    }

    public long save(Evidence e) throws SQLException {
        String sql = "INSERT INTO evidence (incident_id,title,description,source_event_id,file_path,sha256_hash,collected_at,collected_by) VALUES (?,?,?,?,?,?,?,?)";
        Connection conn = database().getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setLong(1, e.getIncidentId());
            ps.setString(2, e.getTitle());
            ps.setString(3, e.getDescription());
            if (e.getSourceEventId() != null) ps.setLong(4, e.getSourceEventId()); else ps.setNull(4, Types.BIGINT);
            ps.setString(5, e.getFilePath());
            ps.setString(6, e.getSha256Hash());
            ps.setTimestamp(7, DateUtil.toTimestamp(e.getCollectedAt()));
            if (e.getCollectedBy() != null) ps.setInt(8, e.getCollectedBy()); else ps.setNull(8, Types.INTEGER);
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { long id = rs.getLong(1); e.setId(id); return id; }
                throw new SQLException("Evidence insert did not return an ID.");
            }
        } finally { database().releaseConnection(conn); }
    }

    public List<Evidence> findByIncident(long incidentId) throws SQLException {
        String sql = "SELECT * FROM evidence WHERE incident_id=? ORDER BY collected_at";
        Connection conn = database().getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, incidentId); return map(ps.executeQuery());
        } finally { database().releaseConnection(conn); }
    }

    public Evidence findById(long id) throws SQLException {
        String sql = "SELECT * FROM evidence WHERE id=?";
        Connection conn = database().getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, id); List<Evidence> l = map(ps.executeQuery()); return l.isEmpty() ? null : l.get(0);
        } finally { database().releaseConnection(conn); }
    }

    public void updateHash(long id, String hash) throws SQLException {
        String sql = "UPDATE evidence SET sha256_hash=? WHERE id=?";
        Connection conn = database().getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, hash);
            ps.setLong(2, id);
            if (ps.executeUpdate() != 1) throw new SQLException("Evidence hash update affected no row.");
        } finally { database().releaseConnection(conn); }
    }

    private List<Evidence> map(ResultSet rs) throws SQLException {
        List<Evidence> list = new ArrayList<>();
        while (rs.next()) {
            Evidence e = new Evidence();
            e.setId(rs.getLong("id"));
            e.setIncidentId(rs.getLong("incident_id"));
            e.setTitle(rs.getString("title"));
            e.setDescription(rs.getString("description"));
            long evtId = rs.getLong("source_event_id"); if (!rs.wasNull()) e.setSourceEventId(evtId);
            e.setFilePath(rs.getString("file_path"));
            e.setSha256Hash(rs.getString("sha256_hash"));
            e.setCollectedAt(DateUtil.fromTimestamp(rs.getTimestamp("collected_at")));
            int cb = rs.getInt("collected_by"); if (!rs.wasNull()) e.setCollectedBy(cb);
            list.add(e);
        }
        return list;
    }
}
