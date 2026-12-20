package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.BlocklistEntry;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class BlocklistRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public int save(BlocklistEntry e) throws SQLException {
        String sql = "INSERT INTO blocklist (ip_address,reason,added_by,added_at,active) VALUES (?,?,?,?,1)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, e.getIpAddress());
            ps.setString(2, e.getReason());
            if (e.getAddedBy() != null) ps.setInt(3, e.getAddedBy()); else ps.setNull(3, Types.INTEGER);
            ps.setTimestamp(4, DateUtil.toTimestamp(e.getAddedAt()));
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { int id = rs.getInt(1); e.setId(id); return id; }
                throw new SQLException("Blocklist insert did not return an ID.");
            }
        } finally { db.releaseConnection(conn); }
    }

    public void deactivate(String ip) throws SQLException {
        String sql = "UPDATE blocklist SET active=0, removed_at=NOW() WHERE ip_address=? AND active=1";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip);
            if (ps.executeUpdate() != 1) throw new SQLException("Blocklist deactivation affected no active row.");
        } finally { db.releaseConnection(conn); }
    }

    public boolean isBlocked(String ip) throws SQLException {
        String sql = "SELECT id FROM blocklist WHERE ip_address=? AND active=1";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip); return ps.executeQuery().next();
        } finally { db.releaseConnection(conn); }
    }

    public List<BlocklistEntry> findActive() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            return map(st.executeQuery("SELECT * FROM blocklist WHERE active=1 ORDER BY added_at DESC"));
        } finally { db.releaseConnection(conn); }
    }

    public List<BlocklistEntry> findAll() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            return map(st.executeQuery("SELECT * FROM blocklist ORDER BY added_at DESC"));
        } finally { db.releaseConnection(conn); }
    }

    public void logHistory(String ip, String action, Integer userId, String reason) throws SQLException {
        String sql = "INSERT INTO blocklist_history (ip_address,action,performed_by,reason) VALUES (?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip);
            ps.setString(2, action);
            if (userId != null) ps.setInt(3, userId); else ps.setNull(3, Types.INTEGER);
            ps.setString(4, reason);
            ps.executeUpdate();
        } finally { db.releaseConnection(conn); }
    }

    private List<BlocklistEntry> map(ResultSet rs) throws SQLException {
        List<BlocklistEntry> list = new ArrayList<>();
        while (rs.next()) {
            BlocklistEntry e = new BlocklistEntry();
            e.setId(rs.getInt("id"));
            e.setIpAddress(rs.getString("ip_address"));
            e.setReason(rs.getString("reason"));
            int ab = rs.getInt("added_by"); if (!rs.wasNull()) e.setAddedBy(ab);
            e.setAddedAt(DateUtil.fromTimestamp(rs.getTimestamp("added_at")));
            e.setRemovedAt(DateUtil.fromTimestamp(rs.getTimestamp("removed_at")));
            e.setActive(rs.getInt("active") == 1);
            list.add(e);
        }
        return list;
    }
}
