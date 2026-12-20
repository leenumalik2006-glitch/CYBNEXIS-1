package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.enums.Protocol;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class NetworkEventRepository {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public long save(NetworkEvent event) throws SQLException {
        String sql = "INSERT INTO network_events (source_ip,dest_ip,source_port,dest_port,protocol,event_type,request_detail,scenario_name,simulated,timestamp) VALUES (?,?,?,?,?,?,?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, event.getSourceIp());
            ps.setString(2, event.getDestIp());
            ps.setInt(3, event.getSourcePort());
            ps.setInt(4, event.getDestPort());
            ps.setString(5, event.getProtocol().name());
            ps.setString(6, event.getEventType());
            ps.setString(7, event.getRequestDetail());
            ps.setString(8, event.getScenarioName());
            ps.setBoolean(9, event.isSimulated());
            ps.setTimestamp(10, DateUtil.toTimestamp(event.getTimestamp()));
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { long id = rs.getLong(1); event.setId(id); return id; }
                throw new SQLException("Event insert did not return an ID.");
            }
        } finally { db.releaseConnection(conn); }
    }

    public List<NetworkEvent> findRecent(int limit) throws SQLException {
        String sql = "SELECT * FROM network_events ORDER BY timestamp DESC LIMIT ?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit);
            return mapResultSet(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public List<NetworkEvent> findBySourceIp(String ip) throws SQLException {
        String sql = "SELECT * FROM network_events WHERE source_ip=? ORDER BY timestamp DESC";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ip); return mapResultSet(ps.executeQuery());
        } finally { db.releaseConnection(conn); }
    }

    public NetworkEvent findById(long id) throws SQLException {
        String sql = "SELECT * FROM network_events WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, id);
            List<NetworkEvent> list = mapResultSet(ps.executeQuery());
            return list.isEmpty() ? null : list.get(0);
        } finally { db.releaseConnection(conn); }
    }

    public long countSince(LocalDateTime since) throws SQLException {
        String sql = "SELECT COUNT(*) FROM network_events WHERE timestamp >= ?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setTimestamp(1, DateUtil.toTimestamp(since));
            ResultSet rs = ps.executeQuery(); rs.next(); return rs.getLong(1);
        } finally { db.releaseConnection(conn); }
    }

    private List<NetworkEvent> mapResultSet(ResultSet rs) throws SQLException {
        List<NetworkEvent> list = new ArrayList<>();
        while (rs.next()) {
            NetworkEvent e = new NetworkEvent();
            e.setId(rs.getLong("id"));
            e.setSourceIp(rs.getString("source_ip"));
            e.setDestIp(rs.getString("dest_ip"));
            e.setSourcePort(rs.getInt("source_port"));
            e.setDestPort(rs.getInt("dest_port"));
            try { e.setProtocol(Protocol.valueOf(rs.getString("protocol"))); }
            catch (Exception ex) { e.setProtocol(Protocol.OTHER); }
            e.setEventType(rs.getString("event_type"));
            e.setRequestDetail(rs.getString("request_detail"));
            e.setScenarioName(rs.getString("scenario_name"));
            e.setSimulated(rs.getBoolean("simulated"));
            e.setTimestamp(DateUtil.fromTimestamp(rs.getTimestamp("timestamp")));
            list.add(e);
        }
        return list;
    }
}
