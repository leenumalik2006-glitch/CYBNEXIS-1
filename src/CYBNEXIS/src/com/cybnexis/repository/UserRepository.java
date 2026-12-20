package com.cybnexis.repository;

import com.cybnexis.config.DatabaseManager;
import com.cybnexis.model.User;
import com.cybnexis.model.enums.Role;
import com.cybnexis.util.DateUtil;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class UserRepository implements UserStore {

    private final DatabaseManager db = DatabaseManager.getInstance();

    public int save(User u) throws SQLException {
        String sql = "INSERT INTO users (username,password_hash,salt,role,full_name,email,active) VALUES (?,?,?,?,?,?,?)";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, u.getUsername());
            ps.setString(2, u.getPasswordHash());
            ps.setString(3, u.getSalt());
            ps.setString(4, u.getRole().name());
            ps.setString(5, u.getFullName());
            ps.setString(6, u.getEmail());
            ps.setInt(7, u.isActive() ? 1 : 0);
            ps.executeUpdate();
            try (ResultSet rs = ps.getGeneratedKeys()) {
                if (rs.next()) { int id = rs.getInt(1); u.setId(id); return id; }
                throw new SQLException("User insert did not return an ID.");
            }
        } finally { db.releaseConnection(conn); }
    }

    public int createInitialAdmin(User u) throws SQLException {
        Connection conn = db.getConnection();
        try {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement("SELECT id FROM users LIMIT 1 FOR UPDATE");
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    throw new SQLException("Initial administrator setup is only available before the first user exists.");
                }
            }
            String sql = "INSERT INTO users (username,password_hash,salt,role,full_name,email,active) VALUES (?,?,?,?,?,?,?)";
            try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, u.getUsername());
                ps.setString(2, u.getPasswordHash());
                ps.setString(3, u.getSalt());
                ps.setString(4, u.getRole().name());
                ps.setString(5, u.getFullName());
                ps.setString(6, u.getEmail());
                ps.setInt(7, u.isActive() ? 1 : 0);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (!rs.next()) throw new SQLException("Initial administrator insert did not return an ID.");
                    u.setId(rs.getInt(1));
                }
            }
            conn.commit();
            return u.getId();
        } catch (SQLException ex) {
            try {
                conn.rollback();
            } catch (SQLException rollbackException) {
                ex.addSuppressed(rollbackException);
            }
            throw ex;
        } finally {
            try {
                conn.setAutoCommit(true);
            } catch (SQLException ex) {
                throw ex;
            } finally {
                db.releaseConnection(conn);
            }
        }
    }

    public void update(User u) throws SQLException {
        String sql = "UPDATE users SET full_name=?,email=?,role=?,active=? WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, u.getFullName());
            ps.setString(2, u.getEmail());
            ps.setString(3, u.getRole().name());
            ps.setInt(4, u.isActive() ? 1 : 0);
            ps.setInt(5, u.getId());
            ps.executeUpdate();
        } finally { db.releaseConnection(conn); }
    }

    public void updatePassword(int userId, String hash, String salt) throws SQLException {
        String sql = "UPDATE users SET password_hash=?,salt=? WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, hash); ps.setString(2, salt); ps.setInt(3, userId);
            if (ps.executeUpdate() != 1) throw new SQLException("User password update affected no row.");
        } finally { db.releaseConnection(conn); }
    }

    public boolean updatePasswordIfMatches(int userId, String expectedHash,
                                           String expectedSalt, String hash, String salt)
            throws SQLException {
        String sql = "UPDATE users SET password_hash=?,salt=? "
                + "WHERE id=? AND password_hash=? AND salt=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, hash);
            ps.setString(2, salt);
            ps.setInt(3, userId);
            ps.setString(4, expectedHash);
            ps.setString(5, expectedSalt);
            return ps.executeUpdate() == 1;
        } finally {
            db.releaseConnection(conn);
        }
    }

    public void updateLastLogin(int userId) throws SQLException {
        String sql = "UPDATE users SET last_login=NOW() WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, userId);
            if (ps.executeUpdate() != 1) throw new SQLException("User login timestamp update affected no row.");
        } finally { db.releaseConnection(conn); }
    }

    public User findByUsername(String username) throws SQLException {
        String sql = "SELECT * FROM users WHERE username=? AND active=1";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            List<User> l = map(ps.executeQuery());
            return l.isEmpty() ? null : l.get(0);
        } finally { db.releaseConnection(conn); }
    }

    public User findById(int id) throws SQLException {
        String sql = "SELECT * FROM users WHERE id=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, id);
            List<User> l = map(ps.executeQuery());
            return l.isEmpty() ? null : l.get(0);
        } finally { db.releaseConnection(conn); }
    }

    public List<User> findAll() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement()) {
            return map(st.executeQuery("SELECT * FROM users ORDER BY username"));
        } finally { db.releaseConnection(conn); }
    }

    public boolean usernameExists(String username) throws SQLException {
        String sql = "SELECT id FROM users WHERE username=?";
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username); return ps.executeQuery().next();
        } finally { db.releaseConnection(conn); }
    }

    public int countUsers() throws SQLException {
        Connection conn = db.getConnection();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM users")) {
            rs.next();
            return rs.getInt(1);
        } finally { db.releaseConnection(conn); }
    }

    public int countActiveAdministrators() throws SQLException {
        Connection conn = db.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM users WHERE role='ADMIN' AND active=1");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        } finally { db.releaseConnection(conn); }
    }

    private List<User> map(ResultSet rs) throws SQLException {
        List<User> list = new ArrayList<>();
        while (rs.next()) {
            User u = new User();
            u.setId(rs.getInt("id"));
            u.setUsername(rs.getString("username"));
            u.setPasswordHash(rs.getString("password_hash"));
            u.setSalt(rs.getString("salt"));
            try {
                u.setRole(Role.valueOf(rs.getString("role")));
            } catch (IllegalArgumentException ex) {
                throw new SQLException("Invalid user role stored for user ID " + u.getId() + ".", ex);
            }
            u.setFullName(rs.getString("full_name"));
            u.setEmail(rs.getString("email"));
            u.setActive(rs.getInt("active") == 1);
            u.setCreatedAt(DateUtil.fromTimestamp(rs.getTimestamp("created_at")));
            u.setLastLogin(DateUtil.fromTimestamp(rs.getTimestamp("last_login")));
            list.add(u);
        }
        return list;
    }
}
