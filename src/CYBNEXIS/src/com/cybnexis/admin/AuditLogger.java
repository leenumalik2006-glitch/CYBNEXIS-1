package com.cybnexis.admin;

import com.cybnexis.model.AuditLog;
import com.cybnexis.model.User;
import com.cybnexis.repository.AuditRepository;

import java.sql.SQLException;
import java.util.List;
import java.util.logging.Logger;

/**
 * Writes audit log entries for all administrative and security-significant actions.
 */
public class AuditLogger {

    private static final Logger LOG = Logger.getLogger(AuditLogger.class.getName());
    private final AuditRepository repo;

    public AuditLogger(AuditRepository repo) { this.repo = repo; }

    public void log(User user, String action, String targetType, String targetId, String detail) throws SQLException {
        if (action == null || action.isBlank()) throw new IllegalArgumentException("Audit action is required.");
        if (action.length() > 100 || targetType == null || targetType.length() > 100
                || targetId == null || targetId.length() > 100) {
            throw new IllegalArgumentException("Audit identifiers are invalid.");
        }
        if (detail != null && detail.length() > 4000) {
            throw new IllegalArgumentException("Audit detail must be at most 4000 characters.");
        }
        AuditLog entry = new AuditLog();
        if (user != null) {
            entry.setUserId(user.getId());
            entry.setUsername(user.getUsername());
        } else {
            entry.setUsername("SYSTEM");
        }
        entry.setAction(action);
        entry.setTargetType(targetType);
        entry.setTargetId(targetId);
        entry.setDetail(detail);
        repo.save(entry);
        LOG.info(String.format("[AUDIT] %s | %s | %s/%s",
                entry.getUsername(), action, targetType, targetId));
    }

    public void logSystem(String action, String detail) throws SQLException {
        log(null, action, "SYSTEM", "-", detail);
    }

    public List<AuditLog> getRecent(int limit) throws SQLException {
        return repo.findRecent(limit);
    }

    public List<AuditLog> getByUsername(String username) throws SQLException {
        return repo.findByUsername(username);
    }
}
