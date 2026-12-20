package com.cybnexis.service.auth;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;

@Repository
public class OidcSessionCutoffRepository {

    private final JdbcTemplate jdbcTemplate;

    public OidcSessionCutoffRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Instant findCutoff(String subject) {
        return jdbcTemplate.query(
                "SELECT cutoff_at FROM oidc_session_cutoff WHERE subject_id = ?",
                resultSet -> resultSet.next()
                        ? resultSet.getTimestamp("cutoff_at").toInstant() : null,
                subject);
    }

    public void recordCutoff(String subject, Instant cutoff) {
        Timestamp timestamp = Timestamp.from(cutoff);
        int updated = updateCutoff(subject, timestamp);
        if (updated > 0) return;
        try {
            jdbcTemplate.update(
                    "INSERT INTO oidc_session_cutoff (subject_id, cutoff_at) VALUES (?, ?)",
                    subject, timestamp);
        } catch (DuplicateKeyException concurrentInsert) {
            updateCutoff(subject, timestamp);
        }
    }

    private int updateCutoff(String subject, Timestamp cutoff) {
        return jdbcTemplate.update(
                "UPDATE oidc_session_cutoff "
                        + "SET cutoff_at = CASE WHEN cutoff_at < ? THEN ? ELSE cutoff_at END "
                        + "WHERE subject_id = ?",
                cutoff, cutoff, subject);
    }
}
