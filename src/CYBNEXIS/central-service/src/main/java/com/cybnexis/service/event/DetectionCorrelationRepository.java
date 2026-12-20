package com.cybnexis.service.event;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.StringJoiner;

@Repository
public class DetectionCorrelationRepository {

    private static final String HTTP_TRAFFIC_PREDICATE =
            "(UPPER(event_type) IN ('HTTP_REQUEST','HTTP','WAF_ALERT') "
                    + "OR UPPER(protocol) IN ('HTTP','HTTPS') "
                    + "OR destination_port IN (80,443,8080,8443,8000,3000))";

    private final JdbcTemplate jdbcTemplate;

    public DetectionCorrelationRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public int countMatchingEventsInWindow(String deploymentId,
                                           List<String> eventTypes,
                                           String sourceAddress,
                                           Instant windowStart,
                                           Instant occurredAt,
                                           long upToEventId) {
        if (deploymentId == null || eventTypes == null || eventTypes.isEmpty()
                || sourceAddress == null || sourceAddress.isBlank()
                || windowStart == null || occurredAt == null) {
            return 0;
        }
        StringJoiner placeholders = new StringJoiner(",");
        eventTypes.forEach(ignored -> placeholders.add("?"));
        List<Object> args = new ArrayList<>();
        args.add(deploymentId);
        args.add(sourceAddress);
        args.addAll(eventTypes);
        Timestamp occurredTs = Timestamp.from(occurredAt);
        args.add(Timestamp.from(windowStart));
        args.add(occurredTs);
        args.add(occurredTs);
        args.add(upToEventId);

        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_events "
                        + "WHERE deployment_id=? AND source_address=? "
                        + "AND UPPER(event_type) IN (" + placeholders + ") "
                        + "AND original_timestamp >= ? "
                        + "AND (original_timestamp < ? "
                        + "OR (original_timestamp = ? AND id <= ?))",
                Integer.class, args.toArray());
        return count == null ? 0 : count;
    }

    public int countDistinctTcpPortsInWindow(String deploymentId,
                                             String sourceAddress,
                                             Instant windowStart,
                                             Instant occurredAt,
                                             long upToEventId) {
        if (deploymentId == null || sourceAddress == null || sourceAddress.isBlank()
                || windowStart == null || occurredAt == null) {
            return 0;
        }
        Timestamp occurredTs = Timestamp.from(occurredAt);
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(DISTINCT destination_port) FROM central_events "
                        + "WHERE deployment_id=? AND source_address=? "
                        + "AND UPPER(protocol)='TCP' "
                        + "AND destination_port BETWEEN 0 AND 65535 "
                        + "AND original_timestamp >= ? "
                        + "AND (original_timestamp < ? "
                        + "OR (original_timestamp = ? AND id <= ?))",
                Integer.class,
                deploymentId,
                sourceAddress,
                Timestamp.from(windowStart),
                occurredTs,
                occurredTs,
                upToEventId);
        return count == null ? 0 : count;
    }

    public int countSourceEventsInWindow(String deploymentId,
                                         String sourceAddress,
                                         Instant windowStart,
                                         Instant occurredAt,
                                         long upToEventId) {
        if (deploymentId == null || sourceAddress == null || sourceAddress.isBlank()
                || windowStart == null || occurredAt == null) {
            return 0;
        }
        Timestamp occurredTs = Timestamp.from(occurredAt);
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_events "
                        + "WHERE deployment_id=? AND source_address=? "
                        + "AND " + HTTP_TRAFFIC_PREDICATE + " "
                        + "AND original_timestamp >= ? "
                        + "AND (original_timestamp < ? "
                        + "OR (original_timestamp = ? AND id <= ?))",
                Integer.class,
                deploymentId,
                sourceAddress,
                Timestamp.from(windowStart),
                occurredTs,
                occurredTs,
                upToEventId);
        return count == null ? 0 : count;
    }

    public int countGlobalEventsInWindow(String deploymentId,
                                         Instant windowStart,
                                         Instant occurredAt,
                                         long upToEventId) {
        if (deploymentId == null || windowStart == null || occurredAt == null) {
            return 0;
        }
        Timestamp occurredTs = Timestamp.from(occurredAt);
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_events "
                        + "WHERE deployment_id=? "
                        + "AND " + HTTP_TRAFFIC_PREDICATE + " "
                        + "AND original_timestamp >= ? "
                        + "AND (original_timestamp < ? "
                        + "OR (original_timestamp = ? AND id <= ?))",
                Integer.class,
                deploymentId,
                Timestamp.from(windowStart),
                occurredTs,
                occurredTs,
                upToEventId);
        return count == null ? 0 : count;
    }

    public boolean hasRecentSourceDetection(String deploymentId,
                                            String ruleCode,
                                            String sourceAddress,
                                            Instant cooldownStart,
                                            Instant occurredAt,
                                            long excludeEventId) {
        if (deploymentId == null || ruleCode == null
                || sourceAddress == null || sourceAddress.isBlank()
                || cooldownStart == null || occurredAt == null) {
            return false;
        }
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_detection_results d "
                        + "JOIN central_events e ON e.id = d.event_id "
                        + "WHERE d.deployment_id=? "
                        + "AND d.rule_code=? "
                        + "AND e.source_address=? "
                        + "AND e.id <> ? "
                        + "AND e.original_timestamp >= ? "
                        + "AND e.original_timestamp <= ?",
                Integer.class,
                deploymentId,
                ruleCode,
                sourceAddress,
                excludeEventId,
                Timestamp.from(cooldownStart),
                Timestamp.from(occurredAt));
        return count != null && count > 0;
    }

    public boolean hasRecentGlobalDdosDetection(String deploymentId,
                                                Instant cooldownStart,
                                                Instant occurredAt,
                                                long excludeEventId) {
        if (deploymentId == null || cooldownStart == null || occurredAt == null) {
            return false;
        }
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_detection_results d "
                        + "JOIN central_events e ON e.id = d.event_id "
                        + "WHERE d.deployment_id=? "
                        + "AND d.rule_code='HTTP_FLOOD' "
                        + "AND d.matched_signature LIKE 'GLOBAL_RATE=%' "
                        + "AND e.id <> ? "
                        + "AND e.original_timestamp >= ? "
                        + "AND e.original_timestamp <= ?",
                Integer.class,
                deploymentId,
                excludeEventId,
                Timestamp.from(cooldownStart),
                Timestamp.from(occurredAt));
        return count != null && count > 0;
    }

    public boolean hasAnyGlobalDdosDetection(String deploymentId) {
        if (deploymentId == null) return false;
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM central_detection_results "
                        + "WHERE deployment_id=? AND rule_code='HTTP_FLOOD' "
                        + "AND matched_signature LIKE 'GLOBAL_RATE=%'",
                Integer.class, deploymentId);
        return count != null && count > 0;
    }
}
