package com.cybnexis.service.event;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.StringJoiner;

@Repository
public class EventRepository {

    private final JdbcTemplate jdbcTemplate;

    public EventRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<CentralEvent> findByDeduplicationKey(
            String deploymentId, String deduplicationKey,
            EventSourceKind sourceKind, String eventType,
            EventIngestionProtocol ingestionProtocol, String collectorId) {
        String collectorIdentityPredicate =
                ingestionProtocol == EventIngestionProtocol.EVENT_API
                        ? "collector_id IS NULL"
                        : "collector_id=?";
        Object[] parameters = ingestionProtocol == EventIngestionProtocol.EVENT_API
                ? new Object[] {deploymentId, deduplicationKey,
                        sourceKind.name(), eventType}
                : new Object[] {deploymentId, deduplicationKey,
                        sourceKind.name(), eventType, collectorId};
        return jdbcTemplate.query(
                "SELECT * FROM central_events "
                        + "WHERE deployment_id=? AND deduplication_key=? "
                        + "AND source_kind=? AND event_type=? AND "
                        + collectorIdentityPredicate,
                (rs, rowNum) -> map(rs),
                parameters)
                .stream().findFirst();
    }

    @Transactional
    public long insert(String deploymentId, String eventId, String deduplicationKey,
                       String schemaVersion, EventSourceKind sourceKind,
                       String eventType, String sourceAddress,
                       String destinationAddress, Integer sourcePort,
                       Integer destinationPort, String protocol, Long packetCount,
                       Long byteCount, Instant occurredAt, Instant receivedAt,
                       Instant normalizedAt, String exporterIdentity,
                       String interfaceMetadata, String samplingMetadata,
                       String syslogFacility, String syslogSeverity,
                       String message, String structuredAttributes,
                       String payloadHash, boolean simulationOrigin,
                       String provenance, String collectorId, String exporterIp,
                       Long observationDomainId, Long exporterSequence,
                       Instant ingestionTimestamp, String collectionMetadata,
                       String correlationId) {
        String sql =         "INSERT INTO central_events "
                + "(deployment_id,event_id,deduplication_key,schema_version,source_kind,"
                + "event_type,source_address,destination_address,source_port,"
                + "destination_port,protocol,packet_count,byte_count,"
                + "original_timestamp,received_at,normalized_timestamp,"
                + "exporter_identity,interface_metadata,sampling_metadata,"
                + "syslog_facility,syslog_severity,message,structured_attributes,"
                + "payload_hash,status,simulation_origin,correlation_id,"
                + "provenance,collector_id,exporter_ip,observation_domain_id,"
                + "exporter_sequence,ingestion_timestamp,collection_metadata) "
                +                 "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
        KeyHolder holder = new GeneratedKeyHolder();
        jdbcTemplate.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(
                    sql, PreparedStatement.RETURN_GENERATED_KEYS);
            ps.setString(1, deploymentId);
            ps.setString(2, eventId);
            ps.setString(3, deduplicationKey);
            ps.setString(4, schemaVersion);
            ps.setString(5, sourceKind.name());
            ps.setString(6, eventType);
            ps.setString(7, sourceAddress);
            ps.setString(8, destinationAddress);
            ps.setObject(9, sourcePort);
            ps.setObject(10, destinationPort);
            ps.setString(11, protocol);
            ps.setObject(12, packetCount);
            ps.setObject(13, byteCount);
            ps.setTimestamp(14, Timestamp.from(occurredAt));
            ps.setTimestamp(15, Timestamp.from(receivedAt));
            ps.setTimestamp(16, Timestamp.from(normalizedAt));
            ps.setString(17, exporterIdentity);
            ps.setString(18, interfaceMetadata);
            ps.setString(19, samplingMetadata);
            ps.setString(20, syslogFacility);
            ps.setString(21, syslogSeverity);
            ps.setString(22, message);
            ps.setString(23, structuredAttributes);
            ps.setString(24, payloadHash);
            ps.setString(25, "QUEUED");
            ps.setBoolean(26, simulationOrigin);
            ps.setString(27, correlationId);
            ps.setString(28, provenance);
            ps.setString(29, collectorId);
            ps.setString(30, exporterIp);
            ps.setObject(31, observationDomainId);
            ps.setObject(32, exporterSequence);
            ps.setTimestamp(33, Timestamp.from(ingestionTimestamp));
            ps.setString(34, collectionMetadata);
            return ps;
        }, holder);
        Map<String, Object> keys = holder.getKeys();
        Object generatedId = keys == null ? null : keys.get("ID");
        if (generatedId == null && keys != null) generatedId = keys.get("id");
        if (!(generatedId instanceof Number) && keys != null) {
            generatedId = keys.values().stream()
                    .filter(Number.class::isInstance)
                    .findFirst()
                    .orElse(null);
        }
        if (!(generatedId instanceof Number number)) {
            throw new IllegalStateException("Event insert did not return an ID.");
        }
        long eventIdValue = number.longValue();
        jdbcTemplate.update(
                "INSERT INTO central_event_processing "
                        + "(event_id,status,attempt_count,retry_count,next_attempt_at) "
                        + "VALUES (?, 'QUEUED', 0, 0, ?)",
                eventIdValue, Timestamp.from(receivedAt));
        return eventIdValue;
    }

    public Optional<CentralEvent> findById(long id) {
        return jdbcTemplate.query("SELECT * FROM central_events WHERE id=?",
                (rs, rowNum) -> map(rs), id).stream().findFirst();
    }

    public Optional<CentralEvent> findByIdWithDetections(
            String deploymentId, long id) {
        return jdbcTemplate.query(
                        "SELECT * FROM central_events WHERE deployment_id=? AND id=?",
                        (rs, rowNum) -> map(rs), deploymentId, id)
                .stream().findFirst()
                .map(event -> event.withDetections(
                        findDetections(deploymentId, List.of(id))
                                .getOrDefault(id, List.of())));
    }

    public String findDeploymentId(long eventId) {
        return jdbcTemplate.queryForObject(
                "SELECT deployment_id FROM central_events WHERE id=?",
                String.class, eventId);
    }

    public EventInspectionPayload findInspectionPayload(long eventId) {
        return jdbcTemplate.query(
                        "SELECT message, structured_attributes "
                                + "FROM central_events WHERE id=?",
                        (rs, rowNum) -> new EventInspectionPayload(
                                rs.getString("message"),
                                rs.getString("structured_attributes")),
                        eventId)
                .stream()
                .findFirst()
                .orElse(EventInspectionPayload.EMPTY);
    }

    public String findCorrelationKey(long eventId) {
        return jdbcTemplate.query(
                        "SELECT deployment_id, source_address FROM central_events WHERE id=?",
                        (rs, rowNum) -> {
                            String dep = rs.getString("deployment_id");
                            String src = rs.getString("source_address");
                            return (dep == null ? "" : dep) + "|"
                                    + (src == null ? "" : src.trim());
                        },
                        eventId)
                .stream()
                .findFirst()
                .orElse("");
    }

    public List<CentralEvent> findPage(String deploymentId, Long beforeId, int limit) {
        if (beforeId == null) {
            return jdbcTemplate.query(
                    "SELECT * FROM central_events "
                            + "WHERE deployment_id=? ORDER BY id DESC LIMIT ?",
                    (rs, rowNum) -> map(rs), deploymentId, limit);
        }
        return jdbcTemplate.query(
                "SELECT * FROM central_events "
                        + "WHERE deployment_id=? AND id < ? ORDER BY id DESC LIMIT ?",
                (rs, rowNum) -> map(rs), deploymentId, beforeId, limit);
    }

    public List<CentralEvent> findPageWithDetections(
            String deploymentId, Long beforeId, int limit) {
        List<CentralEvent> events = findPage(deploymentId, beforeId, limit);
        if (events.isEmpty()) return events;
        List<Long> ids = events.stream().map(CentralEvent::id).toList();
        Map<Long, List<CentralDetectionSummary>> detections =
                findDetections(deploymentId, ids);
        return events.stream().map(event -> event.withDetections(
                detections.getOrDefault(event.id(), List.of()))).toList();
    }

    public List<Long> findClaimableIds(Instant now, int limit) {
        Timestamp timestamp = Timestamp.from(now);
        return jdbcTemplate.query(
                "SELECT p.event_id FROM central_event_processing p "
                        + "WHERE (p.status='QUEUED' "
                        + "OR (p.status='RETRY_SCHEDULED' AND p.next_attempt_at <= ?) "
                        + "OR (p.status='PROCESSING' AND p.lease_until <= ?)) "
                        + "ORDER BY p.event_id LIMIT ?",
                (rs, rowNum) -> rs.getLong("event_id"),
                timestamp, timestamp, limit);
    }

    @Transactional
    public boolean claim(long eventId, Instant now, Instant leaseUntil) {
        int claimed = jdbcTemplate.update(
                "UPDATE central_event_processing "
                        + "SET status='PROCESSING', attempt_count=attempt_count+1, "
                        + "lease_until=? "
                        + "WHERE event_id=? "
                        + "AND (status IN ('QUEUED','RETRY_SCHEDULED') "
                        + "OR (status='PROCESSING' AND lease_until <= ?))",
                Timestamp.from(leaseUntil), eventId, Timestamp.from(now));
        if (claimed != 1) return false;
        if (jdbcTemplate.update(
                "UPDATE central_events SET status='PROCESSING' "
                        + "WHERE id=? AND status IN "
                        + "('QUEUED','RETRY_SCHEDULED','PROCESSING')",
                eventId) != 1) {
            throw new IllegalStateException(
                    "Claimed event processing row has no event record.");
        }
        return true;
    }

    @Transactional
    public boolean ownsClaim(long eventId, Instant leaseUntil) {
        return !jdbcTemplate.query(
                        "SELECT event_id FROM central_event_processing "
                                + "WHERE event_id=? AND status='PROCESSING' "
                                + "AND lease_until=? FOR UPDATE",
                        (rs, rowNum) -> rs.getLong("event_id"),
                        eventId, Timestamp.from(leaseUntil))
                .isEmpty();
    }

    @Transactional
    public void markProcessed(long eventId, Instant leaseUntil) {
        if (jdbcTemplate.update(
                "UPDATE central_event_processing "
                        + "SET status='PROCESSED', lease_until=NULL, "
                        + "processed_at=CURRENT_TIMESTAMP(6), last_error_code=NULL "
                        + "WHERE event_id=? AND status='PROCESSING' "
                        + "AND lease_until=?",
                eventId, Timestamp.from(leaseUntil)) != 1
                || jdbcTemplate.update(
                        "UPDATE central_events SET status='PROCESSED' "
                                + "WHERE id=? AND status='PROCESSING'",
                        eventId) != 1) {
            throw new IllegalStateException(
                    "Event processing state could not be completed consistently.");
        }
    }

    @Transactional
    public void markRetry(long eventId, String errorCode,
                          Instant nextAttemptAt, int maxAttempts,
                          Instant leaseUntil) {
        Integer attempts = jdbcTemplate.query(
                "SELECT attempt_count FROM central_event_processing "
                        + "WHERE event_id=? AND status='PROCESSING' AND lease_until=?",
                (rs, rowNum) -> rs.getInt("attempt_count"),
                eventId, Timestamp.from(leaseUntil))
                .stream().findFirst().orElse(null);
        if (attempts == null) return;
        int count = attempts;
        String status = count >= maxAttempts ? "FAILED" : "RETRY_SCHEDULED";
        int updated = jdbcTemplate.update(
                "UPDATE central_event_processing "
                        + "SET status=?, retry_count=retry_count+1, "
                        + "next_attempt_at=?, lease_until=NULL, "
                        + "last_error_code=?, last_error_at=CURRENT_TIMESTAMP(6) "
                        + "WHERE event_id=? AND status='PROCESSING' "
                        + "AND lease_until=?",
                status, Timestamp.from(nextAttemptAt), errorCode, eventId,
                Timestamp.from(leaseUntil));
        if (updated == 0) return;
        if (jdbcTemplate.update(
                "UPDATE central_events SET status=? "
                        + "WHERE id=? AND status='PROCESSING'",
                count >= maxAttempts ? "FAILED" : "RETRY_SCHEDULED",
                eventId) != 1) {
            throw new IllegalStateException(
                    "Event processing state could not be retried consistently.");
        }
    }

    public int insertDetection(long eventId, String deploymentId, String ruleCode,
                               String severity, double rawScore,
                               String matchedSignature, String description) {
        try {
            return jdbcTemplate.update(
                    "INSERT INTO central_detection_results "
                            + "(event_id,deployment_id,rule_code,severity,raw_score,"
                            + "matched_signature,description) VALUES (?,?,?,?,?,?,?)",
                    eventId, deploymentId, ruleCode, severity, rawScore,
                    matchedSignature, description);
        } catch (org.springframework.dao.DuplicateKeyException ex) {
            return 0;
        }
    }

    private CentralEvent map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Timestamp occurred = rs.getTimestamp("original_timestamp");
        Timestamp received = rs.getTimestamp("received_at");
        Timestamp normalized = rs.getTimestamp("normalized_timestamp");
        long packet = rs.getLong("packet_count");
        if (rs.wasNull()) packet = 0;
        Long packetCount = rs.getObject("packet_count") == null ? null : packet;
        long bytes = rs.getLong("byte_count");
        if (rs.wasNull()) bytes = 0;
        Long byteCount = rs.getObject("byte_count") == null ? null : bytes;
        Integer sourcePort = rs.getObject("source_port", Integer.class);
        Integer destinationPort = rs.getObject("destination_port", Integer.class);
        EventSourceKind sourceKind =
                EventSourceKind.valueOf(rs.getString("source_kind"));
        String eventType = rs.getString("event_type");
        String exporterIdentity = rs.getString("exporter_identity");
        String exporterIp = rs.getString("exporter_ip");
        Long observationDomainId = rs.getObject("observation_domain_id", Long.class);
        Long exporterSequence = rs.getObject("exporter_sequence", Long.class);
        String interfaceMetadata = rs.getString("interface_metadata");
        String samplingMetadata = rs.getString("sampling_metadata");
        String syslogFacility = rs.getString("syslog_facility");
        String syslogSeverity = rs.getString("syslog_severity");
        String message = rs.getString("message");
        String structuredAttributes = rs.getString("structured_attributes");
        String collectionMetadata = rs.getString("collection_metadata");
        return new CentralEvent(
                rs.getLong("id"),
                rs.getString("deployment_id"),
                rs.getString("event_id"),
                sourceKind,
                eventType,
                rs.getString("source_address"),
                rs.getString("destination_address"),
                sourcePort,
                destinationPort,
                rs.getString("protocol"),
                packetCount,
                byteCount,
                occurred == null ? null : occurred.toInstant(),
                received == null ? null : received.toInstant(),
                normalized == null ? null : normalized.toInstant(),
                rs.getString("status"),
                rs.getBoolean("simulation_origin"),
                rs.getString("correlation_id"),
                rs.getString("provenance"),
                rs.getString("collector_id"),
                exporterIp,
                observationDomainId,
                exporterSequence,
                rs.getTimestamp("ingestion_timestamp") == null
                        ? null : rs.getTimestamp("ingestion_timestamp").toInstant(),
                EventProtocolContextFactory.sanitizeMetadataForRead(
                        collectionMetadata),
                EventProtocolContextFactory.create(
                        sourceKind, eventType, exporterIdentity, exporterIp,
                        observationDomainId, exporterSequence, interfaceMetadata,
                        samplingMetadata, syslogFacility, syslogSeverity, message,
                        structuredAttributes, collectionMetadata),
                null);
    }

    private Map<Long, List<CentralDetectionSummary>> findDetections(
            String deploymentId, List<Long> eventIds) {
        if (eventIds.isEmpty()) return Map.of();
        StringJoiner placeholders = new StringJoiner(",");
        eventIds.forEach(ignored -> placeholders.add("?"));
        List<Object> parameters = new ArrayList<>();
        parameters.add(deploymentId);
        parameters.addAll(eventIds);
        return jdbcTemplate.query(
                "SELECT event_id,rule_code,severity,raw_score,matched_signature,"
                        + "description,detected_at FROM central_detection_results "
                        + "WHERE deployment_id=? AND event_id IN ("
                        + placeholders + ") ORDER BY detected_at DESC",
                rs -> {
                    Map<Long, List<CentralDetectionSummary>> results = new HashMap<>();
                    while (rs.next()) {
                        long eventId = rs.getLong("event_id");
                        Timestamp detectedAt = rs.getTimestamp("detected_at");
                        results.computeIfAbsent(eventId, ignored -> new ArrayList<>())
                                .add(new CentralDetectionSummary(
                                        rs.getString("rule_code"),
                                        rs.getString("severity"),
                                        rs.getDouble("raw_score"),
                                        rs.getString("matched_signature"),
                                        rs.getString("description"),
                                        detectedAt == null ? null : detectedAt.toInstant()));
                    }
                    return results;
                }, parameters.toArray());
    }
}
