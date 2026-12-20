package com.cybnexis.service.event;

import com.cybnexis.service.api.v1.event.EventRequest;
import com.cybnexis.service.api.v1.event.TelemetryProvenance;
import com.cybnexis.service.api.v1.event.TelemetryProvenancePolicy;
import com.cybnexis.service.config.CybnexisProperties;
import com.cybnexis.service.organization.OrganizationContext;
import com.cybnexis.service.organization.OrganizationContextProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

@Service
public class EventIngestionService {

    private static final Logger LOGGER =
            LoggerFactory.getLogger(EventIngestionService.class);

    private final EventRepository eventRepository;
    private final OrganizationContextProvider organizationContextProvider;
    private final CybnexisProperties properties;
    private final EventProcessingDispatcher dispatcher;

    public EventIngestionService(EventRepository eventRepository,
                                 OrganizationContextProvider organizationContextProvider,
                                 CybnexisProperties properties,
                                 EventProcessingDispatcher dispatcher) {
        this.eventRepository = eventRepository;
        this.organizationContextProvider = organizationContextProvider;
        this.properties = properties;
        this.dispatcher = dispatcher;
    }

    public EventBatchResult accept(List<EventRequest> requests) {
        return accept(requests, null, EventIngestionProtocol.EVENT_API);
    }

    public EventBatchResult accept(List<EventRequest> requests,
                                   String authenticatedCollectorId) {
        return accept(requests, authenticatedCollectorId,
                EventIngestionProtocol.EVENT_API);
    }

    public EventBatchResult accept(List<EventRequest> requests,
                                   String authenticatedCollectorId,
                                   EventIngestionProtocol ingestionProtocol) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        List<EventAcceptance> accepted = new ArrayList<>();
        List<EventRejection> rejected = new ArrayList<>();
        boolean queueSaturated = false;
        int duplicates = 0;

        for (EventRequest request : requests) {
            String eventId = request.eventId();
            try {
                if (ingestionProtocol == null) {
                    throw new IllegalArgumentException(
                            "The event ingestion protocol is required.");
                }
                validate(request);
                TelemetryProvenance provenance =
                        resolveProvenance(
                                request,
                                authenticatedCollectorId,
                                ingestionProtocol,
                                context.deploymentId());
                String schemaVersion =
                        request.schemaVersion() == null ? "1" : request.schemaVersion();
                Instant occurred = request.occurredAt();
                Instant received = Instant.now();
                String deduplicationKey = buildDeduplicationKey(
                        context.deploymentId(), request, ingestionProtocol,
                        authenticatedCollectorId);
                var existing = findExisting(
                        context.deploymentId(), deduplicationKey, request,
                        ingestionProtocol, authenticatedCollectorId);
                String legacyDeduplicationKey =
                        buildLegacyDeduplicationKey(context.deploymentId(), request);
                if (existing.isEmpty()
                        && !legacyDeduplicationKey.equals(deduplicationKey)) {
                    existing = findExisting(
                            context.deploymentId(), legacyDeduplicationKey, request,
                            ingestionProtocol, authenticatedCollectorId);
                }
                if (existing.isPresent()) {
                    duplicates++;
                    accepted.add(new EventAcceptance(
                            eventId, existing.get().id(), "DUPLICATE"));
                    continue;
                }
                String payloadHash = sha256(canonicalPayload(request));
                boolean simulationOrigin = provenance == TelemetryProvenance.SIMULATION;
                long id;
                try {
                    id = eventRepository.insert(
                            context.deploymentId(),
                            eventId,
                            deduplicationKey,
                            schemaVersion,
                            request.sourceKind(),
                            request.eventType().trim(),
                            blankToNull(request.sourceAddress()),
                            blankToNull(request.destinationAddress()),
                            request.sourcePort(),
                            request.destinationPort(),
                            blankToNull(request.protocol()),
                            request.packetCount(),
                            request.byteCount(),
                            occurred,
                            received,
                            received,
                            blankToNull(request.exporterIdentity()),
                            blankToNull(request.interfaceMetadata()),
                            blankToNull(request.samplingMetadata()),
                            blankToNull(request.syslogFacility()),
                            blankToNull(request.syslogSeverity()),
                            normalizeMessage(request),
                            blankToNull(request.structuredAttributes()),
                            payloadHash,
                            simulationOrigin,
                            provenance.name(),
                            blankToNull(request.collectorId()),
                            blankToNull(request.exporterIp()),
                            request.observationDomainId(),
                            request.exporterSequence(),
                            request.ingestionTimestamp() == null
                                    ? received : request.ingestionTimestamp(),
                            blankToNull(request.collectionMetadata()),
                            MDC.get(com.cybnexis.service.api.v1.error.CorrelationIdFilter.MDC_KEY));
                } catch (DuplicateKeyException ex) {
                    var duplicate = findExisting(
                            context.deploymentId(), deduplicationKey, request,
                            ingestionProtocol, authenticatedCollectorId);
                    if (duplicate.isPresent()) {
                        duplicates++;
                        accepted.add(new EventAcceptance(
                                eventId, duplicate.get().id(), "DUPLICATE"));
                        continue;
                    }
                    throw ex;
                }
                accepted.add(new EventAcceptance(eventId, id, "ACCEPTED"));
                if (!dispatcher.offer(id)) {
                    queueSaturated = true;
                }
            } catch (IllegalArgumentException ex) {
                rejected.add(new EventRejection(
                        eventId == null ? "" : eventId,
                        "INVALID_EVENT",
                        ex.getMessage()));
            } catch (RuntimeException ex) {
                LOGGER.warn("Event persistence failed cause={}",
                        ex.getClass().getSimpleName());
                rejected.add(new EventRejection(
                        eventId == null ? "" : eventId,
                        "PERSISTENCE_ERROR",
                        "The event could not be accepted durably."));
            }
        }

        return new EventBatchResult(
                accepted,
                rejected,
                accepted.size() - duplicates,
                duplicates,
                rejected.size(),
                queueSaturated);
    }

    public List<CentralEvent> list(Long beforeId, int limit) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        return eventRepository.findPage(context.deploymentId(), beforeId, limit);
    }

    public List<CentralEvent> list(
            Long beforeId, int limit, boolean includeDetections) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        return includeDetections
                ? eventRepository.findPageWithDetections(
                        context.deploymentId(), beforeId, limit)
                : eventRepository.findPage(context.deploymentId(), beforeId, limit);
    }

    public CentralEvent get(long id) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        return eventRepository.findById(id)
                .filter(event -> event.deploymentId().equals(context.deploymentId()))
                .orElseThrow(() -> new com.cybnexis.service.api.v1.error.ResourceNotFoundException(
                        "Event not found."));
    }

    public CentralEvent get(long id, boolean includeDetections) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        return (includeDetections
                ? eventRepository.findByIdWithDetections(
                        context.deploymentId(), id)
                : eventRepository.findById(id))
                .filter(event -> event.deploymentId().equals(context.deploymentId()))
                .orElseThrow(() -> new com.cybnexis.service.api.v1.error.ResourceNotFoundException(
                        "Event not found."));
    }

    private void validate(EventRequest request) {
        if (request == null) throw new IllegalArgumentException("Event is required.");
        if (request.sourceKind() == null
                || request.eventType() == null
                || request.eventType().isBlank()) {
            throw new IllegalArgumentException(
                    "The event protocol identity is required.");
        }
        if (request.schemaVersion() != null
                && !"1".equals(request.schemaVersion())) {
            throw new IllegalArgumentException("Unsupported event schema version.");
        }
        if (request.occurredAt() == null
                || request.occurredAt().isBefore(Instant.ofEpochSecond(0))
                || request.occurredAt().isAfter(Instant.now().plusSeconds(300))) {
            throw new IllegalArgumentException("The event timestamp is invalid.");
        }
        if (request.ingestionTimestamp() != null
                && request.ingestionTimestamp().isBefore(Instant.ofEpochSecond(0))) {
            throw new IllegalArgumentException("The ingestion timestamp is invalid.");
        }
        int payloadBytes = 0;
        if (request.message() != null) payloadBytes += request.message().getBytes(StandardCharsets.UTF_8).length;
        if (request.structuredAttributes() != null) payloadBytes += request.structuredAttributes().getBytes(StandardCharsets.UTF_8).length;
        if (payloadBytes > properties.getEvents().getMaxPayloadBytes()) {
            throw new IllegalArgumentException("The event payload exceeds the configured limit.");
        }
        if (request.sourceKind() == EventSourceKind.NETWORK_FLOW) {
            if (!isValidAddress(request.sourceAddress())
                    || !isValidAddress(request.destinationAddress())) {
                throw new IllegalArgumentException("A valid source and destination IP address are required.");
            }
            if (request.sourcePort() == null || request.destinationPort() == null) {
                throw new IllegalArgumentException("Flow ports are required.");
            }
        } else {
            if (request.sourceAddress() != null && !isValidAddress(request.sourceAddress())) {
                throw new IllegalArgumentException("The syslog source address is invalid.");
            }
            if (request.message() == null
                    || (request.sourceKind() != EventSourceKind.SYSLOG
                        && request.message().isBlank())) {
                throw new IllegalArgumentException("A syslog message is required.");
            }
        }
        if (request.protocol() != null
                && !List.of("TCP","UDP","HTTP","HTTPS","ICMP","OTHER")
                        .contains(request.protocol().toUpperCase(Locale.ROOT))) {
            throw new IllegalArgumentException("The protocol is unsupported.");
        }
    }

    private boolean isValidAddress(String value) {
        if (value == null || value.isBlank()) return false;
        try {
            if (value.contains(":")) {
                return !value.contains("%") && value.matches(".*[0-9a-fA-F].*")
                        && InetAddress.getByName(value) != null;
            }
            String[] parts = value.split("\\.", -1);
            if (parts.length != 4) return false;
            for (String part : parts) {
                int number = Integer.parseInt(part);
                if (number < 0 || number > 255) return false;
            }
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private TelemetryProvenance resolveProvenance(
            EventRequest request,
            String authenticatedCollectorId,
            EventIngestionProtocol ingestionProtocol,
            String deploymentId) {
        return TelemetryProvenancePolicy.resolve(
                request.provenance(),
                request.collectorId(),
                authenticatedCollectorId,
                ingestionProtocol,
                deploymentId,
                request.exporterIdentity(),
                request.exporterIp(),
                properties.getTelemetry().getProvenance().getPolicies());
    }

    private String buildDeduplicationKey(
            String deploymentId, EventRequest request,
            EventIngestionProtocol ingestionProtocol,
            String authenticatedCollectorId) {
        String identityKey = request.deduplicationKey() != null
                && !request.deduplicationKey().isBlank()
                ? request.deduplicationKey()
                : canonicalPayload(request);
        return sha256(lengthPrefixed(deploymentId)
                + lengthPrefixed(ingestionProtocol.name())
                + lengthPrefixed(ingestionProtocol == EventIngestionProtocol.EVENT_API
                        ? "" : value(authenticatedCollectorId))
                + lengthPrefixed(request.sourceKind().name())
                + lengthPrefixed(request.eventType().trim())
                + lengthPrefixed(identityKey));
    }

    private String buildLegacyDeduplicationKey(
            String deploymentId, EventRequest request) {
        if (request.deduplicationKey() != null
                && !request.deduplicationKey().isBlank()) {
            return sha256(deploymentId + ":" + request.deduplicationKey());
        }
        return sha256(deploymentId + ":" + canonicalPayload(request));
    }

    private java.util.Optional<CentralEvent> findExisting(
            String deploymentId, String deduplicationKey, EventRequest request,
            EventIngestionProtocol ingestionProtocol,
            String authenticatedCollectorId) {
        return eventRepository.findByDeduplicationKey(
                deploymentId, deduplicationKey,
                request.sourceKind(), request.eventType().trim(),
                ingestionProtocol,
                ingestionProtocol == EventIngestionProtocol.EVENT_API
                        ? null : authenticatedCollectorId);
    }

    private String lengthPrefixed(String value) {
        return value.length() + ":" + value;
    }

    private String canonicalPayload(EventRequest request) {
        return String.join("|",
                request.eventId(),
                String.valueOf(request.sourceKind()),
                value(request.eventType()),
                value(request.sourceAddress()),
                value(request.destinationAddress()),
                value(request.sourcePort()),
                value(request.destinationPort()),
                value(request.protocol()),
                value(request.packetCount()),
                value(request.byteCount()),
                value(request.occurredAt()),
                value(request.provenance()),
                value(request.collectorId()),
                value(request.observationDomainId()),
                value(request.exporterSequence()),
                value(request.message()),
                value(request.structuredAttributes()));
    }

    private String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256")
                            .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.");
        }
    }

    private String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String normalizeMessage(EventRequest request) {
        return request.sourceKind() == EventSourceKind.SYSLOG
                ? request.message() : blankToNull(request.message());
    }

    private String value(Object value) {
        return value == null ? "" : value.toString();
    }
}
