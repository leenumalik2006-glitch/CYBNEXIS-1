package com.cybnexis.service.event;

import com.cybnexis.service.config.CybnexisProperties;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

@Component
public class DeterministicDetectionRules implements DetectionRule {

    private static final List<String> BRUTE_FORCE_EVENT_TYPES = List.of(
            "FAILED_LOGIN", "BRUTE_FORCE", "AUTH_FAILURE", "LOGIN_FAILED");
    private static final Pattern SYSLOG_AUTH_FAILURE = Pattern.compile(
            "(?i)\\b(failed password|authentication failure|failed login|invalid user)\\b");
    private static final Pattern HTTP_PAYLOAD_HINT = Pattern.compile(
            "(?i)(?:^|\\s)(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\s+/\\S*");
    private static final Set<Integer> HTTP_PORTS = Set.of(80, 443, 8080, 8443, 8000, 3000);

    private final CybnexisProperties properties;
    private final DetectionCorrelationRepository correlationRepository;
    private final SqlInjectionSignatureAnalyzer sqlInjectionAnalyzer;
    private final AccessPolicyEvaluator accessPolicyEvaluator;
    private final Object globalDdosGateLock = new Object();
    private final Map<String, GlobalDdosReservation> recentGlobalDdosByDeployment =
            new ConcurrentHashMap<>();

    private record GlobalDdosReservation(Instant occurredAt, long eventId, boolean committed) {}

    public DeterministicDetectionRules(
            CybnexisProperties properties,
            DetectionCorrelationRepository correlationRepository,
            SqlInjectionSignatureAnalyzer sqlInjectionAnalyzer,
            AccessPolicyEvaluator accessPolicyEvaluator) {
        this.properties = properties;
        this.correlationRepository = correlationRepository;
        this.sqlInjectionAnalyzer = sqlInjectionAnalyzer;
        this.accessPolicyEvaluator = accessPolicyEvaluator;
    }

    @Override
    public List<RuleDetection> evaluate(CentralEvent event) {
        String fallbackMsg = null;
        String fallbackAttrs = null;
        if (event.protocolContext() instanceof SyslogEventContext syslog) {
            fallbackMsg = syslog.originalMessage();
            fallbackAttrs = syslog.structuredData();
        }
        return evaluate(event, new EventInspectionPayload(fallbackMsg, fallbackAttrs));
    }

    @Override
    public List<RuleDetection> evaluate(
            CentralEvent event, EventInspectionPayload payload) {
        if (event == null) {
            return List.of();
        }
        List<RuleDetection> detections = new ArrayList<>();
        CybnexisProperties.Detection cfg = properties.getDetection();
        String deploymentId = normalizedDeploymentId(event);
        Instant occurredAt = event.occurredAt() != null
                ? event.occurredAt()
                : (event.receivedAt() != null ? event.receivedAt() : Instant.now());
        String sourceIp = event.sourceAddress() == null ? "" : event.sourceAddress().trim();
        String safeIp = sanitizeIpForText(sourceIp);
        String type = event.eventType() == null
                ? "" : event.eventType().trim().toUpperCase(Locale.ROOT);
        String protocol = event.protocol() == null
                ? "" : event.protocol().trim().toUpperCase(Locale.ROOT);
        EventInspectionPayload effectivePayload =
                payload == null ? EventInspectionPayload.EMPTY : payload;

        if (cfg.getBruteForce().isEnabled()) {
            evaluateBruteForce(event, type, effectivePayload, deploymentId,
                    sourceIp, safeIp, occurredAt, cfg.getBruteForce())
                    .ifPresent(detections::add);
        }
        if (cfg.getPortScan().isEnabled()) {
            evaluatePortScan(event, type, protocol, deploymentId,
                    sourceIp, safeIp, occurredAt, cfg.getPortScan())
                    .ifPresent(detections::add);
        }
        if (cfg.getDdos().isEnabled()) {
            evaluateDdos(event, type, deploymentId,
                    sourceIp, safeIp, occurredAt, cfg.getDdos())
                    .ifPresent(detections::add);
        }
        if (cfg.getSqlInjection().isEnabled()) {
            evaluateSqlInjection(event, type, protocol, effectivePayload,
                    deploymentId, sourceIp, safeIp, occurredAt, cfg.getSqlInjection())
                    .ifPresent(detections::add);
        }
        if (cfg.getAccessPolicy().isEnabled()) {
            evaluateAccessPolicy(event, deploymentId, sourceIp, safeIp,
                    occurredAt, cfg.getAccessPolicy())
                    .ifPresent(detections::add);
        }
        return detections;
    }

    private Optional<RuleDetection> evaluateBruteForce(
            CentralEvent event,
            String type,
            EventInspectionPayload payload,
            String deploymentId,
            String sourceIp,
            String safeIp,
            Instant occurredAt,
            CybnexisProperties.BruteForce cfg) {
        boolean isFailedLogin = BRUTE_FORCE_EVENT_TYPES.contains(type)
                || ("SYSLOG_RFC5424".equals(type)
                        && payload.message() != null
                        && SYSLOG_AUTH_FAILURE.matcher(payload.message()).find());
        if (!isFailedLogin) {
            return Optional.empty();
        }
        int threshold = Math.max(1, cfg.getThreshold());
        if (threshold > 1 && sourceIp.isEmpty()) {
            return Optional.empty();
        }
        if (isSourceOnCooldown(deploymentId, "FAILED_LOGIN", sourceIp,
                cfg.getCooldownSeconds(), occurredAt, event.id())) {
            return Optional.empty();
        }
        int count;
        if (threshold == 1) {
            count = sourceIp.isEmpty() ? 1 : Math.max(1,
                    correlationRepository.countMatchingEventsInWindow(
                            deploymentId, BRUTE_FORCE_EVENT_TYPES, sourceIp,
                            occurredAt.minusSeconds(cfg.getWindowSeconds()),
                            occurredAt, event.id()));
        } else {
            count = correlationRepository.countMatchingEventsInWindow(
                    deploymentId, BRUTE_FORCE_EVENT_TYPES, sourceIp,
                    occurredAt.minusSeconds(cfg.getWindowSeconds()),
                    occurredAt, event.id());
        }
        if (count < threshold) {
            return Optional.empty();
        }
        String severity = count >= threshold * 3 ? "CRITICAL"
                : count >= threshold * 2 ? "HIGH" : "MEDIUM";
        double score = Math.min(100.0, Math.max(55.0, count * 10.0));
        String signature = threshold == 1 && count == 1
                ? "eventType=" + type
                : "FAILED_LOGIN count=" + count + " windowSeconds=" + cfg.getWindowSeconds();
        String description = "Potential brute-force activity: " + count
                + " failed login event(s) from " + safeIp + " within "
                + cfg.getWindowSeconds() + "s (threshold " + threshold + ").";
        return Optional.of(new RuleDetection(
                "FAILED_LOGIN", severity, score, signature, description));
    }

    private Optional<RuleDetection> evaluatePortScan(
            CentralEvent event,
            String type,
            String protocol,
            String deploymentId,
            String sourceIp,
            String safeIp,
            Instant occurredAt,
            CybnexisProperties.PortScan cfg) {
        boolean explicitTag = "PORT_PROBE".equals(type) || "PORT_SCAN".equals(type);
        boolean tcpFlow = "TCP".equals(protocol)
                && event.destinationPort() != null
                && event.destinationPort() >= 0
                && event.destinationPort() <= 65535
                && !sourceIp.isEmpty();
        if (!explicitTag && !tcpFlow) {
            return Optional.empty();
        }
        if (isSourceOnCooldown(deploymentId, "PORT_PROBE", sourceIp,
                cfg.getCooldownSeconds(), occurredAt, event.id())) {
            return Optional.empty();
        }
        if (explicitTag) {
            return Optional.of(new RuleDetection(
                    "PORT_PROBE",
                    "MEDIUM",
                    60,
                    "eventType=" + type,
                    "Potential port-probe activity from " + safeIp
                            + " requires analyst review."));
        }
        int distinctPorts = correlationRepository.countDistinctTcpPortsInWindow(
                deploymentId, sourceIp,
                occurredAt.minusSeconds(cfg.getWindowSeconds()),
                occurredAt, event.id());
        int threshold = Math.max(1, cfg.getThreshold());
        if (distinctPorts < threshold) {
            return Optional.empty();
        }
        String severity = distinctPorts >= threshold * 2 ? "HIGH" : "MEDIUM";
        double score = Math.min(100.0, Math.max(60.0, distinctPorts * 5.0));
        return Optional.of(new RuleDetection(
                "PORT_PROBE",
                severity,
                score,
                "DISTINCT_PORTS=" + distinctPorts + " windowSeconds=" + cfg.getWindowSeconds(),
                "Port scan detected from " + safeIp + ": " + distinctPorts
                        + " distinct TCP destination ports contacted within "
                        + cfg.getWindowSeconds() + "s (threshold " + threshold + ")."));
    }

    private Optional<RuleDetection> evaluateDdos(
            CentralEvent event,
            String type,
            String deploymentId,
            String sourceIp,
            String safeIp,
            Instant occurredAt,
            CybnexisProperties.Ddos cfg) {
        if ("HTTP_FLOOD".equals(type) || "DDOS".equals(type)) {
            if (isSourceOnCooldown(deploymentId, "HTTP_FLOOD", sourceIp,
                    cfg.getCooldownSeconds(), occurredAt, event.id())) {
                return Optional.empty();
            }
            return Optional.of(new RuleDetection(
                    "HTTP_FLOOD",
                    "HIGH",
                    75,
                    "eventType=" + type,
                    "Potential flooding pattern from " + safeIp + " requires analyst review."));
        }
        Instant windowStart = occurredAt.minusSeconds(cfg.getWindowSeconds());
        if (!sourceIp.isEmpty()) {
            int sourceCount = correlationRepository.countSourceEventsInWindow(
                    deploymentId, sourceIp, windowStart, occurredAt, event.id());
            if (sourceCount >= cfg.getSingleThreshold()) {
                if (isSourceOnCooldown(deploymentId, "HTTP_FLOOD", sourceIp,
                        cfg.getCooldownSeconds(), occurredAt, event.id())) {
                    return Optional.empty();
                }
                String severity = sourceCount >= cfg.getSingleThreshold() * 2
                        ? "CRITICAL" : "HIGH";
                double score = Math.min(100.0, Math.max(75.0,
                        (sourceCount * 100.0) / Math.max(1, cfg.getSingleThreshold())));
                return Optional.of(new RuleDetection(
                        "HTTP_FLOOD",
                        severity,
                        score,
                        "SOURCE_RATE=" + sourceCount + "/" + cfg.getWindowSeconds() + "s",
                        "High-rate traffic flood from " + safeIp + ": " + sourceCount
                                + " events within " + cfg.getWindowSeconds()
                                + "s (threshold " + cfg.getSingleThreshold() + ")."));
            }
        }
        int globalCount = correlationRepository.countGlobalEventsInWindow(
                deploymentId, windowStart, occurredAt, event.id());
        if (globalCount >= cfg.getGlobalThreshold()
                && tryAcquireGlobalDdosEmission(
                        deploymentId, occurredAt, cfg.getCooldownSeconds(), event.id())) {
            return Optional.of(new RuleDetection(
                    "HTTP_FLOOD",
                    "CRITICAL",
                    95,
                    "GLOBAL_RATE=" + globalCount + "/" + cfg.getWindowSeconds() + "s",
                    "Distributed volumetric flood across deployment: " + globalCount
                            + " total events within " + cfg.getWindowSeconds()
                            + "s (global threshold " + cfg.getGlobalThreshold() + ")."));
        }
        return Optional.empty();
    }

    private Optional<RuleDetection> evaluateSqlInjection(
            CentralEvent event,
            String type,
            String protocol,
            EventInspectionPayload payload,
            String deploymentId,
            String sourceIp,
            String safeIp,
            Instant occurredAt,
            CybnexisProperties.SqlInjection cfg) {
        String combinedText = combinePayloadText(payload);
        boolean explicitSqli = "SQL_INJECTION".equals(type);
        boolean inspectable = explicitSqli
                || "HTTP_REQUEST".equals(type)
                || "WAF_ALERT".equals(type)
                || "HTTP".equals(protocol)
                || "HTTPS".equals(protocol)
                || (event.destinationPort() != null && HTTP_PORTS.contains(event.destinationPort()))
                || (!combinedText.isEmpty() && HTTP_PAYLOAD_HINT.matcher(combinedText).find());
        if (!inspectable) {
            return Optional.empty();
        }
        List<String> matches = sqlInjectionAnalyzer.matchSignatures(combinedText);
        if (!explicitSqli && matches.isEmpty()) {
            return Optional.empty();
        }
        if (isSourceOnCooldown(deploymentId, "SQL_INJECTION", sourceIp,
                cfg.getCooldownSeconds(), occurredAt, event.id())) {
            return Optional.empty();
        }
        if (matches.isEmpty()) {
            return Optional.of(new RuleDetection(
                    "SQL_INJECTION",
                    "HIGH",
                    65,
                    "eventType=SQL_INJECTION",
                    "SQL injection event flagged from " + safeIp
                            + "; payload redacted for analyst review."));
        }
        String severity = matches.size() >= 3 ? "HIGH" : "MEDIUM";
        double score = Math.min(100.0, Math.max(40.0, matches.size() * 20.0));
        return Optional.of(new RuleDetection(
                "SQL_INJECTION",
                severity,
                score,
                sqlInjectionAnalyzer.redactedSignature(matches),
                "Potential SQL injection detected from " + safeIp + ": matched "
                        + matches.size() + " signature(s); raw payload redacted."));
    }

    private Optional<RuleDetection> evaluateAccessPolicy(
            CentralEvent event,
            String deploymentId,
            String sourceIp,
            String safeIp,
            Instant occurredAt,
            CybnexisProperties.AccessPolicy policy) {
        Optional<RuleDetection> candidate =
                accessPolicyEvaluator.evaluate(event, policy, safeIp);
        if (candidate.isEmpty()) {
            return Optional.empty();
        }
        if (isSourceOnCooldown(deploymentId, "ACCESS_POLICY", sourceIp,
                policy.getCooldownSeconds(), occurredAt, event.id())) {
            return Optional.empty();
        }
        return candidate;
    }

    private boolean isSourceOnCooldown(String deploymentId,
                                       String ruleCode,
                                       String sourceIp,
                                       int cooldownSeconds,
                                       Instant occurredAt,
                                       long eventId) {
        if (cooldownSeconds <= 0 || sourceIp == null || sourceIp.isEmpty()) {
            return false;
        }
        return correlationRepository.hasRecentSourceDetection(
                deploymentId, ruleCode, sourceIp,
                occurredAt.minusSeconds(cooldownSeconds),
                occurredAt.plusSeconds(cooldownSeconds),
                eventId);
    }

    private boolean tryAcquireGlobalDdosEmission(String deploymentId,
                                                 Instant occurredAt,
                                                 int cooldownSeconds,
                                                 long eventId) {
        synchronized (globalDdosGateLock) {
            Instant cooldownStart = occurredAt.minusSeconds(cooldownSeconds);
            Instant cooldownEnd = occurredAt.plusSeconds(cooldownSeconds);
            if (cooldownSeconds > 0) {
                GlobalDdosReservation reservation = recentGlobalDdosByDeployment.get(deploymentId);
                if (reservation != null
                        && !reservation.occurredAt().isBefore(cooldownStart)
                        && !reservation.occurredAt().isAfter(cooldownEnd)) {
                    if (!reservation.committed()
                            || correlationRepository.hasAnyGlobalDdosDetection(deploymentId)) {
                        return false;
                    }
                    recentGlobalDdosByDeployment.remove(deploymentId, reservation);
                }
                if (correlationRepository.hasRecentGlobalDdosDetection(
                        deploymentId, cooldownStart, cooldownEnd, eventId)) {
                    return false;
                }
            }
            GlobalDdosReservation pending = new GlobalDdosReservation(
                    occurredAt, eventId, !TransactionSynchronizationManager.isSynchronizationActive());
            recentGlobalDdosByDeployment.put(deploymentId, pending);
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(
                        new TransactionSynchronization() {
                            @Override
                            public void afterCompletion(int status) {
                                synchronized (globalDdosGateLock) {
                                    if (status == STATUS_COMMITTED) {
                                        recentGlobalDdosByDeployment.replace(
                                                deploymentId,
                                                pending,
                                                new GlobalDdosReservation(occurredAt, eventId, true));
                                    } else {
                                        recentGlobalDdosByDeployment.remove(deploymentId, pending);
                                    }
                                }
                            }
                        });
            }
            return true;
        }
    }

    private static String combinePayloadText(EventInspectionPayload payload) {
        StringBuilder sb = new StringBuilder();
        if (payload.message() != null && !payload.message().isBlank()) {
            sb.append(payload.message());
        }
        if (payload.structuredAttributes() != null && !payload.structuredAttributes().isBlank()) {
            if (!sb.isEmpty()) sb.append(' ');
            sb.append(payload.structuredAttributes());
        }
        return sb.toString();
    }

    private String normalizedDeploymentId(CentralEvent event) {
        if (event.deploymentId() != null && !event.deploymentId().isBlank()) {
            return event.deploymentId();
        }
        return properties.getDeployment().getId();
    }

    private static String sanitizeIpForText(String raw) {
        if (raw == null || raw.isBlank()) return "unknown-source";
        StringBuilder safe = new StringBuilder(Math.min(45, raw.length()));
        for (int i = 0; i < raw.length() && safe.length() < 45; i++) {
            char c = raw.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '.' || c == ':') {
                safe.append(c);
            }
        }
        return safe.isEmpty() ? "unknown-source" : safe.toString();
    }
}
