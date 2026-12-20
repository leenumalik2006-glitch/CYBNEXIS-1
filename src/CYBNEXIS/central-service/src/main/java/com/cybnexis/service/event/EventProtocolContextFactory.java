package com.cybnexis.service.event;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class EventProtocolContextFactory {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> METADATA_TYPE =
            new TypeReference<>() {};
    private static final Set<String> IPFIX_METADATA_KEYS = Set.of(
            "ipfixExportTime", "observationDomainId", "sequenceNumber",
            "bootEpochMillis");
    private static final Set<String> NETFLOW_METADATA_KEYS = Set.of(
            "exportProtocol", "sourceId", "sequenceNumber", "unixSeconds",
            "sysUptimeMillis");
    private static final Set<String> SYSLOG_METADATA_KEYS = Set.of(
            "protocol", "version");
    private static final Pattern SENSITIVE_KEY = Pattern.compile(
            "(?i).*(password|passwd|passphrase|pwd|secret|token|authorization|"
                    + "auth|api[_-]?key|private[_-]?key|credential).*");
    private static final Pattern SENSITIVE_ASSIGNMENT = Pattern.compile(
            "(?i)([\\\"']?[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|"
                    + "secret|token|authorization|auth|api[_-]?key|private[_-]?key|credential)"
                    + "[A-Za-z0-9_.-]*[\\\"']?\\s*[:=]\\s*)"
                    + "(\\\"[^\\\"]*\\\"|'[^']*'|[^\\s,;}]+)");
    private static final Pattern BEARER = Pattern.compile(
            "(?i)\\bBearer\\s+[A-Za-z0-9._~+/-]+=*");
    private static final Pattern PRIVATE_KEY_BLOCK = Pattern.compile(
            "(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----");

    private EventProtocolContextFactory() {}

    static ProtocolEventContext create(
            EventSourceKind sourceKind,
            String eventType,
            String exporterIdentity,
            String exporterIp,
            Long observationDomainId,
            Long exporterSequence,
            String interfaceMetadata,
            String samplingMetadata,
            String syslogFacility,
            String syslogSeverity,
            String message,
            String structuredAttributes,
            String collectionMetadata) {
        if (sourceKind == null || eventType == null) return null;
        Map<String, Object> metadata = parseMetadata(collectionMetadata);
        if (sourceKind == EventSourceKind.NETWORK_FLOW
                && "IPFIX_FLOW".equals(eventType)) {
            return new IpfixEventContext(
                    "IPFIX", sanitizeFreeText(exporterIdentity),
                    sanitizeFreeText(exporterIp),
                    observationDomainId, exporterSequence,
                    sanitizeFreeText(interfaceMetadata),
                    sanitizeFreeText(samplingMetadata),
                    select(metadata, IPFIX_METADATA_KEYS));
        }
        if (sourceKind == EventSourceKind.NETWORK_FLOW
                && "NETFLOW_V9_FLOW".equals(eventType)) {
            return new NetflowV9EventContext(
                    "NETFLOW_V9", sanitizeFreeText(exporterIdentity),
                    sanitizeFreeText(exporterIp),
                    observationDomainId, exporterSequence,
                    sanitizeFreeText(interfaceMetadata),
                    sanitizeFreeText(samplingMetadata),
                    select(metadata, NETFLOW_METADATA_KEYS));
        }
        if (sourceKind == EventSourceKind.SYSLOG
                && "SYSLOG_RFC5424".equals(eventType)) {
            return new SyslogEventContext(
                    "SYSLOG_RFC5424", sanitizeFreeText(exporterIdentity),
                    sanitizeFreeText(exporterIp),
                    sanitizeFreeText(message),
                    sanitizeFreeText(syslogFacility),
                    sanitizeFreeText(syslogSeverity),
                    text(metadata, "hostname"),
                    text(metadata, "appName"),
                    text(metadata, "procId"),
                    text(metadata, "msgId"),
                    text(metadata, "originalTimestamp"),
                    bool(metadata, "timestampFallback"),
                    sanitizeFreeText(structuredAttributes),
                    select(metadata, SYSLOG_METADATA_KEYS));
        }
        return null;
    }

    private static Map<String, Object> parseMetadata(String value) {
        if (value == null || value.isBlank()) return Map.of();
        try {
            return MAPPER.readValue(value, METADATA_TYPE);
        } catch (JsonProcessingException ex) {
            return Map.of();
        }
    }

    private static Map<String, Object> select(
            Map<String, Object> source, Set<String> allowedKeys) {
        Map<String, Object> selected = new LinkedHashMap<>();
        for (String key : allowedKeys) {
            Object value = source.get(key);
            if (value instanceof String || value instanceof Number
                    || value instanceof Boolean) {
                selected.put(key,
                        value instanceof String text ? sanitizeFreeText(text) : value);
            }
        }
        return selected;
    }

    private static String text(Map<String, Object> metadata, String key) {
        Object value = metadata.get(key);
        return value instanceof String text ? sanitizeFreeText(text) : null;
    }

    private static Boolean bool(Map<String, Object> metadata, String key) {
        Object value = metadata.get(key);
        return value instanceof Boolean bool ? bool : null;
    }

    static String sanitizeMetadataForRead(String value) {
        if (value == null || value.isBlank()) return value;
        JsonNode node;
        try {
            node = MAPPER.readTree(value);
        } catch (JsonProcessingException ex) {
            return sanitizeFreeText(value);
        }
        if (node.isTextual()) {
            try {
                return MAPPER.writeValueAsString(
                        sanitizeFreeText(node.textValue()));
            } catch (JsonProcessingException ex) {
                throw new IllegalStateException(
                        "Stored collection metadata could not be serialized.", ex);
            }
        }
        sanitizeNode(node);
        try {
            return MAPPER.writeValueAsString(node);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Stored collection metadata could not be serialized.", ex);
        }
    }

    private static void sanitizeNode(JsonNode node) {
        if (node instanceof ObjectNode object) {
            List<String> sensitiveKeys = new ArrayList<>();
            Iterator<Map.Entry<String, JsonNode>> fields = object.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                if (SENSITIVE_KEY.matcher(field.getKey()).matches()) {
                    sensitiveKeys.add(field.getKey());
                } else if (field.getValue().isTextual()) {
                    object.put(field.getKey(),
                            sanitizeFreeText(field.getValue().textValue()));
                } else {
                    sanitizeNode(field.getValue());
                }
            }
            sensitiveKeys.forEach(object::remove);
        } else if (node instanceof ArrayNode array) {
            for (int i = 0; i < array.size(); i++) {
                JsonNode value = array.get(i);
                if (value.isTextual()) {
                    array.set(i, MAPPER.getNodeFactory().textNode(
                            sanitizeFreeText(value.textValue())));
                } else {
                    sanitizeNode(value);
                }
            }
        }
    }

    private static String sanitizeFreeText(String value) {
        if (value == null) return null;
        Matcher matcher = SENSITIVE_ASSIGNMENT.matcher(value);
        StringBuffer result = new StringBuffer();
        while (matcher.find()) {
            String originalValue = matcher.group(2);
            String replacementValue = originalValue.startsWith("\"")
                    ? "\"[REDACTED]\""
                    : originalValue.startsWith("'")
                            ? "'[REDACTED]'" : "[REDACTED]";
            matcher.appendReplacement(result,
                    Matcher.quoteReplacement(matcher.group(1) + replacementValue));
        }
        matcher.appendTail(result);
        return PRIVATE_KEY_BLOCK.matcher(
                BEARER.matcher(result.toString())
                        .replaceAll("Bearer [REDACTED]"))
                .replaceAll("[REDACTED PRIVATE KEY]");
    }
}
