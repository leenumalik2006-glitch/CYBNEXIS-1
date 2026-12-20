package com.cybnexis.service.api.v1.collector;

import com.cybnexis.service.api.v1.event.EventRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

public final class CollectorBatchChecksum {
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();

    private CollectorBatchChecksum() {}

    public static boolean matches(List<EventRequest> events, String checksum) {
        if (checksum == null || !checksum.matches("[0-9a-fA-F]{64}")) {
            return false;
        }
        return checksum(events).equalsIgnoreCase(checksum);
    }

    public static String checksum(List<EventRequest> eventRequests) {
        try {
            ArrayNode events = MAPPER.createArrayNode();
            for (EventRequest event : eventRequests) {
                events.add(event == null ? null : MAPPER.valueToTree(event));
            }
            byte[] canonical = canonicalJson(events).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(canonical));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.", ex);
        }
    }

    private static String canonicalJson(JsonNode node) {
        if (node.isObject()) {
            List<Map.Entry<String, JsonNode>> fields = new ArrayList<>();
            node.fields().forEachRemaining(fields::add);
            fields.removeIf(field -> field.getValue().isNull());
            fields.sort(Comparator.comparing(Map.Entry::getKey));
            StringBuilder result = new StringBuilder("{");
            for (int i = 0; i < fields.size(); i++) {
                if (i > 0) result.append(',');
                result.append(
                        com.fasterxml.jackson.databind.node.TextNode
                                .valueOf(fields.get(i).getKey()));
                result.append(':').append(canonicalJson(fields.get(i).getValue()));
            }
            return result.append('}').toString();
        }
        if (node.isArray()) {
            StringBuilder result = new StringBuilder("[");
            for (int i = 0; i < node.size(); i++) {
                if (i > 0) result.append(',');
                result.append(canonicalJson(node.get(i)));
            }
            return result.append(']').toString();
        }
        return node.toString();
    }
}
