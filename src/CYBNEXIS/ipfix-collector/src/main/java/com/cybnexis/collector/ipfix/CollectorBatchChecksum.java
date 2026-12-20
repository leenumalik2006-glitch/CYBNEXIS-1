package com.cybnexis.collector.ipfix;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class CollectorBatchChecksum {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern ENVELOPE_CHECKSUM =
            Pattern.compile("(\"checksum\"\\s*:\\s*\")[0-9a-fA-F]{64}(\")");

    private CollectorBatchChecksum() {}

    public static String checksum(List<String> eventJson) {
        try {
            ArrayNode events = MAPPER.createArrayNode();
            for (String event : eventJson) {
                events.add(MAPPER.readTree(event));
            }
            byte[] canonical = canonicalJson(events).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(canonical));
        } catch (Exception ex) {
            throw new IllegalArgumentException(
                    "Collector events could not be canonicalized for checksum.", ex);
        }
    }

    public static ReplayEnvelope normalizeReplayEnvelope(
            String envelope, String suppliedChecksum) {
        String legacyEvent = singleEventJson(envelope);
        if (legacyEvent == null
                || !legacyChecksum(legacyEvent).equalsIgnoreCase(suppliedChecksum)) {
            return new ReplayEnvelope(envelope, suppliedChecksum);
        }
        String currentChecksum = checksum(List.of(legacyEvent));
        Matcher matcher = ENVELOPE_CHECKSUM.matcher(envelope);
        if (!matcher.find()) {
            return new ReplayEnvelope(envelope, suppliedChecksum);
        }
        String updated = matcher.replaceFirst(
                Matcher.quoteReplacement(matcher.group(1)
                        + currentChecksum + matcher.group(2)));
        return new ReplayEnvelope(updated, currentChecksum);
    }

    private static String singleEventJson(String envelope) {
        int field = envelope.indexOf("\"events\"");
        if (field < 0) return null;
        int colon = envelope.indexOf(':', field + "\"events\"".length());
        if (colon < 0) return null;
        int arrayStart = skipWhitespace(envelope, colon + 1);
        if (arrayStart >= envelope.length() || envelope.charAt(arrayStart) != '[') {
            return null;
        }
        int eventStart = skipWhitespace(envelope, arrayStart + 1);
        if (eventStart >= envelope.length() || envelope.charAt(eventStart) != '{') {
            return null;
        }
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = eventStart; i < envelope.length(); i++) {
            char character = envelope.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (character == '\\') {
                    escaped = true;
                } else if (character == '"') {
                    inString = false;
                }
                continue;
            }
            if (character == '"') {
                inString = true;
            } else if (character == '{' || character == '[') {
                depth++;
            } else if (character == '}' || character == ']') {
                depth--;
                if (depth == 0) {
                    if (character != '}'
                            || skipWhitespace(envelope, i + 1) >= envelope.length()
                            || envelope.charAt(skipWhitespace(envelope, i + 1)) != ']') {
                        return null;
                    }
                    return envelope.substring(eventStart, i + 1);
                }
            }
        }
        return null;
    }

    private static int skipWhitespace(String value, int index) {
        while (index < value.length()
                && (value.charAt(index) == ' '
                    || value.charAt(index) == '\t'
                    || value.charAt(index) == '\r'
                    || value.charAt(index) == '\n')) {
            index++;
        }
        return index;
    }

    private static String legacyChecksum(String eventJson) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(eventJson.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.", ex);
        }
    }

    public record ReplayEnvelope(String json, String checksum) {}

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
