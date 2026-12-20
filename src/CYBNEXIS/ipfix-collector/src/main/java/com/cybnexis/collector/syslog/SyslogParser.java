package com.cybnexis.collector.syslog;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class SyslogParser {
    private static final Set<Character> SD_NAME_EXCLUDED =
            Set.of('"', '=', ']');
    private static final java.util.regex.Pattern RFC5424_TIMESTAMP =
            java.util.regex.Pattern.compile(
                    "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}"
                            + "(?:\\.\\d{1,6})?(?:Z|[+-]\\d{2}:\\d{2})");

    private final int maxMessageBytes;

    public SyslogParser(int maxMessageBytes) {
        if (maxMessageBytes < 1 || maxMessageBytes > 8192) {
            throw new IllegalArgumentException("Syslog message byte limit is invalid.");
        }
        this.maxMessageBytes = maxMessageBytes;
    }

    public ParsedMessage parse(byte[] datagram) {
        if (datagram == null || datagram.length == 0
                || datagram.length > maxMessageBytes) {
            throw new IllegalArgumentException("Syslog datagram is empty or oversized.");
        }
        String input;
        try {
            input = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(datagram)).toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Syslog datagram is not valid UTF-8.", ex);
        }
        if (input.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Syslog datagram contains a NUL character.");
        }

        int cursor = 0;
        if (input.charAt(cursor++) != '<') {
            throw new IllegalArgumentException("RFC 5424 PRI is missing.");
        }
        int priEnd = input.indexOf('>', cursor);
        if (priEnd < 0 || priEnd - cursor < 1 || priEnd - cursor > 3) {
            throw new IllegalArgumentException("RFC 5424 PRI is malformed.");
        }
        int priority = decimal(input.substring(cursor, priEnd), "PRI");
        if (priority < 0 || priority > 191) {
            throw new IllegalArgumentException("RFC 5424 PRI is out of range.");
        }
        cursor = priEnd + 1;

        Token version = token(input, cursor, 3, "VERSION");
        if (!"1".equals(version.value())) {
            throw new IllegalArgumentException("Only RFC 5424 VERSION 1 is supported.");
        }
        cursor = version.end() + 1;
        Token timestamp = token(input, cursor, 64, "TIMESTAMP");
        Instant occurredAt = parseTimestamp(timestamp.value());
        cursor = timestamp.end() + 1;
        Token hostname = token(input, cursor, 255, "HOSTNAME");
        cursor = hostname.end() + 1;
        Token appName = token(input, cursor, 48, "APP-NAME");
        cursor = appName.end() + 1;
        Token procId = token(input, cursor, 128, "PROCID");
        cursor = procId.end() + 1;
        Token msgId = token(input, cursor, 32, "MSGID");
        cursor = msgId.end() + 1;

        StructuredData structuredData = parseStructuredData(input, cursor);
        cursor = structuredData.end();
        String message = "";
        if (cursor < input.length()) {
            if (input.charAt(cursor) != ' ') {
                throw new IllegalArgumentException("RFC 5424 MSG separator is malformed.");
            }
            message = input.substring(cursor + 1);
        }
        return new ParsedMessage(
                priority,
                occurredAt,
                "-".equals(timestamp.value()) ? null : timestamp.value(),
                nilValue(hostname.value()),
                nilValue(appName.value()),
                nilValue(procId.value()),
                nilValue(msgId.value()),
                structuredData.elements(),
                message);
    }

    private Token token(String input, int start, int maxLength, String field) {
        if (start >= input.length()) {
            throw new IllegalArgumentException("RFC 5424 " + field + " is missing.");
        }
        int end = input.indexOf(' ', start);
        if (end < 0) {
            throw new IllegalArgumentException("RFC 5424 " + field + " is incomplete.");
        }
        String value = input.substring(start, end);
        if (value.isEmpty() || value.length() > maxLength) {
            throw new IllegalArgumentException("RFC 5424 " + field + " length is invalid.");
        }
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            if (character < 33 || character > 126) {
                throw new IllegalArgumentException(
                        "RFC 5424 " + field + " contains an invalid character.");
            }
        }
        return new Token(value, end);
    }

    private Instant parseTimestamp(String value) {
        if ("-".equals(value)) return null;
        if (!RFC5424_TIMESTAMP.matcher(value).matches()) {
            throw new IllegalArgumentException("RFC 5424 TIMESTAMP is malformed.");
        }
        try {
            return OffsetDateTime.parse(
                    value, DateTimeFormatter.ISO_OFFSET_DATE_TIME).toInstant();
        } catch (DateTimeParseException ex) {
            throw new IllegalArgumentException("RFC 5424 TIMESTAMP is invalid.", ex);
        }
    }

    private StructuredData parseStructuredData(String input, int start) {
        if (start >= input.length()) {
            throw new IllegalArgumentException("RFC 5424 STRUCTURED-DATA is missing.");
        }
        if (input.charAt(start) == '-') {
            int end = start + 1;
            if (end < input.length() && input.charAt(end) != ' ') {
                throw new IllegalArgumentException(
                        "RFC 5424 NILVALUE STRUCTURED-DATA is malformed.");
            }
            return new StructuredData(List.of(), end);
        }
        if (input.charAt(start) != '[') {
            throw new IllegalArgumentException("RFC 5424 STRUCTURED-DATA is malformed.");
        }
        List<StructuredDataElement> elements = new ArrayList<>();
        int cursor = start;
        while (cursor < input.length() && input.charAt(cursor) == '[') {
            cursor++;
            int idStart = cursor;
            while (cursor < input.length()
                    && input.charAt(cursor) != ' '
                    && input.charAt(cursor) != ']') {
                validateSdNameCharacter(input.charAt(cursor), "SD-ID");
                cursor++;
            }
            int idLength = cursor - idStart;
            if (idLength == 0 || idLength > 32) {
                throw new IllegalArgumentException("RFC 5424 SD-ID length is invalid.");
            }
            String id = input.substring(idStart, cursor);
            Map<String, String> parameters = new LinkedHashMap<>();
            while (cursor < input.length() && input.charAt(cursor) == ' ') {
                cursor++;
                int nameStart = cursor;
                while (cursor < input.length()
                        && input.charAt(cursor) != '='
                        && input.charAt(cursor) != ' '
                        && input.charAt(cursor) != ']') {
                    validateSdNameCharacter(input.charAt(cursor), "PARAM-NAME");
                    cursor++;
                }
                int nameLength = cursor - nameStart;
                if (nameLength == 0 || nameLength > 32
                        || cursor >= input.length() || input.charAt(cursor) != '=') {
                    throw new IllegalArgumentException(
                            "RFC 5424 STRUCTURED-DATA parameter is malformed.");
                }
                String name = input.substring(nameStart, cursor++);
                if (cursor >= input.length() || input.charAt(cursor++) != '"') {
                    throw new IllegalArgumentException(
                            "RFC 5424 STRUCTURED-DATA parameter value is not quoted.");
                }
                ParameterValue value = parameterValue(input, cursor);
                cursor = value.end();
                if (parameters.putIfAbsent(name, value.value()) != null) {
                    throw new IllegalArgumentException(
                            "RFC 5424 STRUCTURED-DATA parameter is duplicated.");
                }
            }
            if (cursor >= input.length() || input.charAt(cursor++) != ']') {
                throw new IllegalArgumentException(
                        "RFC 5424 STRUCTURED-DATA element is not closed.");
            }
            elements.add(new StructuredDataElement(
                    id, Collections.unmodifiableMap(parameters)));
        }
        if (elements.isEmpty()) {
            throw new IllegalArgumentException("RFC 5424 STRUCTURED-DATA is empty.");
        }
        if (cursor < input.length() && input.charAt(cursor) != '['
                && input.charAt(cursor) != ' ') {
            throw new IllegalArgumentException(
                    "RFC 5424 STRUCTURED-DATA boundary is malformed.");
        }
        return new StructuredData(List.copyOf(elements), cursor);
    }

    private ParameterValue parameterValue(String input, int start) {
        StringBuilder value = new StringBuilder();
        int cursor = start;
        while (cursor < input.length()) {
            char character = input.charAt(cursor++);
            if (character == '"') {
                return new ParameterValue(value.toString(), cursor);
            }
            if (character == '\\') {
                if (cursor >= input.length()) {
                    throw new IllegalArgumentException(
                            "RFC 5424 STRUCTURED-DATA escape is incomplete.");
                }
                char escaped = input.charAt(cursor++);
                if (escaped != '\\' && escaped != '"' && escaped != ']') {
                    throw new IllegalArgumentException(
                            "RFC 5424 STRUCTURED-DATA escape is invalid.");
                }
                value.append(escaped);
            } else if (character == ']' || Character.isISOControl(character)) {
                throw new IllegalArgumentException(
                        "RFC 5424 STRUCTURED-DATA parameter value is invalid.");
            } else {
                value.append(character);
            }
        }
        throw new IllegalArgumentException(
                "RFC 5424 STRUCTURED-DATA parameter value is unterminated.");
    }

    private void validateSdNameCharacter(char character, String field) {
        if (character < 33 || character > 126 || SD_NAME_EXCLUDED.contains(character)) {
            throw new IllegalArgumentException(
                    "RFC 5424 " + field + " contains an invalid character.");
        }
    }

    private int decimal(String value, String field) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') {
                throw new IllegalArgumentException(
                        "RFC 5424 " + field + " is not decimal.");
            }
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("RFC 5424 " + field + " is invalid.", ex);
        }
    }

    private String nilValue(String value) {
        return "-".equals(value) ? null : value;
    }

    public record ParsedMessage(
            int priority,
            Instant occurredAt,
            String originalTimestamp,
            String hostname,
            String appName,
            String procId,
            String msgId,
            List<StructuredDataElement> structuredData,
            String message) {
        public int facility() {
            return priority / 8;
        }

        public int severity() {
            return priority % 8;
        }
    }

    public record StructuredDataElement(String id, Map<String, String> parameters) {}

    private record Token(String value, int end) {}

    private record ParameterValue(String value, int end) {}

    private record StructuredData(List<StructuredDataElement> elements, int end) {}
}
