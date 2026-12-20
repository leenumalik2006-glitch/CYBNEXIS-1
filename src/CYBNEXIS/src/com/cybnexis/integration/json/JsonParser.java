package com.cybnexis.integration.json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class JsonParser {

    private final String input;
    private int index;

    private JsonParser(String input) {
        if (input == null) throw new IllegalArgumentException("JSON input is required.");
        this.input = input;
    }

    public static JsonObject parseObject(String input) {
        JsonParser parser = new JsonParser(input);
        Object value = parser.parse();
        parser.skipWhitespace();
        if (parser.index != parser.input.length()) {
            throw new IllegalArgumentException("Unexpected JSON trailing data.");
        }
        if (!(value instanceof JsonObject object)) {
            throw new IllegalArgumentException("JSON root must be an object.");
        }
        return object;
    }

    public static List<Object> parseArray(String input) {
        JsonParser parser = new JsonParser(input);
        Object value = parser.parse();
        parser.skipWhitespace();
        if (parser.index != parser.input.length()) {
            throw new IllegalArgumentException("Unexpected JSON trailing data.");
        }
        if (!(value instanceof List<?>)) {
            throw new IllegalArgumentException("JSON root must be an array.");
        }
        List<Object> copy = new ArrayList<>();
        for (Object item : (List<?>) value) copy.add(item);
        return java.util.Collections.unmodifiableList(copy);
    }

    private Object parse() {
        skipWhitespace();
        if (index >= input.length()) throw new IllegalArgumentException("Incomplete JSON.");
        char current = input.charAt(index);
        return switch (current) {
            case '{' -> object();
            case '[' -> array();
            case '"' -> string();
            case 't' -> literal("true", Boolean.TRUE);
            case 'f' -> literal("false", Boolean.FALSE);
            case 'n' -> literal("null", null);
            default -> number();
        };
    }

    private JsonObject object() {
        index++;
        Map<String, Object> values = new LinkedHashMap<>();
        skipWhitespace();
        if (consume('}')) return new JsonObject(values);
        while (true) {
            skipWhitespace();
            if (index >= input.length() || input.charAt(index) != '"') {
                throw new IllegalArgumentException("Invalid JSON object key.");
            }
            String key = string();
            skipWhitespace();
            if (!consume(':')) throw new IllegalArgumentException("Missing JSON object colon.");
            values.put(key, parse());
            skipWhitespace();
            if (consume('}')) break;
            if (!consume(',')) throw new IllegalArgumentException("Invalid JSON object separator.");
        }
        return new JsonObject(values);
    }

    private List<Object> array() {
        index++;
        List<Object> values = new ArrayList<>();
        skipWhitespace();
        if (consume(']')) return values;
        while (true) {
            values.add(parse());
            skipWhitespace();
            if (consume(']')) break;
            if (!consume(',')) throw new IllegalArgumentException("Invalid JSON array separator.");
        }
        return values;
    }

    private String string() {
        if (!consume('"')) throw new IllegalArgumentException("Invalid JSON string.");
        StringBuilder text = new StringBuilder();
        while (index < input.length()) {
            char current = input.charAt(index++);
            if (current == '"') return text.toString();
            if (current == '\\') {
                if (index >= input.length()) throw new IllegalArgumentException("Incomplete JSON escape.");
                char escaped = input.charAt(index++);
                switch (escaped) {
                    case '"' -> text.append('"');
                    case '\\' -> text.append('\\');
                    case '/' -> text.append('/');
                    case 'b' -> text.append('\b');
                    case 'f' -> text.append('\f');
                    case 'n' -> text.append('\n');
                    case 'r' -> text.append('\r');
                    case 't' -> text.append('\t');
                    case 'u' -> text.append(unicodeEscape());
                    default -> throw new IllegalArgumentException("Invalid JSON escape.");
                }
            } else {
                if (current < 0x20) throw new IllegalArgumentException("Invalid JSON control character.");
                text.append(current);
            }
        }
        throw new IllegalArgumentException("Unterminated JSON string.");
    }

    private char unicodeEscape() {
        if (index + 4 > input.length()) throw new IllegalArgumentException("Incomplete unicode escape.");
        try {
            int value = Integer.parseInt(input.substring(index, index + 4), 16);
            index += 4;
            return (char) value;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Invalid unicode escape.");
        }
    }

    private Object literal(String text, Object value) {
        if (!input.startsWith(text, index)) throw new IllegalArgumentException("Invalid JSON literal.");
        index += text.length();
        return value;
    }

    private Object number() {
        int start = index;
        if (consume('-')) {}
        if (index >= input.length()) throw new IllegalArgumentException("Invalid JSON number.");
        if (consume('0')) {
            if (index < input.length() && Character.isDigit(input.charAt(index))) {
                throw new IllegalArgumentException("Invalid JSON number.");
            }
        } else {
            if (input.charAt(index) < '1' || input.charAt(index) > '9') {
                throw new IllegalArgumentException("Invalid JSON number.");
            }
            while (index < input.length() && Character.isDigit(input.charAt(index))) index++;
        }
        if (consume('.')) {
            int fractionStart = index;
            while (index < input.length() && Character.isDigit(input.charAt(index))) index++;
            if (index == fractionStart) throw new IllegalArgumentException("Invalid JSON fraction.");
        }
        if (index < input.length() && (input.charAt(index) == 'e' || input.charAt(index) == 'E')) {
            index++;
            if (index < input.length() && (input.charAt(index) == '+' || input.charAt(index) == '-')) index++;
            int exponentStart = index;
            while (index < input.length() && Character.isDigit(input.charAt(index))) index++;
            if (index == exponentStart) throw new IllegalArgumentException("Invalid JSON exponent.");
        }
        String number = input.substring(start, index);
        try {
            if (number.contains(".") || number.toLowerCase().contains("e")) {
                return Double.valueOf(number);
            }
            return Long.valueOf(number);
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Invalid JSON number.");
        }
    }

    private boolean consume(char expected) {
        if (index < input.length() && input.charAt(index) == expected) {
            index++;
            return true;
        }
        return false;
    }

    private void skipWhitespace() {
        while (index < input.length()) {
            char current = input.charAt(index);
            if (current == ' ' || current == '\n' || current == '\r' || current == '\t') index++;
            else break;
        }
    }
}
