package com.cybnexis.service.event;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class SqlInjectionSignatureAnalyzer {

    private static final int MAX_INSPECT_CHARS = 16384;

    private static final List<String> HIGH_CONFIDENCE_PATTERNS = List.of(
            "union select",
            "union all select",
            "or 1=1",
            "or '1'='1'",
            "or \"1\"=\"1\"",
            "' or '",
            "\" or \"",
            "and 1=1",
            "and 1=0",
            "1=1",
            "waitfor delay",
            "information_schema",
            "sysobjects",
            "syscolumns",
            "sleep(",
            "benchmark(",
            "xp_",
            "' --",
            "\"--",
            "';",
            "\";",
            "/*",
            "*/",
            "--");

    private static final List<String> KEYWORD_SIGNATURES = List.of(
            "select",
            "union",
            "insert",
            "update",
            "delete",
            "drop",
            "create",
            "alter",
            "exec",
            "execute");

    private static final Pattern INLINE_COMMENT = Pattern.compile("/\\*.*?\\*/", Pattern.DOTALL);
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    public List<String> matchSignatures(String rawInput) {
        if (rawInput == null || rawInput.isBlank()) {
            return List.of();
        }
        String bounded = rawInput.length() > MAX_INSPECT_CHARS
                ? rawInput.substring(0, MAX_INSPECT_CHARS)
                : rawInput;

        String decoded = safeUrlDecode(safeUrlDecode(bounded));
        String cleaned = stripControlChars(decoded).toLowerCase(Locale.ROOT);
        String collapsed = collapseCommentsAndSpaces(cleaned);

        Set<String> strongMatches = new LinkedHashSet<>();
        Set<String> allMatches = new LinkedHashSet<>();

        for (String pattern : HIGH_CONFIDENCE_PATTERNS) {
            if (containsPattern(cleaned, pattern) || containsPattern(collapsed, pattern)) {
                strongMatches.add(pattern);
                allMatches.add(pattern);
            }
        }
        for (String keyword : KEYWORD_SIGNATURES) {
            if (containsWord(collapsed, keyword)) {
                allMatches.add(keyword);
            }
        }

        if (strongMatches.isEmpty() && allMatches.size() < 2) {
            return List.of();
        }
        return new ArrayList<>(allMatches);
    }

    public String redactedSignature(List<String> matches) {
        if (matches == null || matches.isEmpty()) {
            return "SQLI_SIGNATURES[none]";
        }
        int limit = Math.min(8, matches.size());
        return "SQLI_SIGNATURES[count=" + matches.size() + ": "
                + String.join(", ", matches.subList(0, limit)) + "]";
    }

    private static boolean containsPattern(String text, String pattern) {
        if ("or 1=1".equals(pattern) || "and 1=1".equals(pattern) || "and 1=0".equals(pattern)) {
            int idx = text.indexOf(pattern);
            while (idx >= 0) {
                if (isBoundaryBefore(text, idx) && isBoundaryAfter(text, idx + pattern.length())) {
                    return true;
                }
                idx = text.indexOf(pattern, idx + 1);
            }
            return false;
        }
        if ("--".equals(pattern)) {
            int idx = text.indexOf("--");
            while (idx >= 0) {
                boolean prevWord = idx > 0 && Character.isLetterOrDigit(text.charAt(idx - 1));
                boolean nextWord = idx + 2 < text.length()
                        && Character.isLetterOrDigit(text.charAt(idx + 2));
                if (!prevWord || !nextWord) {
                    return true;
                }
                idx = text.indexOf("--", idx + 2);
            }
            return false;
        }
        return text.contains(pattern);
    }

    private static boolean containsWord(String text, String word) {
        int idx = text.indexOf(word);
        while (idx >= 0) {
            if (isBoundaryBefore(text, idx) && isBoundaryAfter(text, idx + word.length())) {
                return true;
            }
            idx = text.indexOf(word, idx + 1);
        }
        return false;
    }

    private static boolean isBoundaryBefore(String text, int index) {
        return index == 0 || !isWordChar(text.charAt(index - 1));
    }

    private static boolean isBoundaryAfter(String text, int index) {
        return index >= text.length() || !isWordChar(text.charAt(index));
    }

    private static boolean isWordChar(char ch) {
        return Character.isLetterOrDigit(ch) || ch == '_';
    }

    private static String stripControlChars(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\0' || (c < 0x20 && c != '\t' && c != '\n' && c != '\r')) {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static String collapseCommentsAndSpaces(String value) {
        String noComments = INLINE_COMMENT.matcher(value).replaceAll(" ");
        return WHITESPACE.matcher(noComments).replaceAll(" ").trim();
    }

    private static String safeUrlDecode(String value) {
        if (!value.contains("%") && !value.contains("+")) {
            return value;
        }
        byte[] bytes = new byte[value.length()];
        int len = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '+') {
                bytes[len++] = ' ';
            } else if (c == '%' && i + 2 < value.length()) {
                int hi = Character.digit(value.charAt(i + 1), 16);
                int lo = Character.digit(value.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes[len++] = (byte) ((hi << 4) | lo);
                    i += 2;
                } else {
                    bytes[len++] = (byte) c;
                }
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                if (len + utf8.length > bytes.length) {
                    byte[] grown = new byte[Math.max(bytes.length * 2, len + utf8.length)];
                    System.arraycopy(bytes, 0, grown, 0, len);
                    bytes = grown;
                }
                for (byte b : utf8) {
                    bytes[len++] = b;
                }
            }
        }
        return new String(bytes, 0, len, StandardCharsets.UTF_8);
    }
}
