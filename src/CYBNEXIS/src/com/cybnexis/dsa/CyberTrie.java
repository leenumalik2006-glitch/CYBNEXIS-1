package com.cybnexis.dsa;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Custom Trie (prefix tree) for SQL injection signature matching.
 * Each node stores its children in a HashMap<Character, Node>.
 * Matching cost is O(m) where m = token length, independent of signature count.
 * Not thread-safe; callers must confine it to one thread or synchronize externally.
 *
 * Usage:
 *   trie.insert("select");
 *   trie.insert("union");
 *   String matched = trie.findMatch("union all select");
 */
public class CyberTrie {

    private static class TrieNode {
        HashMap<Character, TrieNode> children = new HashMap<>();
        boolean isEndOfWord = false;
        String word = null;        // full signature stored at leaf
    }

    private final TrieNode root = new TrieNode();
    private int signatureCount = 0;

    // ── Insert ───────────────────────────────────────────────
    /** Insert a SQL injection signature keyword (case-insensitive) */
    public void insert(String signature) {
        if (signature == null || signature.isEmpty()) return;
        String lower = signature.toLowerCase(Locale.ROOT);
        TrieNode cur = root;
        for (char c : lower.toCharArray()) {
            cur.children.putIfAbsent(c, new TrieNode());
            cur = cur.children.get(c);
        }
        if (!cur.isEndOfWord) {
            cur.isEndOfWord = true;
            cur.word        = lower;
            signatureCount++;
        }
    }

    // ── Exact match ──────────────────────────────────────────
    /** Returns true if word exactly matches a stored signature */
    public boolean exactMatch(String word) {
        if (word == null) return false;
        TrieNode node = getNode(word.toLowerCase(Locale.ROOT));
        return node != null && node.isEndOfWord;
    }

    // ── Prefix check ─────────────────────────────────────────
    /** Returns true if any signature starts with the given prefix */
    public boolean hasPrefix(String prefix) {
        return prefix != null && (prefix.isEmpty() ? signatureCount > 0
                : getNode(prefix.toLowerCase(Locale.ROOT)) != null);
    }

    // ── Find first matching signature in a text ───────────────
    /**
     * Scans the text for any embedded signature keyword.
     * Returns the first matched signature, or null if none found.
     */
    public String findMatch(String text) {
        if (text == null) return null;
        String lower = text.toLowerCase(Locale.ROOT);
        for (int i = 0; i < lower.length(); i++) {
            TrieNode cur = root;
            for (int j = i; j < lower.length(); j++) {
                char c = lower.charAt(j);
                if (!cur.children.containsKey(c)) break;
                cur = cur.children.get(c);
                if (cur.isEndOfWord && hasWordBoundaries(lower, i, j + 1, cur.word)) return cur.word;
            }
        }
        return null;
    }

    /** Returns ALL signatures that appear in the text */
    public List<String> findAllMatches(String text) {
        List<String> matches = new ArrayList<>();
        if (text == null) return matches;
        String lower = text.toLowerCase(Locale.ROOT);
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < lower.length(); i++) {
            TrieNode cur = root;
            for (int j = i; j < lower.length(); j++) {
                char c = lower.charAt(j);
                if (!cur.children.containsKey(c)) break;
                cur = cur.children.get(c);
                if (cur.isEndOfWord && hasWordBoundaries(lower, i, j + 1, cur.word)
                        && seen.add(cur.word)) {
                    matches.add(cur.word);
                }
            }
        }
        return matches;
    }

    // ── Utility ──────────────────────────────────────────────
    public int getSignatureCount() { return signatureCount; }
    public boolean isEmpty()       { return signatureCount == 0; }

    private TrieNode getNode(String word) {
        TrieNode cur = root;
        for (char c : word.toCharArray()) {
            if (!cur.children.containsKey(c)) return null;
            cur = cur.children.get(c);
        }
        return cur;
    }

    private boolean hasWordBoundaries(String text, int start, int end, String signature) {
        if (signature.isEmpty()) return false;
        if (isWordCharacter(signature.charAt(0)) && start > 0
                && isWordCharacter(text.charAt(start - 1))) return false;
        return !isWordCharacter(signature.charAt(signature.length() - 1))
                || end >= text.length()
                || !isWordCharacter(text.charAt(end));
    }

    private boolean isWordCharacter(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$';
    }
}
