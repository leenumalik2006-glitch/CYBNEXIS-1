package com.cybnexis.collector.ipfix;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;

public final class SequenceTracker {
    private final Map<ExporterKey, SequenceState> states = new HashMap<>();
    private final Map<ExporterKey, Instant> lastSeen =
            new LinkedHashMap<>();
    private final Duration ttl;
    private final int maxStates;

    public SequenceTracker() {
        this(Duration.ofHours(24), 1000);
    }

    public SequenceTracker(Duration ttl, int maxStates) {
        this.ttl = ttl;
        this.maxStates = maxStates;
    }

    public synchronized SequenceDiagnostic classify(
            ExporterKey key, long sequence, int dataRecordCount,
            boolean sequenceCountKnown, byte[] message) {
        evict();
        SequenceState previous = states.get(key);
        byte[] fingerprint = fingerprint(message);
        if (previous != null
                && MessageDigest.isEqual(previous.lastMessageFingerprint, fingerprint)) {
            return SequenceDiagnostic.DUPLICATE;
        }

        SequenceDiagnostic diagnostic = SequenceDiagnostic.NORMAL;
        if (previous != null && previous.expectedSequence != null) {
            long gap = (sequence - previous.expectedSequence) & 0xffff_ffffL;
            if (gap > 0 && gap < 0x8000_0000L) {
                diagnostic = SequenceDiagnostic.gap(gap);
            } else if (gap >= 0x8000_0000L) {
                diagnostic = SequenceDiagnostic.OUT_OF_ORDER_OR_RESTART;
            }
        }

        Long expectedSequence = sequenceCountKnown
                ? (sequence + dataRecordCount) & 0xffff_ffffL
                : null;
        states.put(key, new SequenceState(expectedSequence, fingerprint));
        lastSeen.put(key, Instant.now());
        return diagnostic;
    }

    public synchronized int size() {
        evict();
        return states.size();
    }

    private void evict() {
        Instant cutoff = Instant.now().minus(ttl);
        lastSeen.entrySet().removeIf(entry -> {
            if (entry.getValue().isBefore(cutoff)) {
                states.remove(entry.getKey());
                return true;
            }
            return false;
        });
        while (states.size() > maxStates) {
            var oldest = lastSeen.keySet().stream().findFirst();
            if (oldest.isEmpty()) break;
            states.remove(oldest.get());
            lastSeen.remove(oldest.get());
        }
    }

    private byte[] fingerprint(byte[] message) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(message);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable.", ex);
        }
    }

    private record SequenceState(Long expectedSequence, byte[] lastMessageFingerprint) {
    }

    public record SequenceDiagnostic(String status, long gap) {
        public static final SequenceDiagnostic NORMAL =
                new SequenceDiagnostic("NORMAL", 0);
        public static final SequenceDiagnostic DUPLICATE =
                new SequenceDiagnostic("DUPLICATE", 0);
        public static final SequenceDiagnostic OUT_OF_ORDER_OR_RESTART =
                new SequenceDiagnostic("OUT_OF_ORDER_OR_RESTART", 0);
        public static SequenceDiagnostic gap(long gap) {
            return new SequenceDiagnostic("GAP", gap);
        }
    }
}
