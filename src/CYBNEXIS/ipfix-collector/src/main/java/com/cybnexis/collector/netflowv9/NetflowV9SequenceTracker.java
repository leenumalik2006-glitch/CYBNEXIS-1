package com.cybnexis.collector.netflowv9;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

public final class NetflowV9SequenceTracker {
    private final Map<NetflowV9Key, SequenceState> states = new HashMap<>();
    private final Map<NetflowV9Key, Instant> lastSeen = new LinkedHashMap<>();
    private final Duration ttl;
    private final int maxStates;

    public NetflowV9SequenceTracker(Duration ttl, int maxStates) {
        this.ttl = ttl;
        this.maxStates = maxStates;
    }

    public synchronized Diagnostic classify(NetflowV9Key key, long sequence) {
        evict();
        SequenceState previous = states.get(key);
        states.put(key, new SequenceState(sequence));
        lastSeen.put(key, Instant.now());
        if (previous == null) return Diagnostic.NORMAL;
        long delta = (sequence - previous.sequence()) & 0xffff_ffffL;
        if (delta == 0) return Diagnostic.DUPLICATE;
        if (delta > 0 && delta < 0x8000_0000L) {
            return delta == 1 ? Diagnostic.NORMAL : Diagnostic.gap(delta - 1);
        }
        return Diagnostic.OUT_OF_ORDER_OR_RESTART;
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

    private record SequenceState(long sequence) {}

    public record Diagnostic(String status, long gap) {
        public static final Diagnostic NORMAL = new Diagnostic("NORMAL", 0);
        public static final Diagnostic DUPLICATE = new Diagnostic("DUPLICATE", 0);
        public static final Diagnostic OUT_OF_ORDER_OR_RESTART =
                new Diagnostic("OUT_OF_ORDER_OR_RESTART", 0);
        public static Diagnostic gap(long gap) {
            return new Diagnostic("GAP", gap);
        }
    }
}
