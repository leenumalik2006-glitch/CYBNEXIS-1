package com.cybnexis.util;

import java.util.LinkedHashMap;
import java.util.Map;

/** Access-ordered map with an explicit maximum entry count. */
public final class BoundedLinkedHashMap<K, V> extends LinkedHashMap<K, V> {

    private final int maximumEntries;
    private long evictionCount;

    public BoundedLinkedHashMap(int maximumEntries) {
        super(Math.max(16, maximumEntries), 0.75f, true);
        if (maximumEntries <= 0) throw new IllegalArgumentException("maximumEntries must be positive");
        this.maximumEntries = maximumEntries;
    }

    @Override
    protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
        if (size() > maximumEntries) {
            evictionCount++;
            return true;
        }
        return false;
    }

    public long getEvictionCount() {
        return evictionCount;
    }

    public int getMaximumEntries() {
        return maximumEntries;
    }
}
