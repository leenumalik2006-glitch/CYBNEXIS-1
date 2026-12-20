package com.cybnexis.collector.netflowv9;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public final class NetflowV9TemplateCache {
    private final Map<NetflowV9Key, Map<Integer, NetflowV9Template>> cache =
            new HashMap<>();
    private final Map<NetflowV9Key, Instant> lastSeen =
            new LinkedHashMap<>();
    private final Duration ttl;
    private final int maxTemplatesPerExporter;
    private final int maxExporterStates;

    public NetflowV9TemplateCache(Duration ttl, int maxTemplatesPerExporter,
                                  int maxExporterStates) {
        this.ttl = ttl;
        this.maxTemplatesPerExporter = maxTemplatesPerExporter;
        this.maxExporterStates = maxExporterStates;
    }

    public synchronized NetflowV9Template get(NetflowV9Key key, int templateId) {
        evict();
        Map<Integer, NetflowV9Template> local = cache.get(key);
        if (local == null) return null;
        lastSeen.put(key, Instant.now());
        NetflowV9Template template = local.get(templateId);
        if (template != null
                && template.receivedAt().isBefore(Instant.now().minus(ttl))) {
            local.remove(templateId);
            return null;
        }
        return template;
    }

    public synchronized void put(NetflowV9Key key, NetflowV9Template template) {
        applyChanges(key, Map.of(template.templateId(), template), Set.of(), false);
    }

    public synchronized void applyChanges(
            NetflowV9Key key,
            Map<Integer, NetflowV9Template> additions,
            Set<Integer> withdrawals,
            boolean withdrawAll) {
        evict();
        Map<Integer, NetflowV9Template> current = cache.get(key);
        Map<Integer, NetflowV9Template> updated =
                current == null ? new HashMap<>() : new HashMap<>(current);
        if (withdrawAll) updated.clear();
        withdrawals.forEach(updated::remove);
        updated.putAll(additions);

        if (updated.size() > maxTemplatesPerExporter) {
            throw new IllegalStateException("NetFlow v9 template limit exceeded.");
        }
        if (updated.isEmpty()) {
            cache.remove(key);
            lastSeen.remove(key);
            return;
        }
        if (current == null && cache.size() >= maxExporterStates) {
            throw new IllegalStateException("NetFlow v9 exporter-state limit exceeded.");
        }
        cache.put(key, updated);
        lastSeen.put(key, Instant.now());
    }

    public synchronized void withdraw(NetflowV9Key key, int templateId) {
        Map<Integer, NetflowV9Template> local = cache.get(key);
        if (local == null) return;
        local.remove(templateId);
        if (local.isEmpty()) {
            cache.remove(key);
            lastSeen.remove(key);
        } else {
            lastSeen.put(key, Instant.now());
        }
    }

    public synchronized int size() {
        evict();
        return cache.values().stream().mapToInt(Map::size).sum();
    }

    private void evict() {
        Instant cutoff = Instant.now().minus(ttl);
        lastSeen.entrySet().removeIf(entry -> {
            if (entry.getValue().isBefore(cutoff)) {
                cache.remove(entry.getKey());
                return true;
            }
            return false;
        });
        while (cache.size() > maxExporterStates) {
            var oldest = lastSeen.keySet().stream().findFirst();
            if (oldest.isEmpty()) break;
            cache.remove(oldest.get());
            lastSeen.remove(oldest.get());
        }
    }
}
