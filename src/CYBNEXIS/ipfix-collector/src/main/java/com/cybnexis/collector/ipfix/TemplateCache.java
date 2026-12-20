package com.cybnexis.collector.ipfix;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class TemplateCache {
    private final Map<ExporterKey, Map<Integer, IpfixTemplate>> templates =
            new HashMap<>();
    private final Duration ttl;
    private final int maxTemplatesPerExporter;
    private final int maxExporterStates;
    private final Map<ExporterKey, Instant> lastSeen =
            new LinkedHashMap<>();

    public TemplateCache(Duration ttl, int maxTemplatesPerExporter) {
        this(ttl, maxTemplatesPerExporter, 1000);
    }

    public TemplateCache(Duration ttl, int maxTemplatesPerExporter,
                         int maxExporterStates) {
        this.ttl = ttl;
        this.maxTemplatesPerExporter = maxTemplatesPerExporter;
        this.maxExporterStates = maxExporterStates;
    }

    public synchronized IpfixTemplate get(ExporterKey key, int templateId) {
        evictStaleAndOverCapacity();
        Map<Integer, IpfixTemplate> local = templates.get(key);
        if (local == null) return null;
        lastSeen.put(key, Instant.now());
        IpfixTemplate template = local.get(templateId);
        if (template == null) return null;
        if (template.receivedAt().isBefore(Instant.now().minus(ttl))) {
            local.remove(templateId);
            return null;
        }
        return template;
    }

    public synchronized void put(ExporterKey key, IpfixTemplate template) {
        evictStaleAndOverCapacity();
        if (!templates.containsKey(key)
                && templates.size() >= maxExporterStates) {
            throw new IllegalStateException("Template exporter-state limit exceeded.");
        }
        Map<Integer, IpfixTemplate> local =
                templates.computeIfAbsent(key, ignored -> new HashMap<>());
        if (!local.containsKey(template.templateId())
                && local.size() >= maxTemplatesPerExporter) {
            throw new IllegalStateException("Template cache limit exceeded.");
        }
        local.put(template.templateId(), template);
        lastSeen.put(key, Instant.now());
    }

    public synchronized void putAll(ExporterKey key,
                                    Map<Integer, IpfixTemplate> additions,
                                    List<Integer> withdrawals) {
        evictStaleAndOverCapacity();
        Map<Integer, IpfixTemplate> local =
                templates.get(key);
        int resultingSize = local == null ? 0 : local.size();
        for (int withdrawn : withdrawals) {
            if (local != null && local.containsKey(withdrawn)) resultingSize--;
        }
        for (var entry : additions.entrySet()) {
            if (local == null || !local.containsKey(entry.getKey())) resultingSize++;
        }
        if (!templates.containsKey(key)
                && templates.size() >= maxExporterStates) {
            throw new IllegalStateException("Template exporter-state limit exceeded.");
        }
        if (resultingSize > maxTemplatesPerExporter) {
            throw new IllegalStateException("Template cache limit exceeded.");
        }
        if (local == null) {
            local = new HashMap<>();
            templates.put(key, local);
        }
        for (int withdrawn : withdrawals) local.remove(withdrawn);
        local.putAll(additions);
        lastSeen.put(key, Instant.now());
    }

    public synchronized void withdraw(ExporterKey key, int templateId) {
        Map<Integer, IpfixTemplate> local = templates.get(key);
        if (local != null) local.remove(templateId);
        lastSeen.put(key, Instant.now());
    }

    public synchronized int size() {
        evictStaleAndOverCapacity();
        int total = 0;
        for (Map<Integer, IpfixTemplate> local : templates.values()) {
            total += local.size();
        }
        return total;
    }

    private void evictStaleAndOverCapacity() {
        Instant cutoff = Instant.now().minus(ttl);
        lastSeen.entrySet().removeIf(entry -> {
            if (entry.getValue().isBefore(cutoff)) {
                templates.remove(entry.getKey());
                return true;
            }
            return false;
        });
        while (templates.size() > maxExporterStates) {
            var oldest = lastSeen.keySet().stream().findFirst();
            if (oldest.isEmpty()) {
                var first = templates.keySet().stream().findFirst();
                if (first.isEmpty()) break;
                templates.remove(first.get());
            } else {
                templates.remove(oldest.get());
                lastSeen.remove(oldest.get());
            }
        }
    }
}
