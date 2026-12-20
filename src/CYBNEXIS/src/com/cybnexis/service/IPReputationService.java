package com.cybnexis.service;

import com.cybnexis.model.Detection;
import com.cybnexis.model.IPRecord;
import com.cybnexis.model.enums.IPStatus;
import com.cybnexis.repository.IPRecordRepository;

import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;

public class IPReputationService {

    private final IPRecordRepository repo;
    private final HashMap<String, IPRecord> cache = new HashMap<>();
    private boolean initialized;

    public IPReputationService(IPRecordRepository repo) {
        this.repo = repo;
    }

    public synchronized void initialize() throws SQLException {
        if (initialized) return;
        List<IPRecord> records = repo.findAll();
        for (IPRecord record : records) cache.put(record.getIpAddress(), record);
        initialized = true;
    }

    public synchronized IPStatus getStatus(String ip) {
        IPRecord record = cache.get(ip);
        return record == null ? IPStatus.NEUTRAL : record.getStatus();
    }

    public synchronized IPRecord getOrCreate(String ip) throws SQLException {
        IPRecord record = cache.get(ip);
        if (record != null) return copy(record);
        IPRecord created = new IPRecord(ip);
        repo.upsert(created);
        cache.put(ip, created);
        return copy(created);
    }

    public synchronized void onDetection(String ip, Detection detection) throws SQLException {
        IPRecord current = cache.get(ip);
        IPRecord updated = current == null ? new IPRecord(ip) : copy(current);
        updated.incrementDetectionCount();
        updated.setLastSeen(LocalDateTime.now());
        int delta = switch (detection.getSeverity()) {
            case CRITICAL -> 25;
            case HIGH -> 15;
            case MEDIUM -> 8;
            default -> 3;
        };
        updated.setReputationScore(updated.getReputationScore() + delta);
        int score = updated.getReputationScore();
        if (score >= 80 && updated.getStatus() != IPStatus.BLOCKED) {
            updated.setStatus(IPStatus.FLAGGED);
        } else if (score >= 50 && updated.getStatus() == IPStatus.NEUTRAL) {
            updated.setStatus(IPStatus.FLAGGED);
        }
        if (updated.getThreatCategory() == null) {
            updated.setThreatCategory(detection.getDetectorType());
        }
        repo.upsert(updated);
        cache.put(ip, updated);
    }

    public synchronized void setStatus(String ip, IPStatus status) throws SQLException {
        IPRecord updated = getOrCreate(ip);
        updated.setStatus(status);
        repo.upsert(updated);
        cache.put(ip, updated);
    }

    public synchronized void setNotes(String ip, String notes) throws SQLException {
        IPRecord updated = getOrCreate(ip);
        updated.setNotes(notes);
        repo.upsert(updated);
        cache.put(ip, updated);
    }

    public List<IPRecord> getAll() throws SQLException {
        return repo.findAll();
    }

    public List<IPRecord> getByStatus(IPStatus status) throws SQLException {
        return repo.findByStatus(status);
    }

    public synchronized IPRecord getRecord(String ip) {
        IPRecord record = cache.get(ip);
        return record == null ? null : copy(record);
    }

    public synchronized void refreshCache() throws SQLException {
        List<IPRecord> records = repo.findAll();
        cache.clear();
        for (IPRecord record : records) cache.put(record.getIpAddress(), record);
        initialized = true;
    }

    private IPRecord copy(IPRecord record) {
        IPRecord copy = new IPRecord();
        copy.setId(record.getId());
        copy.setIpAddress(record.getIpAddress());
        copy.setReputationScore(record.getReputationScore());
        copy.setThreatCategory(record.getThreatCategory());
        copy.setStatus(record.getStatus());
        copy.setDetectionCount(record.getDetectionCount());
        copy.setFirstSeen(record.getFirstSeen());
        copy.setLastSeen(record.getLastSeen());
        copy.setNotes(record.getNotes());
        return copy;
    }
}
