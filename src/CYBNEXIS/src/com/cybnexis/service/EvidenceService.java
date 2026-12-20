package com.cybnexis.service;

import com.cybnexis.config.AppConfig;
import com.cybnexis.forensics.EvidenceCollector;
import com.cybnexis.forensics.IntegrityVerifier;
import com.cybnexis.model.Evidence;
import com.cybnexis.model.NetworkEvent;
import com.cybnexis.model.User;
import com.cybnexis.repository.EvidenceRepository;

import java.sql.SQLException;
import java.util.List;

public class EvidenceService {

    private final EvidenceRepository  repo;
    private final EvidenceCollector   collector;
    private final IntegrityVerifier   verifier;

    public EvidenceService(EvidenceRepository repo) {
        this.repo      = repo;
        this.collector = new EvidenceCollector(AppConfig.getInstance().getEvidenceDir());
        this.verifier  = new IntegrityVerifier();
    }

    public Evidence collectFromEvent(NetworkEvent event, long incidentId,
                                     String title, String description, User performedBy) throws Exception {
        return this.collector.collectFromEvent(event, incidentId, title, description, performedBy, repo);
    }

    public Evidence collectTextEvidence(String content, long incidentId,
                                        String title, String description, User performedBy) throws Exception {
        return this.collector.collectText(content, incidentId, title, description, performedBy, repo);
    }

    public boolean verifyIntegrity(Evidence evidence) {
        return verifier.verify(evidence);
    }

    public List<Evidence> getForIncident(long incidentId) throws SQLException {
        return repo.findByIncident(incidentId);
    }

    public Evidence getById(long id) throws SQLException {
        return repo.findById(id);
    }
}
