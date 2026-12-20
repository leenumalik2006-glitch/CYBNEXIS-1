package com.cybnexis.service.audit;

import com.cybnexis.service.organization.OrganizationContextProvider;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class AuditService {

    private final AuditRepository auditRepository;
    private final OrganizationContextProvider organizationContextProvider;

    public AuditService(AuditRepository auditRepository,
                        OrganizationContextProvider organizationContextProvider) {
        this.auditRepository = auditRepository;
        this.organizationContextProvider = organizationContextProvider;
    }

    public List<CentralAuditEvent> list(Long beforeId, int limit) {
        var context = organizationContextProvider.requireCurrent();
        return auditRepository.findPage(context.deploymentId(), beforeId, limit);
    }
}
