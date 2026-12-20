package com.cybnexis.service.alert;

import com.cybnexis.service.api.v1.error.InvalidStateException;
import com.cybnexis.service.api.v1.error.ResourceNotFoundException;
import com.cybnexis.service.audit.AuditRepository;
import com.cybnexis.service.api.v1.error.CorrelationIdFilter;
import com.cybnexis.service.organization.OrganizationContext;
import com.cybnexis.service.organization.OrganizationContextProvider;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class AlertService {

    private final AlertRepository alertRepository;
    private final AuditRepository auditRepository;
    private final OrganizationContextProvider organizationContextProvider;

    public AlertService(AlertRepository alertRepository,
                        AuditRepository auditRepository,
                        OrganizationContextProvider organizationContextProvider) {
        this.alertRepository = alertRepository;
        this.auditRepository = auditRepository;
        this.organizationContextProvider = organizationContextProvider;
    }

    public List<CentralAlert> list(AlertStatus status, Long beforeId, int limit) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        if (context == null) throw new ResourceNotFoundException("Organization context unavailable.");
        return alertRepository.findPage(
                status == null ? null : status.name(), beforeId, limit);
    }

    public CentralAlert get(long id) {
        organizationContextProvider.requireCurrent();
        return alertRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found."));
    }

    @Transactional
    public CentralAlert updateStatus(long id, AlertStatus target,
                                     Authentication authentication) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        CentralAlert alert = alertRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found."));
        AlertStatus current = AlertStatus.valueOf(alert.status());
        if (!isValidTransition(current, target)) {
            throw new InvalidStateException("The alert status transition is not allowed.");
        }
        if (alertRepository.updateStatus(id, target.name()) != 1) {
            throw new ResourceNotFoundException("Alert not found.");
        }
        auditRepository.append(
                context.deploymentId(),
                actorSubject(authentication),
                authentication == null ? null : authentication.getName(),
                "ALERT_STATUS_CHANGED",
                "ALERT",
                String.valueOf(id),
                "Status changed from " + current + " to " + target,
                MDC.get(CorrelationIdFilter.MDC_KEY));
        return alertRepository.findById(id).orElseThrow();
    }

    private boolean isValidTransition(AlertStatus current, AlertStatus target) {
        return switch (current) {
            case NEW -> target == AlertStatus.ACKNOWLEDGED || target == AlertStatus.CLOSED;
            case ACKNOWLEDGED -> target == AlertStatus.CLOSED;
            case LINKED -> target == AlertStatus.CLOSED;
            case CLOSED -> false;
        };
    }

    private String actorSubject(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken token) {
            return token.getToken().getSubject();
        }
        return authentication == null ? null : authentication.getName();
    }
}
