package com.cybnexis.service.incident;

import com.cybnexis.service.alert.AlertRepository;
import com.cybnexis.service.alert.AlertStatus;
import com.cybnexis.service.api.v1.error.CorrelationIdFilter;
import com.cybnexis.service.api.v1.error.InvalidStateException;
import com.cybnexis.service.api.v1.error.ResourceNotFoundException;
import com.cybnexis.service.audit.AuditRepository;
import com.cybnexis.service.organization.OrganizationContext;
import com.cybnexis.service.organization.OrganizationContextProvider;
import org.slf4j.MDC;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class IncidentService {

    private final IncidentRepository incidentRepository;
    private final AlertRepository alertRepository;
    private final AuditRepository auditRepository;
    private final OrganizationContextProvider organizationContextProvider;

    public IncidentService(IncidentRepository incidentRepository,
                           AlertRepository alertRepository,
                           AuditRepository auditRepository,
                           OrganizationContextProvider organizationContextProvider) {
        this.incidentRepository = incidentRepository;
        this.alertRepository = alertRepository;
        this.auditRepository = auditRepository;
        this.organizationContextProvider = organizationContextProvider;
    }

    public List<CentralIncident> list(IncidentStatus status, Long beforeId, int limit) {
        organizationContextProvider.requireCurrent();
        return incidentRepository.findPage(
                status == null ? null : status.name(), beforeId, limit);
    }

    public CentralIncident get(long id) {
        organizationContextProvider.requireCurrent();
        return incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found."));
    }

    @Transactional
    public CentralIncident create(String title, String description, IncidentSeverity severity,
                                  Authentication authentication) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        String actor = actorSubject(authentication);
        long id = incidentRepository.create(
                title.trim(),
                description == null ? null : description.trim(),
                severity.name(),
                IncidentStatus.OPEN.name(),
                actor);
        auditRepository.append(
                context.deploymentId(), actor,
                authentication == null ? null : authentication.getName(),
                "INCIDENT_CREATED", "INCIDENT", String.valueOf(id),
                "Incident created", MDC.get(CorrelationIdFilter.MDC_KEY));
        return incidentRepository.findById(id).orElseThrow();
    }

    @Transactional
    public CentralIncident updateStatus(long id, IncidentStatus target, String notes,
                                        Authentication authentication) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        CentralIncident incident = incidentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found."));
        IncidentStatus current = IncidentStatus.valueOf(incident.status());
        if (!isValidTransition(current, target)) {
            throw new InvalidStateException("The incident status transition is not allowed.");
        }
        if ((target == IncidentStatus.RESOLVED || target == IncidentStatus.CLOSED)
                && (notes == null || notes.isBlank())) {
            throw new IllegalArgumentException(
                    "Resolution or closure notes are required.");
        }
        if (incidentRepository.updateStatus(
                id, target.name(), notes == null ? null : notes.trim()) != 1) {
            throw new ResourceNotFoundException("Incident not found.");
        }
        auditRepository.append(
                context.deploymentId(), actorSubject(authentication),
                authentication == null ? null : authentication.getName(),
                "INCIDENT_STATUS_CHANGED", "INCIDENT", String.valueOf(id),
                "Status changed from " + current + " to " + target,
                MDC.get(CorrelationIdFilter.MDC_KEY));
        return incidentRepository.findById(id).orElseThrow();
    }

    @Transactional
    public CentralIncident linkAlert(long incidentId, long alertId,
                                     Authentication authentication) {
        OrganizationContext context = organizationContextProvider.requireCurrent();
        incidentRepository.findById(incidentId)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found."));
        var alert = alertRepository.findById(alertId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found."));
        if (AlertStatus.CLOSED.name().equals(alert.status())) {
            throw new InvalidStateException("A closed alert cannot be linked to an incident.");
        }
        try {
            incidentRepository.linkAlert(incidentId, alertId);
        } catch (DuplicateKeyException ex) {
            throw new InvalidStateException("The alert is already linked to this incident.");
        }
        if (alertRepository.updateStatus(alertId, AlertStatus.LINKED.name()) != 1) {
            throw new ResourceNotFoundException("Alert not found.");
        }
        auditRepository.append(
                context.deploymentId(), actorSubject(authentication),
                authentication == null ? null : authentication.getName(),
                "INCIDENT_ALERT_LINKED", "INCIDENT", String.valueOf(incidentId),
                "Linked alert " + alertId, MDC.get(CorrelationIdFilter.MDC_KEY));
        return incidentRepository.findById(incidentId).orElseThrow();
    }

    private boolean isValidTransition(IncidentStatus current, IncidentStatus target) {
        return switch (current) {
            case OPEN -> target == IncidentStatus.INVESTIGATING
                    || target == IncidentStatus.CLOSED;
            case INVESTIGATING -> target == IncidentStatus.RESOLVED
                    || target == IncidentStatus.CLOSED;
            case RESOLVED -> target == IncidentStatus.CLOSED;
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
