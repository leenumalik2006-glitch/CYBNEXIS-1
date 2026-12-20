package com.cybnexis.service.api.v1.incident;

import com.cybnexis.service.api.v1.domain.PageResponse;
import com.cybnexis.service.incident.CentralIncident;
import com.cybnexis.service.incident.IncidentService;
import com.cybnexis.service.incident.IncidentStatus;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Positive;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/incidents")
public class IncidentController {

    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @PostMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).INCIDENT_WRITE)")
    public CentralIncident create(@Valid @RequestBody CreateIncidentRequest request,
                                  Authentication authentication) {
        return incidentService.create(
                request.title(), request.description(), request.severity(), authentication);
    }

    @GetMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).INCIDENT_READ)")
    public PageResponse<CentralIncident> list(
            @RequestParam(required = false) IncidentStatus status,
            @RequestParam(required = false) @Positive Long before,
            @RequestParam(defaultValue = "50") @Min(1) @Max(100) int limit) {
        java.util.List<CentralIncident> items =
                incidentService.list(status, before, limit);
        Long next = items.isEmpty() ? null : items.get(items.size() - 1).id();
        return new PageResponse<>(items, next);
    }

    @GetMapping("/{id}")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).INCIDENT_READ)")
    public CentralIncident get(@PathVariable @Positive long id) {
        return incidentService.get(id);
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).INCIDENT_WRITE)")
    public CentralIncident updateStatus(@PathVariable @Positive long id,
                                        @Valid @RequestBody UpdateIncidentStatusRequest request,
                                        Authentication authentication) {
        return incidentService.updateStatus(
                id, request.status(), request.resolutionNotes(), authentication);
    }

    @PostMapping("/{incidentId}/alerts")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).INCIDENT_WRITE)")
    public CentralIncident linkAlert(@PathVariable @Positive long incidentId,
                                     @Valid @RequestBody LinkIncidentAlertRequest request,
                                     Authentication authentication) {
        return incidentService.linkAlert(
                incidentId, request.alertId(), authentication);
    }
}
