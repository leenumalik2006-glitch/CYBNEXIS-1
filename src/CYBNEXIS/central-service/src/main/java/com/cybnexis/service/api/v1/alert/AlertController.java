package com.cybnexis.service.api.v1.alert;

import com.cybnexis.service.alert.AlertService;
import com.cybnexis.service.alert.AlertStatus;
import com.cybnexis.service.alert.CentralAlert;
import com.cybnexis.service.api.v1.domain.PageResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Positive;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/alerts")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).ALERT_READ)")
    public PageResponse<CentralAlert> list(
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) @Positive Long before,
            @RequestParam(defaultValue = "50") @Min(1) @Max(100) int limit) {
        java.util.List<CentralAlert> items =
                alertService.list(status, before, limit);
        Long next = items.isEmpty() ? null : items.get(items.size() - 1).id();
        return new PageResponse<>(items, next);
    }

    @GetMapping("/{id}")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).ALERT_READ)")
    public CentralAlert get(@PathVariable @Positive long id) {
        return alertService.get(id);
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).ALERT_WRITE)")
    public CentralAlert updateStatus(@PathVariable @Positive long id,
                                     @Valid @RequestBody AlertStatusRequest request,
                                     Authentication authentication) {
        return alertService.updateStatus(id, request.status(), authentication);
    }
}
