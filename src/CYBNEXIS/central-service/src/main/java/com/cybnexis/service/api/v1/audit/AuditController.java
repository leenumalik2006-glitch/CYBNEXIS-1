package com.cybnexis.service.api.v1.audit;

import com.cybnexis.service.audit.AuditService;
import com.cybnexis.service.audit.CentralAuditEvent;
import com.cybnexis.service.api.v1.domain.PageResponse;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Positive;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/audit-events")
public class AuditController {

    private final AuditService auditService;

    public AuditController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).AUDIT_READ)")
    public PageResponse<CentralAuditEvent> list(
            @RequestParam(required = false) @Positive Long before,
            @RequestParam(defaultValue = "50") @Min(1) @Max(100) int limit) {
        List<CentralAuditEvent> items = auditService.list(before, limit);
        Long next = items.isEmpty() ? null : items.get(items.size() - 1).id();
        return new PageResponse<>(items, next);
    }
}
