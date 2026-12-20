package com.cybnexis.service.api.v1.event;

import com.cybnexis.service.api.v1.domain.PageResponse;
import com.cybnexis.service.event.CentralEvent;
import com.cybnexis.service.event.EventBatchResult;
import com.cybnexis.service.event.EventIngestionService;
import com.cybnexis.service.auth.CentralPermission;
import com.cybnexis.service.auth.PermissionAuthorization;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Positive;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/events")
public class EventController {

    private final EventIngestionService ingestionService;
    private final PermissionAuthorization permissionAuthorization;

    public EventController(EventIngestionService ingestionService,
                           PermissionAuthorization permissionAuthorization) {
        this.ingestionService = ingestionService;
        this.permissionAuthorization = permissionAuthorization;
    }

    @PostMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).EVENT_WRITE)")
    public EventBatchResult batch(@Valid @RequestBody EventBatchRequest request) {
        return ingestionService.accept(request.events());
    }

    @PostMapping("/single")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).EVENT_WRITE)")
    public EventBatchResult single(@Valid @RequestBody EventRequest request) {
        return ingestionService.accept(List.of(request));
    }

    @GetMapping
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).EVENT_READ)")
    public PageResponse<CentralEvent> list(
            @RequestParam(required = false) @Positive Long before,
            @RequestParam(defaultValue = "50") @Min(1) @Max(100) int limit) {
        boolean canReadDetections = permissionAuthorization.has(
                org.springframework.security.core.context.SecurityContextHolder
                        .getContext().getAuthentication(),
                CentralPermission.DETECTION_READ);
        List<CentralEvent> items =
                ingestionService.list(before, limit, canReadDetections);
        Long next = items.isEmpty() ? null : items.get(items.size() - 1).id();
        return new PageResponse<>(items, next);
    }

    @GetMapping("/{id}")
    @PreAuthorize("@permissionAuthorization.has(authentication, T(com.cybnexis.service.auth.CentralPermission).EVENT_READ)")
    public CentralEvent get(@PathVariable @Positive long id) {
        boolean canReadDetections = permissionAuthorization.has(
                org.springframework.security.core.context.SecurityContextHolder
                        .getContext().getAuthentication(),
                CentralPermission.DETECTION_READ);
        return ingestionService.get(id, canReadDetections);
    }
}
