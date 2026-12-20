package com.cybnexis.service.api.v1.event;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.util.List;

public record EventBatchRequest(
        @NotEmpty @Size(max = 100) @Valid List<EventRequest> events) {
    public EventBatchRequest {
        events = events == null ? List.of() : List.copyOf(events);
    }
}
